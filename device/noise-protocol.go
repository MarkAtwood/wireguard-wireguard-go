/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"hash"
	"sync"
	"time"

	wolfSSL "github.com/wolfssl/go-wolfssl"
	"golang.zx2c4.com/wireguard/initialstate"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/tai64n"
	"golang.zx2c4.com/wireguard/wire"
)

type handshakeState int

const (
	handshakeZeroed = handshakeState(iota)
	handshakeInitiationCreated
	handshakeInitiationConsumed
	handshakeResponseCreated
	handshakeResponseConsumed
)

func (hs handshakeState) String() string {
	switch hs {
	case handshakeZeroed:
		return "handshakeZeroed"
	case handshakeInitiationCreated:
		return "handshakeInitiationCreated"
	case handshakeInitiationConsumed:
		return "handshakeInitiationConsumed"
	case handshakeResponseCreated:
		return "handshakeResponseCreated"
	case handshakeResponseConsumed:
		return "handshakeResponseConsumed"
	default:
		return fmt.Sprintf("Handshake(UNKNOWN:%d)", int(hs))
	}
}

const (
	NoiseConstruction = "Noise_IKpsk2_SECP256R1_AesGcm_SHA256"
	WGIdentifier      = "WolfGuard v1 info@wolfssl.com"
	WGLabelMAC1       = "mac1----"
	WGLabelCookie     = "cookie--"
)

const (
	MessageInitiationType  = 1
	MessageResponseType    = 2
	MessageCookieReplyType = 3
	MessageTransportType   = 4
)

const (
	/* FrozenInitiationSize and FrozenResponseSize are the DEPLOYED suite's
	 * message lengths, not the protocol's.
	 *
	 * Upstream calls these FrozenInitiationSize and FrozenResponseSize and
	 * gates the receive path on them directly. In this fork every length is
	 * per-suite and those gates are acceptsInitiationSize and
	 * acceptsResponseSize, so keeping upstream's names for values true of
	 * exactly one of three accepted suites is a rebase trap: a rebase that
	 * reinstated upstream's "len(packet) != FrozenInitiationSize" would
	 * compile against them and silently gate on one suite. Renamed so that
	 * fails to compile instead.
	 *
	 * They are not dead. They anchor the frozen deployed layout, which
	 * gengolden checks its reflective encoder against. */
	FrozenInitiationSize       = 246
	FrozenResponseSize         = 157
	MessageTransportHeaderSize = 16                                                // size of data preceding content in transport message
	MessageTransportSize       = MessageTransportHeaderSize + MinTransportOverhead // size of empty transport
	MessageKeepaliveSize       = MessageTransportSize                              // size of keepalive
)

/* The transport phase takes its cipher from the session's suite, so the tag
 * and nonce lengths are the AEAD's rather than AES-GCM's. Buffer bounds and the
 * pre-authentication length gate still have to be constants, because they size
 * allocations and run before the packet's keypair is known, so they are bounds
 * on what any suite may use and BeginSymmetricSession refuses a suite outside
 * them.
 *
 * Every AEAD in the registries has a 16 byte tag today, so the two overhead
 * bounds are equal. They are separate names because they are separate
 * quantities: the minimum sizes the smallest legal transport message, the
 * maximum reduces how much content fits in a datagram. A new AEAD with a
 * different tag changes one of them and the compiler finds the places that
 * care. */
const (
	// TransportNonceCounterOffset is where the 64-bit packet counter sits in
	// the transport nonce. The rest of the nonce is zero.
	//
	// One rule covers both nonce lengths in use: at 12 bytes the counter fills
	// the nonce from offset 4, which is stock WireGuard's layout, and at 16 it
	// leaves four trailing zero bytes, which is what deployed wolfGuard sends.
	TransportNonceCounterOffset = 4

	// MinTransportNonceSize is the shortest nonce the counter fits in.
	MinTransportNonceSize = TransportNonceCounterOffset + 8
	// MaxTransportNonceSize bounds the per-worker nonce buffer.
	MaxTransportNonceSize = 16

	// MinTransportOverhead is the smallest authentication tag a suite's AEAD
	// may carry, and so fixes the smallest legal transport message.
	MinTransportOverhead = 16
	// MaxTransportOverhead is the largest, and so fixes how much content a
	// datagram can carry.
	MaxTransportOverhead = 16
)

// trialSeal finds out whether a backend can encrypt at all, converting the
// panic cipher.AEAD's contract requires into an error.
//
// Seal has no error return, so a backend whose wolfCrypt call fails can only
// panic. Seal runs in RoutineEncryption and in the handshake workers, all
// goroutines, and a panic in a goroutine takes the process down -- so the one
// NOT_COMPILED_IN that every other path turns into a logged, greppable error
// would instead kill the daemon, triggered by a remote peer.
//
// That panic is now recovered narrowly at each of the three call sites that
// can reach a failing backend, all wrapping errAEADConstruction:
//
//   - here, the trial itself
//   - aeadSeal, for the handshake AEAD
//   - CookieChecker.CreateReply, for the cookie reply
//
// So trialSeal is not the only guard; it moves the DISCOVERY to session setup,
// where a whole session is refused once, rather than leaving every packet to
// find out and be dropped. This comment used to say there was no recover
// anywhere in device/, suitewolf/ or suitewolfstock/, which was false the
// moment it was written: the commit that added trialSeal added aeadSeal's
// recover too, and a third followed. A reader taking that at face value would
// conclude the data path is unguarded, and anyone removing one of the three
// would find the comment agreeing it had never been there
// (WOLFGUARD-AGILITY-ru33.11).
//
// One trial per session, at the rate handshakes complete rather than packets.
//
// plaintextLens are the payload lengths to trial, and the caller passes every
// one its path can produce. go-wolfssl routes an EMPTY payload through the
// incremental ChaCha API and a non-empty one through the one-shot
// Wc_ChaCha20Poly1305_Encrypt, which refuses a NULL data pointer even at zero
// length -- two different wolfCrypt entry points, either of which can be
// absent or broken on its own (WOLFGUARD-AGILITY-ru33.22).
func trialSeal(name []byte, a cipher.AEAD, plaintextLens ...int) (err error) {
	/* errAEADConstruction, not errKeySize. All three Seal-panic recover sites
	 * exist for ONE condition -- cipher.AEAD has no error return, so a backend
	 * that cannot encrypt can only panic -- and they used to wrap it in three
	 * unrelated sentinels. errKeySize is documented as key material not
	 * matching the length its suite prescribes, which a library built without
	 * the algorithm has nothing to do with, and the Errorf-versus-Verbosef
	 * classifier matches identity on errAEADConstruction, so this failure was
	 * not recognised as the build defect it is (WOLFGUARD-AGILITY-ru33.12).
	 *
	 * The geometry checks in checkTransportAEAD below are a different thing
	 * and keep errKeySize: those really are a length disagreement. */
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("suite %q cannot encrypt: %v: %w", name, r, errAEADConstruction)
		}
	}()
	/* Each length the caller named.
	 *
	 * mxp3.19 changed this from a nil plaintext to one 16-byte block, because
	 * an empty one is not a universally valid input: wolfCrypt's
	 * XChaCha20-Poly1305 one-shot refuses a zero-length payload, so trialling
	 * the COOKIE AEAD with nil refused every stock suite at acceptance.
	 *
	 * But that inverted the blind spot rather than closing it. Before, the
	 * trial exercised the incremental branch and not the one-shot; after, the
	 * one-shot and not the incremental -- and the uncovered branch was the one
	 * the data path reaches, because every keepalive is an empty transport
	 * packet. A build whose zero-length incremental path fails would pass
	 * acceptance and pass this trial, and then panic in RoutineEncryption,
	 * which has no recover, on the keepalive that follows every completed
	 * handshake. go.mod's replace exists partly to avoid exactly that
	 * library (WOLFGUARD-AGILITY-ru33.22).
	 *
	 * So the caller names its lengths instead: the transport AEAD trials both,
	 * the cookie AEAD only non-empty, because xchachaPoly.Seal has no
	 * empty-payload routing and a cookie reply never carries one. */
	/* A nonce the transport counter cannot produce.
	 *
	 * This runs on the real session AEADs: BeginSymmetricSession trials both
	 * keypair.send and keypair.receive, built from the derived sendKey and
	 * recvKey. An all-zero nonce is not a spare value -- a transport nonce is
	 * zero everywhere except the counter at TransportNonceCounterOffset, and
	 * the first packet of a session carries counter 0 -- so trialling with
	 * zeros encrypted under exactly the (key, nonce) pair the first real data
	 * packet then uses, in both directions, for every session.
	 *
	 * Nothing discloses the trial ciphertext today; it is dropped on the next
	 * line. But the only thing between that and a real nonce reuse is this
	 * assignment to _, and the next edit that returns or logs the trial
	 * output for diagnostics would turn a discarded value into a disclosed
	 * one. All-0xFF is provably outside the counter's range: bytes 0 to
	 * TransportNonceCounterOffset are never written, and RejectAfterMessages
	 * stops the counter long before 2^64-1 (WOLFGUARD-AGILITY-ru33.44). */
	nonce := make([]byte, a.NonceSize())
	for i := range nonce {
		nonce[i] = 0xff
	}
	if len(plaintextLens) == 0 {
		return fmt.Errorf("suite %q was trialled with no payload length: %w", name, errKeySize)
	}
	for _, n := range plaintextLens {
		_ = a.Seal(nil, nonce, make([]byte, n), nil)
	}
	return nil
}

/* checkTransportAEAD refuses an AEAD the transport buffers cannot describe.
 *
 * It runs once per session rather than per packet. Without it a suite outside
 * these bounds would either overrun a buffer sized from the constants or, in
 * the case of a nonce shorter than the counter, panic in a data-path worker. */
func checkTransportAEAD(name []byte, a cipher.AEAD) error {
	if n := a.Overhead(); n < MinTransportOverhead || n > MaxTransportOverhead {
		return fmt.Errorf("suite %q has a %d byte aead tag, this build is built for %d to %d: %w",
			name, n, MinTransportOverhead, MaxTransportOverhead, errKeySize)
	}
	if n := a.NonceSize(); n < MinTransportNonceSize || n > MaxTransportNonceSize {
		return fmt.Errorf("suite %q has a %d byte aead nonce, this build is built for %d to %d: %w",
			name, n, MinTransportNonceSize, MaxTransportNonceSize, errKeySize)
	}
	/* Geometry is not enough: an AEAD can report the right lengths and still
	 * be unable to encrypt, which is what a libwolfssl without the algorithm
	 * does. Refusing the session here is what keeps that out of the data
	 * path, where it would be a panic rather than a dropped packet. */
	/* Both lengths. The transport path seals a padded data packet AND an
	 * empty keepalive, and those reach different wolfCrypt entry points. */
	return trialSeal(name, a, 0, MinTransportOverhead)
}

const (
	MessageTransportOffsetReceiver = 4
	MessageTransportOffsetCounter  = 8
	MessageTransportOffsetContent  = 16
)

/* Type is an 8-bit field, followed by 3 nul bytes,
 * by marshalling the messages in little-endian byteorder
 * we can treat these as a 32-bit unsigned int (for now)
 *
 */

// MessageInitiation and MessageResponse are the two handshake messages. Every
// field is a slice whose length comes from the suite's layout, because the
// lengths are suite properties: a suite naming SHA-384 has 48-byte MACs, and one
// naming P-384 a 97-byte ephemeral. A fixed-size array cannot hold either, which
// is why encoding/binary cannot marshal these messages any more.
//
// They are aliases for the wire package's types rather than separate structs
// with a conversion. The conversion existed only while these fields were fixed
// arrays; keeping two identical shapes would mean copying every field into the
// codec and back out for no gain.
// MessageCookieReply is framed from a suite too, since its nonce and tag are
// its AEAD's. It is the one handshake-related message whose length does not
// identify the suite that framed it, and the one that does not need to: it
// names the index its recipient chose, so the recipient reaches the suite
// through the peer rather than through the packet.
type (
	MessageInitiation  = wire.Initiation
	MessageResponse    = wire.Response
	MessageCookieReply = wire.CookieReply
)

type MessageTransport struct {
	Type     uint32
	Receiver uint32
	Counter  uint64
	Content  []byte
}

type Handshake struct {
	state                     handshakeState
	mutex                     sync.RWMutex
	hash                      []byte            // transcript hash, the suite's hash length
	chainKey                  []byte            // chain key, the suite's hash length
	presharedKey              NoisePresharedKey // psk
	localEphemeral            NoisePrivateKey   // ephemeral secret key
	localEphemeralKEM         []byte            // hybrid: ML-KEM decapsulation key, kept by the initiator from its initiation until it consumes the response; nil for a pure-DH suite
	remoteEphemeralKEM        []byte            // hybrid: ML-KEM encapsulation key the responder received, kept until it builds the response; nil for a pure-DH suite
	localIndex                uint32            // used to clear hash-table
	remoteIndex               uint32            // index for sending
	remoteStatic              NoisePublicKey    // long term key
	remoteEphemeral           NoisePublicKey    // ephemeral public key (the classical point only, for a hybrid suite)
	precomputedStaticStatic   []byte            // precomputed shared secret
	suite                     *suite.Suite      // the suite this handshake runs under
	layout                    wire.Layout       // suite's message layout, cached with it
	lastTimestamp             tai64n.Timestamp
	lastInitiationConsumption time.Time
	lastSentHandshake         time.Time
}

func mixKey(newHMAC hmacFunc, dst, c, data []byte) error {
	return KDF1(newHMAC, dst, c, data)
}

/* mixHash hashes h||data with the suite's hash rather than a hardcoded one, so
 * a suite naming SHA-384 mixes with SHA-384. */
func mixHash(newHash func() hash.Hash, dst, h, data []byte) error {
	hh := newHash()
	/* Released like every other hash in the tree. A fresh one is built per
	 * transcript mix, several per handshake message, and the wolfCrypt-backed
	 * hashes free a context in Reset and on the Sum snapshot but had no Close
	 * at all -- so an instance that was constructed, written, summed and
	 * dropped, which is every call here, never released its main context.
	 * Whether that leaks depends on the libwolfssl build; the asymmetry did
	 * not. */
	defer closeHash(hh)
	if _, err := hh.Write(h); err != nil {
		return fmt.Errorf("mixHash: %w", err)
	}
	if _, err := hh.Write(data); err != nil {
		return fmt.Errorf("mixHash: %w", err)
	}
	out := hh.Sum(nil)
	// A length check does not catch a failed digest, because zeros are the
	// right length. An unreported failure here freezes the transcript hash at
	// a constant, so it stops binding the ephemeral, the static and the
	// timestamp, and the handshake still completes.
	if err := suite.HashErr(hh); err != nil {
		return fmt.Errorf("mixHash: %w", err)
	}
	if len(out) < len(dst) {
		return fmt.Errorf("mixHash produced %d bytes, need %d: %w", len(out), len(dst), errKeySize)
	}
	copy(dst, out)
	return nil
}

func (h *Handshake) Clear() {
	h.localEphemeral.clear()
	h.remoteEphemeral.clear()
	// The decapsulation key is secret ephemeral key material, so it is wiped,
	// not just dropped. The encapsulation key is public, but there is no reason
	// to keep it either.
	setZero(h.localEphemeralKEM)
	h.localEphemeralKEM = nil
	h.remoteEphemeralKEM = nil
	setZero(h.chainKey)
	setZero(h.hash)
	h.localIndex = 0
	h.state = handshakeZeroed
}

func (h *Handshake) mixHash(data []byte) error {
	newHash := h.newHash()
	if newHash == nil {
		return errNoSuite
	}
	return mixHash(newHash, h.hash[:], h.hash[:], data)
}

func (h *Handshake) mixKey(data []byte) error {
	newHMAC := h.newHMAC()
	if newHMAC == nil {
		return errNoSuite
	}
	return mixKey(newHMAC, h.chainKey[:], h.chainKey[:], data)
}

/* init runs the FIPS module's power-on self tests, before any key material
 * exists.
 *
 * It computes nothing else. The initial chaining key and transcript hash used
 * to be package globals hashed here with SHA-256; they are now a property of
 * each suite, derived once when the suite is accepted, and no suite exists at
 * package init. suites_test.go recomputes the legacy pair from the compiled-in
 * constants and checks the suite against it, which is what keeps this build
 * able to talk to deployed peers.
 */
func init() {
	wolfSSL.Wc_SetDefaultSeed_Cb()
	wolfSSL.Wc_RunAllCast_fips()
}

// classicalPoint returns the classical Diffie-Hellman point at the front of a
// wire ephemeral field. For a hybrid suite the field is the point followed by
// the KEM half (an encapsulation key or a ciphertext); the point is what the
// P-256 operations and SetBytes need. For a pure-DH suite the whole field is
// the point. The field's total length was already fixed by the codec, so this
// only has to find the boundary, but it checks anyway: a handshake worker must
// never slice out of range on attacker-framed bytes.
func classicalPoint(s *suite.Suite, field []byte) (point, kem []byte, err error) {
	n := s.KEX.PublicKeySize()
	if len(field) < n {
		return nil, nil, fmt.Errorf("ephemeral field is %d bytes, need at least %d for the point: %w",
			len(field), n, errRejected)
	}
	return field[:n], field[n:], nil
}

// joinEphemeral builds a wire ephemeral field from a classical point and an
// optional KEM half. With no KEM half it returns the point unchanged, so a
// pure-DH suite frames exactly what it did before.
func joinEphemeral(point, kem []byte) []byte {
	if len(kem) == 0 {
		return bytes.Clone(point)
	}
	field := make([]byte, 0, len(point)+len(kem))
	field = append(field, point...)
	field = append(field, kem...)
	return field
}

// CreateMessageInitiation builds an initiation under the peer's suite.
//
// Every length here is the suite's: the transcript and chaining key are its
// hash length, the AEAD key its key length, the MAC fields its layout's. The
// encrypted fields are whatever the AEAD returns rather than being copied into
// a field of a size decided at compile time.
//
// The errors from mixing and key derivation are checked rather than discarded.
// They were unreachable while every length was a constant; now a length
// mismatch between a suite and its layout surfaces here, and a derivation that
// silently failed would leave a zero key.
//
// The suite and layout are returned rather than left to be re-read. The caller
// has to encode and MAC the message under the suite it was BUILT under, and
// re-reading handshake.suite after this returns is a second lock acquisition:
// an inbound initiation from the same peer calls setSuite in the gap, which is
// exactly what a migration does. Two suites whose field geometries agree --
// P-256 with AES-GCM-256 and P-256 with ChaCha20-Poly1305, both a 32 byte key
// and a 16 byte tag -- would encode without error and go out MACed under one
// suite's cookie key with the other's transcript, which cannot authenticate
// (WOLFGUARD-AGILITY-ru33.25).
func (device *Device) CreateMessageInitiation(peer *Peer) (*MessageInitiation, *suite.Suite, wire.Layout, error) {
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	peerSuite, layout := peer.suiteFor()
	/* The transcript begins under the identifier the far end answers with,
	 * which is this peer's rather than this device's. Derived before the
	 * suite is installed so a failure leaves the handshake untouched. */
	initial, err := peer.initialState(peerSuite)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	if err := handshake.setSuite(peerSuite); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	if err := handshake.beginTranscript(initial); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// create ephemeral key
	kex := peerSuite.KEX
	// Both halves from one generate; see newKeyPair.
	var ephemeral NoisePublicKey
	handshake.localEphemeral, ephemeral, err = newKeyPair(kex)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// Hybrid suite: generate the ML-KEM ephemeral too. Its encapsulation key
	// rides in the ephemeral field after the classical point; its
	// decapsulation key is kept to open the responder's ciphertext when the
	// response arrives. A pure-DH suite has no Ephemeral KEM and this is
	// skipped, framing exactly the classical point.
	var kemEncapKey []byte
	if peerSuite.Ephemeral != nil {
		dk, ek, kerr := peerSuite.Ephemeral.GenerateKey()
		if kerr != nil {
			return nil, nil, wire.Layout{}, fmt.Errorf("generating the hybrid kem key: %w", kerr)
		}
		// Wipe any decapsulation key left from a previous initiation on this
		// handshake before replacing the slice; a retransmit re-runs this
		// function, and reassigning the slice would orphan the old dk unwiped
		// (WOLFGUARD-AGILITY-93b4.1).
		setZero(handshake.localEphemeralKEM)
		handshake.localEphemeralKEM = dk
		kemEncapKey = ek
	}

	if err := handshake.mixHash(handshake.remoteStatic.Bytes()); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	msg := MessageInitiation{
		Type:      MessageInitiationType,
		Ephemeral: joinEphemeral(ephemeral.Bytes(), kemEncapKey),
		MAC1:      make([]byte, layout.MACSize),
		MAC2:      make([]byte, layout.MACSize),
	}

	if err := handshake.mixKey(msg.Ephemeral); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	if err := handshake.mixHash(msg.Ephemeral); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// encrypt static key
	ss, err := handshake.localEphemeral.sharedSecret(kex, handshake.remoteStatic)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	/* ss is the raw Diffie-Hellman shared secret: key material, freshly
	 * allocated by the key exchange on the Go heap. Nothing scrubs it unless
	 * this function does. The collector reclaims the backing array without
	 * clearing it and is free to hand that same memory to a later allocation,
	 * so an ss left alone can survive the handshake as readable bytes sitting
	 * in reused heap -- exactly the kind of secret residue a key-agreement
	 * step must not leave behind.
	 *
	 * The defer wipes it on every return path. That is not special handling:
	 * it is the SAME discipline every secret in this function follows (key,
	 * just below) and that the sibling consumeMessageResponse applies to its
	 * own two DH outputs (:973 and :983). A DH result is key material, so
	 * failing to wipe this one would be an inconsistency in that discipline,
	 * not a defensible exception to it. (The previous wording here, "a gap
	 * rather than an exception," meant exactly that -- the wipe CLOSES a gap
	 * -- but read as though ss were the gash being left open, which is the
	 * opposite of what the next line does. Hence this rewrite.)
	 *
	 * The wipe is best effort, which is true of every setZero in this package
	 * (see the note at noise-helpers.go, "mostly impossible in Go at the
	 * moment"). It clears the backing array this function holds -- the copy a
	 * reader can point at. It does NOT reach two things, and cannot: the
	 * transient copy KDF2's HMAC takes of ss while hashing it below, which is
	 * instead cleared by the hash backend's own Close, and whatever the
	 * compiler or runtime may have lifted into a register, a stack temporary
	 * or a relocated allocation, which Go exposes no way to address. We wipe
	 * the copy we can name and rely on the HMAC backend to wipe the copy it
	 * made; the rest is the language's gap, not this call site's. */
	defer setZero(ss)
	key := make([]byte, peerSuite.AEADKeySize)
	defer setZero(key)
	if err := KDF2(
		peerSuite.NewHMAC,
		handshake.chainKey,
		key,
		handshake.chainKey,
		ss,
	); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	msg.Static, err = aeadSeal(peerSuite, key, device.staticIdentity.publicKey.Bytes(), handshake.hash)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	if err := handshake.mixHash(msg.Static); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// encrypt timestamp
	if isZero(handshake.precomputedStaticStatic) {
		return nil, nil, wire.Layout{}, errInvalidPublicKey
	}
	if err := KDF2(
		peerSuite.NewHMAC,
		handshake.chainKey,
		key,
		handshake.chainKey,
		handshake.precomputedStaticStatic,
	); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	timestamp := tai64n.Now()
	msg.Timestamp, err = aeadSeal(peerSuite, key, timestamp[:], handshake.hash)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// assign index
	device.indexTable.Delete(handshake.localIndex)
	msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	handshake.localIndex = msg.Sender

	if err := handshake.mixHash(msg.Timestamp); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	handshake.state = handshakeInitiationCreated
	/* Under the lock that built it. The caller encodes and MACs with exactly
	 * these, so nothing it does can be framed under a suite a concurrent
	 * setSuite installed afterwards. */
	return &msg, handshake.suite, handshake.layout, nil
}

// errRejected marks a refusal the PACKET caused: a field of the wrong length,
// an AEAD that does not authenticate, an unknown peer, a replay, a flood.
//
// It separates "this datagram is not for us, or is forged" from "this build or
// configuration is broken". The first is reachable by anyone who can send a
// packet and so must not reach a log level that is on by default; the second
// is ours and must.
var errRejected = errors.New("initiation rejected")

// ConsumeMessageInitiation validates an initiation received under suite s and
// returns the peer it came from.
//
// The suite is a parameter rather than the device's own because a responder
// mid-migration accepts more than one, and which suite this packet used was
// already settled when the receive path chose a layout to parse it with. Using
// the device's local suite here would decode every peer's handshake with it,
// which is correct only while exactly one suite is accepted.
//
// The handshake is left running under s, not under whatever suite the peer is
// pinned to for initiating. A peer part-way through a migration may still
// initiate with the old suite, and the response has to answer in the suite the
// initiation was sent in.
//
// The signature is upstream's, returning only *Peer, so the reason for a
// refusal is reported here rather than to the caller. It is logged ONCE and at
// a level that depends on whose fault it is:
//
//   - A refusal driven by the packet -- a field of the wrong length, an AEAD
//     that does not authenticate, a replay, a flood -- is Verbosef. Those are
//     reachable by anyone who can send a datagram, so logging them at Errorf
//     would hand an unauthenticated sender a log it can pace, which is the
//     defect jd8h.9 was about.
//   - Anything else is OUR defect: a KDF that failed, an AEAD whose key length
//     disagrees with its suite's layout, a suite wire.LayoutFor refuses. Those
//     are Errorf, because previously a device whose newly registered suite was
//     misconfigured dropped every initiation from every peer with no log
//     output at all, and an operator had nothing to grep for.
func (device *Device) ConsumeMessageInitiation(s *suite.Suite, msg *MessageInitiation) *Peer {
	peer, err := device.consumeMessageInitiation(s, msg)
	switch {
	case err == nil:
		return peer
	case errors.Is(err, errRejected):
		device.log.Verbosef("ConsumeMessageInitiation: %v", err)
	default:
		device.log.Errorf("ConsumeMessageInitiation: %v", err)
	}
	return nil
}

// consumeMessageInitiation is ConsumeMessageInitiation with the error kept.
//
// Every exit names its reason. Before this they were twenty bare "return nil"
// statements, so a configuration defect was indistinguishable from a forged
// packet and neither was reported.
func (device *Device) consumeMessageInitiation(s *suite.Suite, msg *MessageInitiation) (*Peer, error) {
	if s == nil {
		return nil, errNoSuite
	}
	if msg.Type != MessageInitiationType {
		return nil, fmt.Errorf("message type is %d, want %d: %w", msg.Type, MessageInitiationType, errRejected)
	}

	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	/* The transcript starts at the suite's precomputed initial state and is the
	 * suite's hash length throughout. Both are scratch: they are zeroed on
	 * every exit, so what the handshake keeps has to be a copy. */
	hash := bytes.Clone(s.State.Hash)
	chainKey := bytes.Clone(s.State.ChainKey)
	key := make([]byte, s.AEADKeySize)
	defer func() {
		setZero(hash)
		setZero(chainKey)
		setZero(key)
	}()

	if err := mixHash(s.NewHash, hash, hash, device.staticIdentity.publicKey.Bytes()); err != nil {
		return nil, fmt.Errorf("mixing this device's static key into the transcript: %w", err)
	}
	if err := mixHash(s.NewHash, hash, hash, msg.Ephemeral); err != nil {
		return nil, fmt.Errorf("mixing the sender's ephemeral into the transcript: %w", err)
	}
	if err := mixKey(s.NewHMAC, chainKey, chainKey, msg.Ephemeral); err != nil {
		return nil, fmt.Errorf("mixing the sender's ephemeral into the chain key: %w", err)
	}

	// decrypt static key
	var peerPK NoisePublicKey
	// The classical point is the front of the ephemeral field; a hybrid suite
	// carries the sender's KEM encapsulation key after it, which the response
	// will encapsulate to. The whole field was already mixed into the
	// transcript above; only the point is a Diffie-Hellman public key.
	ephPoint, ephKEM, err := classicalPoint(s, msg.Ephemeral)
	if err != nil {
		return nil, err
	}
	var msgEphemeralKey NoisePublicKey
	if err := msgEphemeralKey.SetBytes(ephPoint); err != nil {
		/* Straight off the wire, so a refusal here is ordinary garbage. */
		return nil, fmt.Errorf("the sender's ephemeral is unusable: %w: %w", err, errRejected)
	}
	ss, err := device.staticIdentity.privateKey.sharedSecret(s.KEX, msgEphemeralKey)
	if err != nil {
		/* Also the sender's point, and the key exchange validates it. */
		return nil, fmt.Errorf("static-ephemeral exchange with the sender's point: %w: %w", err, errRejected)
	}
	defer setZero(ss)
	if err := KDF2(s.NewHMAC, chainKey, key, chainKey, ss); err != nil {
		return nil, fmt.Errorf("deriving the static key's decryption key: %w", err)
	}
	/* The decrypted static key's length comes from the plaintext the sender
	 * encrypted, so it is whatever the AEAD returns rather than a constant. */
	peerPKBuf, err := aeadOpen(s, key, msg.Static, hash)
	if err != nil {
		/* Two failures arrive here and only one is the packet's. An AEAD that
		 * could not be CONSTRUCTED is this build's defect -- a libwolfssl
		 * without the algorithm -- and must not be filed under errRejected,
		 * or a device that cannot serve its own suite drops every initiation
		 * from every peer while saying so only below the default log level. */
		if errors.Is(err, errAEADConstruction) {
			return nil, err
		}
		/* The first authentication in the handshake: a forged or
		 * mis-addressed packet ends here, and tells the sender nothing. */
		return nil, fmt.Errorf("the encrypted static key does not authenticate: %w: %w", err, errRejected)
	}
	if err := peerPK.SetBytes(peerPKBuf); err != nil {
		return nil, fmt.Errorf("the decrypted static key is unusable: %w: %w", err, errRejected)
	}
	if err := mixHash(s.NewHash, hash, hash, msg.Static); err != nil {
		return nil, fmt.Errorf("mixing the encrypted static key into the transcript: %w", err)
	}

	// lookup peer

	peer := device.LookupPeer(peerPK)
	if peer == nil {
		return nil, fmt.Errorf("no configured peer has that static key: %w", errRejected)
	}
	if !peer.isRunning.Load() {
		return nil, fmt.Errorf("%v is not running: %w", peer, errRejected)
	}

	handshake := &peer.handshake

	// verify identity

	var timestamp tai64n.Timestamp

	/* Scoped so the read lock is released by defer on EVERY exit.
	 *
	 * This window held six hand-placed RUnlocks, four of them added by the
	 * suite work, and the function returned nil on every path. A seventh
	 * early return added anywhere in it would have compiled, passed a review
	 * skim, and deadlocked the device the first time it was hit: the
	 * handshake.mutex.Lock() below would block forever, holding nothing a
	 * watchdog would notice. The lock cannot simply be held to the end of the
	 * function, because it is deliberately dropped before the replay and
	 * flood logging and re-taken for writing. */
	replay, flood, err := func() (bool, bool, error) {
		handshake.mutex.RLock()
		defer handshake.mutex.RUnlock()

		if isZero(handshake.precomputedStaticStatic) {
			return false, false, fmt.Errorf("%v has no precomputed static-static secret, so its suite cannot serve this identity: %w", peer, errRejected)
		}
		if err := KDF2(
			s.NewHMAC,
			chainKey,
			key,
			chainKey,
			handshake.precomputedStaticStatic,
		); err != nil {
			return false, false, fmt.Errorf("deriving the timestamp's decryption key: %w", err)
		}
		plainTimestamp, err := aeadOpen(s, key, msg.Timestamp, hash)
		if err != nil {
			/* As above: a construction failure is ours, not the sender's. */
			if errors.Is(err, errAEADConstruction) {
				return false, false, err
			}
			return false, false, fmt.Errorf("the encrypted timestamp does not authenticate: %w: %w", err, errRejected)
		}
		if len(plainTimestamp) != len(timestamp) {
			return false, false, fmt.Errorf("the decrypted timestamp is %d bytes, want %d: %w",
				len(plainTimestamp), len(timestamp), errRejected)
		}
		copy(timestamp[:], plainTimestamp)
		if err := mixHash(s.NewHash, hash, hash, msg.Timestamp); err != nil {
			return false, false, fmt.Errorf("mixing the encrypted timestamp into the transcript: %w", err)
		}

		// protect against replay & flood
		return !timestamp.After(handshake.lastTimestamp),
			time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate,
			nil
	}()
	if err != nil {
		return nil, err
	}
	if replay {
		return nil, fmt.Errorf("%v - handshake replay @ %v: %w", peer, timestamp, errRejected)
	}
	if flood {
		return nil, fmt.Errorf("%v - handshake flood: %w", peer, errRejected)
	}

	// update handshake state

	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if err := handshake.setSuite(s); err != nil {
		return nil, fmt.Errorf("%v cannot hold suite %q: %w", peer, s.Name(), err)
	}
	/* Copies, not the scratch slices: those are zeroed on the way out. */
	handshake.hash = bytes.Clone(hash)
	handshake.chainKey = bytes.Clone(chainKey)
	handshake.remoteIndex = msg.Sender
	if err := handshake.remoteEphemeral.SetBytes(ephPoint); err != nil {
		return nil, fmt.Errorf("%v cannot hold the sender's ephemeral: %w: %w", peer, err, errRejected)
	}
	// Keep the sender's KEM encapsulation key (empty for a pure-DH suite) so
	// CreateMessageResponse can encapsulate to it.
	handshake.remoteEphemeralKEM = bytes.Clone(ephKEM)
	if timestamp.After(handshake.lastTimestamp) {
		handshake.lastTimestamp = timestamp
	}
	now := time.Now()
	if now.After(handshake.lastInitiationConsumption) {
		handshake.lastInitiationConsumption = now
	}
	handshake.state = handshakeInitiationConsumed

	return peer, nil
}

// CreateMessageResponse builds the response to a consumed initiation, and
// returns the suite and layout it was built under.
//
// The framing is returned for the same reason CreateMessageInitiation returns
// it: the caller must encode and MAC under the suite the message was built
// under, and re-reading handshake.suite afterwards is a second acquisition a
// concurrent inbound initiation can land in (WOLFGUARD-AGILITY-ru33.25).
func (device *Device) CreateMessageResponse(peer *Peer) (*MessageResponse, *suite.Suite, wire.Layout, error) {
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if handshake.state != handshakeInitiationConsumed {
		return nil, nil, wire.Layout{}, errors.New("handshake initiation must be consumed first")
	}

	// assign index

	var err error
	device.indexTable.Delete(handshake.localIndex)
	handshake.localIndex, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}

	/* The suite comes from the handshake, not from the peer. The handshake is
	 * running under whatever suite the initiation arrived in, which during a
	 * migration need not be the one this peer is pinned to for initiating, and
	 * answering in a different suite than the question was asked in would
	 * derive a transcript the initiator cannot reproduce. */
	peerSuite := handshake.suite
	if peerSuite == nil {
		return nil, nil, wire.Layout{}, errNoSuite
	}

	var msg MessageResponse
	msg.Type = MessageResponseType
	msg.Sender = handshake.localIndex
	msg.Receiver = handshake.remoteIndex
	msg.MAC1 = make([]byte, handshake.layout.MACSize)
	msg.MAC2 = make([]byte, handshake.layout.MACSize)

	// create ephemeral key

	kex := peerSuite.KEX
	// Both halves from one generate; see newKeyPair.
	var respEphemeral NoisePublicKey
	handshake.localEphemeral, respEphemeral, err = newKeyPair(kex)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	// Hybrid suite: encapsulate to the initiator's KEM encapsulation key, kept
	// from its initiation. The ciphertext rides in the ephemeral field after
	// the classical point; the shared secret is mixed into the chain right
	// after the classical ee, in that order. Skipped for a pure-DH suite.
	var kemCiphertext, ssKEM []byte
	if peerSuite.Ephemeral != nil {
		ct, ss2, kerr := peerSuite.Ephemeral.Encapsulate(handshake.remoteEphemeralKEM)
		if kerr != nil {
			return nil, nil, wire.Layout{}, fmt.Errorf("encapsulating to the initiator's kem key: %w", kerr)
		}
		kemCiphertext = ct
		ssKEM = ss2
		defer setZero(ssKEM)
	}

	msg.Ephemeral = joinEphemeral(respEphemeral.Bytes(), kemCiphertext)
	if err := handshake.mixHash(msg.Ephemeral); err != nil {
		return nil, nil, wire.Layout{}, err
	}
	if err := handshake.mixKey(msg.Ephemeral); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// ee, classical half.
	ss, err := handshake.localEphemeral.sharedSecret(kex, handshake.remoteEphemeral)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	err = handshake.mixKey(ss)
	/* Zeroed before the variable is reused, not with a defer: the second
	 * assignment below would otherwise leave this first secret unreachable
	 * and unzeroed, with the deferred call clearing only the second. */
	setZero(ss)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	// ee, post-quantum half: the ML-KEM secret, mixed right after the
	// classical one. The order is load-bearing; the initiator mixes in the
	// same order when it decapsulates (see DESIGN-2026-pq-hybrid-mlkem.md).
	if ssKEM != nil {
		// The KEM backend is a trust boundary: a secret of the wrong length
		// would weaken the chain if mixed anyway, so check it against the
		// length the suite declares before folding it in.
		if len(ssKEM) != peerSuite.Ephemeral.SharedSecretSize() {
			return nil, nil, wire.Layout{}, fmt.Errorf("kem secret is %d bytes, suite declares %d: %w",
				len(ssKEM), peerSuite.Ephemeral.SharedSecretSize(), errAEADConstruction)
		}
		if err := handshake.mixKey(ssKEM); err != nil {
			return nil, nil, wire.Layout{}, err
		}
	}
	ss, err = handshake.localEphemeral.sharedSecret(kex, handshake.remoteStatic)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}
	defer setZero(ss)
	if err := handshake.mixKey(ss); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	// add preshared key

	/* tau is mixed into the transcript, so it is the suite's hash length, which
	 * is the length the chaining key already carries. */
	tau := make([]byte, len(handshake.chainKey))
	key := make([]byte, peerSuite.AEADKeySize)
	defer func() {
		setZero(tau)
		setZero(key)
	}()

	if err := KDF3(
		peerSuite.NewHMAC,
		handshake.chainKey,
		tau,
		key,
		handshake.chainKey,
		handshake.presharedKey[:],
	); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	if err := handshake.mixHash(tau); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	msg.Empty, err = aeadSeal(peerSuite, key, nil, handshake.hash)
	if err != nil {
		return nil, nil, wire.Layout{}, err
	}

	if err := handshake.mixHash(msg.Empty); err != nil {
		return nil, nil, wire.Layout{}, err
	}

	handshake.state = handshakeResponseCreated

	/* Under the lock that built it; see CreateMessageInitiation. */
	return &msg, handshake.suite, handshake.layout, nil
}

// ConsumeMessageResponse validates a response received under suite s.
//
// s must be the suite the matching handshake is running under. The responder
// answers in the suite the initiation was sent in, so a response that decoded
// under some other accepted suite's layout is not an answer to this handshake
// and is dropped rather than mixed into its transcript.
func (device *Device) ConsumeMessageResponse(s *suite.Suite, msg *MessageResponse) *Peer {
	peer, err := device.consumeMessageResponse(s, msg)
	switch {
	case err == nil:
		return peer
	case errors.Is(err, errRejected):
		device.log.Verbosef("ConsumeMessageResponse: %v", err)
	default:
		device.log.Errorf("ConsumeMessageResponse: %v", err)
	}
	return nil
}

// consumeMessageResponse is ConsumeMessageResponse with the error kept.
//
// Every exit names its reason. Before this the body was a closure returning
// bool with thirteen bare "return false" statements, so the caller saw one nil
// *Peer for a forged packet, for a libwolfssl without the suite's AEAD, and
// for a hash that could not finalise alike -- all logged once at Verbosef,
// which is off at the default level. mxp3.13 fixed exactly this on the
// initiation path and left the twin (WOLFGUARD-AGILITY-ru33.23).
func (device *Device) consumeMessageResponse(s *suite.Suite, msg *MessageResponse) (*Peer, error) {
	if s == nil {
		return nil, errNoSuite
	}
	if msg.Type != MessageResponseType {
		return nil, fmt.Errorf("message type is %d, want %d: %w",
			msg.Type, MessageResponseType, errRejected)
	}

	// lookup handshake by receiver

	lookup := device.indexTable.Lookup(msg.Receiver)
	handshake := lookup.handshake
	if handshake == nil {
		return nil, fmt.Errorf("no handshake holds receiver index %d: %w", msg.Receiver, errRejected)
	}

	var hash, chainKey []byte
	defer func() {
		setZero(hash)
		setZero(chainKey)
	}()

	err := func() error {
		/* The identity is taken before the handshake, which is the order every
		 * other path in this package uses and the order this one inverted.
		 * SetPrivateKey holds the identity for writing and then takes each
		 * peer's handshake for writing, through ExpireCurrentKeypairs; holding
		 * a handshake here while waiting for the identity closed the cycle, so
		 * a rekey arriving beside an inbound response hung the device. Nothing
		 * is saved by taking it later: the two checks below are a state
		 * comparison and a pointer comparison. */
		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()

		// lock handshake state

		handshake.mutex.RLock()
		defer handshake.mutex.RUnlock()

		if handshake.state != handshakeInitiationCreated {
			return fmt.Errorf("handshake state is %d, want %d: %w",
				handshake.state, handshakeInitiationCreated, errRejected)
		}
		if handshake.suite != s {
			/* The state check above means setSuite has run, so the handshake
			 * has a suite; named defensively anyway, because a nil deref here
			 * would be a panic in a handshake worker. */
			running := []byte("none")
			if handshake.suite != nil {
				running = handshake.suite.Name()
			}
			return fmt.Errorf("response decoded under %q, but the handshake is running under %q: %w",
				s.Name(), running, errRejected)
		}

		// finish 3-way DH

		hash = make([]byte, len(handshake.hash))
		chainKey = make([]byte, len(handshake.chainKey))

		if err := mixHash(s.NewHash, hash, handshake.hash, msg.Ephemeral); err != nil {
			return fmt.Errorf("mixing the responder's ephemeral into the transcript: %w", err)
		}
		if err := mixKey(s.NewHMAC, chainKey, handshake.chainKey, msg.Ephemeral); err != nil {
			return fmt.Errorf("mixing the responder's ephemeral into the chain key: %w", err)
		}

		// The classical point is the front of the field; a hybrid suite
		// carries the responder's KEM ciphertext after it. The whole field was
		// mixed into the transcript above; only the point is a DH public key.
		ephPoint, ephKEM, perr := classicalPoint(s, msg.Ephemeral)
		if perr != nil {
			return perr
		}
		var msgEphemeralKey NoisePublicKey
		if err := msgEphemeralKey.SetBytes(ephPoint); err != nil {
			return fmt.Errorf("the responder's ephemeral is unusable: %w: %w", err, errRejected)
		}

		// ee, classical half.
		ss, err := handshake.localEphemeral.sharedSecret(s.KEX, msgEphemeralKey)
		if err != nil {
			return fmt.Errorf("ephemeral-ephemeral exchange with the responder's point: %w: %w", err, errRejected)
		}
		err = mixKey(s.NewHMAC, chainKey, chainKey, ss)
		setZero(ss)
		if err != nil {
			return fmt.Errorf("mixing the ephemeral-ephemeral secret into the chain key: %w", err)
		}

		// ee, post-quantum half: decapsulate the responder's ciphertext with
		// the decapsulation key kept from this side's initiation, and mix the
		// secret in the same order the responder did. Skipped for a pure-DH
		// suite (s.Ephemeral is nil).
		if s.Ephemeral != nil {
			ssKEM, kerr := s.Ephemeral.Decapsulate(handshake.localEphemeralKEM, ephKEM)
			if kerr != nil {
				return fmt.Errorf("decapsulating the responder's kem ciphertext: %w: %w", kerr, errRejected)
			}
			// The KEM backend is a trust boundary; reject a wrong-length
			// secret rather than mixing it and weakening the chain.
			if len(ssKEM) != s.Ephemeral.SharedSecretSize() {
				setZero(ssKEM)
				return fmt.Errorf("kem secret is %d bytes, suite declares %d: %w",
					len(ssKEM), s.Ephemeral.SharedSecretSize(), errRejected)
			}
			kerr = mixKey(s.NewHMAC, chainKey, chainKey, ssKEM)
			setZero(ssKEM)
			if kerr != nil {
				return fmt.Errorf("mixing the kem secret into the chain key: %w", kerr)
			}
		}

		ss, err = device.staticIdentity.privateKey.sharedSecret(s.KEX, msgEphemeralKey)
		if err != nil {
			return fmt.Errorf("static-ephemeral exchange with the responder's point: %w: %w", err, errRejected)
		}
		err = mixKey(s.NewHMAC, chainKey, chainKey, ss)
		setZero(ss)
		if err != nil {
			return fmt.Errorf("mixing the static-ephemeral secret into the chain key: %w", err)
		}

		// add preshared key (psk)

		tau := make([]byte, len(chainKey))
		key := make([]byte, s.AEADKeySize)
		defer func() {
			setZero(tau)
			setZero(key)
		}()

		if err := KDF3(
			s.NewHMAC,
			chainKey,
			tau,
			key,
			chainKey,
			handshake.presharedKey[:],
		); err != nil {
			return fmt.Errorf("deriving the empty field's key from the preshared key: %w", err)
		}
		if err := mixHash(s.NewHash, hash, hash, tau); err != nil {
			return fmt.Errorf("mixing the preshared key's chaining value into the transcript: %w", err)
		}

		// authenticate transcript

		/* Resealing and comparing is how this build authenticates the empty
		 * field. The tag length is the AEAD's, so the comparison is against
		 * whatever the suite produced rather than a fixed-size buffer. */
		sealedEmpty, err := aeadSeal(s, key, nil, hash)
		if err != nil {
			/* Unwrapped, like consumeMessageInitiation's two aeadOpen sites.
			 * aeadSeal reports a libwolfssl without the suite's algorithm --
			 * and a Seal that panicked for the same reason -- as
			 * errAEADConstruction, which is this build's defect and must not
			 * be filed under errRejected where the default log level hides
			 * it. This is the sibling branch mxp3.13 fixed and missed
			 * (WOLFGUARD-AGILITY-ru33.23). */
			return err
		}
		/* Constant time. This is the one tag comparison in the handshake that
		 * does not go through an AEAD's own Open, which compares internally,
		 * and a failure here leaves the handshake state untouched: the state
		 * write below runs only when ok is true, and the guard above requires
		 * only handshakeInitiationCreated, which a failed attempt does not
		 * clear. So an attacker holding a live receiver index can submit
		 * response after response against one unchanged state, which is the
		 * access pattern a timing attack on a tag comparison needs.
		 *
		 * The Seal-and-compare shape is inherited -- wolfcrypt-fips already
		 * compared with bytes.Equal -- but the line was rewritten here to go
		 * through the suite's AEAD, so the comparison is this range's to fix.
		 * ConstantCompare is what mac1, mac2 and key equality already use. */
		/* Lengths first, then the comparison, and == 1 because
		 * ConstantCompare answers 1 for equal. Comparing before checking the
		 * lengths would ask it to read len(sealedEmpty) bytes out of a
		 * shorter msg.Empty; the binding guards that by answering 0, but
		 * relying on a guard to mean "unequal" reads as a bug. */
		if len(sealedEmpty) != len(msg.Empty) ||
			wolfSSL.ConstantCompare(sealedEmpty, msg.Empty, len(sealedEmpty)) != 1 {
			return fmt.Errorf("the empty field does not authenticate: %w", errRejected)
		}
		if err := mixHash(s.NewHash, hash, hash, msg.Empty); err != nil {
			return fmt.Errorf("mixing the empty field into the transcript: %w", err)
		}
		return nil
	}()

	if err != nil {
		return nil, err
	}

	// update handshake state

	handshake.mutex.Lock()

	/* Copies: the scratch is zeroed on the way out. */
	handshake.hash = bytes.Clone(hash)
	handshake.chainKey = bytes.Clone(chainKey)
	handshake.remoteIndex = msg.Sender
	handshake.state = handshakeResponseConsumed

	handshake.mutex.Unlock()

	return lookup.peer, nil
}

/* Derives a new keypair from the current handshake state
 *
 */
func (peer *Peer) BeginSymmetricSession() error {
	device := peer.device
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	/* The session keys come out of this handshake's transcript, so they are
	 * derived with this handshake's suite rather than the peer's configured
	 * one, which during a migration can be a different suite. */
	peerSuite := handshake.suite
	if peerSuite == nil {
		return errNoSuite
	}

	// derive keys

	keypair := new(Keypair)

	var isInitiator bool
	sendKey := make([]byte, peerSuite.AEADKeySize)
	recvKey := make([]byte, peerSuite.AEADKeySize)
	defer func() {
		setZero(sendKey)
		setZero(recvKey)
	}()

	if handshake.state == handshakeResponseConsumed {
		if err := KDF2(
			peerSuite.NewHMAC,
			sendKey,
			recvKey,
			handshake.chainKey,
			nil,
		); err != nil {
			return err
		}
		isInitiator = true
	} else if handshake.state == handshakeResponseCreated {
		if err := KDF2(
			peerSuite.NewHMAC,
			recvKey,
			sendKey,
			handshake.chainKey,
			nil,
		); err != nil {
			return err
		}
		isInitiator = false
	} else {
		return fmt.Errorf("invalid state for keypair derivation: %v", handshake.state)
	}

	// zero handshake

	setZero(handshake.chainKey)
	setZero(handshake.hash) // Doesn't necessarily need to be zeroed. Could be used for something interesting down the line.
	handshake.localEphemeral.clear()
	// The hybrid ML-KEM decapsulation key is finished once the response has
	// been consumed, so it is wiped here with the rest of the ephemeral state,
	// the same moment localEphemeral is cleared. Leaving it would keep the
	// harvest-now-decrypt-later secret this suite exists to protect on
	// reclaimable heap for the whole session (WOLFGUARD-AGILITY-93b4.1). nil
	// for a pure-DH suite, where setZero is a no-op.
	setZero(handshake.localEphemeralKEM)
	handshake.localEphemeralKEM = nil
	handshake.remoteEphemeralKEM = nil
	peer.handshake.state = handshakeZeroed

	// create AEAD instances

	/* Built here, once, from the suite the handshake ran under, so the data
	 * phase uses the cipher its name declares. The AEADs own copies of the key
	 * material, which is why the two buffers can be zeroed on the way out. */
	var err error
	if keypair.send, err = peerSuite.NewAEAD(sendKey); err != nil {
		return fmt.Errorf("constructing the transport send cipher: %w", err)
	}
	if keypair.receive, err = peerSuite.NewAEAD(recvKey); err != nil {
		return fmt.Errorf("constructing the transport receive cipher: %w", err)
	}
	/* BOTH directions, because each is sliced against a stack array in its own
	 * data-path worker and the receive side is the one whose failure is the
	 * panic this guard exists to prevent: RoutineDecryption slices
	 * nonce[:aead.NonceSize()] out of a MaxTransportNonceSize array with no
	 * recover, so an oversized nonce there kills the process rather than
	 * dropping a packet.
	 *
	 * Checking send alone did imply receive for every backend in this tree,
	 * since both come from the same NewAEAD with same-length keys, but that is
	 * a property of the backends rather than of this code, and nothing at this
	 * call site said so. */
	if err := checkTransportAEAD(peerSuite.Name(), keypair.send); err != nil {
		return fmt.Errorf("transport send cipher: %w", err)
	}
	if err := checkTransportAEAD(peerSuite.Name(), keypair.receive); err != nil {
		return fmt.Errorf("transport receive cipher: %w", err)
	}

	keypair.created = time.Now()
	keypair.replayFilter.Reset()
	keypair.isInitiator = isInitiator
	keypair.localIndex = peer.handshake.localIndex
	keypair.remoteIndex = peer.handshake.remoteIndex

	// remap index

	device.indexTable.SwapIndexForKeypair(handshake.localIndex, keypair)
	handshake.localIndex = 0

	// rotate key pairs

	keypairs := &peer.keypairs
	keypairs.Lock()
	defer keypairs.Unlock()

	previous := keypairs.previous
	next := keypairs.next.Load()
	current := keypairs.current

	if isInitiator {
		if next != nil {
			keypairs.next.Store(nil)
			keypairs.previous = next
			device.DeleteKeypair(current)
		} else {
			keypairs.previous = current
		}
		device.DeleteKeypair(previous)
		keypairs.current = keypair
	} else {
		keypairs.next.Store(keypair)
		device.DeleteKeypair(next)
		keypairs.previous = nil
		device.DeleteKeypair(previous)
	}

	return nil
}

func (peer *Peer) ReceivedWithKeypair(receivedKeypair *Keypair) bool {
	keypairs := &peer.keypairs

	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	keypairs.Lock()
	defer keypairs.Unlock()
	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	old := keypairs.previous
	keypairs.previous = keypairs.current
	peer.device.DeleteKeypair(old)
	keypairs.current = keypairs.next.Load()
	keypairs.next.Store(nil)
	return true
}

/* ---------- Handshake accessors ---------- */
/*
 * Here rather than in suites.go. This file declares Handshake and holds every
 * other method on it; these five sat a thousand lines away in another file.
 */

// setSuite records the suite a handshake runs under, and caches its message
// layout beside it so the send path does not derive the layout per packet.
//
// The two are set together because they must not diverge: the layout says how
// long the fields the suite's primitives produce are.
func (h *Handshake) setSuite(s *suite.Suite) error {
	if s == nil {
		return errNoSuite
	}
	layout, err := wire.LayoutFor(s)
	if err != nil {
		return fmt.Errorf("deriving the layout for %q: %w", s.Name(), err)
	}
	h.suite = s
	h.layout = layout
	return nil
}

// beginTranscript sizes the transcript hash and chaining key from the
// handshake's suite and seeds them with the initial state it is given.
//
// The state is passed in rather than read from the suite because an initiator
// has to begin the transcript under the identifier the FAR END will compute
// with, which is per-peer, while the suite carries the state derived from this
// device's own identifier. Peer.initialState decides which, and returns the
// suite's own whenever the peer shares this device's identifier, so the
// deployed path is byte-identical.
//
// This cannot happen when the Handshake is created. A Handshake is part of a
// Peer, which exists before any suite has been chosen for it, and these two
// buffers are the suite's hash length. An initiator calls this; a responder
// computes the same transcript into scratch before it knows which peer is
// speaking, and installs the result instead.
func (h *Handshake) beginTranscript(st initialstate.State) error {
	if h.suite == nil {
		return errNoSuite
	}
	h.chainKey = bytes.Clone(st.ChainKey)
	h.hash = bytes.Clone(st.Hash)
	if len(h.chainKey) == 0 || len(h.hash) != len(h.chainKey) {
		return fmt.Errorf("suite %q has a %d byte chain key and a %d byte hash: %w",
			h.suite.Name(), len(h.chainKey), len(h.hash), errKeySize)
	}
	return nil
}

// suiteInForce is the suite a handshake is running under and that suite's
// layout.
//
// The send path needs both after the message has been built: the layout to
// encode it, and the suite to compute its MACs. They are read together under
// one lock so the packet cannot be encoded under one suite's layout and
// MAC'd under another's.
func (h *Handshake) suiteInForce() (*suite.Suite, wire.Layout) {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	return h.suite, h.layout
}

// newHash and newHMAC are the suite's primitives for this handshake.
//
// They fall back to nothing: a handshake with no suite cannot hash, and
// returning a hardcoded primitive would be worse than failing, because it would
// derive keys that do not match the suite the peers agreed on.
func (h *Handshake) newHash() func() hash.Hash {
	if h.suite == nil {
		return nil
	}
	return h.suite.NewHash
}

func (h *Handshake) newHMAC() hmacFunc {
	if h.suite == nil {
		return nil
	}
	return h.suite.NewHMAC
}
