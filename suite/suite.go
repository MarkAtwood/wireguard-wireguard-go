// Package suite resolves a handshake name into the primitives it names, and
// holds the suites a device accepts.
//
// This is the only mapping the design keeps, and it is the one the 2025
// proposal explicitly sanctioned: "the dispatch table is the only mapping you
// maintain (string to function pointers), and it's 1:1 with public names". It
// is not a registry. Nothing here assigns an identifier, allocates a code
// point or has to be agreed between peers. Two implementations that have never
// exchanged configuration resolve the same public name to their own local
// implementation of the same primitive, and derive the same keys.
//
// Dynamic names are self-describing, so Accept parses one and resolves it.
// Legacy names are not: "Noise_IKpsk2_SECP256R1_AesGcm_SHA256" says SECP256R1
// where the registries say P-256, and AesGcm where they say AEAD_AES_256_GCM.
// A legacy suite's primitives therefore cannot be read out of its name and must
// be stated explicitly, which is what AcceptLegacy is for.
//
// The implementations wired here are Go's standard library and x/crypto. They
// prove the mechanism and are not a FIPS path: a FIPS build must resolve the
// same names to wolfCrypt. The Suite fields are function values precisely so
// that swap needs no change here.
//
// See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.
package suite

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"hash"
	"sync"

	"golang.zx2c4.com/wireguard/handshakename"
	"golang.zx2c4.com/wireguard/initialstate"
)

// Errors reported when a name cannot be resolved. A peer naming a primitive
// this build does not implement is an ordinary outcome, not an attack, and the
// handshake is dropped.
var (
	ErrUnknownKEX  = errors.New("suite: key exchange is not implemented")
	ErrUnknownKDF  = errors.New("suite: kdf is not implemented")
	ErrUnknownAEAD = errors.New("suite: aead is not implemented")
	ErrKeySize     = errors.New("suite: key length does not match the named aead")
	// ErrIncompleteKDF and ErrIncompleteAEAD report a backend that registered
	// a name without every member of its family. That is a build defect
	// rather than anything a peer did, so it is reported at resolution and
	// never reached on a packet path.
	ErrIncompleteKDF  = errors.New("suite: kdf is registered without its whole family")
	ErrIncompleteAEAD = errors.New("suite: aead is registered without its whole family")
)

// KEX is the key exchange of a suite.
//
// It is an interface so a wolfCrypt-backed implementation can replace the
// stdlib one without touching Resolve, Registry or anything that consumes a
// Suite. The interface is declared here, where it is consumed, rather than
// beside either implementation.
//
// Everything is plain bytes, in the encoding that goes on the wire, because
// that is what both backends already speak. The existing wolfCrypt path in
// device/noise-helpers.go imports a raw private key with
// Wc_ecc_import_private_key_ex and a peer's X9.63 point with
// Wc_ecc_import_x963_ex on every operation, and X9.63 uncompressed is
// byte-identical to what crypto/ecdh produces for P-256. An opaque key handle
// would be a different design than this codebase has, where private keys are
// already byte arrays, and would buy nothing today.
//
// GenerateKey deliberately takes no io.Reader. A FIPS implementation must draw
// from the validated module's own DRBG, so handing it an external entropy
// source would be wrong rather than merely unused.
type KEX interface {
	// PublicKeySize is the wire length of a public key. The wire layout
	// depends on it: a message's ephemeral field is this many bytes.
	PublicKeySize() int
	// PrivateKeySize is the length of a private key.
	PrivateKeySize() int
	// GenerateKey returns a fresh private key and its public key.
	GenerateKey() (priv, pub []byte, err error)
	// PublicKey derives the public key for a configured private key, which is
	// how a device learns its own static public key.
	PublicKey(priv []byte) (pub []byte, err error)
	// SharedSecret computes the shared secret from a private key and a peer's
	// wire-encoded public key.
	SharedSecret(priv, peerPub []byte) (ss []byte, err error)
}

// Suite is everything a handshake needs once the name is known.
type Suite struct {
	// ONE CONTRACT CAVEAT covering all three constructors below. hash.Hash
	// documents Sum as not changing the underlying hash state, and every
	// backend here meets that EXCEPT the wolfCrypt HMAC behind NewHMAC and
	// NewMAC in the FIPS suites. wolfCrypt's Final consumes its context,
	// wolfSSL's wc_HmacCopy is not exposed by the pinned go-wolfssl, and
	// buffering the message instead would put an allocation proportional to
	// the packet on the pre-rate-limiter mac1 path. So that one type refuses a
	// second Sum, and a Write after Sum, by latching an error that HashErr
	// reports; it does not answer with a different MAC. Call Reset to take
	// another message under the same key. Construct, Write, Sum once is the
	// pattern every caller in this tree uses.
	//
	// NewHash constructs the suite's hash. The KDF name selects it, since what
	// the Noise handshake needs from "HKDF-SHA-256" is SHA-256 itself.
	NewHash func() hash.Hash
	// NewHMAC constructs a keyed MAC over the suite's hash.
	//
	// It is part of the suite rather than something a caller builds from
	// NewHash because the handshake's key derivation is HKDF, and HKDF is
	// HMAC. Reconstructing HMAC around a hash would move an approved
	// algorithm out of whichever module computes the hash, so the backend
	// supplies it whole.
	//
	// This is the KDF's HMAC and nothing else. The mac1 and mac2 fields are
	// NewMAC, which is a different primitive in at least one suite.
	NewHMAC func(key []byte) (hash.Hash, error)
	// NewMAC constructs the keyed MAC that fills the mac1 and mac2 fields.
	//
	// Separate from NewHMAC because stock WireGuard's two differ: its key
	// derivation is HMAC-BLAKE2s, and its mac1 is keyed BLAKE2s truncated to
	// 128 bits, which is not an HMAC at all. Every suite wolfGuard has
	// shipped uses one primitive for both, so one field served until a suite
	// needed two, and NewHMAC cannot be the one that moves: KDF1, KDF2 and
	// KDF3 are HKDF over it.
	NewMAC func(key []byte) (hash.Hash, error)
	// MACSize is the length of the mac1 and mac2 fields, and therefore of
	// NewMAC's output.
	//
	// Not derivable from the hash. Stock WireGuard hashes to 32 bytes and
	// MACs to 16; every wolfGuard suite uses the hash's full output. Reading
	// it off the hash is what makes this build frame a 180 byte initiation
	// where stock frames 148.
	MACSize int
	// NewAEAD constructs the suite's AEAD from a key of AEADKeySize bytes.
	NewAEAD func(key []byte) (cipher.AEAD, error)
	// NewCookieAEAD constructs the AEAD that seals a cookie reply, from a key
	// of AEADKeySize bytes.
	//
	// Usually the same construction as NewAEAD, and in every wolfGuard suite
	// it is. Stock WireGuard is the exception that makes it a field: its
	// handshake AEAD is ChaCha20-Poly1305 with a 12 byte nonce, while its
	// cookie reply is XChaCha20-Poly1305 with 24, which is why a stock cookie
	// reply is 64 bytes and not 52.
	NewCookieAEAD func(key []byte) (cipher.AEAD, error)
	// AEADKeySize is the AEAD's key length in bytes. Both AEADs take it.
	AEADKeySize int
	// KEX is the key exchange. In a hybrid suite it is the classical half, and
	// it does all the authenticated static operations (es, se, ss) on its own.
	KEX KEX
	// Ephemeral, when set, is the KEM that augments the ephemeral exchange in a
	// hybrid suite. It is nil for every pure Diffie-Hellman suite, which run
	// the ephemeral exchange through KEX exactly as before; a non-nil Ephemeral
	// means the handshake mixes both the classical ee secret and this KEM's
	// secret into the chain. See DESIGN-2026-pq-hybrid-mlkem.md.
	Ephemeral KEM
	// State is the precomputed Noise initial state for this suite.
	State initialstate.State

	name []byte
	// frozenIdentifier records that this suite's identifier is part of its
	// construction rather than the device's configuration, so re-deriving its
	// State under a device identifier would be wrong.
	frozenIdentifier bool
}

// IdentifierIsFrozen reports whether this suite's identifier belongs to the
// construction rather than to the deployment.
//
// Only stock WireGuard's does. An identifier is normally per-device
// configuration, re-derived across the whole accept set when it changes, which
// is right for every suite whose identifier distinguishes one wolfGuard
// deployment from another. Stock's is fixed by the protocol, and a device that
// re-derived it would stop being able to talk to stock WireGuard.
func (s *Suite) IdentifierIsFrozen() bool { return s.frozenIdentifier }

// Name returns the handshake name this suite was resolved from, as the bytes
// that are hashed and placed on the wire.
func (s *Suite) Name() []byte { return s.name }

// tablesMu guards the dispatch tables. Registration is expected at init, but
// the tables are read by handshake goroutines, so the lock is not optional.
var tablesMu sync.RWMutex

// RegisterKEX installs a key exchange implementation under a canonical public
// name, replacing any existing entry.
//
// This is how a FIPS build routes the same public names to wolfCrypt: it
// registers its own KEX implementations at init, and nothing in this package
// changes. The name is the public one, so a peer naming "P-256" interoperates
// whichever backend each end happens to use.
func RegisterKEX(name string, k KEX) {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	kexByName[name] = k
}

// KDF is the keyed-hash family a KDF name selects.
//
// All four come from one registration because they are one family: a backend
// that supplies SHA-256 must supply HMAC-SHA-256, or the handshake would mix a
// hash from one implementation with a MAC from another. The name has three
// fields and there is no fourth for a MAC, so the MAC belongs to whichever
// field names a keyed hash, which is this one.
//
// NewMAC and MACSize are stated rather than defaulted. For every suite
// wolfGuard ships they are NewHMAC and the hash's size, and writing that out
// at each registration is the point: it was being assumed, and the assumption
// is what frames a 180 byte initiation where stock frames 148.
type KDF struct {
	// NewHash is the suite's hash.
	NewHash func() hash.Hash
	// NewHMAC is the HMAC the key derivation is built from.
	NewHMAC func(key []byte) (hash.Hash, error)
	// NewMAC is the keyed MAC that fills mac1 and mac2.
	NewMAC func(key []byte) (hash.Hash, error)
	// MACSize is the length of NewMAC's output, and of the two MAC fields.
	MACSize int
}

// AEAD is the cipher family an AEAD name selects.
//
// NewCookie is stated rather than defaulted to New for the same reason: in
// every wolfGuard suite the two are the same construction, and in stock
// WireGuard they are not.
type AEAD struct {
	// KeySize is the key length both constructors take.
	KeySize int
	// New constructs the handshake and transport AEAD.
	New func(key []byte) (cipher.AEAD, error)
	// NewCookie constructs the AEAD that seals a cookie reply.
	NewCookie func(key []byte) (cipher.AEAD, error)
}

// RegisterKDF installs a keyed-hash family under a canonical KDF name,
// replacing any existing entry.
func RegisterKDF(name string, k KDF) {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	kdfByName[name] = k
}

// RegisterAEAD installs a cipher family under a canonical AEAD name, replacing
// any existing entry.
//
// KeySize is enforced on every construction of either AEAD, so an
// implementation cannot be driven with a key length its name does not
// describe.
func RegisterAEAD(name string, a AEAD) {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	aeadByName[name] = AEAD{
		KeySize:   a.KeySize,
		New:       exactKey(a.KeySize, a.New),
		NewCookie: exactKey(a.KeySize, a.NewCookie),
	}
}

// kexByName, hashByName and aeadByName are the dispatch tables. Keys are
// canonical public names, exactly as they appear on the wire. Access them
// under tablesMu.
//
// They start EMPTY and this package implements no cryptography at all. A build
// chooses its backend by importing one: suitewolf registers wolfCrypt, suitestd
// registers Go's standard library. A build that registers neither resolves
// nothing.
//
// That is deliberate and it is what lets wolfGuard ship without non-approved
// algorithms rather than merely declining to use them. An unregistered name is
// not reachable, not reachable-but-refused: the implementation is not in the
// binary, and Resolve reports ErrUnknownKEX, ErrUnknownKDF or ErrUnknownAEAD.
var (
	kexByName  = map[string]KEX{}
	kdfByName  = map[string]KDF{}
	aeadByName = map[string]AEAD{}
)

// exactKey binds a constructor to one key length.
//
// This is load-bearing, not belt and braces. Several AEAD constructors pick a
// variant from the key length, aes.NewCipher among them, so without an exact
// check a suite could run AES-128 under a name that says AES-256. Either way
// the suite in force would stop matching the name hashed into the chaining key,
// and the short-key direction is a silent downgrade. Registration applies this
// to every backend, so an implementation cannot opt out.
func exactKey(n int, f func(key []byte) (cipher.AEAD, error)) func(key []byte) (cipher.AEAD, error) {
	// A nil constructor stays nil, so that Resolve's family check can still
	// see it. A closure literal is never a nil func value, so wrapping one
	// here made both nil arms of that check dead: a backend that registered a
	// name without one of its constructors resolved cleanly and nil-panicked
	// at the first use instead. For NewCookie that use is on the cookie-reply
	// path, which is pre-authentication and in a goroutine.
	//
	// Rejecting inside RegisterAEAD was the alternative. This is the arm that
	// keeps the contract ErrIncompleteAEAD's doc comment states -- reported at
	// resolution, never reached on a packet path -- because RegisterAEAD has
	// no error return, so it could only panic or silently decline, and
	// declining would surface as ErrUnknownAEAD, which says something else.
	if f == nil {
		return nil
	}
	return func(key []byte) (cipher.AEAD, error) {
		if len(key) != n {
			return nil, fmt.Errorf("got %d bytes, need exactly %d: %w", len(key), n, ErrKeySize)
		}
		return f(key)
	}
}

// Resolve turns three canonical primitive names into a Suite, without a
// handshake name or initial state. It is the dispatch step on its own, for
// callers assembling a suite from configuration rather than from the wire.
func Resolve(kex, kdf, aead string) (*Suite, error) {
	tablesMu.RLock()
	defer tablesMu.RUnlock()

	// A hybrid key-exchange name carries a classical half and a post-quantum
	// half joined by '+'. The classical half is a KEX and does the
	// authenticated static operations; the post-quantum half is a KEM used
	// only for the ephemeral exchange. A plain name has no post-quantum half.
	classicalKEX, pqKEM, ok := splitKEX(kex)
	if !ok {
		return nil, fmt.Errorf("%q: %w", kex, ErrUnknownKEX)
	}
	kx, ok := kexByName[classicalKEX]
	if !ok {
		return nil, fmt.Errorf("%q: %w", kex, ErrUnknownKEX)
	}
	var ephemeral KEM
	if pqKEM != "" {
		ephemeral, ok = kemByName[pqKEM]
		if !ok {
			// The classical half is known but the KEM is not in this binary,
			// which is still "key exchange is not implemented" for the hybrid
			// name as a whole.
			return nil, fmt.Errorf("%q: %w", kex, ErrUnknownKEX)
		}
	}
	k, ok := kdfByName[kdf]
	if !ok {
		return nil, fmt.Errorf("%q: %w", kdf, ErrUnknownKDF)
	}
	a, ok := aeadByName[aead]
	if !ok {
		return nil, fmt.Errorf("%q: %w", aead, ErrUnknownAEAD)
	}

	// A registration missing a member is rejected here rather than at the
	// first handshake that needs it. NewMAC and MACSize are the two a backend
	// written before they existed would leave out, and a nil NewMAC would
	// panic inside a mac1 computation on an unauthenticated packet.
	if k.NewHash == nil || k.NewHMAC == nil || k.NewMAC == nil || k.MACSize <= 0 {
		return nil, fmt.Errorf("%q registered with mac size %d: %w", kdf, k.MACSize, ErrIncompleteKDF)
	}
	if a.New == nil || a.NewCookie == nil || a.KeySize <= 0 {
		return nil, fmt.Errorf("%q registered with key size %d: %w", aead, a.KeySize, ErrIncompleteAEAD)
	}

	return &Suite{
		NewHash:       k.NewHash,
		NewHMAC:       k.NewHMAC,
		NewMAC:        k.NewMAC,
		MACSize:       k.MACSize,
		NewAEAD:       a.New,
		NewCookieAEAD: a.NewCookie,
		AEADKeySize:   a.KeySize,
		KEX:           kx,
		Ephemeral:     ephemeral,
	}, nil
}

/* These three are constructors, not a store.
 *
 * There used to be a Registry holding a second copy of the accept set, keyed
 * by handshake name, written by all three of them. Nothing read it: Lookup and
 * Len had no non-test caller anywhere in the tree. A device routes inbound
 * packets out of its own accepted map, which it must, because that also
 * carries the wire.Layout the Registry did not hold.
 *
 * So it was a never-pruned second source of truth. UnacceptSuite and
 * ReplaceSuites delete from the accept set and knew nothing of it, making it a
 * monotonically growing superset keyed on operator-supplied UAPI names, which
 * diverged permanently the first time a suite was retired. And Lookup's doc
 * said "a miss means this device does not accept that suite" -- a hit did not
 * mean accepted, since retired suites stayed, and a miss only meant
 * never-resolved. A maintainer routing the accept-set check through it, which
 * is exactly what it looked like the right way to do, would have served suites
 * the operator had explicitly retired: the failure UnacceptSuite and
 * ReplaceSuites exist to prevent.
 *
 * The comment that authorised keeping entries claimed it made re-accepting a
 * re-derivation rather than a re-resolution. There was no such short circuit:
 * every path re-ran Parse, Resolve and the derivation, and overwrote the entry.
 *
 * This is the mirror of jd8h.11, which deleted initialstate.Cache as a
 * duplicate OF the Registry. The storage that survived was the one with no
 * reader (WOLFGUARD-AGILITY-ru33.2).
 */

// Accept resolves a dynamic handshake name and derives its initial state.
//
// identifier is per-peer configuration distributed out of band, not wire data.
func Accept(name, identifier []byte) (*Suite, error) {
	parsed, err := handshakename.Parse(name)
	if err != nil {
		return nil, fmt.Errorf("accepting suite: %w", err)
	}

	s, err := Resolve(parsed.KEX(), parsed.KDF(), parsed.AEAD())
	if err != nil {
		return nil, fmt.Errorf("accepting %q: %w", name, err)
	}
	return derive(s, parsed.Raw(), identifier)
}

// AcceptLegacy resolves a suite whose handshake name is a compiled-in constant
// rather than a dynamic name, so its primitives are stated rather than parsed.
//
// The name is used verbatim as the hash input, which is what keeps a legacy
// peer's chaining key byte-identical to what it computes today.
func AcceptLegacy(name []byte, kex, kdf, aead string, identifier []byte) (*Suite, error) {
	s, err := Resolve(kex, kdf, aead)
	if err != nil {
		return nil, fmt.Errorf("accepting legacy %q: %w", name, err)
	}
	owned := make([]byte, len(name))
	copy(owned, name)
	return derive(s, owned, identifier)
}

// AcceptFrozenIdentifier resolves a suite whose handshake name AND identifier
// are both fixed by its construction.
//
// Separate from AcceptLegacy because of what it refuses to do later rather than
// what it does now: the suite is marked so that a device changing its own
// identifier does not re-derive this one's opening state. Stock WireGuard is
// the only such suite, and its identifier is as much a part of the protocol as
// its handshake name.
func AcceptFrozenIdentifier(name []byte, kex, kdf, aead string, identifier []byte) (*Suite, error) {
	if len(identifier) == 0 {
		return nil, fmt.Errorf("accepting %q: a frozen identifier cannot be empty", name)
	}
	s, err := Resolve(kex, kdf, aead)
	if err != nil {
		return nil, fmt.Errorf("accepting %q: %w", name, err)
	}
	s.frozenIdentifier = true
	owned := make([]byte, len(name))
	copy(owned, name)
	return derive(s, owned, identifier)
}

// derive attaches a suite's handshake name and the opening state that name and
// identifier produce. It is the one step all three constructors share.
func derive(s *Suite, name, identifier []byte) (*Suite, error) {
	st, err := initialstate.Derive(s.NewHash, name, identifier)
	if err != nil {
		return nil, fmt.Errorf("deriving initial state for %q: %w", name, err)
	}
	s.State = st
	s.name = name
	return s, nil
}

// ErrHash is implemented by a hash.Hash whose primitive can fail.
//
// hash.Hash.Sum has no error return, so a backend over a fallible primitive
// has nowhere to report one. Every such backend here returns a zero digest and
// records the reason; this is how a caller retrieves it.
type ErrHash interface {
	// Err returns the failure that Sum could not report, or nil.
	Err() error
}

// HashErr reports a failure the hash could not return from Sum.
//
// It is nil for a backend with no fallible primitive, such as the pure-Go
// ones, which do not implement ErrHash.
//
// EVERY caller that consumes a digest must check this. A zero digest is not
// self-evidently wrong: deriving from one yields all-zero session keys that
// both peers agree on, so traffic flows with no confidentiality at all, and a
// zero transcript hash stops binding the ephemeral, the static and the
// timestamp. Neither is visible without asking.
func HashErr(h hash.Hash) error {
	if e, ok := h.(ErrHash); ok {
		return e.Err()
	}
	return nil
}
