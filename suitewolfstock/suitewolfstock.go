// Package suitewolfstock implements stock WireGuard's three primitives against
// wolfCrypt: X25519, BLAKE2s and ChaCha20-Poly1305.
//
// It is a SEPARATE package from suitewolf, and that separation is the whole
// point. None of these three is FIPS approved, and what wolfGuard's FIPS claim
// rests on is that a validated artifact does not CONTAIN a non-approved
// algorithm rather than declining to use one. A build that never imports this
// package does not have them, which is a stronger property than any runtime
// check. So suitewolf stays exactly what it was, and this sits beside it for
// the builds that need to reach stock WireGuard.
//
// Mark chose on 2026-11-30 that these come from wolfCrypt rather than from Go's
// standard library, even though this build is not a FIPS build and x/crypto
// already has all three. One cryptographic library across every artifact we
// ship is worth more than the convenience of not writing this file.
//
// The library it links must have them. go-wolfssl compiles stubs returning
// NOT_COMPILED_IN, -174, when libwolfssl was built without BLAKE2s, so a
// missing algorithm shows up as a runtime error rather than a link failure.
// Build wolfSSL with --enable-all-nonfips-crypto, or with the five options it
// implies: --enable-blake2s --enable-curve25519 --enable-chacha
// --enable-poly1305 --enable-xchacha. A plain --enable-all is enough for a
// non-FIPS build, since that turns all-nonfips-crypto on.
//
// See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.
package suitewolfstock

import (
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"

	wolfSSL "github.com/wolfssl/go-wolfssl"

	"golang.zx2c4.com/wireguard/internal/wcadapt"

	"golang.zx2c4.com/wireguard/suite"
)

// Canonical names this package implements. They are the registry's names, not
// the construction string's: the stock handshake name says "25519",
// "ChaChaPoly" and "BLAKE2s" and is not parsed.
const (
	NameX25519               = "X25519"
	NameHKDFBLAKE2s256       = "HKDF-BLAKE2S-256"
	NameAEADChaCha20Poly1305 = "AEAD_CHACHA20_POLY1305"
)

const (
	x25519KeySize = 32
	// blake2sHashSize is the transcript hash width, and blake2sMACSize is the
	// mac1 and mac2 field width. That these differ is the whole reason MACSize
	// is a suite field: stock hashes to 32 and MACs to 16.
	blake2sHashSize  = 32
	blake2sMACSize   = 16
	blake2sBlockSize = 64

	chachaKeySize   = 32
	chachaNonceSize = 12
	chachaTagSize   = 16
	// xchachaNonceSize is 24, and the cookie reply is the only message that
	// carries a nonce on the wire, which is why a stock cookie reply is 64
	// bytes rather than 52.
	xchachaNonceSize = 24

	// ec25519LittleEndian is EC25519_LITTLE_ENDIAN, which wolfSSL's
	// curve25519.h declares as 0.
	//
	// Spelled out here because go-wolfssl exports no Go constant for it, and
	// because the two values in reach disagree: go-wolfssl's cgo preamble has
	// "#define EC25519_LITTLE_ENDIAN 1", but that sits inside its
	// "#ifndef HAVE_CURVE25519" block of no-op stubs, where the value is
	// dead, and its own doc comment says 0. Getting this wrong would not fail
	// loudly, it would byte-reverse every shared secret and show up as an
	// authentication failure.
	ec25519LittleEndian = 0
)

var (
	// ErrWolfCrypt reports a wolfCrypt call that failed. A -174 means the
	// library was built without the algorithm.
	ErrWolfCrypt = errors.New("suitewolfstock: wolfcrypt call failed")
	ErrKeySize   = errors.New("suitewolfstock: wrong key or nonce length")
	// ErrClosed is returned by a context whose key has been released.
	ErrClosed = errors.New("suitewolfstock: context is closed")
)

// wcErr wraps a wolfCrypt return code. The body is shared with suitewolf's
// identical helper; see wcadapt.Err.
func wcErr(op string, ret int) error {
	return wcadapt.Err(op, ret, ErrWolfCrypt)
}

// Register installs these three into the suite package's dispatch tables.
//
// Explicit, like suitewolf.Register, rather than an import side effect. Which
// cryptography a build carries should be a visible decision in the build, not
// a consequence of an import graph.
func Register() {
	suite.RegisterKEX(NameX25519, X25519{})
	suite.RegisterKDF(NameHKDFBLAKE2s256, suite.KDF{
		NewHash: NewBLAKE2s256,
		NewHMAC: NewBLAKE2sHMAC,
		NewMAC:  NewBLAKE2s128MAC,
		MACSize: blake2sMACSize,
	})
	suite.RegisterAEAD(NameAEADChaCha20Poly1305, suite.AEAD{
		KeySize:   chachaKeySize,
		New:       NewChaCha20Poly1305,
		NewCookie: NewXChaCha20Poly1305,
	})
}

/* ---------- X25519 ---------- */

// X25519 implements suite.KEX over wolfCrypt's Curve25519.
//
// Everything is the raw 32 byte little-endian encoding WireGuard uses, which is
// what go-wolfssl's import and export helpers already speak: they pass
// EC25519_LITTLE_ENDIAN unconditionally.
type X25519 struct{}

var _ suite.KEX = X25519{}

func (X25519) PublicKeySize() int  { return x25519KeySize }
func (X25519) PrivateKeySize() int { return x25519KeySize }

// GenerateKey draws from wolfCrypt's own DRBG.
//
// Deliberately not from an io.Reader handed in: a validated module must seed
// itself, and this package keeps that property even though it is not itself a
// validated path.
func (k X25519) GenerateKey() (priv, pub []byte, err error) {
	var rng wolfSSL.WC_RNG
	if ret := wolfSSL.Wc_InitRng(&rng); ret != 0 {
		return nil, nil, wcErr("Wc_InitRng", ret)
	}
	defer wolfSSL.Wc_FreeRng(&rng)

	priv = make([]byte, x25519KeySize)
	if ret := wolfSSL.Wc_curve25519_make_priv(&rng, priv); ret != 0 {
		return nil, nil, wcErr("Wc_curve25519_make_priv", ret)
	}
	pub, err = k.PublicKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// clampPrivate writes the RFC 7748 clamping of a 32 byte scalar into dst: the
// low three bits cleared, bit 255 cleared and bit 254 set.
//
// This is not optional and it is not a nicety. wolfCrypt REFUSES an unclamped
// scalar: curve25519_make_pub_ex calls curve25519_priv_clamp_check and returns
// ECC_BAD_ARG_E, -170, before doing any arithmetic. Stock WireGuard clamps too,
// in curve25519_clamp_secret, but it clamps the key it stores at configuration
// time, so an unclamped key never reaches its scalar multiplication.
//
// Other implementations clamp silently inside the multiplication instead, pyca
// and x/crypto among them, and therefore accept any 32 bytes as a private key.
// So clamping here is what makes wolfGuard accept the same keys as everything
// else rather than rejecting a key a stock peer considers valid. Clamping is
// idempotent, so doing it per use rather than once at configuration gives the
// same scalar.
//
// The copy matters: the caller's key is not modified. dst is caller-owned so
// that the caller can wipe it, which is why this writes into a destination
// rather than returning a fresh slice. It did return one, and both callers
// passed it INLINE, so the clamped scalar -- the private key itself, not a
// derived secret -- became unreachable the instant wolfCrypt returned, around
// four to five unwiped copies per handshake. For the ephemeral scalars their
// short lifetime IS the forward-secrecy premise, so leaving copies of them on
// the heap is the one thing this type must not do.
func clampPrivate(dst *[x25519KeySize]byte, priv []byte) {
	copy(dst[:], priv)
	dst[0] &= 248
	dst[31] = (dst[31] & 127) | 64
}

func (X25519) PublicKey(priv []byte) ([]byte, error) {
	if len(priv) != x25519KeySize {
		return nil, fmt.Errorf("private key is %d bytes, need %d: %w",
			len(priv), x25519KeySize, ErrKeySize)
	}
	var scalar [x25519KeySize]byte
	defer wcadapt.Zero(scalar[:])
	clampPrivate(&scalar, priv)

	pub := make([]byte, x25519KeySize)
	if ret := wolfSSL.Wc_curve25519_make_pub(pub, scalar[:]); ret != 0 {
		return nil, wcErr("Wc_curve25519_make_pub", ret)
	}
	return pub, nil
}

// SharedSecret computes the raw scalar multiplication.
//
// An all-zero result, which is what a low-order peer point produces, comes back
// from wolfCrypt as an error rather than as a buffer of zeros. Stock WireGuard
// rejects the same case, so this is a compatible refusal and not a divergence,
// but the error code is the thing to expect rather than a zero check.
func (X25519) SharedSecret(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != x25519KeySize {
		return nil, fmt.Errorf("private key is %d bytes, need %d: %w",
			len(priv), x25519KeySize, ErrKeySize)
	}
	if len(peerPub) != x25519KeySize {
		return nil, fmt.Errorf("peer public key is %d bytes, need %d: %w",
			len(peerPub), x25519KeySize, ErrKeySize)
	}

	var privKey, pubKey wolfSSL.Curve25519_key
	if ret := wolfSSL.Wc_curve25519_init(&privKey); ret != 0 {
		return nil, wcErr("Wc_curve25519_init", ret)
	}
	defer wolfSSL.Wc_curve25519_free(&privKey)
	if ret := wolfSSL.Wc_curve25519_init(&pubKey); ret != 0 {
		return nil, wcErr("Wc_curve25519_init", ret)
	}
	defer wolfSSL.Wc_curve25519_free(&pubKey)

	var scalar [x25519KeySize]byte
	defer wcadapt.Zero(scalar[:])
	clampPrivate(&scalar, priv)

	if ret := wolfSSL.Wc_curve25519_import_private(scalar[:], &privKey); ret != 0 {
		return nil, wcErr("Wc_curve25519_import_private", ret)
	}
	if ret := wolfSSL.Wc_curve25519_import_public(peerPub, &pubKey); ret != 0 {
		return nil, wcErr("Wc_curve25519_import_public", ret)
	}

	out := make([]byte, x25519KeySize)
	outLen := x25519KeySize
	if ret := wolfSSL.Wc_curve25519_shared_secret_ex(&privKey, &pubKey, out, &outLen,
		ec25519LittleEndian); ret != 0 {
		return nil, wcErr("Wc_curve25519_shared_secret_ex", ret)
	}
	if outLen != x25519KeySize {
		return nil, fmt.Errorf("shared secret is %d bytes, need %d: %w",
			outLen, x25519KeySize, ErrWolfCrypt)
	}
	return out, nil
}

/* ---------- BLAKE2s ---------- */

// zeroBlake2s wipes a BLAKE2s context in place, for a local one that can be
// deferred at the site that owns it rather than assigned at a method's end.
//
// The assignment is a complete wipe and not a shallow one: wolfssl/wolfcrypt/
// blake2.h declares Blake2s as { blake2s_state S[1]; word32 digestSz; } and
// blake2s_state as h[8]/t[2]/f[2], buf[128], buflen and last_node, with no
// pointers, so there is nothing behind the struct to miss.
func zeroBlake2s(st *wolfSSL.Blake2s) { *st = wolfSSL.Blake2s{} }

// blake2sHash adapts wolfCrypt's BLAKE2s to hash.Hash, streaming.
//
// Unlike suitewolf's SHA-384, which has to buffer because go-wolfssl does not
// expose its context, go-wolfssl exports Blake2s as a type alias, so the
// context lives here and Write streams into it. The struct holds no Go
// pointers, so handing its address to C is within cgo's rules.
type blake2sHash struct {
	state  wolfSSL.Blake2s
	size   int
	keyed  []byte
	err    error
	inited bool
}

var (
	_ hash.Hash     = (*blake2sHash)(nil)
	_ suite.ErrHash = (*blake2sHash)(nil)
	_ io.Closer     = (*blake2sHash)(nil)
)

// NewBLAKE2s256 is the suite's transcript hash: unkeyed BLAKE2s at 32 bytes.
func NewBLAKE2s256() hash.Hash {
	h := &blake2sHash{size: blake2sHashSize}
	h.Reset()
	return h
}

// NewBLAKE2s128MAC is stock WireGuard's mac1 and mac2 primitive: BLAKE2s keyed
// with the MAC key, producing 128 bits.
//
// Not an HMAC. BLAKE2 takes a key natively, which is why stock uses it for the
// MAC fields and HMAC-BLAKE2s only inside its key derivation. Getting these
// two the wrong way round produces a correct MAC of the wrong construction, and
// the only symptom is a peer rejecting mac1.
func NewBLAKE2s128MAC(key []byte) (hash.Hash, error) {
	if len(key) == 0 || len(key) > blake2sHashSize {
		return nil, fmt.Errorf("blake2s mac key is %d bytes, need 1 to %d: %w",
			len(key), blake2sHashSize, ErrKeySize)
	}
	owned := make([]byte, len(key))
	copy(owned, key)
	h := &blake2sHash{size: blake2sMACSize, keyed: owned}
	h.Reset()
	if h.err != nil {
		return nil, h.err
	}
	return h, nil
}

func (h *blake2sHash) Reset() {
	/* A closed hash stays closed, the guard suitewolf's hmacHash has had
	 * since it was written and which its two plain hash types were given as
	 * ru33.48. Close latches ErrClosed so that a later use fails loudly, and
	 * Reset is part of hash.Hash itself, so without this the latch is
	 * removable through the interface the suite hands out.
	 *
	 * For this type that is worse than a contract violation. Close zeroes
	 * h.keyed, so a revived keyed BLAKE2s would re-key itself from 32 zero
	 * bytes and compute a MAC under a key the caller never supplied,
	 * reporting success from Write, Sum and Err (WOLFGUARD-AGILITY-ru33.5). */
	if errors.Is(h.err, ErrClosed) {
		return
	}
	h.err = nil
	h.inited = false
	h.state = wolfSSL.Blake2s{}
	var ret int
	if h.keyed == nil {
		ret = wolfSSL.Wc_InitBlake2s(&h.state, h.size)
	} else {
		ret = wolfSSL.Wc_InitBlake2s_WithKey(&h.state, h.size, h.keyed)
	}
	if ret != 0 {
		h.err = wcErr("Wc_InitBlake2s", ret)
		return
	}
	h.inited = true
}

func (h *blake2sHash) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	if !h.inited {
		h.err = fmt.Errorf("blake2s was never initialised: %w", ErrWolfCrypt)
		return 0, h.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ret := wolfSSL.Wc_Blake2sUpdate(&h.state, p, len(p)); ret != 0 {
		h.err = wcErr("Wc_Blake2sUpdate", ret)
		return 0, h.err
	}
	return len(p), nil
}

// Sum appends the digest to b without disturbing the running hash, which is
// what hash.Hash requires: "It does not change the underlying hash state."
//
// wolfCrypt's Final consumes the context, so a COPY is finalised. The copy is
// a plain Go assignment because wolfSSL's Blake2s is pure value data -- a
// blake2s_state of word32 h[8], t[2], f[2], a byte buffer, a length and a
// flag, with no pointers anywhere (blake2-int.h) -- so there are no shared
// sub-objects to deep copy and no second context to free. That is also why
// this needs no wc_Blake2sCopy, which go-wolfssl does not expose.
//
// On failure it returns zeros, which a caller must not read as a digest: ask
// Err.
func (h *blake2sHash) Sum(b []byte) []byte {
	out := make([]byte, h.size)
	if h.err != nil {
		return append(b, out...)
	}
	if !h.inited {
		h.err = fmt.Errorf("blake2s was never initialised: %w", ErrWolfCrypt)
		return append(b, out...)
	}
	snapshot := h.state
	if ret := wolfSSL.Wc_Blake2sFinal(&snapshot, out, h.size); ret != 0 {
		h.err = wcErr("Wc_Blake2sFinal", ret)
		return append(b, make([]byte, h.size)...)
	}
	return append(b, out...)
}

// Err reports a failure that Sum could not.
func (h *blake2sHash) Err() error { return h.err }

// Close releases the context and latches ErrClosed.
//
// wolfSSL's Blake2s is pure value data, so there is no C allocation to free
// and nothing leaks; this exists so every hash in the tree is released the
// same way, through device.closeHash, rather than a reader having to know
// which types need it. The state held the message, so it is cleared.
func (h *blake2sHash) Close() error {
	if h.err == ErrClosed {
		return nil
	}
	/* h.keyed too. It is this type's owned copy of the caller's key, and
	 * NewBLAKE2s128MAC is the stock suite's NewMAC -- so device/cookie.go
	 * reaches it through suiteMAC with three keys, one of which is the
	 * responder's rotating cookie secret. CheckMAC2 and CreateReply each run
	 * it once per datagram while the device is under load, so every
	 * unauthenticated packet that reaches CheckMAC2 used to leave a 32-byte
	 * copy of the live secret on the heap for the collector.
	 *
	 * This was the third field of this shape and the last: mxp3.33 zeroed
	 * blake2sHMAC.key and jd8h.1 zeroed suitewolf hmacHash.key, and both
	 * missed this one. With it, "every owned key is zeroed on Close" is a
	 * property of this file rather than a near-property
	 * (WOLFGUARD-AGILITY-ru33.8). */
	wcadapt.Zero(h.keyed)
	h.state = wolfSSL.Blake2s{}
	h.inited = false
	h.err = ErrClosed
	return nil
}

func (h *blake2sHash) Size() int      { return h.size }
func (h *blake2sHash) BlockSize() int { return blake2sBlockSize }

// blake2sHMAC is HMAC-BLAKE2s, streamed, over wolfCrypt's BLAKE2s.
//
// It does NOT use go-wolfssl's Wc_Blake2s_HMAC, and that is the point. That
// helper returns nothing: it zeroes its output buffer on entry and returns
// early on each of its six internal failures, so a caller cannot tell a real
// digest from a failed one and the failure presents as an all-zero MAC. A
// derivation built on that silently produces all-zero session keys, which is
// precisely what jd8h.2 was about. Wc_InitBlake2s, Wc_Blake2sUpdate and
// Wc_Blake2sFinal each return a status, so building the construction here
// means every step is checked and Err reports what failed.
//
// Streaming also retires the buffering this type used to do, and with it the
// ponytail ceiling that memory grew with the input: the message now goes
// straight into the inner hash as it arrives.
//
// The construction is RFC 2104 over BLAKE2s with its 64-byte block: a key
// longer than the block is replaced by its own digest, a shorter one is zero
// padded, and the digest is BLAKE2s(opad || BLAKE2s(ipad || message)).
type blake2sHMAC struct {
	// key is the block-sized key, zero padded, before the pad XOR.
	key    [blake2sBlockSize]byte
	state  wolfSSL.Blake2s
	inited bool
	err    error
}

/* Asserted for the same reason as suitewolf's: suite.HashErr returns nil for a
 * type without Err, so losing it would make a failed digest look like a real
 * one with nothing failing to compile. */
var (
	_ hash.Hash     = (*blake2sHMAC)(nil)
	_ suite.ErrHash = (*blake2sHMAC)(nil)
	_ io.Closer     = (*blake2sHMAC)(nil)
)

// NewBLAKE2sHMAC is the HMAC the key derivation is built from.
func NewBLAKE2sHMAC(key []byte) (hash.Hash, error) {
	if len(key) == 0 {
		return nil, fmt.Errorf("hmac key is empty: %w", ErrKeySize)
	}
	h := &blake2sHMAC{}
	if len(key) > blake2sBlockSize {
		// RFC 2104: a key longer than the block is replaced by its digest.
		// Unreachable from this suite, whose keys are all one hash wide, but
		// a wrong answer rather than an error if it ever is reached.
		var sum [blake2sHashSize]byte
		var st wolfSSL.Blake2s
		defer zeroBlake2s(&st)
		if ret := wolfSSL.Wc_InitBlake2s(&st, blake2sHashSize); ret != 0 {
			return nil, wcErr("Wc_InitBlake2s", ret)
		}
		if ret := wolfSSL.Wc_Blake2sUpdate(&st, key, len(key)); ret != 0 {
			return nil, wcErr("Wc_Blake2sUpdate", ret)
		}
		if ret := wolfSSL.Wc_Blake2sFinal(&st, sum[:], blake2sHashSize); ret != 0 {
			return nil, wcErr("Wc_Blake2sFinal", ret)
		}
		copy(h.key[:], sum[:])
		wcadapt.Zero(sum[:])
	} else {
		copy(h.key[:], key)
	}
	h.Reset()
	if h.err != nil {
		return nil, h.err
	}
	return h, nil
}

// Reset restarts the inner hash over ipad, so the value can take another
// message under the same key.
func (h *blake2sHMAC) Reset() {
	/* A closed HMAC stays closed; see blake2sHash.Reset.
	 *
	 * Close zeroes h.key, so without this the ipad below is rebuilt from 64
	 * zero bytes and the value comes back as a fully usable HMAC-BLAKE2s
	 * keyed with 0x36 repeated, reporting no error from Write, Sum or Err
	 * (WOLFGUARD-AGILITY-ru33.5). */
	if errors.Is(h.err, ErrClosed) {
		return
	}
	h.err = nil
	h.inited = false
	h.state = wolfSSL.Blake2s{}
	if ret := wolfSSL.Wc_InitBlake2s(&h.state, blake2sHashSize); ret != 0 {
		h.err = wcErr("Wc_InitBlake2s", ret)
		return
	}
	var ipad [blake2sBlockSize]byte
	defer wcadapt.Zero(ipad[:])
	for i, b := range h.key {
		ipad[i] = b ^ 0x36
	}
	if ret := wolfSSL.Wc_Blake2sUpdate(&h.state, ipad[:], len(ipad)); ret != 0 {
		h.err = wcErr("Wc_Blake2sUpdate", ret)
		return
	}
	h.inited = true
}

func (h *blake2sHMAC) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	if !h.inited {
		h.err = fmt.Errorf("hmac-blake2s was never initialised: %w", ErrWolfCrypt)
		return 0, h.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ret := wolfSSL.Wc_Blake2sUpdate(&h.state, p, len(p)); ret != 0 {
		h.err = wcErr("Wc_Blake2sUpdate", ret)
		return 0, h.err
	}
	return len(p), nil
}

// Sum appends the MAC to b without disturbing the running hash, which is what
// hash.Hash requires. The inner context is snapshotted by value for the same
// reason blake2sHash does it: wolfSSL's Blake2s holds no pointers, so an
// assignment is a complete copy.
//
// On any failure it returns zeros, which a caller must not read as a digest:
// interrogate Err.
func (h *blake2sHMAC) Sum(b []byte) []byte {
	out := make([]byte, blake2sHashSize)
	if h.err != nil {
		return append(b, out...)
	}
	if !h.inited {
		h.err = fmt.Errorf("hmac-blake2s was never initialised: %w", ErrWolfCrypt)
		return append(b, out...)
	}

	var inner [blake2sHashSize]byte
	defer wcadapt.Zero(inner[:])
	innerState := h.state
	defer zeroBlake2s(&innerState)
	if ret := wolfSSL.Wc_Blake2sFinal(&innerState, inner[:], blake2sHashSize); ret != 0 {
		h.err = wcErr("Wc_Blake2sFinal", ret)
		return append(b, out...)
	}

	var st wolfSSL.Blake2s
	defer zeroBlake2s(&st)
	if ret := wolfSSL.Wc_InitBlake2s(&st, blake2sHashSize); ret != 0 {
		h.err = wcErr("Wc_InitBlake2s", ret)
		return append(b, out...)
	}
	var opad [blake2sBlockSize]byte
	defer wcadapt.Zero(opad[:])
	for i, kb := range h.key {
		opad[i] = kb ^ 0x5c
	}
	if ret := wolfSSL.Wc_Blake2sUpdate(&st, opad[:], len(opad)); ret != 0 {
		h.err = wcErr("Wc_Blake2sUpdate", ret)
		return append(b, out...)
	}
	if ret := wolfSSL.Wc_Blake2sUpdate(&st, inner[:], len(inner)); ret != 0 {
		h.err = wcErr("Wc_Blake2sUpdate", ret)
		return append(b, out...)
	}
	if ret := wolfSSL.Wc_Blake2sFinal(&st, out, blake2sHashSize); ret != 0 {
		h.err = wcErr("Wc_Blake2sFinal", ret)
		// out may hold a partial write, and a partial MAC must not escape.
		wcadapt.Zero(out)
		return append(b, out...)
	}
	return append(b, out...)
}

// Err reports a failure that Sum could not, hash.Hash having no error return.
func (h *blake2sHMAC) Err() error { return h.err }

// Close zeroes the block-sized key, which is the one buffer in this type that
// OUTLIVES a Sum.
//
// Everything else here is scratch and zeroed on the way out by a defer at the
// site that owns it: both pads, the inner digest, the long-key digest, and all
// three BLAKE2s contexts -- the long-key one in the constructor and both of
// Sum's. The contexts were the gap. On Sum's error path the outer one holds
// `key ^ 0x5c` verbatim, from which the HMAC key is recovered by XOR, and
// unlike h.state neither has an owner that Close could reach. The key
// persisted, and
// without a Close device.closeHash found no io.Closer and did nothing, so a
// 64-byte array holding the HKDF pseudorandom key was simply dropped on the
// heap. suitewolf's hmacHash has zeroed its owned key since jd8h.1; this is
// the same contract on the other backend.
//
// There is no C context to release, so this returns nil and is idempotent.
func (h *blake2sHMAC) Close() error {
	wcadapt.Zero(h.key[:])
	h.state = wolfSSL.Blake2s{}
	h.inited = false
	h.err = ErrClosed
	return nil
}

func (h *blake2sHMAC) Size() int      { return blake2sHashSize }
func (h *blake2sHMAC) BlockSize() int { return blake2sBlockSize }

/* ---------- ChaCha20-Poly1305 ---------- */

// chachaPoly is the handshake and transport AEAD, with a 12 byte nonce.
type chachaPoly struct{ key []byte }

var _ cipher.AEAD = (*chachaPoly)(nil)

// NewChaCha20Poly1305 constructs the AEAD from a 32 byte key.
func NewChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != chachaKeySize {
		return nil, fmt.Errorf("key is %d bytes, need %d: %w", len(key), chachaKeySize, ErrKeySize)
	}
	owned := make([]byte, len(key))
	copy(owned, key)
	return &chachaPoly{key: owned}, nil
}

func (a *chachaPoly) NonceSize() int { return chachaNonceSize }
func (a *chachaPoly) Overhead() int  { return chachaTagSize }

// Seal panics on a wolfCrypt failure, which is what cipher.AEAD requires: it
// has no error return, and handing back a buffer that was never encrypted
// would be far worse than a crash.
func (a *chachaPoly) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != chachaNonceSize {
		panic("suitewolfstock: incorrect nonce length given to ChaCha20-Poly1305")
	}
	// Written through dst's spare capacity, which for the transport path is
	// the packet buffer itself. Kept deliberately identical in shape to
	// suitewolf's aesGCM.Seal: these two diverged once already when only one
	// of them was moved off a scratch buffer.
	head, region := wcadapt.SliceForAppend(dst, len(plaintext)+chachaTagSize)
	out, tag := region[:len(plaintext)], region[len(plaintext):]
	if err := a.oneShot(true, nonce, additionalData, plaintext, out, tag); err != nil {
		panic("suitewolfstock: ChaCha20-Poly1305 seal failed: " + err.Error())
	}
	return head
}

func (a *chachaPoly) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != chachaNonceSize {
		return nil, fmt.Errorf("nonce is %d bytes, need %d: %w", len(nonce), chachaNonceSize, ErrKeySize)
	}
	if len(ciphertext) < chachaTagSize {
		return nil, fmt.Errorf("ciphertext is %d bytes, shorter than the %d byte tag: %w",
			len(ciphertext), chachaTagSize, ErrWolfCrypt)
	}
	split := len(ciphertext) - chachaTagSize
	body, tag := ciphertext[:split], ciphertext[split:]

	// In place when dst aliases the ciphertext, which the transport receive
	// path does. Safe because wolfCrypt MACs the ciphertext before the
	// decrypt overwrites it -- chacha20_poly1305.c says so at both the
	// stitched and two-pass paths -- and ForceZeroes the output on a tag
	// mismatch. out is exactly the body, so it cannot reach the tag.
	head, out := wcadapt.SliceForAppend(dst, split)
	if err := a.oneShot(false, nonce, additionalData, body, out, tag); err != nil {
		/* Authentication failure and mechanical failure are both a refusal,
		 * and neither reveals the plaintext. A mechanical failure can return
		 * early with bytes written, and in place those are the caller's
		 * buffer, so clear them. */
		wcadapt.Zero(out)
		return nil, err
	}
	return head, nil
}

// oneShot runs the AEAD in whichever direction, routing an EMPTY payload
// through the incremental API.
//
// wolfCrypt's one-shot wc_ChaCha20Poly1305_Encrypt and _Decrypt refuse a NULL
// data pointer even at zero length, returning BAD_FUNC_ARG, and go-wolfssl
// correctly passes NULL for an empty slice. Zero length is not a corner case
// here: the handshake response carries an empty encrypted field, and every
// keepalive is an empty transport packet, so the whole protocol stops at the
// first response without this.
//
// The incremental form has no such restriction, and an empty payload simply
// skips UpdateData. The one-shot is kept for the non-empty case because it is
// one cgo call rather than three, and the non-empty case is every data packet.
func (a *chachaPoly) oneShot(encrypt bool, nonce, aad, in, out, tag []byte) error {
	if len(in) > 0 {
		if encrypt {
			if ret := wolfSSL.Wc_ChaCha20Poly1305_Encrypt(a.key, nonce, aad, in, out, tag); ret != 0 {
				return wcErr("Wc_ChaCha20Poly1305_Encrypt", ret)
			}
			return nil
		}
		if ret := wolfSSL.Wc_ChaCha20Poly1305_Decrypt(a.key, nonce, aad, in, tag, out); ret != 0 {
			return wcErr("Wc_ChaCha20Poly1305_Decrypt", ret)
		}
		return nil
	}

	isEncrypt := 0
	if encrypt {
		isEncrypt = 1
	}
	var aead wolfSSL.ChaChaPoly_Aead
	if ret := wolfSSL.Wc_ChaCha20Poly1305_Init(&aead, a.key, nonce, isEncrypt); ret != 0 {
		return wcErr("Wc_ChaCha20Poly1305_Init", ret)
	}
	if ret := wolfSSL.Wc_ChaCha20Poly1305_UpdateAad(&aead, aad, len(aad)); ret != 0 {
		return wcErr("Wc_ChaCha20Poly1305_UpdateAad", ret)
	}
	// A zero-length data update, which is what advances the state to DATA so
	// Final will run. Without it an empty payload with no AAD never leaves the
	// READY state and Final answers BAD_STATE_E.
	if ret := wolfSSL.Wc_ChaCha20Poly1305_UpdateData(&aead, nil, 0, nil); ret != 0 {
		return wcErr("Wc_ChaCha20Poly1305_UpdateData", ret)
	}
	if encrypt {
		if ret := wolfSSL.Wc_ChaCha20Poly1305_Final(&aead, tag); ret != 0 {
			return wcErr("Wc_ChaCha20Poly1305_Final", ret)
		}
		return nil
	}
	computed := make([]byte, chachaTagSize)
	if ret := wolfSSL.Wc_ChaCha20Poly1305_Final(&aead, computed); ret != 0 {
		return wcErr("Wc_ChaCha20Poly1305_Final", ret)
	}
	/* Constant time, because this is an authentication decision on attacker
	 * supplied bytes. */
	if subtle.ConstantTimeCompare(computed, tag) != 1 {
		return fmt.Errorf("tag does not authenticate an empty payload: %w", ErrWolfCrypt)
	}
	return nil
}

/* ---------- XChaCha20-Poly1305 ---------- */

// xchachaPoly seals the cookie reply, with a 24 byte nonce.
//
// A separate construction from the handshake AEAD, not a longer nonce on the
// same one: XChaCha derives a subkey from the first 16 nonce bytes and then
// runs ChaCha20 with the remaining 8. Stock WireGuard uses it for exactly one
// message, the cookie reply, which is why that reply is the only place a nonce
// appears on the wire.
type xchachaPoly struct{ key []byte }

var _ cipher.AEAD = (*xchachaPoly)(nil)

// NewXChaCha20Poly1305 constructs the cookie AEAD from a 32 byte key.
func NewXChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != chachaKeySize {
		return nil, fmt.Errorf("key is %d bytes, need %d: %w", len(key), chachaKeySize, ErrKeySize)
	}
	owned := make([]byte, len(key))
	copy(owned, key)
	return &xchachaPoly{key: owned}, nil
}

func (a *xchachaPoly) NonceSize() int { return xchachaNonceSize }
func (a *xchachaPoly) Overhead() int  { return chachaTagSize }

func (a *xchachaPoly) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != xchachaNonceSize {
		panic("suitewolfstock: incorrect nonce length given to XChaCha20-Poly1305")
	}
	/* wolfCrypt appends the tag to the output, so the buffer carries both.
	 *
	 * Deliberately NOT moved to wcadapt.SliceForAppend as chachaPoly was.
	 * The appended-tag API would fit, but the only caller seals a cookie
	 * reply with a nil dst, so the aliasing path would never be exercised,
	 * and an unexercised in-place path in an AEAD is worth less than the
	 * allocation it would save on a message that is sent only under flood. */
	out := make([]byte, len(plaintext)+chachaTagSize)
	if ret := wolfSSL.Wc_XChaCha20Poly1305_Encrypt(out, plaintext, additionalData,
		nonce, a.key); ret != 0 {
		panic("suitewolfstock: XChaCha20-Poly1305 seal failed: " + wcErr("Wc_XChaCha20Poly1305_Encrypt", ret).Error())
	}
	return append(dst, out...)
}

func (a *xchachaPoly) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != xchachaNonceSize {
		return nil, fmt.Errorf("nonce is %d bytes, need %d: %w", len(nonce), xchachaNonceSize, ErrKeySize)
	}
	if len(ciphertext) < chachaTagSize {
		return nil, fmt.Errorf("ciphertext is %d bytes, shorter than the %d byte tag: %w",
			len(ciphertext), chachaTagSize, ErrWolfCrypt)
	}
	out := make([]byte, len(ciphertext)-chachaTagSize)
	if ret := wolfSSL.Wc_XChaCha20Poly1305_Decrypt(out, ciphertext, additionalData,
		nonce, a.key); ret != 0 {
		return nil, wcErr("Wc_XChaCha20Poly1305_Decrypt", ret)
	}
	return append(dst, out...), nil
}
