// Package suitewolf resolves canonical primitive names to wolfCrypt.
//
// The suite package wires Go's standard library, which proves the mechanism but
// is not a FIPS path: in a FIPS build the crypto has to happen inside the
// validated module. Register installs wolfCrypt implementations under the same
// public names, so a peer naming "P-256" interoperates whichever backend each
// end happens to run.
//
// It is a separate package because it needs cgo and a libwolfssl to link
// against. Keeping it out of suite means suite, wire and their tests stay pure
// Go, so the framing can be built and tested without a wolfSSL toolchain.
//
// Registration is explicit rather than an init side effect: a build that wants
// wolfCrypt says so by calling Register, and a build that does not gets the
// standard library. A package whose import silently changed which cryptography
// a program used would be a poor thing to have in a FIPS product.
//
// What this package does NOT settle: whether a FIPS artifact may also carry the
// non-approved primitives the stock suite needs, X25519, BLAKE2s and
// ChaCha20-Poly1305, as non-approved services. That is a Security Policy
// question, not a code one, and nothing here answers it.
package suitewolf

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"

	wolfSSL "github.com/wolfssl/go-wolfssl"

	"golang.zx2c4.com/wireguard/internal/wcadapt"
	"golang.zx2c4.com/wireguard/suite"
)

// Canonical names this package implements. They are the registry names, not
// wolfCrypt's own spellings, because the name is what both peers agreed on.
const (
	NameP256       = "P-256"
	NameHKDFSHA256 = "HKDF-SHA-256"
	NameHKDFSHA384 = "HKDF-SHA-384"
	NameAESGCM256  = "AEAD_AES_256_GCM"
)

// Sizes of the P-256 key material, in the encodings that go on the wire.
const (
	p256PublicKeySize  = 65 // X9.63 uncompressed
	p256PrivateKeySize = 32
	aesGCM256KeySize   = 32
	// gcmNonceSize is 16, not RFC 5116's 12.
	//
	// Deployed wolfGuard passes a zero IV of AES_IV_SIZE, which wolfSSL defines
	// as the AES block size, so every handshake AEAD in the field uses a
	// 16-byte IV. GCM permits that, but it is a different computation: with a
	// non-96-bit IV, J0 comes from GHASH rather than from the IV directly, so
	// the ciphertext differs. Using 12 here would be standards-correct and
	// unable to talk to any existing peer.
	//
	// It also means the registry name AEAD_AES_256_GCM, which RFC 5116 defines
	// with a 12-byte nonce, does not precisely describe the legacy suite. A new
	// dynamic suite should either use 12 and say so in its name, or keep 16 and
	// be named for what it is.
	gcmNonceSize    = 16
	gcmTagSize      = 16
	sha256Size      = 32
	sha256BlockSize = 64
	sha384Size      = 48
	sha384BlockSize = 128
)

// Errors reported when wolfCrypt refuses an operation. Each wraps the status
// code, since that is what is diagnosable from a log.
var (
	ErrWolfCrypt = errors.New("suitewolf: wolfCrypt returned an error")
	ErrKeySize   = errors.New("suitewolf: key length does not match the primitive")
	// ErrClosed is returned by a context that has already been released. It is
	// a defect rather than a runtime condition: a released context cannot
	// produce a MAC, and failing loudly beats returning a zero digest.
	ErrClosed = errors.New("suitewolf: context is closed")
)

// wcErr wraps a wolfCrypt return code. The body is shared with
// suitewolfstock's identical helper; see wcadapt.Err.
func wcErr(op string, ret int) error {
	return wcadapt.Err(op, ret, ErrWolfCrypt)
}

// Register installs the wolfCrypt implementations into the suite package's
// dispatch tables, replacing whatever was registered under those names.
//
// Call it once, before any suite is resolved.
func Register() {
	suite.RegisterKEX(NameP256, P256{})
	// ML-KEM-512, the post-quantum half of the hybrid key exchange
	// P-256+ML-KEM-512. Registering it makes that hybrid name resolvable and
	// so acceptable on a device; the handshake runs the hybrid ephemeral
	// exchange for any suite whose Ephemeral KEM this provides. ML-KEM is FIPS
	// 203 and P-256 is approved, so the hybrid belongs in this approved-only
	// backend. Like every named suite it is not in the default accept set; a
	// device opts in with accept_suite, exactly as for the SHA-384 suite.
	suite.RegisterKEM(NameMLKEM512, MLKEM512{})
	// Both MAC roles are the same HMAC at the hash's full width, which is
	// what deployed wolfGuard does and what keeps mac1 and mac2 the length
	// every peer in the field expects. A suite whose MAC is narrower than its
	// hash, as stock WireGuard's is, cannot be served from this backend
	// anyway: none of its three primitives is FIPS approved.
	suite.RegisterKDF(NameHKDFSHA256, suite.KDF{
		NewHash: NewSHA256,
		NewHMAC: newHMAC(wolfSSL.WC_SHA256, sha256Size),
		NewMAC:  newHMAC(wolfSSL.WC_SHA256, sha256Size),
		MACSize: sha256Size,
	})
	suite.RegisterKDF(NameHKDFSHA384, suite.KDF{
		NewHash: NewSHA384,
		NewHMAC: newHMAC(wolfSSL.WC_SHA384, sha384Size),
		NewMAC:  newHMAC(wolfSSL.WC_SHA384, sha384Size),
		MACSize: sha384Size,
	})
	// One construction for both AEAD roles: deployed wolfGuard seals a cookie
	// reply with the same AES-GCM, at the same 16 byte nonce, as the
	// handshake.
	suite.RegisterAEAD(NameAESGCM256, suite.AEAD{
		KeySize:   aesGCM256KeySize,
		New:       NewAESGCM,
		NewCookie: NewAESGCM,
	})
}

/* ---------- SHA-256 ---------- */

// sha256Hash adapts wolfCrypt's SHA-256 to hash.Hash.
//
// COUNTERPART: suitewolfstock.blake2sHash, the same sticky-error skeleton.
// They are separate because a FIPS binary must not contain BLAKE2s at all.
// The two already diverged once: this one snapshots its context so Sum does
// not disturb the running state, and that one consumes it. Check both when
// changing either.
//
// Sum must not disturb the running state, and wolfCrypt's Final both finalises
// and resets, so Sum finalises a copy made with Wc_Sha256Copy. That is why this
// is a real streaming hash rather than a buffer-everything stub.
type sha256Hash struct {
	ctx wolfSSL.Wc_Sha256
	err error
}

var (
	_ hash.Hash     = (*sha256Hash)(nil)
	_ suite.ErrHash = (*sha256Hash)(nil)
	_ io.Closer     = (*sha256Hash)(nil)
)

// NewSHA256 returns a wolfCrypt-backed SHA-256.
//
// A failure to initialise is recorded and surfaced from Sum, because hash.Hash
// has nowhere to report an error and silently returning a wrong digest would be
// worse than a visible zero one.
func NewSHA256() hash.Hash {
	h := new(sha256Hash)
	if ret := wolfSSL.Wc_InitSha256_ex(&h.ctx, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		h.err = wcErr("Wc_InitSha256_ex", ret)
	}
	return h
}

func (h *sha256Hash) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ret := wolfSSL.Wc_Sha256Update(&h.ctx, p, len(p)); ret != 0 {
		h.err = wcErr("Wc_Sha256Update", ret)
		return 0, h.err
	}
	return len(p), nil
}

func (h *sha256Hash) Sum(b []byte) []byte {
	out := make([]byte, sha256Size)
	if h.err != nil {
		/* Returning a zero digest is a loud wrong answer rather than a quiet
		 * one: it cannot be mistaken for a real hash of anything. */
		return append(b, out...)
	}

	var snapshot wolfSSL.Wc_Sha256
	if ret := wolfSSL.Wc_InitSha256_ex(&snapshot, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		h.err = wcErr("Wc_InitSha256_ex", ret)
		return append(b, out...)
	}
	defer wolfSSL.Wc_Sha256Free(&snapshot)

	if ret := wolfSSL.Wc_Sha256Copy(&h.ctx, &snapshot); ret != 0 {
		h.err = wcErr("Wc_Sha256Copy", ret)
		return append(b, out...)
	}
	if ret := wolfSSL.Wc_Sha256Final(&snapshot, out); ret != 0 {
		h.err = wcErr("Wc_Sha256Final", ret)
		return append(b, make([]byte, sha256Size)...)
	}
	return append(b, out...)
}

// Reset re-initialises the context so the value can take another message.
//
// A closed hash stays closed. Close latches ErrClosed precisely so that a
// later use fails loudly, and Reset is part of hash.Hash itself, so without
// this guard the latch is removable through the interface the suite hands out
// -- Close's own doc comment promises the opposite. hmacHash.Reset has guarded
// this since it was written; these two plain types did not, which is the
// divergence that let the keyed version of the same bug reach HEAD.
func (h *sha256Hash) Reset() {
	if errors.Is(h.err, ErrClosed) {
		return
	}
	wolfSSL.Wc_Sha256Free(&h.ctx)
	h.err = nil
	if ret := wolfSSL.Wc_InitSha256_ex(&h.ctx, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		h.err = wcErr("Wc_InitSha256_ex", ret)
	}
}

// Err reports a failure that Sum could not.
func (h *sha256Hash) Err() error { return h.err }

// Close releases the wolfCrypt context.
//
// This type's own code is the argument that there is something to release: if
// wc_Sha256Free were a no-op, Reset would not call it and Sum would not defer
// it on the snapshot. Whether a given build allocates inside wc_InitSha256
// depends on its configuration -- WOLFSSL_SMALL_STACK_CACHE and the async
// paths do, a plain build does not -- so this is build-conditional rather than
// a certain leak. The asymmetry was not conditional: an instance that was
// constructed, written, summed and dropped, which is every mixHash and every
// cookieLabelHash, never had Free called on its main context at all.
//
// Idempotent, and latches ErrClosed so a later use fails loudly rather than
// returning a zero digest.
func (h *sha256Hash) Close() error {
	if h.err == ErrClosed {
		return nil
	}
	wolfSSL.Wc_Sha256Free(&h.ctx)
	h.err = ErrClosed
	return nil
}

func (h *sha256Hash) Size() int      { return sha256Size }
func (h *sha256Hash) BlockSize() int { return sha256BlockSize }

/* ---------- AES-256-GCM ---------- */

// aesGCM adapts wolfCrypt's AES-GCM to cipher.AEAD.
type aesGCM struct {
	key []byte
}

var _ cipher.AEAD = (*aesGCM)(nil)

// NewAESGCM returns a wolfCrypt-backed AES-256-GCM.
//
// The key is held and the wolfCrypt context built per operation. That is the
// shape the existing handshake code already uses, allocating and freeing an Aes
// around each call, and it keeps this type safe to share across goroutines,
// which cipher.AEAD implementations are expected to be.
func NewAESGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != aesGCM256KeySize {
		return nil, fmt.Errorf("got %d bytes, need %d: %w", len(key), aesGCM256KeySize, ErrKeySize)
	}
	owned := bytes.Clone(key)
	return &aesGCM{key: owned}, nil
}

func (a *aesGCM) NonceSize() int { return gcmNonceSize }
func (a *aesGCM) Overhead() int  { return gcmTagSize }

// withAes builds a keyed wolfCrypt AES context, runs fn, and frees it.
func (a *aesGCM) withAes(fn func(aes *wolfSSL.Aes) error) error {
	aes := wolfSSL.Wc_AesAllocAligned()
	if aes == nil {
		return fmt.Errorf("Wc_AesAllocAligned returned nil: %w", ErrWolfCrypt)
	}
	defer wolfSSL.Wc_AesFreeAllocAligned(aes)

	if ret := wolfSSL.Wc_AesInit(aes, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		return wcErr("Wc_AesInit", ret)
	}
	defer wolfSSL.Wc_AesFree(aes)

	if ret := wolfSSL.Wc_AesGcmSetKey(aes, a.key, len(a.key)); ret != 0 {
		return wcErr("Wc_AesGcmSetKey", ret)
	}
	return fn(aes)
}

// Seal appends the ciphertext and tag to dst.
//
// COUNTERPART: suitewolfstock.chachaPoly.Seal and Open, which are this line
// for line apart from the primitive and the nonce width. They diverged once,
// when this pair was moved off a scratch buffer and that one was not. Check
// both when changing either.
//
// It panics on a wolfCrypt failure, which is what cipher.AEAD requires: Seal
// has no error return, and returning a plausible-looking buffer that was never
// encrypted would be far worse than a crash.
func (a *aesGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != gcmNonceSize {
		panic("suitewolf: incorrect nonce length given to AES-GCM")
	}

	// The ciphertext and the tag are written straight into dst's spare
	// capacity, which for the transport path is the packet buffer itself.
	//
	// cipher.AEAD requires that dst's remaining capacity either be exactly
	// plaintext's storage, via plaintext[:0], or not overlap plaintext at all.
	// A partially overlapping dst would have body aliasing plaintext at a
	// shifted offset and would corrupt it; that is the caller's contract to
	// keep, and both transport call sites keep it.
	head, out := wcadapt.SliceForAppend(dst, len(plaintext)+gcmTagSize)
	body, tag := out[:len(plaintext)], out[len(plaintext):]
	err := a.withAes(func(aes *wolfSSL.Aes) error {
		if ret := wolfSSL.Wc_AesGcmEncrypt(aes, body, plaintext, nonce, tag, additionalData); ret != 0 {
			return wcErr("Wc_AesGcmEncrypt", ret)
		}
		return nil
	})
	if err != nil {
		panic("suitewolf: AES-GCM seal failed: " + err.Error())
	}
	return head
}

// Open authenticates and decrypts, appending the plaintext to dst.
func (a *aesGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != gcmNonceSize {
		return nil, fmt.Errorf("nonce is %d bytes, need %d: %w", len(nonce), gcmNonceSize, ErrKeySize)
	}
	if len(ciphertext) < gcmTagSize {
		return nil, fmt.Errorf("ciphertext is %d bytes, shorter than the %d byte tag: %w",
			len(ciphertext), gcmTagSize, ErrWolfCrypt)
	}

	split := len(ciphertext) - gcmTagSize
	body, tag := ciphertext[:split], ciphertext[split:]

	// out is exactly split bytes, so the plaintext cannot reach the tag that
	// follows it, and the decrypt can read the tag out of the caller's buffer
	// rather than a copy. That matters because a copy taken here is captured
	// by the closure below and escapes to the heap, which would put an
	// allocation back on the per-packet path this change exists to clear.
	//
	// cipher.AEAD requires dst's spare capacity to be either exactly
	// ciphertext's storage, via ciphertext[:0], or not to overlap it at all. A
	// partially overlapping dst would put out on top of the tag; that is the
	// caller's contract to keep, and both transport call sites keep it.
	head, out := wcadapt.SliceForAppend(dst, split)

	err := a.withAes(func(aes *wolfSSL.Aes) error {
		if ret := wolfSSL.Wc_AesGcmDecrypt(aes, out, body, nonce, tag, additionalData); ret != 0 {
			return wcErr("Wc_AesGcmDecrypt", ret)
		}
		return nil
	})
	if err != nil {
		/* An authentication failure and a mechanical failure are both reported
		 * as a refusal, and neither reveals the plaintext.
		 *
		 * wolfCrypt masks its output to zero on a tag mismatch, but a
		 * mechanical failure can return early with bytes already written, and
		 * on the in-place path those bytes are in the caller's buffer. Clear
		 * them rather than leave an unauthenticated partial plaintext where a
		 * caller that ignored the error would read it. */
		wcadapt.Zero(out)
		return nil, err
	}
	return head, nil
}

/* ---------- P-256 ECDH ---------- */

// P256 implements suite.KEX over wolfCrypt's P-256.
//
// Every operation imports and exports raw bytes, which is what the existing
// handshake code already does. X9.63 uncompressed is the same encoding
// crypto/ecdh produces, so a wolfCrypt peer and a stdlib peer agree on the wire.
type P256 struct{}

var _ suite.KEX = P256{}

func (P256) PublicKeySize() int  { return p256PublicKeySize }
func (P256) PrivateKeySize() int { return p256PrivateKeySize }

// GenerateKey draws from wolfCrypt's own RNG, which in a FIPS build is the
// validated module's DRBG. That is why suite.KEX takes no entropy source.
func (k P256) GenerateKey() (priv, pub []byte, err error) {
	var rng wolfSSL.WC_RNG
	var key wolfSSL.Ecc_key

	if ret := wolfSSL.Wc_ecc_init(&key); ret != 0 {
		return nil, nil, wcErr("Wc_ecc_init", ret)
	}
	defer wolfSSL.Wc_ecc_free(&key)

	if ret := wolfSSL.Wc_InitRng(&rng); ret != 0 {
		return nil, nil, wcErr("Wc_InitRng", ret)
	}
	defer wolfSSL.Wc_FreeRng(&rng)

	if ret := wolfSSL.Wc_ecc_make_key(&rng, p256PrivateKeySize, &key); ret != 0 {
		return nil, nil, wcErr("Wc_ecc_make_key", ret)
	}

	privBuf := make([]byte, p256PrivateKeySize)
	privLen := len(privBuf)
	pubBuf := make([]byte, p256PublicKeySize)
	pubLen := len(pubBuf)
	// privBuf holds the raw private scalar and is returned on success, so the
	// wipe is conditional on not getting there. Either export failing left a
	// copy of the long-term static scalar on the Go heap until collection.
	// NOT_COMPILED_IN is the reachable trigger, which this file treats as a
	// configuration rather than a theoretical case.
	defer func() {
		if err != nil {
			wcadapt.Zero(privBuf)
		}
	}()

	wolfSSL.PRIVATE_KEY_UNLOCK()
	privRet := wolfSSL.Wc_ecc_export_private_only(&key, privBuf, &privLen)
	pubRet := wolfSSL.Wc_ecc_export_x963_ex(&key, pubBuf, &pubLen, 0)
	wolfSSL.PRIVATE_KEY_LOCK()

	if privRet != 0 {
		return nil, nil, wcErr("Wc_ecc_export_private_only", privRet)
	}
	if pubRet != 0 {
		return nil, nil, wcErr("Wc_ecc_export_x963_ex", pubRet)
	}
	return privBuf[:privLen], pubBuf[:pubLen], nil
}

func (k P256) PublicKey(priv []byte) ([]byte, error) {
	if len(priv) != p256PrivateKeySize {
		return nil, fmt.Errorf("private key is %d bytes, need %d: %w",
			len(priv), p256PrivateKeySize, ErrKeySize)
	}

	var key wolfSSL.Ecc_key
	if ret := wolfSSL.Wc_ecc_init(&key); ret != 0 {
		return nil, wcErr("Wc_ecc_init", ret)
	}
	defer wolfSSL.Wc_ecc_free(&key)

	if ret := wolfSSL.Wc_ecc_import_private_key_ex(priv, len(priv), nil, 0, &key, wolfSSL.ECC_SECP256R1); ret != 0 {
		return nil, wcErr("Wc_ecc_import_private_key_ex", ret)
	}
	if ret := wolfSSL.Wc_ecc_make_pub_in_priv(&key); ret != 0 {
		return nil, wcErr("Wc_ecc_make_pub_in_priv", ret)
	}

	pubBuf := make([]byte, p256PublicKeySize)
	pubLen := len(pubBuf)
	wolfSSL.PRIVATE_KEY_UNLOCK()
	ret := wolfSSL.Wc_ecc_export_x963_ex(&key, pubBuf, &pubLen, 0)
	wolfSSL.PRIVATE_KEY_LOCK()
	if ret != 0 {
		return nil, wcErr("Wc_ecc_export_x963_ex", ret)
	}
	return pubBuf[:pubLen], nil
}

func (k P256) SharedSecret(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != p256PrivateKeySize {
		return nil, fmt.Errorf("private key is %d bytes, need %d: %w",
			len(priv), p256PrivateKeySize, ErrKeySize)
	}
	if len(peerPub) != p256PublicKeySize {
		return nil, fmt.Errorf("peer public key is %d bytes, need %d: %w",
			len(peerPub), p256PublicKeySize, ErrKeySize)
	}

	var privKey, pubKey wolfSSL.Ecc_key
	if ret := wolfSSL.Wc_ecc_init(&privKey); ret != 0 {
		return nil, wcErr("Wc_ecc_init", ret)
	}
	defer wolfSSL.Wc_ecc_free(&privKey)
	if ret := wolfSSL.Wc_ecc_init(&pubKey); ret != 0 {
		return nil, wcErr("Wc_ecc_init", ret)
	}
	defer wolfSSL.Wc_ecc_free(&pubKey)

	if ret := wolfSSL.Wc_ecc_import_private_key_ex(priv, len(priv), nil, 0, &privKey, wolfSSL.ECC_SECP256R1); ret != 0 {
		return nil, wcErr("Wc_ecc_import_private_key_ex", ret)
	}
	if ret := wolfSSL.Wc_ecc_import_x963_ex(peerPub, len(peerPub), &pubKey, wolfSSL.ECC_SECP256R1); ret != 0 {
		return nil, wcErr("Wc_ecc_import_x963_ex", ret)
	}
	/* The import only checks the point when wolfSSL is built with
	 * WOLFSSL_VALIDATE_ECC_IMPORT, which this build is not, so validate it
	 * here. wc_ecc_check_key goes through _ecc_validate_public_key, which
	 * rejects a point off the curve, the identity and a point of the wrong
	 * order.
	 *
	 * This matters because of where the point comes from. On the responder
	 * the scalar multiplication below uses the device's STATIC private key
	 * against a point the sender chose, and it is reached before anything in
	 * the packet is authenticated: mac1 is keyed on the responder's public
	 * key, which is not secret. That is the precondition for an invalid-curve
	 * attack on the long-term key.
	 *
	 * It also makes the two backends registered under the public name
	 * "P-256" agree: suitestd imports through crypto/ecdh's NewPublicKey,
	 * which has always rejected both. */
	if ret := wolfSSL.Wc_ecc_check_key(&pubKey); ret != 0 {
		return nil, wcErr("Wc_ecc_check_key", ret)
	}

	out := make([]byte, p256PrivateKeySize)
	outLen := len(out)
	wolfSSL.PRIVATE_KEY_UNLOCK()
	ret := wolfSSL.Wc_ecc_shared_secret(&privKey, &pubKey, out, &outLen)
	wolfSSL.PRIVATE_KEY_LOCK()
	if ret != 0 {
		return nil, wcErr("Wc_ecc_shared_secret", ret)
	}
	return out[:outLen], nil
}

/* ---------- SHA-384 ---------- */

// sha384Hash adapts wolfCrypt's SHA-384 to hash.Hash by buffering its input
// and hashing with the one-shot API.
//
// COUNTERPART: suitewolfstock.blake2sHMAC was the same buffer-everything
// shape until it was rewritten to stream; this one still buffers, for the cgo
// reason in the ponytail note below. Check both when changing either.
//
// SHA-384 is approved, so a suite naming it is a second FIPS suite, and because
// its digest is 48 bytes where SHA-256's is 32 it also gives a different
// message length. That is what makes a FIPS-to-FIPS migration observable on the
// wire without any non-approved algorithm.
//
// ponytail: buffered rather than streaming, unlike sha256Hash. wolfCrypt's
// SHA-384 context is shaped like a SHA-512 one, and holding it in Go memory
// makes cgo reject the call with "Go pointer to unpinned Go pointer", which
// streaming would require working around with runtime/cgo.Pinner or a
// C-allocated context that go-wolfssl does not expose.
//
// CEILING, corrected: this IS on the handshake path, several times per
// message. Suite.NewHash is what mixHash builds a fresh hash from, at every
// transcript mix, including two inside ConsumeMessageInitiation before the
// packet is authenticated. The note here used to say "the handshake's own
// hashing does not come through here", which was wrong and was the written
// justification for not doing the work below.
//
// The ceiling is not unbounded growth, because every input on that path is a
// digest plus a field, 32 to 81 bytes. It is a fixed small allocation and a
// one-shot cgo call per mix, on a per-packet path, which is a real cost and
// not a cold one. Upgrade path: pin the context, or have go-wolfssl expose an
// allocator as it does for Aes.
type sha384Hash struct {
	buf []byte
	err error
}

var (
	_ hash.Hash     = (*sha384Hash)(nil)
	_ suite.ErrHash = (*sha384Hash)(nil)
	_ io.Closer     = (*sha384Hash)(nil)
)

// NewSHA384 returns a wolfCrypt-backed SHA-384.
func NewSHA384() hash.Hash {
	return new(sha384Hash)
}

// Write buffers the input, which this type hashes in one shot at Sum.
//
// The error check is the one sha256Hash.Write has, and for the same reason: a
// Write that reports success for bytes it will never hash is the jd8h.15
// shape. After Close, Sum short-circuits on h.err and returns zeros, so
// without this the caller is told its input was taken and then handed a zero
// digest. Appending would also re-populate the buffer Close deliberately nils,
// so a closed hash would start re-accumulating the plaintext it was closed to
// drop.
func (h *sha384Hash) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	h.buf = append(h.buf, p...)
	return len(p), nil
}

// Sum hashes the buffered input.
//
// On failure it returns zeros, which a caller must not read as a digest: the
// failure is reported by Err, because hash.Hash has no error return. A wolfSSL
// built without SHA-384 returns NOT_COMPILED_IN from every call here, so this
// is a reachable path and not a theoretical one.
func (h *sha384Hash) Sum(b []byte) []byte {
	out := make([]byte, sha384Size)
	if h.err != nil {
		return append(b, out...)
	}
	if ret := wolfSSL.Wc_Sha384Hash(h.buf, len(h.buf), out); ret != 0 {
		h.err = wcErr("Wc_Sha384Hash", ret)
		return append(b, make([]byte, sha384Size)...)
	}
	return append(b, out...)
}

// Err reports a failure that Sum could not.
func (h *sha384Hash) Err() error { return h.err }

// Close releases the buffered input and latches ErrClosed.
//
// There is no wolfCrypt context here -- this type buffers and uses the
// one-shot API -- so nothing is freed and nothing leaks. It exists so that
// every hash in the tree is released the same way, through device.closeHash,
// rather than a reader having to know which types need it. The buffer held the
// data that was hashed, so it is dropped rather than left referenced.
func (h *sha384Hash) Close() error {
	if h.err == ErrClosed {
		return nil
	}
	h.buf = nil
	h.err = ErrClosed
	return nil
}

// Reset drops the buffered input so the value can take another message.
//
// A closed hash stays closed, for the reason sha256Hash.Reset gives.
func (h *sha384Hash) Reset() {
	if errors.Is(h.err, ErrClosed) {
		return
	}
	h.buf = nil
	h.err = nil
}
func (h *sha384Hash) Size() int      { return sha384Size }
func (h *sha384Hash) BlockSize() int { return sha384BlockSize }

/* ---------- HMAC ---------- */

// hmacHash adapts wolfCrypt's HMAC to hash.Hash.
//
// HMAC is supplied by the backend rather than built around NewHash because the
// handshake's key derivation is HKDF, which is HMAC. Constructing HMAC in Go
// around a wolfCrypt hash would perform an approved algorithm outside the
// module; this keeps the whole MAC inside it.
//
// The context is allocated by wolfCrypt rather than held in Go memory, which
// also avoids the cgo pinning problem that forced sha384Hash to buffer: see the
// ponytail note there.
type hmacHash struct {
	ctx      *wolfSSL.Hmac
	key      []byte
	hashType int
	size     int
	// final records that Sum has run, so a second Sum or a later Write is
	// refused instead of quietly answering with a different MAC.
	final bool
	err   error
}

/* ErrHash and io.Closer are asserted, not assumed.
 *
 * Both are reached by interface assertion at a distance and both fail SILENTLY
 * if this type stops satisfying them. suite.HashErr returns nil for a type
 * without Err, so a zero digest would be taken as a real one and the handshake
 * would derive all-zero session keys both peers agree on, which is the failure
 * suite.go writes out and jd8h.2 fixed. device.closeHash does nothing for a
 * type without Close, so the C-heap leak jd8h.1 fixed would return, driven by
 * an unauthenticated sender.
 *
 * Renaming Err to Error, dropping it in a refactor, or adding a backend
 * without it compiles clean and fails no test. jd8h.1 guarded the io.Closer
 * coupling with a runtime test and claimed the leak could not return
 * silently; this is the stronger mechanism that was available all along, and
 * the file already writes exactly this assertion for hash.Hash and
 * cipher.AEAD. */
var (
	_ hash.Hash     = (*hmacHash)(nil)
	_ suite.ErrHash = (*hmacHash)(nil)
	_ io.Closer     = (*hmacHash)(nil)
)

// newHMAC returns a constructor for HMAC over the given wolfCrypt hash type.
func newHMAC(hashType, size int) func(key []byte) (hash.Hash, error) {
	return func(key []byte) (hash.Hash, error) {
		if len(key) == 0 {
			return nil, fmt.Errorf("hmac key is empty: %w", ErrKeySize)
		}
		h := &hmacHash{hashType: hashType, size: size}
		h.ctx = wolfSSL.Wc_HmacAllocAligned()
		if h.ctx == nil {
			return nil, fmt.Errorf("Wc_HmacAllocAligned returned nil: %w", ErrWolfCrypt)
		}
		if ret := wolfSSL.Wc_HmacInit(h.ctx, nil, wolfSSL.INVALID_DEVID); ret != 0 {
			wolfSSL.Wc_HmacFreeAllocAligned(h.ctx)
			return nil, wcErr("Wc_HmacInit", ret)
		}
		owned := bytes.Clone(key)
		// On the KDF path this buffer is the HKDF chaining key or pseudorandom
		// key -- the value the session keys are expanded from -- so no failure
		// path may drop it unwiped. Ownership passes to h.key on success,
		// where release() wipes it, which is why the defer asks whether the
		// transfer happened: wiping unconditionally would clear the live MAC
		// key. Deferred rather than written into the one error path below so
		// that a path added later cannot skip it.
		defer func() {
			if h.key == nil {
				wcadapt.Zero(owned)
			}
		}()
		if ret := wolfSSL.Wc_HmacSetKey(h.ctx, hashType, owned, len(owned)); ret != 0 {
			wolfSSL.Wc_HmacFree(h.ctx)
			wolfSSL.Wc_HmacFreeAllocAligned(h.ctx)
			return nil, wcErr("Wc_HmacSetKey", ret)
		}
		h.key = owned
		// Backstop only. The C allocation is invisible to the Go collector, so
		// a dropped context would otherwise grow the C heap without creating
		// the Go-heap pressure that triggers a collection: the finalizer might
		// not run until long after the process is out of memory. Deterministic
		// Close on the construction sites is the actual fix; this catches a
		// future site that forgets one.
		runtime.SetFinalizer(h, (*hmacHash).finalize)
		return h, nil
	}
}

// finalize releases a context that was dropped without Close.
func (h *hmacHash) finalize() {
	h.release()
}

// Close releases the wolfCrypt context. It is idempotent and always returns
// nil, the error being present only to satisfy io.Closer.
//
// Every construction site must call it, including after a failed Write or Sum,
// because wc_HmacAllocAligned is a C allocation that the Go collector never
// reclaims. On the packet paths it is called with defer: device.closeHash.
//
// Safe after Sum. wc_HmacFinal frees nothing -- wc_HmacFree releases the
// internal state and wc_HmacFreeAllocAligned the allocation -- which is why
// the construction-failure paths in newHMAC call that same pair.
func (h *hmacHash) Close() error {
	h.release()
	return nil
}

// release frees the context once and marks the value unusable.
func (h *hmacHash) release() {
	if h.ctx == nil {
		return
	}
	ctx := h.ctx
	h.ctx = nil
	// The value owns nothing now, so the backstop must not fire and free twice.
	runtime.SetFinalizer(h, nil)
	wolfSSL.Wc_HmacFree(ctx)
	wolfSSL.Wc_HmacFreeAllocAligned(ctx)
	// The key outlives the context otherwise, and it is the MAC's secret.
	wcadapt.Zero(h.key)
	h.key = nil
	h.err = ErrClosed
}

func (h *hmacHash) Write(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	if h.final {
		/* The context is consumed, so this could not be mixed in. Reporting
		 * success would hand back a MAC over less than the caller wrote. */
		h.err = fmt.Errorf("hmac was already finalised, use Reset for another message: %w", ErrWolfCrypt)
		return 0, h.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ret := wolfSSL.Wc_HmacUpdate(h.ctx, p, len(p)); ret != 0 {
		h.err = wcErr("Wc_HmacUpdate", ret)
		return 0, h.err
	}
	return len(p), nil
}

// Sum finalises the MAC. It may be called ONCE.
//
// This is the one type here that does not meet hash.Hash's documented
// contract that Sum "does not change the underlying hash state", and it
// cannot be made to. wolfCrypt's Final consumes the context, and the fix the
// sibling types use is unavailable: wolfSSL has wc_HmacCopy, but the pinned
// go-wolfssl does not expose it, and a Go-side struct copy would be WRONG --
// wc_HmacCopy's own comment says a shallow copy shares sub-pointers (the msg
// and W buffers) and it deep copies each hash context precisely to avoid a
// double free. Buffering the input instead, as sha384Hash does, would put an
// allocation proportional to the message on the mac1 path, which runs before
// the rate limiter on every inbound handshake datagram.
//
// So the deviation is made LOUD rather than left silent. A second Sum, or a
// Write after Sum, latches an error and returns zeros, which Err reports.
// Previously both were accepted: the second Sum returned a different value
// and the Write reported success as though it had been mixed in, so an
// ordinary Sum/Write/Sum idiom produced a wrong MAC with nothing to say so.
// For this type that is the HMAC the key derivation is built from.
//
// Reset starts a fresh MAC from the same key, which is the supported way to
// take a second message.
func (h *hmacHash) Sum(b []byte) []byte {
	out := make([]byte, h.size)
	if h.err != nil {
		return append(b, out...)
	}
	if h.final {
		h.err = fmt.Errorf("hmac was already finalised, use Reset for another message: %w", ErrWolfCrypt)
		return append(b, out...)
	}
	if ret := wolfSSL.Wc_HmacFinal(h.ctx, out); ret != 0 {
		h.err = wcErr("Wc_HmacFinal", ret)
		return append(b, make([]byte, h.size)...)
	}
	h.final = true
	return append(b, out...)
}

// Reset re-keys the context so the value can be used for another MAC.
func (h *hmacHash) Reset() {
	// A closed context has no key to re-derive from and a nil C pointer to
	// hand wolfCrypt, so keep the error rather than clearing it.
	if h.ctx == nil {
		h.err = ErrClosed
		return
	}
	h.err = nil
	h.final = false
	if ret := wolfSSL.Wc_HmacSetKey(h.ctx, h.hashType, h.key, len(h.key)); ret != 0 {
		h.err = wcErr("Wc_HmacSetKey", ret)
	}
}

// Err reports a failure that Sum could not.
func (h *hmacHash) Err() error { return h.err }

func (h *hmacHash) Size() int { return h.size }

// BlockSize is the underlying hash's block size, which is what HMAC pads to.
func (h *hmacHash) BlockSize() int {
	if h.size == sha384Size {
		return sha384BlockSize
	}
	return sha256BlockSize
}
