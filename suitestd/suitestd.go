// Package suitestd resolves canonical primitive names to Go's standard library
// and x/crypto.
//
// It is the non-FIPS backend: it proves the mechanism, it needs no cgo, and it
// is what the pure-Go tests use. A FIPS build imports suitewolf instead and
// does not import this package, so the algorithms a FIPS build must not carry,
// X25519, BLAKE2s and ChaCha20-Poly1305, are not in that binary at all. An
// unregistered name is then unreachable rather than merely refused.
//
// AES-128-GCM is registered here too, but for a different reason: it IS
// approved, FIPS 197 for the cipher and SP 800-38D for the mode. It is below
// this fork's key-strength floor, which is why no suite names it on either
// backend -- suite's "weaker aes" case asserts exactly that, ErrUnknownAEAD
// rather than a FIPS objection.
//
// Registration is explicit, for the same reason it is in suitewolf: a package
// whose import silently decided which cryptography a program used would be a
// poor thing to have in either build.
package suitestd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"

	"golang.zx2c4.com/wireguard/suite"
)

// Canonical names this package implements.
const (
	NameX25519               = "X25519"
	NameP256                 = "P-256"
	NameP384                 = "P-384"
	NameHKDFSHA256           = "HKDF-SHA-256"
	NameHKDFSHA384           = "HKDF-SHA-384"
	NameHKDFBLAKE2s256       = "HKDF-BLAKE2S-256"
	NameAEADAES128GCM        = "AEAD_AES_128_GCM"
	NameAEADAES256GCM        = "AEAD_AES_256_GCM"
	NameAEADChaCha20Poly1305 = "AEAD_CHACHA20_POLY1305"
)

// Register installs every implementation this package provides.
//
// Call it once, before any suite is resolved. A build that wants only
// FIPS-approved primitives must not call it.
func Register() {
	suite.RegisterKEX(NameX25519, X25519KEX())
	suite.RegisterKEX(NameP256, P256KEX())
	suite.RegisterKEX(NameP384, P384KEX())

	// The SHA families use one primitive for both MAC roles, at the hash's
	// full width, which is what every deployed wolfGuard suite does.
	suite.RegisterKDF(NameHKDFSHA256, suite.KDF{
		NewHash: sha256.New,
		NewHMAC: hmacOver(sha256.New),
		NewMAC:  hmacOver(sha256.New),
		MACSize: sha256.Size,
	})
	suite.RegisterKDF(NameHKDFSHA384, suite.KDF{
		NewHash: sha512.New384,
		NewHMAC: hmacOver(sha512.New384),
		NewMAC:  hmacOver(sha512.New384),
		MACSize: sha512.Size384,
	})
	suite.RegisterKDF(NameHKDFBLAKE2s256, KDFBLAKE2s256())

	suite.RegisterAEAD(NameAEADAES128GCM, suite.AEAD{
		KeySize: 16, New: newAESGCM, NewCookie: newAESGCM,
	})
	suite.RegisterAEAD(NameAEADAES256GCM, suite.AEAD{
		KeySize: 32, New: newAESGCM, NewCookie: newAESGCM,
	})
	suite.RegisterAEAD(NameAEADChaCha20Poly1305, AEADChaCha20Poly1305())
}

// KDFBLAKE2s256 is stock WireGuard's keyed-hash family.
//
// Exported so a caller can install this one family without calling Register,
// which would replace every other name too. It is the family where the two MAC
// roles diverge, and the only one: stock derives keys with HMAC-BLAKE2s and
// fills mac1 and mac2 with keyed BLAKE2s truncated to 128 bits, which is a
// different construction and not an HMAC. x/crypto exposes it directly as
// New128 with a key, so nothing here has to build it.
func KDFBLAKE2s256() suite.KDF {
	return suite.KDF{
		NewHash: newBLAKE2s,
		NewHMAC: hmacOver(newBLAKE2s),
		NewMAC:  newBLAKE2s128Keyed,
		MACSize: blake2s.Size128,
	}
}

// AEADChaCha20Poly1305 is stock WireGuard's cipher family.
//
// The cookie reply is XChaCha20, not ChaCha20: stock seals it with a 24 byte
// nonce while its handshake AEAD takes 12, which is what makes a stock cookie
// reply 64 bytes rather than 52.
func AEADChaCha20Poly1305() suite.AEAD {
	return suite.AEAD{
		KeySize:   chacha20poly1305.KeySize,
		New:       chacha20poly1305.New,
		NewCookie: chacha20poly1305.NewX,
	}
}

// hmacOver builds an HMAC constructor from a hash constructor.
//
// This is safe here because both halves come from the same implementation: the
// standard library computes the hash and the HMAC construction around it. A
// backend whose hash lives elsewhere must supply its own HMAC instead.
func hmacOver(newHash func() hash.Hash) func(key []byte) (hash.Hash, error) {
	return func(key []byte) (hash.Hash, error) {
		return hmac.New(newHash, key), nil
	}
}

func newBLAKE2s() hash.Hash {
	// blake2s.New256 only fails for an oversized key, and the key is nil.
	h, err := blake2s.New256(nil)
	if err != nil {
		panic("suitestd: blake2s.New256(nil) cannot fail: " + err.Error())
	}
	return h
}

// newBLAKE2s128Keyed is stock WireGuard's mac1 and mac2 primitive: BLAKE2s
// keyed with the MAC key, producing 128 bits.
//
// Not an HMAC. BLAKE2 takes a key natively, which is why stock uses it here
// and HMAC-BLAKE2s only inside its key derivation.
func newBLAKE2s128Keyed(key []byte) (hash.Hash, error) {
	h, err := blake2s.New128(key)
	if err != nil {
		return nil, fmt.Errorf("blake2s-128 keyed with %d bytes: %w", len(key), err)
	}
	return h, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher from a %d byte key: %w", len(key), err)
	}
	/* The handshake's IV is 16 bytes, matching deployed wolfGuard, not RFC
	 * 5116's 12. See the note in suitewolf on why, and on what that means for
	 * the name. */
	return cipher.NewGCMWithNonceSize(block, 16)
}

// ecdhKEX implements suite.KEX over crypto/ecdh.
type ecdhKEX struct {
	curve   ecdh.Curve
	pubLen  int
	privLen int
}

var _ suite.KEX = ecdhKEX{}

func (k ecdhKEX) PublicKeySize() int  { return k.pubLen }
func (k ecdhKEX) PrivateKeySize() int { return k.privLen }

func (k ecdhKEX) GenerateKey() (priv, pub []byte, err error) {
	sk, err := k.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating key: %w", err)
	}
	return sk.Bytes(), sk.PublicKey().Bytes(), nil
}

func (k ecdhKEX) PublicKey(priv []byte) ([]byte, error) {
	sk, err := k.curve.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("loading a %d byte private key: %w", len(priv), err)
	}
	return sk.PublicKey().Bytes(), nil
}

func (k ecdhKEX) SharedSecret(priv, peerPub []byte) ([]byte, error) {
	sk, err := k.curve.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("loading a %d byte private key: %w", len(priv), err)
	}
	pk, err := k.curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("loading a %d byte peer public key: %w", len(peerPub), err)
	}
	ss, err := sk.ECDH(pk)
	if err != nil {
		return nil, fmt.Errorf("computing shared secret: %w", err)
	}
	return ss, nil
}

// X25519KEX, P256KEX and P384KEX are this package's key exchanges, each
// available on its own.
//
// They are exported because registration replaces an existing entry, so a
// caller that wants one algorithm this package provides must not call Register
// to get it: that would silently move every other algorithm onto this package's
// implementations too. A FIPS build resolving "P-256" to wolfCrypt and then
// calling Register would be running the Go standard library while still
// reporting the same suite name.
//
// Defining the curve parameters here rather than inline in Register also keeps
// one statement of each curve's key lengths.
func X25519KEX() suite.KEX { return ecdhKEX{curve: ecdh.X25519(), pubLen: 32, privLen: 32} }
func P256KEX() suite.KEX   { return ecdhKEX{curve: ecdh.P256(), pubLen: 65, privLen: 32} }
func P384KEX() suite.KEX   { return ecdhKEX{curve: ecdh.P384(), pubLen: 97, privLen: 48} }
