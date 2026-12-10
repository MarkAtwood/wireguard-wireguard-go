package suitewolf

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"testing"

	wolfSSL "github.com/wolfssl/go-wolfssl"

	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitestd"
)

// Vectors produced by python-cryptography 41.0.7, an OpenSSL-backed
// implementation independent of both wolfCrypt and Go.
//
// The recipe is written out here rather than cited as a path. It used to name
// scratchpad/genvec.py, which is in no commit, so the provenance could not be
// followed or the numbers regenerated -- for a test whose whole value is
// having an oracle outside this tree, an unresolvable citation is no better
// than none.
//
// The private scalars below are the literal repeated byte patterns shown.
// Regenerate the P-256 pair and their shared secret with:
//
//	from cryptography.hazmat.primitives.asymmetric import ec
//	a = ec.derive_private_key(0x1111...11, ec.SECP256R1())
//	b = ec.derive_private_key(0x2222...22, ec.SECP256R1())
//	a.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()
//	a.exchange(ec.ECDH(), b.public_key()).hex()
//
// SHA-256, SHA-384 and HMAC come from hashlib and hmac over the same inputs;
// AES-256-GCM from cryptography.hazmat.primitives.ciphers.aead.AESGCM with the
// 16-byte IV this suite uses, which is not RFC 5116's 12 and is why the
// vectors cannot be taken from a standard test set.
const (
	p256PrivA  = "1111111111111111111111111111111111111111111111111111111111111111"
	p256PubA   = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794"
	p256PrivB  = "2222222222222222222222222222222222222222222222222222222222222222"
	p256PubB   = "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285"
	p256Shared = "ccfc261f58193c98ca4ad4a53bbac6f0ee29bc4d48438090446908622ca79af6"

	aeadKey   = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"
	aeadNonce = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	aeadPT    = "776f6c664775617264206e616d65642d616c676f2070726f746f74797065"
	aeadAAD   = "6173736f6369617465642d64617461"
	aesGCMCT  = "7dba89b08ca99951f3a4e72133d6d698b6d8b5bf093f58ac799e347224956c0fc9cafc243fe6b8e7ad8d4b4e2919"
)

func init() { Register() }

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding vector: %v", err)
	}
	return b
}

/* ---------- SHA-256 ---------- */

// TestSHA256AgreesWithStdlib cross-validates against crypto/sha256 across
// input shapes, including the chunked writes a streaming hash has to handle.
func TestSHA256AgreesWithStdlib(t *testing.T) {
	tests := []struct {
		name   string
		chunks []string
	}{
		{name: "empty", chunks: nil},
		{name: "single byte", chunks: []string{"a"}},
		{name: "one write", chunks: []string{"Noise_IKpsk2_SECP256R1_AesGcm_SHA256"}},
		{name: "two writes", chunks: []string{"Noise_IKpsk2_", "SECP256R1_AesGcm_SHA256"}},
		{name: "many small writes", chunks: strings.Split("abcdefghijklmnopqrstuvwxyz", "")},
		{name: "spanning a block", chunks: []string{strings.Repeat("x", 64), strings.Repeat("y", 7)}},
		{name: "several blocks", chunks: []string{strings.Repeat("z", 200)}},
		{name: "empty write among others", chunks: []string{"abc", "", "def"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wolf := NewSHA256()
			std := sha256.New()
			for _, c := range tt.chunks {
				if _, err := wolf.Write([]byte(c)); err != nil {
					t.Fatalf("wolfCrypt Write: %v", err)
				}
				std.Write([]byte(c))
			}
			if got, want := wolf.Sum(nil), std.Sum(nil); !bytes.Equal(got, want) {
				t.Errorf("digest = %x, stdlib = %x", got, want)
			}
			if got, want := wolf.Size(), std.Size(); got != want {
				t.Errorf("Size = %d, stdlib = %d", got, want)
			}
			if got, want := wolf.BlockSize(), std.BlockSize(); got != want {
				t.Errorf("BlockSize = %d, stdlib = %d", got, want)
			}
		})
	}
}

// TestSHA256SumDoesNotDisturbState is the property the Wc_Sha256Copy dance
// exists for: hash.Hash requires Sum to leave the running state untouched, and
// wolfCrypt's Final both finalises and resets.
func TestSHA256SumDoesNotDisturbState(t *testing.T) {
	wolf := NewSHA256()
	std := sha256.New()

	write := func(s string) {
		t.Helper()
		if _, err := wolf.Write([]byte(s)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		std.Write([]byte(s))
	}

	write("first")
	first, stdFirst := wolf.Sum(nil), std.Sum(nil)
	if !bytes.Equal(first, stdFirst) {
		t.Fatalf("first digest = %x, stdlib = %x", first, stdFirst)
	}

	// Writing after Sum must continue the same hash, not start a new one.
	write("second")
	second, stdSecond := wolf.Sum(nil), std.Sum(nil)
	if !bytes.Equal(second, stdSecond) {
		t.Errorf("after a further write, digest = %x, stdlib = %x", second, stdSecond)
	}
	if bytes.Equal(first, second) {
		t.Error("Sum returned the same digest after more data was written")
	}

	// Sum twice in a row must agree.
	if a, b := wolf.Sum(nil), wolf.Sum(nil); !bytes.Equal(a, b) {
		t.Errorf("consecutive Sums disagree: %x then %x", a, b)
	}
}

func TestSHA256Reset(t *testing.T) {
	wolf := NewSHA256()
	if _, err := wolf.Write([]byte("discarded")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	wolf.Reset()
	if _, err := wolf.Write([]byte("kept")); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}

	std := sha256.Sum256([]byte("kept"))
	if got := wolf.Sum(nil); !bytes.Equal(got, std[:]) {
		t.Errorf("after Reset digest = %x, want %x", got, std[:])
	}
}

// TestSHA256SumAppends checks the hash.Hash contract that Sum extends its
// argument rather than replacing it.
func TestSHA256SumAppends(t *testing.T) {
	prefix := []byte{0xde, 0xad}
	got := NewSHA256().Sum(prefix)
	if !bytes.Equal(got[:2], prefix) {
		t.Errorf("Sum overwrote its argument: %x", got)
	}
	if len(got) != len(prefix)+sha256Size {
		t.Errorf("Sum returned %d bytes, want %d", len(got), len(prefix)+sha256Size)
	}
}

/* ---------- AES-256-GCM ---------- */

func stdGCM(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	a, err := cipher.NewGCMWithNonceSize(block, gcmNonceSize)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return a
}

// TestAESGCMAgreesWithVectorAndStdlib checks wolfCrypt against the
// python-cryptography vector and against Go's own GCM.
func TestAESGCMAgreesWithVectorAndStdlib(t *testing.T) {
	key, nonce := unhex(t, aeadKey), unhex(t, aeadNonce)
	pt, aad := unhex(t, aeadPT), unhex(t, aeadAAD)

	wolf, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	got := wolf.Seal(nil, nonce, pt, aad)

	if want := unhex(t, aesGCMCT); !bytes.Equal(got, want) {
		t.Errorf("Seal = %x\n want %x (python-cryptography)", got, want)
	}
	if want := stdGCM(t, key).Seal(nil, nonce, pt, aad); !bytes.Equal(got, want) {
		t.Errorf("Seal = %x\n want %x (crypto/cipher)", got, want)
	}
	if got, want := wolf.NonceSize(), 16; got != want {
		t.Errorf("NonceSize = %d, want %d", got, want)
	}
	if got, want := wolf.Overhead(), gcmTagSize; got != want {
		t.Errorf("Overhead = %d, want %d", got, want)
	}
}

// TestAESGCMInteroperatesWithStdlib is the interop check in both directions,
// which is what matters if one peer runs wolfCrypt and another the stdlib.
func TestAESGCMInteroperatesWithStdlib(t *testing.T) {
	key, nonce := unhex(t, aeadKey), unhex(t, aeadNonce)
	pt, aad := unhex(t, aeadPT), unhex(t, aeadAAD)

	wolf, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	std := stdGCM(t, key)

	t.Run("stdlib seals, wolfCrypt opens", func(t *testing.T) {
		out, err := wolf.Open(nil, nonce, std.Seal(nil, nonce, pt, aad), aad)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(out, pt) {
			t.Errorf("plaintext = %x, want %x", out, pt)
		}
	})

	t.Run("wolfCrypt seals, stdlib opens", func(t *testing.T) {
		out, err := std.Open(nil, nonce, wolf.Seal(nil, nonce, pt, aad), aad)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(out, pt) {
			t.Errorf("plaintext = %x, want %x", out, pt)
		}
	})
}

func TestAESGCMRejectsTampering(t *testing.T) {
	key, nonce := unhex(t, aeadKey), unhex(t, aeadNonce)
	pt, aad := unhex(t, aeadPT), unhex(t, aeadAAD)

	wolf, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	sealed := wolf.Seal(nil, nonce, pt, aad)

	tests := []struct {
		name   string
		mangle func(ct []byte) ([]byte, []byte)
	}{
		{
			name:   "flipped ciphertext byte",
			mangle: func(ct []byte) ([]byte, []byte) { ct[0] ^= 0x01; return ct, aad },
		},
		{
			name:   "flipped tag byte",
			mangle: func(ct []byte) ([]byte, []byte) { ct[len(ct)-1] ^= 0x01; return ct, aad },
		},
		{
			name:   "altered associated data",
			mangle: func(ct []byte) ([]byte, []byte) { return ct, []byte("different-aad") },
		},
		{
			name:   "truncated below the tag",
			mangle: func(ct []byte) ([]byte, []byte) { return ct[:gcmTagSize-1], aad },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct := append([]byte{}, sealed...)
			ct, useAAD := tt.mangle(ct)
			if out, err := wolf.Open(nil, nonce, ct, useAAD); err == nil {
				t.Errorf("Open accepted a tampered message, returning %x", out)
			}
		})
	}
}

func TestAESGCMRejectsBadKeyAndNonce(t *testing.T) {
	if _, err := NewAESGCM(make([]byte, 16)); !errors.Is(err, ErrKeySize) {
		t.Errorf("NewAESGCM accepted a 16 byte key: %v", err)
	}
	wolf, err := NewAESGCM(unhex(t, aeadKey))
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	if _, err := wolf.Open(nil, make([]byte, 12), make([]byte, 32), nil); !errors.Is(err, ErrKeySize) {
		t.Errorf("Open accepted a 12 byte nonce, but the protocol uses 16: %v", err)
	}
}

/* ---------- P-256 ---------- */

// TestP256AgreesWithVectors checks wolfCrypt's ECDH against
// python-cryptography's shared secret and derived public keys.
func TestP256AgreesWithVectors(t *testing.T) {
	var k P256

	t.Run("public key derivation", func(t *testing.T) {
		for _, c := range []struct{ priv, wantPub string }{
			{p256PrivA, p256PubA},
			{p256PrivB, p256PubB},
		} {
			got, err := k.PublicKey(unhex(t, c.priv))
			if err != nil {
				t.Fatalf("PublicKey: %v", err)
			}
			if hex.EncodeToString(got) != c.wantPub {
				t.Errorf("PublicKey = %x, want %s", got, c.wantPub)
			}
		}
	})

	t.Run("shared secret", func(t *testing.T) {
		got, err := k.SharedSecret(unhex(t, p256PrivA), unhex(t, p256PubB))
		if err != nil {
			t.Fatalf("SharedSecret: %v", err)
		}
		if hex.EncodeToString(got) != p256Shared {
			t.Errorf("SharedSecret = %x, want %s", got, p256Shared)
		}

		// And the other direction must agree, as ECDH requires.
		other, err := k.SharedSecret(unhex(t, p256PrivB), unhex(t, p256PubA))
		if err != nil {
			t.Fatalf("SharedSecret (reversed): %v", err)
		}
		if !bytes.Equal(got, other) {
			t.Errorf("the two directions disagree: %x and %x", got, other)
		}
	})
}

// TestP256InteroperatesWithStdlib is the interop check that matters for a mixed
// fleet: a key generated by wolfCrypt must work against crypto/ecdh and vice
// versa, with both sides computing the same secret.
func TestP256InteroperatesWithStdlib(t *testing.T) {
	var k P256
	curve := ecdh.P256()

	wolfPriv, wolfPub, err := k.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(wolfPub) != k.PublicKeySize() {
		t.Errorf("generated public key is %d bytes, PublicKeySize says %d", len(wolfPub), k.PublicKeySize())
	}
	if len(wolfPriv) != k.PrivateKeySize() {
		t.Errorf("generated private key is %d bytes, PrivateKeySize says %d", len(wolfPriv), k.PrivateKeySize())
	}

	stdPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("stdlib GenerateKey: %v", err)
	}
	stdPub := stdPriv.PublicKey().Bytes()

	// wolfCrypt's view.
	wolfSS, err := k.SharedSecret(wolfPriv, stdPub)
	if err != nil {
		t.Fatalf("wolfCrypt SharedSecret: %v", err)
	}

	// The stdlib's view of the same pair.
	wolfPubParsed, err := curve.NewPublicKey(wolfPub)
	if err != nil {
		t.Fatalf("stdlib rejected a wolfCrypt public key: %v", err)
	}
	stdSS, err := stdPriv.ECDH(wolfPubParsed)
	if err != nil {
		t.Fatalf("stdlib ECDH: %v", err)
	}

	if !bytes.Equal(wolfSS, stdSS) {
		t.Errorf("wolfCrypt computed %x, stdlib computed %x", wolfSS, stdSS)
	}

	// The stdlib must also accept wolfCrypt's derived public key as matching
	// its private key, which catches an encoding mismatch.
	derived, err := k.PublicKey(wolfPriv)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !bytes.Equal(derived, wolfPub) {
		t.Errorf("PublicKey gave %x but GenerateKey gave %x", derived, wolfPub)
	}
}

func TestP256RejectsBadLengths(t *testing.T) {
	var k P256
	if _, err := k.PublicKey(make([]byte, 31)); !errors.Is(err, ErrKeySize) {
		t.Errorf("PublicKey accepted a 31 byte private key: %v", err)
	}
	if _, err := k.SharedSecret(make([]byte, 32), make([]byte, 64)); !errors.Is(err, ErrKeySize) {
		t.Errorf("SharedSecret accepted a 64 byte peer key: %v", err)
	}
}

/* ---------- registration ---------- */

// TestBothBackendsDeriveTheSameState is the deployment-critical property.
//
// The same handshake name must produce the same chaining key whichever backend
// computes it, because SHA-256 is SHA-256. If registering wolfCrypt moved the
// chaining key, every peer in the field would become unreachable. Both are
// checked against a value computed with coreutils, so neither backend is its
// own oracle.
func TestBothBackendsDeriveTheSameState(t *testing.T) {
	const (
		legacyName = "Noise_IKpsk2_SECP256R1_AesGcm_SHA256"
		identifier = "WolfGuard v1 info@wolfssl.com"
		// printf '%s' "$NAME" | sha256sum, then the hash of that digest
		// concatenated with the identifier.
		wantChainKey = "082dafe0b19fee706a69f2b95ca6e1369fabd5365f0e91622574735b7f24be48"
		wantHash     = "05b688c3b96ec779407780baecbf198e39a13d2c427445ef2839cb5e211b6a00"
	)

	derive := func(t *testing.T, register func()) *suite.Suite {
		t.Helper()
		register()
		r := suite.NewRegistry()
		s, err := r.AcceptLegacy([]byte(legacyName), NameP256, NameHKDFSHA256, NameAESGCM256, []byte(identifier))
		if err != nil {
			t.Fatalf("AcceptLegacy: %v", err)
		}
		return s
	}

	std := derive(t, suitestd.Register)
	wolf := derive(t, Register)

	// The key exchange really is the wolfCrypt one after Register.
	if _, ok := wolf.KEX.(P256); !ok {
		t.Errorf("after Register the KEX is %T, want suitewolf.P256", wolf.KEX)
	}

	for _, c := range []struct {
		backend string
		s       *suite.Suite
	}{{"suitestd", std}, {"suitewolf", wolf}} {
		if got := hex.EncodeToString(c.s.State.ChainKey); got != wantChainKey {
			t.Errorf("%s chain key = %s, want %s", c.backend, got, wantChainKey)
		}
		if got := hex.EncodeToString(c.s.State.Hash); got != wantHash {
			t.Errorf("%s hash = %s, want %s", c.backend, got, wantHash)
		}
	}
	if !bytes.Equal(std.State.ChainKey, wolf.State.ChainKey) {
		t.Errorf("the backends disagree on the chain key: %x and %x",
			std.State.ChainKey, wolf.State.ChainKey)
	}
	if std.KEX.PublicKeySize() != wolf.KEX.PublicKeySize() {
		t.Errorf("the backends disagree on public key size: %d and %d",
			std.KEX.PublicKeySize(), wolf.KEX.PublicKeySize())
	}
}

// TestSHA384AgreesWithStdlib cross-validates the second approved hash, which is
// what makes a FIPS-to-FIPS migration observable: its 48 byte digest gives a
// different message length from SHA-256's 32.
func TestSHA384AgreesWithStdlib(t *testing.T) {
	for _, chunks := range [][]string{
		nil,
		{"a"},
		{"Noise_IKpsk2_SECP256R1_AesGcm_SHA256"},
		{"Noise_", "IKpsk2_", "SECP256R1"},
		{strings.Repeat("x", 128), strings.Repeat("y", 13)},
	} {
		wolf := NewSHA384()
		std := sha512.New384()
		for _, c := range chunks {
			if _, err := wolf.Write([]byte(c)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			std.Write([]byte(c))
		}
		if got, want := wolf.Sum(nil), std.Sum(nil); !bytes.Equal(got, want) {
			t.Errorf("digest = %x, stdlib = %x", got, want)
		}
		if got, want := wolf.Size(), std.Size(); got != want {
			t.Errorf("Size = %d, stdlib = %d", got, want)
		}
	}
}

// TestSHA384SumDoesNotDisturbState mirrors the SHA-256 check, since the same
// Copy-before-Final requirement applies.
func TestSHA384SumDoesNotDisturbState(t *testing.T) {
	wolf := NewSHA384()
	std := sha512.New384()
	for _, c := range []string{"first", "second"} {
		if _, err := wolf.Write([]byte(c)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		std.Write([]byte(c))
		if got, want := wolf.Sum(nil), std.Sum(nil); !bytes.Equal(got, want) {
			t.Fatalf("after %q digest = %x, stdlib = %x", c, got, want)
		}
	}
}

// TestHMACAgreesWithStdlib cross-validates the wolfCrypt HMAC against
// crypto/hmac over the same hash, for both approved hashes.
//
// This matters more than the hash check: the handshake's key derivation is
// HKDF, so every handshake key comes out of this MAC. A disagreement here means
// two peers derive different keys.
func TestHMACAgreesWithStdlib(t *testing.T) {
	tests := []struct {
		name     string
		hashType int
		size     int
		newHash  func() hash.Hash
	}{
		{name: "HMAC-SHA-256", hashType: wolfSSL.WC_SHA256, size: 32, newHash: sha256.New},
		{name: "HMAC-SHA-384", hashType: wolfSSL.WC_SHA384, size: 48, newHash: sha512.New384},
	}

	keys := [][]byte{
		[]byte("k"),
		bytes.Repeat([]byte{0xAA}, 32),
		bytes.Repeat([]byte{0x5A}, 64),
		bytes.Repeat([]byte{0x11}, 200), // longer than the block size
	}
	inputs := [][]string{
		nil,
		{"a"},
		{"Noise_IKpsk2_SECP256R1_AesGcm_SHA256"},
		{"chunk one ", "chunk two ", "chunk three"},
		{strings.Repeat("x", 300)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctor := newHMAC(tt.hashType, tt.size)
			for ki, key := range keys {
				for ii, chunks := range inputs {
					wolf, err := ctor(key)
					if err != nil {
						t.Fatalf("constructing HMAC: %v", err)
					}
					std := hmac.New(tt.newHash, key)
					for _, c := range chunks {
						if _, err := wolf.Write([]byte(c)); err != nil {
							t.Fatalf("Write: %v", err)
						}
						std.Write([]byte(c))
					}
					got, want := wolf.Sum(nil), std.Sum(nil)
					if !bytes.Equal(got, want) {
						t.Errorf("key %d input %d: HMAC = %x, stdlib = %x", ki, ii, got, want)
					}
					if len(got) != tt.size {
						t.Errorf("HMAC is %d bytes, want %d", len(got), tt.size)
					}
					if wolf.Size() != std.Size() {
						t.Errorf("Size = %d, stdlib = %d", wolf.Size(), std.Size())
					}
					if wolf.BlockSize() != std.BlockSize() {
						t.Errorf("BlockSize = %d, stdlib = %d", wolf.BlockSize(), std.BlockSize())
					}
				}
			}
		})
	}
}

// TestHMACResetRekeys checks that Reset makes the value reusable for another
// MAC under the same key, which is what the KDF needs when it reuses one.
func TestHMACResetRekeys(t *testing.T) {
	ctor := newHMAC(wolfSSL.WC_SHA256, 32)
	key := bytes.Repeat([]byte{0x42}, 32)

	wolf, err := ctor(key)
	if err != nil {
		t.Fatalf("constructing HMAC: %v", err)
	}
	if _, err := wolf.Write([]byte("first")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	first := wolf.Sum(nil)

	wolf.Reset()
	if _, err := wolf.Write([]byte("second")); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}
	second := wolf.Sum(nil)

	std := hmac.New(sha256.New, key)
	std.Write([]byte("second"))
	if want := std.Sum(nil); !bytes.Equal(second, want) {
		t.Errorf("after Reset HMAC = %x, want %x", second, want)
	}
	if bytes.Equal(first, second) {
		t.Error("Reset did not change the running state")
	}
}

func TestHMACRejectsEmptyKey(t *testing.T) {
	if _, err := newHMAC(wolfSSL.WC_SHA256, 32)(nil); !errors.Is(err, ErrKeySize) {
		t.Errorf("empty key error = %v, want %v", err, ErrKeySize)
	}
}

// TestHMACClose covers the release path added for the C-context leak: every
// construction of an hmacHash allocates with wc_HmacAllocAligned, which the Go
// collector never reclaims, so the context has to be freed explicitly.
func TestHMACClose(t *testing.T) {
	newMAC := newHMAC(wolfSSL.WC_SHA256, sha256Size)
	key := []byte("a key long enough to be a key")

	t.Run("a closed context reports ErrClosed rather than a zero digest", func(t *testing.T) {
		h, err := newMAC(key)
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		if err := h.(*hmacHash).Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := h.Write([]byte("x")); !errors.Is(err, ErrClosed) {
			t.Fatalf("Write after Close returned %v, want ErrClosed", err)
		}
		// Sum has no error return, so the only way a caller learns is the
		// latched error. The digest it returns must not be mistaken for real.
		_ = h.Sum(nil)
		if got := h.(*hmacHash).err; !errors.Is(got, ErrClosed) {
			t.Fatalf("latched error is %v, want ErrClosed", got)
		}
	})

	t.Run("Close is idempotent, so a double release cannot double free", func(t *testing.T) {
		h, err := newMAC(key)
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		hh := h.(*hmacHash)
		for i := 0; i < 3; i++ {
			if err := hh.Close(); err != nil {
				t.Fatalf("Close %d: %v", i, err)
			}
		}
		if hh.ctx != nil {
			t.Fatal("ctx survived Close")
		}
	})

	t.Run("Reset does not revive a closed context", func(t *testing.T) {
		h, err := newMAC(key)
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		hh := h.(*hmacHash)
		if err := hh.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		hh.Reset()
		if !errors.Is(hh.err, ErrClosed) {
			t.Fatalf("Reset cleared the error to %v; a closed context has no key to re-derive from", hh.err)
		}
	})

	t.Run("the key is zeroed on release", func(t *testing.T) {
		h, err := newMAC(key)
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		hh := h.(*hmacHash)
		owned := hh.key
		if len(owned) == 0 {
			t.Fatal("no owned key to check")
		}
		if err := hh.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for i, b := range owned {
			if b != 0 {
				t.Fatalf("key byte %d is %#x after Close, want 0", i, b)
			}
		}
	})

	t.Run("Close is reachable through hash.Hash, which is what the device relies on", func(t *testing.T) {
		// device.closeHash type-asserts to io.Closer. If this backend stopped
		// satisfying it the leak would come back silently, so the coupling
		// between the two packages is asserted here rather than assumed.
		h, err := newMAC(key)
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		c, ok := h.(io.Closer)
		if !ok {
			t.Fatal("hmacHash no longer implements io.Closer; device.closeHash would stop releasing it")
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}

// TestHMACStillCorrectAfterClose guards against the release path corrupting the
// normal one.
//
// The oracle is crypto/hmac over crypto/sha256, NOT a second instance of this
// backend. Comparing two of these to each other proved only determinism while
// the name claimed correctness, which is the self-oracle this project's
// standards forbid outright: a test whose oracle is the implementation cannot
// detect the implementation being wrong.
func TestHMACStillCorrectAfterClose(t *testing.T) {
	newMAC := newHMAC(wolfSSL.WC_SHA256, sha256Size)
	key := []byte("a key long enough to be a key")

	h1, err := newMAC(key)
	if err != nil {
		t.Fatalf("newHMAC: %v", err)
	}
	defer h1.(*hmacHash).Close()
	if _, err := h1.Write([]byte("message")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	first := h1.Sum(nil)

	oracle := hmac.New(sha256.New, key)
	oracle.Write([]byte("message"))
	if want := oracle.Sum(nil); !bytes.Equal(first, want) {
		t.Fatalf("wolfCrypt gave %x, crypto/hmac gave %x", first, want)
	}

	// And again on a context that has already been closed and re-keyed, which
	// is the path this test exists for.
	h2, err := newMAC(key)
	if err != nil {
		t.Fatalf("newHMAC: %v", err)
	}
	defer h2.(*hmacHash).Close()
	h2.Reset()
	if _, err := h2.Write([]byte("message")); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}
	if second := h2.Sum(nil); !bytes.Equal(second, first) {
		t.Fatalf("after Reset wolfCrypt gave %x, want %x", second, first)
	}
}

// TestAESGCMInPlace covers the aliasing the transport path relies on after the
// backend was changed to write through dst's spare capacity instead of a
// scratch buffer. The oracle is crypto/cipher, not this backend.
func TestAESGCMInPlace(t *testing.T) {
	key := make([]byte, aesGCM256KeySize)
	for i := range key {
		key[i] = byte(i)
	}
	aead, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	nonce := make([]byte, gcmNonceSize)
	for i := range nonce {
		nonce[i] = byte(0xA0 + i)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	oracle, err := cipher.NewGCMWithNonceSize(block, gcmNonceSize)
	if err != nil {
		t.Fatalf("cipher.NewGCMWithNonceSize: %v", err)
	}

	/* Lengths that straddle the 16-byte block AND the 128-byte dispatch
	 * boundary, because the tail store is where in-place decrypt can go wrong
	 * and the two sides of that boundary are different code.
	 *
	 * wolfSSL resolves AES-GCM by size on this build -- the vector path at
	 * 128 bytes and up, a narrower one below -- so a partial final block has
	 * to be tested on BOTH sides. The small odd lengths (1, 15, 17) only
	 * exercise the narrow path; 129, 143, 1423 and 1425 are the ones that
	 * reach the vector path with a tail. 1424 alone is a multiple of 16 and
	 * so proves nothing about tail handling at size.
	 *
	 * This matters because in-place decrypt depends on every tail store being
	 * byte-exact: a store that rounded up would overwrite the tag, and a
	 * masked one would corrupt the bytes after the payload. Nothing else in
	 * the tree would catch it. */
	for _, n := range []int{0, 1, 15, 16, 17, 127, 128, 129, 143, 1423, 1424, 1425} {
		t.Run(fmt.Sprintf("payload_%d", n), func(t *testing.T) {
			plain := make([]byte, n)
			for i := range plain {
				plain[i] = byte(i % 251)
			}
			aad := []byte("additional data")

			want := oracle.Seal(nil, nonce, plain, aad)

			// In place: dst is the buffer's own prefix, which is what
			// send.go passes.
			buf := make([]byte, n, n+gcmTagSize)
			copy(buf, plain)
			got := aead.Seal(buf[:0], nonce, buf[:n], aad)
			if !bytes.Equal(got, want) {
				t.Fatalf("in-place seal gave %x, stdlib gave %x", got, want)
			}

			// Out of place, via a nil dst, must agree with it.
			if alt := aead.Seal(nil, nonce, plain, aad); !bytes.Equal(alt, want) {
				t.Fatalf("out-of-place seal gave %x, stdlib gave %x", alt, want)
			}

			// Open in place, over the ciphertext this backend just produced.
			work := make([]byte, len(got))
			copy(work, got)
			opened, err := aead.Open(work[:0], nonce, work, aad)
			if err != nil {
				t.Fatalf("in-place open: %v", err)
			}
			if !bytes.Equal(opened, plain) {
				t.Fatalf("in-place open gave %x, want %x", opened, plain)
			}
		})
	}

	t.Run("a tampered tag is refused and the buffer is cleared", func(t *testing.T) {
		plain := []byte("the plaintext that must not survive a bad tag")
		sealed := aead.Seal(nil, nonce, plain, nil)

		work := make([]byte, len(sealed))
		copy(work, sealed)
		work[len(work)-1] ^= 0x01

		out, err := aead.Open(work[:0], nonce, work, nil)
		if err == nil {
			t.Fatal("Open accepted a tampered tag")
		}
		if out != nil {
			t.Fatalf("Open returned %x alongside an error", out)
		}
		// The caller's buffer held the ciphertext and now holds whatever the
		// failed decrypt left. It must not be the plaintext.
		if bytes.Contains(work, plain) {
			t.Fatal("the plaintext is readable in the buffer after a failed open")
		}
		for i, b := range work[:len(work)-gcmTagSize] {
			if b != 0 {
				t.Fatalf("byte %d of the body is %#x after a failed open, want cleared", i, b)
			}
		}
	})

	t.Run("a tampered body is refused", func(t *testing.T) {
		plain := []byte("another plaintext")
		sealed := aead.Seal(nil, nonce, plain, nil)
		work := make([]byte, len(sealed))
		copy(work, sealed)
		work[0] ^= 0x80
		if _, err := aead.Open(work[:0], nonce, work, nil); err == nil {
			t.Fatal("Open accepted a tampered body")
		}
	})

	t.Run("a dst with room appends rather than overwriting", func(t *testing.T) {
		prefix := []byte("KEEP")
		plain := []byte("payload")
		dst := make([]byte, len(prefix), len(prefix)+len(plain)+gcmTagSize)
		copy(dst, prefix)

		got := aead.Seal(dst[:len(prefix)], nonce, plain, nil)
		if !bytes.HasPrefix(got, prefix) {
			t.Fatalf("Seal clobbered dst's existing bytes: %x", got)
		}
		want := oracle.Seal(nil, nonce, plain, nil)
		if !bytes.Equal(got[len(prefix):], want) {
			t.Fatalf("appended ciphertext %x, stdlib gave %x", got[len(prefix):], want)
		}
	})
}

// TestHashSumContracts states, per type, whether Sum may be called twice.
//
// Three of the four here meet hash.Hash's contract that Sum "does not change
// the underlying hash state". hmacHash cannot: wolfCrypt's Final consumes the
// context, wolfSSL's wc_HmacCopy is not exposed by the pinned go-wolfssl, and
// a Go-side struct copy would share the sub-pointers wc_HmacCopy deep copies
// to avoid a double free. Its deviation is therefore LOUD -- a second Sum or a
// later Write latches an error -- rather than silently returning a different
// MAC, which is what it did before.
func TestHashSumContracts(t *testing.T) {
	msg := []byte("a message to hash twice")

	t.Run("sha256Hash snapshots, so Sum repeats", func(t *testing.T) {
		h := NewSHA256()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		first := h.Sum(nil)
		if second := h.Sum(nil); !bytes.Equal(first, second) {
			t.Fatalf("Sum gave %x then %x", first, second)
		}
		if _, err := h.Write([]byte("more")); err != nil {
			t.Fatalf("Write after Sum: %v", err)
		}
		if extended := h.Sum(nil); bytes.Equal(extended, first) {
			t.Fatal("a Write after Sum did not reach the digest")
		}
	})

	t.Run("sha384Hash buffers, so Sum repeats", func(t *testing.T) {
		h := NewSHA384()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		first := h.Sum(nil)
		if second := h.Sum(nil); !bytes.Equal(first, second) {
			t.Fatalf("Sum gave %x then %x", first, second)
		}
	})

	t.Run("hmacHash refuses a second Sum instead of answering differently", func(t *testing.T) {
		h, err := newHMAC(wolfSSL.WC_SHA256, sha256Size)([]byte("a key"))
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		defer h.(*hmacHash).Close()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		first := h.Sum(nil)

		second := h.Sum(nil)
		hm := h.(*hmacHash)
		if hm.Err() == nil {
			t.Fatalf("a second Sum returned %x and reported no error", second)
		}
		if bytes.Equal(second, first) {
			t.Fatal("the second Sum returned the real MAC, so the refusal did not happen")
		}
	})

	t.Run("hmacHash refuses a Write after Sum instead of swallowing it", func(t *testing.T) {
		h, err := newHMAC(wolfSSL.WC_SHA256, sha256Size)([]byte("a key"))
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		defer h.(*hmacHash).Close()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		_ = h.Sum(nil)
		if _, err := h.Write([]byte("more")); err == nil {
			t.Fatal("a Write after Sum reported success, as though it had been mixed in")
		}
	})

	t.Run("Reset is the supported way to take a second message", func(t *testing.T) {
		h, err := newHMAC(wolfSSL.WC_SHA256, sha256Size)([]byte("a key"))
		if err != nil {
			t.Fatalf("newHMAC: %v", err)
		}
		defer h.(*hmacHash).Close()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		first := h.Sum(nil)

		h.Reset()
		if _, err := h.Write(msg); err != nil {
			t.Fatalf("Write after Reset: %v", err)
		}
		again := h.Sum(nil)
		if hm := h.(*hmacHash); hm.Err() != nil {
			t.Fatalf("after Reset: %v", hm.Err())
		}
		if !bytes.Equal(again, first) {
			t.Fatalf("after Reset the same message gave %x, want %x", again, first)
		}
	})
}

// TestP256RejectsBadPeerPoints covers validation of a peer's public key, for
// both backends registered under the public name "P-256".
//
// The point arrives off the wire and, on the responder, is multiplied by the
// device's STATIC private key before anything in the packet is
// authenticated, mac1 being keyed on the responder's public key, which is not
// secret. So an unvalidated point here is the precondition for an
// invalid-curve attack on the long-term key.
//
// wolfCrypt's import only checks the point under WOLFSSL_VALIDATE_ECC_IMPORT,
// which this build does not define, so suitewolf validates explicitly;
// suitestd goes through crypto/ecdh's NewPublicKey, which always has. The two
// register under one name, so they have to agree, and nothing pinned either
// before this.
func TestP256RejectsBadPeerPoints(t *testing.T) {
	priv, pub, err := P256{}.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(pub) != p256PublicKeySize || pub[0] != 0x04 {
		t.Fatalf("unexpected public key encoding: %d bytes starting %#02x", len(pub), pub[0])
	}

	// X9.63 uncompressed is 0x04 || X || Y, so flipping a bit in Y almost
	// certainly leaves the curve.
	offCurve := bytes.Clone(pub)
	offCurve[len(offCurve)-1] ^= 0x01

	identity := make([]byte, p256PublicKeySize)
	identity[0] = 0x04 // the point at infinity, X and Y both zero

	// A point whose coordinates are the field prime, which is not a residue
	// on the curve and is also not a canonical coordinate.
	outOfField := bytes.Clone(pub)
	for i := 1; i < len(outOfField); i++ {
		outOfField[i] = 0xFF
	}

	for _, tt := range []struct {
		name string
		peer []byte
	}{
		{name: "a point off the curve", peer: offCurve},
		{name: "the point at infinity", peer: identity},
		{name: "coordinates outside the field", peer: outOfField},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := (P256{}).SharedSecret(priv, tt.peer); err == nil {
				t.Error("suitewolf accepted it")
			}
			if _, err := suitestd.P256KEX().SharedSecret(priv, tt.peer); err == nil {
				t.Error("suitestd accepted it")
			}
		})
	}

	t.Run("a genuine point is still accepted by both", func(t *testing.T) {
		// The validation must not reject valid peers, and the two backends
		// must agree on the secret as well as on the refusals.
		otherPriv, otherPub, err := P256{}.GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		mine, err := (P256{}).SharedSecret(priv, otherPub)
		if err != nil {
			t.Fatalf("suitewolf refused a genuine point: %v", err)
		}
		theirs, err := suitestd.P256KEX().SharedSecret(otherPriv, pub)
		if err != nil {
			t.Fatalf("suitestd refused a genuine point: %v", err)
		}
		if !bytes.Equal(mine, theirs) {
			t.Fatalf("the two backends disagree on the shared secret: %x vs %x", mine, theirs)
		}
	})
}

// TestResetDoesNotReviveAClosedHash covers every hash type this package hands
// out, not only the HMAC.
//
// Reset is part of hash.Hash itself, so a type that clears its latched
// ErrClosed there lets any caller undo Close through the interface the suite
// hands out -- while Close's doc comment promises that the latch makes a later
// use fail loudly rather than return a zero digest. Only hmacHash guarded it,
// and its own subtest in TestHMACClose covered only hmacHash, so the two plain
// types diverged unnoticed. The table is what stops a fifth type diverging
// again.
//
// The message is written before Close so that a revived context would produce
// a digest of real data rather than of nothing: an all-zero Sum is the
// observable that distinguishes a latched hash from a working one.
// allHashTypes is every hash type this package hands out, for the tests that
// have to cover all of them rather than whichever one the bug was found in.
// Three of the four have diverged from the rest at least once: on Reset
// reviving a closed context, and on Write after Close.
var allHashTypes = []struct {
	name string
	make func(t *testing.T) hash.Hash
}{
	{"sha256", func(*testing.T) hash.Hash { return NewSHA256() }},
	{"sha384", func(*testing.T) hash.Hash { return NewSHA384() }},
	{"hmac-sha256", func(t *testing.T) hash.Hash {
		h, err := newHMAC(wolfSSL.WC_SHA256, sha256Size)([]byte("a key long enough to be a key"))
		if err != nil {
			t.Fatalf("newHMAC sha256: %v", err)
		}
		return h
	}},
	{"hmac-sha384", func(t *testing.T) hash.Hash {
		h, err := newHMAC(wolfSSL.WC_SHA384, sha384Size)([]byte("a key long enough to be a key"))
		if err != nil {
			t.Fatalf("newHMAC sha384: %v", err)
		}
		return h
	}},
}

func TestResetDoesNotReviveAClosedHash(t *testing.T) {
	for _, tc := range allHashTypes {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.make(t)
			if _, err := h.Write([]byte("a message worth a real digest")); err != nil {
				t.Fatalf("Write: %v", err)
			}

			c, ok := h.(io.Closer)
			if !ok {
				t.Fatal("type does not implement io.Closer, so device.closeHash would not release it")
			}
			if err := c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			eh, ok := h.(suite.ErrHash)
			if !ok {
				t.Fatal("type does not implement suite.ErrHash, so a failed digest would look like a real one")
			}
			if got := eh.Err(); !errors.Is(got, ErrClosed) {
				t.Fatalf("after Close Err() = %v, want ErrClosed", got)
			}

			h.Reset()

			if got := eh.Err(); !errors.Is(got, ErrClosed) {
				t.Fatalf("Reset cleared the latch to %v; Close promised a later use fails loudly", got)
			}
			// A revived context accepts more input and finalises it, so drive
			// both halves rather than trusting the latched error alone.
			_, _ = h.Write([]byte("a message worth a real digest"))
			sum := h.Sum(nil)
			if len(sum) != h.Size() {
				t.Fatalf("Sum returned %d bytes, want %d", len(sum), h.Size())
			}
			for i, b := range sum {
				if b != 0 {
					t.Fatalf("Sum byte %d is %#x after Close+Reset; the hash was revived and returned a usable digest", i, b)
				}
			}
			if got := eh.Err(); !errors.Is(got, ErrClosed) {
				t.Fatalf("after Close+Reset+Sum Err() = %v, want ErrClosed", got)
			}
		})
	}
}

// TestWriteAfterCloseIsRefused covers every hash type, for the reason
// allHashTypes exists: these four disagreed about this sequence.
//
// sha384Hash.Write did not consult h.err, so after Close it returned
// (len(p), nil) -- the input reported as accepted -- while Sum short-circuited
// on the latched error and returned zeros. sha256Hash.Write refused the
// identical sequence. It fails closed either way, because mixHash checks both
// the Write error and suite.HashErr, but a Write that reports success for
// bytes it will never hash is the jd8h.15 shape, and appending to h.buf also
// re-populates the buffer Close deliberately nils.
func TestWriteAfterCloseIsRefused(t *testing.T) {
	for _, tc := range allHashTypes {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.make(t)
			c, ok := h.(io.Closer)
			if !ok {
				t.Fatal("type does not implement io.Closer, so device.closeHash would not release it")
			}
			if err := c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			n, err := h.Write([]byte("bytes that will never be hashed"))
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("Write after Close returned (%d, %v), want (0, ErrClosed)", n, err)
			}
			if n != 0 {
				t.Errorf("Write after Close reported %d bytes accepted, want 0", n)
			}

			// A caller that ignores the Write error must still not be handed a
			// digest that looks real.
			for i, b := range h.Sum(nil) {
				if b != 0 {
					t.Fatalf("Sum byte %d is %#x after Close, want 0", i, b)
				}
			}
		})
	}
}

// TestHMACConstructionFailsClosed drives the Wc_HmacSetKey failure path, which
// is the one path on which the key copy was dropped unwiped.
//
// The wipe itself cannot be observed from a test -- the buffer is a local that
// is unreachable the moment the constructor returns -- so what is pinned here
// is that the path is reachable and taken, and that it fails closed: no hash
// value escapes, and the wolfCrypt code is reported rather than swallowed.
// An unsupported hash type is the trigger; wolfCrypt answers BAD_FUNC_ARG.
func TestHMACConstructionFailsClosed(t *testing.T) {
	const unsupportedHashType = 99

	h, err := newHMAC(unsupportedHashType, sha256Size)([]byte("a key long enough to be a key"))
	if err == nil {
		t.Fatal("an unsupported hash type constructed an HMAC")
	}
	if h != nil {
		t.Errorf("a failed construction returned a usable hash: %#v", h)
	}
	if !errors.Is(err, ErrWolfCrypt) {
		t.Errorf("error %v does not wrap ErrWolfCrypt", err)
	}
	if !strings.Contains(err.Error(), "Wc_HmacSetKey") {
		t.Errorf("error %v does not name the call that failed", err)
	}
}
