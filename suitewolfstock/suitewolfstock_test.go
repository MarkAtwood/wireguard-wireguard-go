package suitewolfstock

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"crypto/hmac"
	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/suite"
	"hash"
)

// Known answers from oracles/stock-primitives-oracle.py in the
// WOLFGUARD-AGILITY project, computed with Python's hashlib and hmac, with
// pyca/cryptography 41.0.7, and with libsodium by way of PyNaCl, which is the
// one of the three that exposes XChaCha20-Poly1305. None of them came from
// wolfCrypt or from this repository.
//
// That matters more here than anywhere else in this tree. Three bugs in this
// epic had one shape, an implementation checked against itself, and a wolfCrypt
// BLAKE2s compared against a wolfCrypt BLAKE2s agrees with itself whatever it
// computes. Regenerate with: python3 -I oracles/stock-primitives-oracle.py
const (
	katMessage         = "wolfGuard stock suite known answer vector"
	katBLAKE2s256      = "0517fadef6a7df27aff5653414cd2c05e9efc0abd4f5d7683378cac0bce74bf2"
	katMACKey          = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	katBLAKE2s128Keyed = "01b526f69116fa4d4ecf14fc7d222658"
	katHMACKey         = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
	katBLAKE2sHMAC     = "cd6cbd81ccf68a189766c9c63f03b713f8f0b4309223c0cd34570d181b2f58b9"
	katAlicePriv       = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	katAlicePub        = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
	katBobPriv         = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
	katBobPub          = "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
	katX25519Shared    = "a84dc7c3c8f058b1b2dc4cd1e9b5dc0a7987f88b6a9564cde3391fc421159e77"
	katAEADKey         = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
	katAEADNonce       = "000102030405060708090a0b"
	katAEADAAD         = "additional data"
	katChaChaSealed    = "6c1c3c13ce92adaa528996cdc15ce85da04780c95ab9934144349b24d370d59d4177e482d8b2fc71d1bd0a13d09f30c63232098ab64c05db04"

	// The same AEAD under the ALL-ZERO nonce the handshake transcript uses,
	// and the two empty-payload cases: a response's encrypted_nothing and a
	// keepalive. These check the wiring and not just the primitive.
	katChaChaSealedZeroNonce  = "f1715ae4a324c63cb13d67219a3c914a993279937002dc88196fa5a8368bce4aa060719ff36447fa320ecc337e8dca6e886e3c08637091c662"
	katChaChaSealedEmpty      = "943a6ffabec717235412fafca868f599"
	katChaChaSealedEmptyNoAAD = "f6875690c6312675b993ad05b8843c11"

	// The cookie reply's AEAD, from libsodium.
	katXNonce        = "6465666768696a6b6c6d6e6f707172737475767778797a7b"
	katXChaChaSealed = "749fe76d9009edae114e41f538602db90fdb3c8b85d9883f3ca3d93181cc5ab737f255d796be5071f7d6fb29d2a97392f9e7bd252b10d7ace6"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding %q: %v", s, err)
	}
	return b
}

func sumOf(t *testing.T, h interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}, msg []byte,
) []byte {
	t.Helper()
	if _, err := h.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return h.Sum(nil)
}

// TestBLAKE2s256MatchesAnExternalOracle covers the transcript hash.
func TestBLAKE2s256MatchesAnExternalOracle(t *testing.T) {
	got := sumOf(t, NewBLAKE2s256(), []byte(katMessage))
	if want := unhex(t, katBLAKE2s256); !bytes.Equal(got, want) {
		t.Errorf("BLAKE2s-256\n got %x\nwant %x", got, want)
	}
	if n := NewBLAKE2s256().Size(); n != 32 {
		t.Errorf("Size = %d, want 32", n)
	}
}

// TestBLAKE2s128KeyedMatchesAnExternalOracle covers stock WireGuard's mac1 and
// mac2 primitive, which is keyed BLAKE2s at 128 bits and not an HMAC.
func TestBLAKE2s128KeyedMatchesAnExternalOracle(t *testing.T) {
	h, err := NewBLAKE2s128MAC(unhex(t, katMACKey))
	if err != nil {
		t.Fatalf("NewBLAKE2s128MAC: %v", err)
	}
	got := sumOf(t, h, []byte(katMessage))
	if want := unhex(t, katBLAKE2s128Keyed); !bytes.Equal(got, want) {
		t.Errorf("keyed BLAKE2s-128\n got %x\nwant %x", got, want)
	}
	if len(got) != 16 {
		t.Errorf("output is %d bytes, want 16; the mac1 field is 16", len(got))
	}
}

// TestBLAKE2sHMACMatchesAnExternalOracle covers the primitive the key
// derivation is built from.
func TestBLAKE2sHMACMatchesAnExternalOracle(t *testing.T) {
	h, err := NewBLAKE2sHMAC(unhex(t, katHMACKey))
	if err != nil {
		t.Fatalf("NewBLAKE2sHMAC: %v", err)
	}
	got := sumOf(t, h, []byte(katMessage))
	if want := unhex(t, katBLAKE2sHMAC); !bytes.Equal(got, want) {
		t.Errorf("HMAC-BLAKE2s\n got %x\nwant %x", got, want)
	}
}

// TestTheTwoMACRolesAreDifferentPrimitives is the test that catches the mistake
// this whole split exists to prevent.
//
// Stock WireGuard uses HMAC-BLAKE2s for its key derivation and keyed
// BLAKE2s-128 for mac1 and mac2. Both are keyed MACs over the same hash, both
// produce plausible bytes, and one substituted for the other fails only as a
// peer rejecting mac1, which is indistinguishable from a wrong key. So assert
// they disagree, including after truncation, because truncating the HMAC to 16
// bytes is the specific wrong thing a reasonable implementation would do.
func TestTheTwoMACRolesAreDifferentPrimitives(t *testing.T) {
	key := unhex(t, katMACKey)

	mac, err := NewBLAKE2s128MAC(key)
	if err != nil {
		t.Fatalf("NewBLAKE2s128MAC: %v", err)
	}
	hm, err := NewBLAKE2sHMAC(key)
	if err != nil {
		t.Fatalf("NewBLAKE2sHMAC: %v", err)
	}

	macOut := sumOf(t, mac, []byte(katMessage))
	hmacOut := sumOf(t, hm, []byte(katMessage))

	if bytes.Equal(macOut, hmacOut[:len(macOut)]) {
		t.Error("keyed BLAKE2s-128 equals the HMAC truncated to 16 bytes, so one could stand in for the other")
	}
}

// TestX25519MatchesAnExternalOracle covers the key exchange, both the public
// key derivation and the scalar multiplication, in both directions.
//
// Both halves are asserted separately so a failure says which is wrong. A
// byte-reversed shared secret, which is what the wrong endianness constant
// would produce, fails the shared-secret check while the public keys still
// agree.
func TestX25519MatchesAnExternalOracle(t *testing.T) {
	var k X25519

	alicePriv, bobPriv := unhex(t, katAlicePriv), unhex(t, katBobPriv)
	alicePub, bobPub := unhex(t, katAlicePub), unhex(t, katBobPub)

	for _, c := range []struct {
		name string
		priv []byte
		want []byte
	}{
		{"alice", alicePriv, alicePub},
		{"bob", bobPriv, bobPub},
	} {
		got, err := k.PublicKey(c.priv)
		if err != nil {
			t.Fatalf("PublicKey(%s): %v", c.name, err)
		}
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s public key\n got %x\nwant %x", c.name, got, c.want)
		}
	}

	want := unhex(t, katX25519Shared)
	for _, c := range []struct {
		name          string
		priv, peerPub []byte
	}{
		{"alice with bob's key", alicePriv, bobPub},
		{"bob with alice's key", bobPriv, alicePub},
	} {
		got, err := k.SharedSecret(c.priv, c.peerPub)
		if err != nil {
			t.Fatalf("SharedSecret(%s): %v", c.name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s\n got %x\nwant %x", c.name, got, want)
		}
	}
}

// TestAnUnclampedPrivateKeyIsAccepted is an interop property, not a nicety.
//
// wolfCrypt refuses an unclamped scalar outright: make_pub calls
// curve25519_priv_clamp_check and returns ECC_BAD_ARG_E before touching any
// arithmetic. Every other implementation clamps silently inside the
// multiplication, pyca and x/crypto among them, so all of them accept any 32
// bytes as a private key. Stock WireGuard clamps the key it stores.
//
// So without clamping here, wolfGuard would reject a private key that every
// stock peer regards as perfectly valid, and the oracle vectors in this file
// are exactly such keys: this test failed with -170 before clamping was added.
//
// It also pins that clamping changes nothing for an already-clamped key, which
// is what makes doing it per use rather than once at configuration safe.
func TestAnUnclampedPrivateKeyIsAccepted(t *testing.T) {
	var k X25519

	raw := unhex(t, katAlicePriv)
	if raw[0]&7 == 0 && raw[31]&192 == 64 {
		t.Fatal("the oracle's key is already clamped, so this test proves nothing")
	}

	pub, err := k.PublicKey(raw)
	if err != nil {
		t.Fatalf("an unclamped private key was refused: %v", err)
	}
	if want := unhex(t, katAlicePub); !bytes.Equal(pub, want) {
		t.Errorf("public key from the unclamped scalar\n got %x\nwant %x", pub, want)
	}

	// Clamping by hand first must give the identical answer, which is what
	// idempotence means here.
	clamped := bytes.Clone(raw)
	clamped[0] &= 248
	clamped[31] = (clamped[31] & 127) | 64
	again, err := k.PublicKey(clamped)
	if err != nil {
		t.Fatalf("a hand-clamped private key was refused: %v", err)
	}
	if !bytes.Equal(pub, again) {
		t.Errorf("clamping changed the public key\n got %x\nwant %x", again, pub)
	}

	ss1, err := k.SharedSecret(raw, unhex(t, katBobPub))
	if err != nil {
		t.Fatalf("SharedSecret with an unclamped key: %v", err)
	}
	ss2, err := k.SharedSecret(clamped, unhex(t, katBobPub))
	if err != nil {
		t.Fatalf("SharedSecret with a clamped key: %v", err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Error("clamping changed the shared secret")
	}
}

// TestChaCha20Poly1305MatchesAnExternalOracle covers the handshake and
// transport AEAD, sealing against the oracle and then opening what it sealed.
func TestChaCha20Poly1305MatchesAnExternalOracle(t *testing.T) {
	aead, err := NewChaCha20Poly1305(unhex(t, katAEADKey))
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	nonce, aad := unhex(t, katAEADNonce), []byte(katAEADAAD)

	sealed := aead.Seal(nil, nonce, []byte(katMessage), aad)
	if want := unhex(t, katChaChaSealed); !bytes.Equal(sealed, want) {
		t.Errorf("sealed\n got %x\nwant %x", sealed, want)
	}

	opened, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(opened) != katMessage {
		t.Errorf("opened %q, want %q", opened, katMessage)
	}

	// A tampered tag must be refused. Without this the Open above would pass
	// against an implementation that ignored the tag entirely.
	bad := bytes.Clone(sealed)
	bad[len(bad)-1] ^= 1
	if _, err := aead.Open(nil, nonce, bad, aad); err == nil {
		t.Error("a flipped tag bit opened")
	}
	if _, err := aead.Open(nil, nonce, sealed, []byte("other data")); err == nil {
		t.Error("the wrong additional data opened")
	}
}

// TestAnEmptyPayloadSealsAndOpens is not a corner case.
//
// The handshake response carries an empty encrypted field and every keepalive
// is an empty transport packet, so a ChaCha20-Poly1305 that cannot do zero
// length cannot complete a single handshake. wolfCrypt's one-shot refuses a
// NULL data pointer even at zero length, returning BAD_FUNC_ARG, which is what
// this hit before the incremental path was added: the whole exchange panicked
// at the response.
//
// Checked against x/crypto, so the tag is right and not merely self-consistent.
func TestAnEmptyPayloadSealsAndOpens(t *testing.T) {
	key := unhex(t, katAEADKey)
	nonce := unhex(t, katAEADNonce)
	aad := []byte(katAEADAAD)

	wolf, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	ref, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}

	for _, c := range []struct {
		name string
		aad  []byte
	}{
		{"with aad", aad},
		{"without aad", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := wolf.Seal(nil, nonce, nil, c.aad)
			want := ref.Seal(nil, nonce, nil, c.aad)
			if !bytes.Equal(got, want) {
				t.Errorf("sealed empty\n got %x\nwant %x", got, want)
			}
			if len(got) != 16 {
				t.Errorf("sealed empty is %d bytes, want just the 16 byte tag", len(got))
			}

			opened, err := wolf.Open(nil, nonce, want, c.aad)
			if err != nil {
				t.Fatalf("could not open an empty payload: %v", err)
			}
			if len(opened) != 0 {
				t.Errorf("opened %d bytes from an empty payload", len(opened))
			}

			// The tag must still be checked when there is no payload at all.
			bad := bytes.Clone(want)
			bad[0] ^= 1
			if _, err := wolf.Open(nil, nonce, bad, c.aad); err == nil {
				t.Error("a flipped tag bit opened on an empty payload")
			}
		})
	}
}

// TestXChaCha20Poly1305MatchesXCrypto checks the cookie reply's AEAD against
// two sources, neither of them wolfCrypt.
//
// First a known answer from libsodium, which is what the oracle script uses
// for this one primitive. pyca/cryptography 41 does not expose
// XChaCha20-Poly1305 -- reconstructing HChaCha20 in the oracle would have made
// it an implementation rather than an oracle -- so the vector comes from PyNaCl
// instead. An earlier version of this comment said there was no Python oracle
// at all, which the script contradicted, and a reader could not tell which of
// the two was stale.
//
// Then golang.org/x/crypto, a third implementation, because each must open
// what the other sealed: that is the property interop needs and the one a
// pasted vector cannot check.
func TestXChaCha20Poly1305MatchesXCrypto(t *testing.T) {
	key := unhex(t, katAEADKey)
	nonce := bytes.Repeat([]byte{0x5A}, xchachaNonceSize)
	aad := []byte(katAEADAAD)

	wolf, err := NewXChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewXChaCha20Poly1305: %v", err)
	}

	if got, want := wolf.Seal(nil, unhex(t, katXNonce), []byte(katMessage), aad),
		unhex(t, katXChaChaSealed); !bytes.Equal(got, want) {
		t.Errorf("sealed under the oracle's nonce\n got %x\nwant %x", got, want)
	}
	ref, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewX: %v", err)
	}

	if got, want := wolf.NonceSize(), ref.NonceSize(); got != want {
		t.Fatalf("nonce size %d, x/crypto says %d", got, want)
	}
	if got := wolf.NonceSize(); got != 24 {
		t.Errorf("nonce size %d, want 24; a stock cookie reply is 64 bytes because of this", got)
	}

	gotSealed := wolf.Seal(nil, nonce, []byte(katMessage), aad)
	wantSealed := ref.Seal(nil, nonce, []byte(katMessage), aad)
	if !bytes.Equal(gotSealed, wantSealed) {
		t.Errorf("sealed\n got %x\nwant %x", gotSealed, wantSealed)
	}

	// Each must open what the other sealed, which is the property interop
	// actually needs.
	opened, err := wolf.Open(nil, nonce, wantSealed, aad)
	if err != nil {
		t.Fatalf("wolfCrypt could not open what x/crypto sealed: %v", err)
	}
	if string(opened) != katMessage {
		t.Errorf("opened %q, want %q", opened, katMessage)
	}
	if _, err := ref.Open(nil, nonce, gotSealed, aad); err != nil {
		t.Fatalf("x/crypto could not open what wolfCrypt sealed: %v", err)
	}
}

// TestXChaChaIsNotChaCha guards against the cookie AEAD being quietly wired to
// the handshake one, which would frame a 52 byte cookie reply where stock
// frames 64 and would still pass every round-trip test above.
func TestXChaChaIsNotChaCha(t *testing.T) {
	key := unhex(t, katAEADKey)
	handshake, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	cookie, err := NewXChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewXChaCha20Poly1305: %v", err)
	}
	if handshake.NonceSize() == cookie.NonceSize() {
		t.Fatalf("both AEADs take a %d byte nonce", handshake.NonceSize())
	}
	if got, want := handshake.NonceSize(), 12; got != want {
		t.Errorf("handshake nonce %d, want %d", got, want)
	}
}

// TestWrongLengthsAreRefused keeps the length guards honest. A silently
// accepted short key is a downgrade.
func TestWrongLengthsAreRefused(t *testing.T) {
	key := unhex(t, katAEADKey)

	if _, err := NewChaCha20Poly1305(key[:16]); err == nil {
		t.Error("a 16 byte key was accepted for ChaCha20-Poly1305")
	}
	if _, err := NewXChaCha20Poly1305(key[:16]); err == nil {
		t.Error("a 16 byte key was accepted for XChaCha20-Poly1305")
	}
	if _, err := NewBLAKE2s128MAC(nil); err == nil {
		t.Error("an empty key was accepted for the keyed MAC")
	}
	if _, err := NewBLAKE2sHMAC(nil); err == nil {
		t.Error("an empty key was accepted for the HMAC")
	}

	var k X25519
	if _, err := k.PublicKey(key[:16]); err == nil {
		t.Error("a 16 byte private key was accepted by X25519")
	}
	if _, err := k.SharedSecret(key, key[:16]); err == nil {
		t.Error("a 16 byte peer public key was accepted by X25519")
	}
}

// TestRegisterResolvesTheStockSuite is the end of this package's job: the three
// names a stock suite is made of resolve, and the quantities that make a stock
// message its right length come out of the registration.
func TestRegisterResolvesTheStockSuite(t *testing.T) {
	Register()

	s, err := suite.Resolve(NameX25519, NameHKDFBLAKE2s256, NameAEADChaCha20Poly1305)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if got := s.KEX.PublicKeySize(); got != 32 {
		t.Errorf("public key %d bytes, want 32", got)
	}
	if got := s.MACSize; got != 16 {
		t.Errorf("MACSize %d, want 16; BLAKE2s hashes to 32 and stock MACs to 16", got)
	}
	if got := s.NewHash().Size(); got != 32 {
		t.Errorf("hash %d bytes, want 32", got)
	}

	cookie, err := s.NewCookieAEAD(make([]byte, s.AEADKeySize))
	if err != nil {
		t.Fatalf("NewCookieAEAD: %v", err)
	}
	if got := cookie.NonceSize(); got != 24 {
		t.Errorf("cookie nonce %d bytes, want 24", got)
	}
	handshake, err := s.NewAEAD(make([]byte, s.AEADKeySize))
	if err != nil {
		t.Fatalf("NewAEAD: %v", err)
	}
	if got := handshake.NonceSize(); got != 12 {
		t.Errorf("handshake nonce %d bytes, want 12", got)
	}
}

// TestBLAKE2sHMACStreams covers the rewrite from buffer-then-hash to a
// streamed inner hash. Splitting the message must not change the MAC, and the
// oracle is the single-Write value the external vector already pins.
func TestBLAKE2sHMACStreams(t *testing.T) {
	key := unhex(t, katHMACKey)
	want := unhex(t, katBLAKE2sHMAC)

	one, err := NewBLAKE2sHMAC(key)
	if err != nil {
		t.Fatalf("NewBLAKE2sHMAC: %v", err)
	}
	if _, err := one.Write([]byte(katMessage)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := one.Sum(nil); !bytes.Equal(got, want) {
		t.Fatalf("one write gave %x, oracle %x", got, want)
	}

	/* Every split of a message LONG ENOUGH to cross the 64-byte block, against
	 * an oracle that is not this backend.
	 *
	 * The splits used to be taken over katMessage, which is 41 bytes, so the
	 * guard silently skipped 63, 64 and 65 -- the test printed four subtests
	 * where seven were listed, and never split at or across the block
	 * boundary, which is the one case that matters for a hand-built STREAMING
	 * HMAC: the inner hash buffers until a full block. */
	long := make([]byte, 200)
	for i := range long {
		long[i] = byte(i * 7)
	}
	oracle := hmac.New(func() hash.Hash {
		h, err := blake2s.New256(nil)
		if err != nil {
			panic(err)
		}
		return h
	}, key)
	oracle.Write(long)
	wantLong := oracle.Sum(nil)

	for _, at := range []int{0, 1, 31, 32, 63, 64, 65, 127, 128, 129, 200} {
		m := long
		if at > len(m) {
			t.Fatalf("split %d is past the %d byte message, so the case would be skipped", at, len(m))
		}
		t.Run(fmt.Sprintf("split_at_%d", at), func(t *testing.T) {
			h, err := NewBLAKE2sHMAC(key)
			if err != nil {
				t.Fatalf("NewBLAKE2sHMAC: %v", err)
			}
			if _, err := h.Write(m[:at]); err != nil {
				t.Fatalf("Write head: %v", err)
			}
			if _, err := h.Write(nil); err != nil {
				t.Fatalf("Write empty: %v", err)
			}
			if _, err := h.Write(m[at:]); err != nil {
				t.Fatalf("Write tail: %v", err)
			}
			if got := h.Sum(nil); !bytes.Equal(got, wantLong) {
				t.Fatalf("split at %d gave %x, x/crypto oracle %x", at, got, wantLong)
			}
		})
	}

	t.Run("Reset reuses the key for a second message", func(t *testing.T) {
		h, err := NewBLAKE2sHMAC(key)
		if err != nil {
			t.Fatalf("NewBLAKE2sHMAC: %v", err)
		}
		if _, err := h.Write([]byte("discarded")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		_ = h.Sum(nil)
		h.Reset()
		if _, err := h.Write([]byte(katMessage)); err != nil {
			t.Fatalf("Write after Reset: %v", err)
		}
		if got := h.Sum(nil); !bytes.Equal(got, want) {
			t.Fatalf("after Reset gave %x, oracle %x", got, want)
		}
	})

	// hash.Hash requires that Sum "does not change the underlying hash
	// state". This type snapshots the inner context rather than consuming it,
	// so Sum is repeatable and a Write afterwards extends the message, which
	// is the ordinary stdlib idiom a caller is entitled to use.
	t.Run("Sum does not disturb the running hash", func(t *testing.T) {
		h, err := NewBLAKE2sHMAC(key)
		if err != nil {
			t.Fatalf("NewBLAKE2sHMAC: %v", err)
		}
		if _, err := h.Write([]byte(katMessage)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		first := h.Sum(nil)
		if !bytes.Equal(first, want) {
			t.Fatalf("first Sum gave %x, oracle %x", first, want)
		}
		if second := h.Sum(nil); !bytes.Equal(second, first) {
			t.Fatalf("a second Sum gave %x, first gave %x", second, first)
		}
		if hm := h.(*blake2sHMAC); hm.Err() != nil {
			t.Fatalf("Sum twice reported %v", hm.Err())
		}

		// Writing after Sum must extend the message rather than be swallowed
		// or refused, so the MAC changes.
		if _, err := h.Write([]byte("more")); err != nil {
			t.Fatalf("Write after Sum: %v", err)
		}
		if extended := h.Sum(nil); bytes.Equal(extended, first) {
			t.Fatal("a Write after Sum did not reach the MAC")
		}
	})
}

// TestChaChaPolyInPlace covers the aliasing the transport path relies on after
// chachaPoly was moved off a scratch buffer, matching suitewolf's aesGCM. The
// oracle is golang.org/x/crypto/chacha20poly1305, not this backend.
func TestChaChaPolyInPlace(t *testing.T) {
	key := make([]byte, chachaKeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	aead, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	oracle, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	nonce := make([]byte, chachaNonceSize)
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
	}

	// Zero is the case that matters most: the handshake response carries an
	// empty encrypted field and every keepalive is an empty packet, and those
	// route through the incremental path rather than the one-shot.
	/* Straddling the 64-byte ChaCha block and large partial tails, for the
	 * same reason as the AES test: in-place decrypt depends on the tail store
	 * being byte-exact, and 1424 alone is a block multiple. */
	for _, n := range []int{0, 1, 15, 16, 63, 64, 65, 127, 129, 1423, 1424, 1425} {
		t.Run(fmt.Sprintf("payload_%d", n), func(t *testing.T) {
			plain := make([]byte, n)
			for i := range plain {
				plain[i] = byte(i % 241)
			}
			aad := []byte("aad")
			want := oracle.Seal(nil, nonce, plain, aad)

			buf := make([]byte, n, n+chachaTagSize)
			copy(buf, plain)
			got := aead.Seal(buf[:0], nonce, buf[:n], aad)
			if !bytes.Equal(got, want) {
				t.Fatalf("in-place seal gave %x, oracle %x", got, want)
			}
			if alt := aead.Seal(nil, nonce, plain, aad); !bytes.Equal(alt, want) {
				t.Fatalf("out-of-place seal gave %x, oracle %x", alt, want)
			}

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
		plain := []byte("plaintext that must not survive a bad tag")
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
		if bytes.Contains(work, plain) {
			t.Fatal("the plaintext is readable in the buffer after a failed open")
		}
	})
}

// TestBLAKE2sHashSumDoesNotConsume covers the hash.Hash contract that Sum
// "does not change the underlying hash state". This type finalises a value
// copy of wolfSSL's Blake2s, which holds no pointers, so the copy is complete.
//
// Before the fix Sum consumed the context and cleared inited, so a second Sum
// returned a different digest and a Write afterwards failed.
func TestBLAKE2sHashSumDoesNotConsume(t *testing.T) {
	h := NewBLAKE2s256()
	if _, err := h.Write([]byte(katMessage)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := unhex(t, katBLAKE2s256)

	first := h.Sum(nil)
	if !bytes.Equal(first, want) {
		t.Fatalf("first Sum gave %x, oracle %x", first, want)
	}
	if second := h.Sum(nil); !bytes.Equal(second, first) {
		t.Fatalf("a second Sum gave %x, first gave %x", second, first)
	}

	// Sum into a non-empty b must append, not overwrite.
	prefix := []byte("KEEP")
	if got := h.Sum(prefix); !bytes.HasPrefix(got, prefix) || !bytes.Equal(got[len(prefix):], want) {
		t.Fatalf("Sum(prefix) gave %x", got)
	}

	// And the running hash must still be extendable.
	if _, err := h.Write([]byte("more")); err != nil {
		t.Fatalf("Write after Sum: %v", err)
	}
	if extended := h.Sum(nil); bytes.Equal(extended, first) {
		t.Fatal("a Write after Sum did not reach the digest")
	}
}

// TestBLAKE2sHMACLongKey executes the RFC 2104 long-key branch, which no test
// reached before.
//
// A key longer than the 64-byte block is replaced by its own digest. That
// branch is hand-written here, it is the only part of this construction that a
// short key never touches, and it is unreachable from this suite -- whose keys
// are all one hash wide -- so nothing was exercising it. The oracle is
// crypto/hmac over x/crypto/blake2s, which implements the same rule.
func TestBLAKE2sHMACLongKey(t *testing.T) {
	newOracle := func(key []byte) hash.Hash {
		return hmac.New(func() hash.Hash {
			h, err := blake2s.New256(nil)
			if err != nil {
				t.Fatalf("blake2s.New256: %v", err)
			}
			return h
		}, key)
	}

	msg := []byte("a message hashed under an over-long key")

	for _, n := range []int{65, 64, 63, 100, 200} {
		t.Run(fmt.Sprintf("key_%d_bytes", n), func(t *testing.T) {
			key := make([]byte, n)
			for i := range key {
				key[i] = byte(i*3 + 1)
			}

			h, err := NewBLAKE2sHMAC(key)
			if err != nil {
				t.Fatalf("NewBLAKE2sHMAC with a %d byte key: %v", n, err)
			}
			defer h.(*blake2sHMAC).Close()
			if _, err := h.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := h.Sum(nil)

			oracle := newOracle(key)
			oracle.Write(msg)
			if want := oracle.Sum(nil); !bytes.Equal(got, want) {
				t.Fatalf("%d byte key: wolfCrypt gave %x, x/crypto gave %x", n, got, want)
			}
		})
	}
}

// TestBLAKE2sHMACClose covers the key buffer that outlives a Sum.
//
// Everything else in this type is scratch and zeroed on the way out; the
// block-sized key persisted, and without a Close device.closeHash found no
// io.Closer and did nothing, so the HKDF pseudorandom key was dropped on the
// heap intact. suitewolf's hmacHash has zeroed its owned key since jd8h.1.
func TestBLAKE2sHMACClose(t *testing.T) {
	key := unhex(t, katHMACKey)
	h, err := NewBLAKE2sHMAC(key)
	if err != nil {
		t.Fatalf("NewBLAKE2sHMAC: %v", err)
	}
	hm := h.(*blake2sHMAC)

	if _, err := h.Write([]byte(katMessage)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := h.Sum(nil); !bytes.Equal(got, unhex(t, katBLAKE2sHMAC)) {
		t.Fatal("the MAC is wrong before Close, so the rest proves nothing")
	}

	if err := hm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, b := range hm.key {
		if b != 0 {
			t.Fatalf("key byte %d is %#x after Close", i, b)
		}
	}
	if !errors.Is(hm.Err(), ErrClosed) {
		t.Errorf("Err after Close = %v, want ErrClosed", hm.Err())
	}
	if _, err := h.Write([]byte("more")); !errors.Is(err, ErrClosed) {
		t.Errorf("Write after Close = %v, want ErrClosed", err)
	}
	// Idempotent, so a deferred Close beside an explicit one is safe.
	if err := hm.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}

	// device.closeHash reaches this by interface assertion, which the
	// compile-time assertion in the source now pins.
	if _, ok := h.(io.Closer); !ok {
		t.Error("blake2sHMAC no longer implements io.Closer, so closeHash would stop releasing it")
	}
}

// TestTheCallersPrivateKeyIsNotModified pins the half of clampPrivate's
// contract that nothing asserted: it clamps a COPY.
//
// Both X25519 entry points take the caller's key by slice, and what the suite
// hands them is the device's configured private key, so clamping in place
// would rewrite that key underneath its owner. TestAnUnclampedPrivateKeyIs-
// Accepted cannot catch it: it compares two shared secrets computed from the
// same slice, which agree either way.
//
// The oracle's key is unclamped in both of the bits clamping touches, so an
// in-place clamp is visible in byte 0 and byte 31.
func TestTheCallersPrivateKeyIsNotModified(t *testing.T) {
	var k X25519

	priv := unhex(t, katAlicePriv)
	if priv[0]&7 == 0 && priv[31]&192 == 64 {
		t.Fatal("the oracle's key is already clamped, so this test proves nothing")
	}
	before := bytes.Clone(priv)

	if _, err := k.PublicKey(priv); err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !bytes.Equal(priv, before) {
		t.Errorf("PublicKey clamped the caller's key in place\n got %x\nwant %x", priv, before)
	}

	if _, err := k.SharedSecret(priv, unhex(t, katBobPub)); err != nil {
		t.Fatalf("SharedSecret: %v", err)
	}
	if !bytes.Equal(priv, before) {
		t.Errorf("SharedSecret clamped the caller's key in place\n got %x\nwant %x", priv, before)
	}
}

// TestTheTranscriptNonceVectorsMatchTheOracle consumes the three zero-nonce
// known answers that the oracle script emitted and nothing used.
//
// The handshake transcript seals under an ALL-ZERO nonce, which Noise_IK may
// do because each transcript key is used once, and two of the shapes that
// matters for carry no payload at all: a response's encrypted_nothing and
// every keepalive. So these check the wiring and not only the primitive.
//
// TestAnEmptyPayloadSealsAndOpens already covers the empty cases against
// x/crypto, which is genuinely independent of wolfCrypt, so this is not a
// coverage hole being filled. It is a provenance one: the script emitted
// twenty vectors and this file pasted fifteen, so a reader comparing the two
// could not tell which source was authoritative. These are the stronger
// oracle of the two, being a pasted answer from a third implementation rather
// than a cross-check against a library in this module's own go.sum.
func TestTheTranscriptNonceVectorsMatchTheOracle(t *testing.T) {
	aead, err := NewChaCha20Poly1305(unhex(t, katAEADKey))
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	zero := make([]byte, chachaNonceSize)
	aad := []byte(katAEADAAD)

	for _, tc := range []struct {
		name      string
		plaintext []byte
		aad       []byte
		want      string
	}{
		{"the full message", []byte(katMessage), aad, katChaChaSealedZeroNonce},
		{"an empty payload with aad", nil, aad, katChaChaSealedEmpty},
		{"an empty payload without aad", nil, nil, katChaChaSealedEmptyNoAAD},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := unhex(t, tc.want)
			if got := aead.Seal(nil, zero, tc.plaintext, tc.aad); !bytes.Equal(got, want) {
				t.Errorf("sealed\n got %x\nwant %x", got, want)
			}
			// Opening the ORACLE's ciphertext, not our own, so a wrong
			// implementation cannot agree with itself here either.
			opened, err := aead.Open(nil, zero, want, tc.aad)
			if err != nil {
				t.Fatalf("could not open the oracle's ciphertext: %v", err)
			}
			if !bytes.Equal(opened, tc.plaintext) {
				t.Errorf("opened %x, want %x", opened, tc.plaintext)
			}
		})
	}
}

// TestResetDoesNotReviveAClosedHash is the counterpart of suitewolf's test of
// the same name, over this package's three hash types.
//
// Close latches ErrClosed so a later use fails loudly, and Reset is part of
// hash.Hash itself, so without a guard the latch is removable through the
// interface the suite hands out. For these two keyed types that is worse than
// a contract violation: Close zeroes the owned key, so a revived value
// re-keys itself from zeros and computes a MAC under a key the caller never
// supplied, returning it as success (WOLFGUARD-AGILITY-ru33.5).
//
// suitewolf's hmacHash has guarded this since it was written, and its two
// plain hash types were given the guard as ru33.48. These were the keyed form
// of the same bug.
func TestResetDoesNotReviveAClosedHash(t *testing.T) {
	macKey := unhex(t, katMACKey)
	hmacKey := unhex(t, katHMACKey)

	for _, tc := range []struct {
		name string
		make func(t *testing.T) hash.Hash
	}{
		{"blake2s-256", func(*testing.T) hash.Hash { return NewBLAKE2s256() }},
		{"blake2s-128-keyed", func(t *testing.T) hash.Hash {
			h, err := NewBLAKE2s128MAC(macKey)
			if err != nil {
				t.Fatalf("NewBLAKE2s128MAC: %v", err)
			}
			return h
		}},
		{"hmac-blake2s", func(t *testing.T) hash.Hash {
			h, err := NewBLAKE2sHMAC(hmacKey)
			if err != nil {
				t.Fatalf("NewBLAKE2sHMAC: %v", err)
			}
			return h
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.make(t)
			if _, err := h.Write([]byte(katMessage)); err != nil {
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
			/* A revived context accepts more input and finalises it, so drive
			 * both halves rather than trusting the latched error alone. The
			 * digest must be zero, not merely different: a revived keyed type
			 * would return a correct-looking MAC under an all-zero key. */
			_, _ = h.Write([]byte(katMessage))
			sum := h.Sum(nil)
			if len(sum) != h.Size() {
				t.Fatalf("Sum returned %d bytes, want %d", len(sum), h.Size())
			}
			for i, b := range sum {
				if b != 0 {
					t.Fatalf("Sum after Close and Reset returned a usable digest (byte %d is %#x), so the context was revived", i, b)
				}
			}
		})
	}
}

// TestCloseZeroesTheOwnedKey covers the last unzeroed key copy in this
// package.
//
// NewBLAKE2s128MAC is the stock suite's NewMAC, so device/cookie.go reaches it
// through suiteMAC with three keys -- and one of them is the responder's
// rotating cookie secret, which CheckMAC2 and CreateReply each hash once per
// datagram while the device is under load. Every unauthenticated packet that
// reached CheckMAC2 therefore left a copy of the live secret on the heap for
// the collector (WOLFGUARD-AGILITY-ru33.8).
//
// mxp3.33 zeroed blake2sHMAC.key and jd8h.1 zeroed suitewolf's hmacHash.key;
// both missed this one, so this test is also what makes "every owned key is
// zeroed on Close" checkable rather than merely asserted in a comment.
//
// The fields are reached directly because a zeroed buffer is not observable
// through hash.Hash. That is the point: there is no behaviour to assert, only
// the absence of the secret.
func TestCloseZeroesTheOwnedKey(t *testing.T) {
	t.Run("blake2s-128-keyed", func(t *testing.T) {
		key := unhex(t, katMACKey)
		h, err := NewBLAKE2s128MAC(key)
		if err != nil {
			t.Fatalf("NewBLAKE2s128MAC: %v", err)
		}
		mac, ok := h.(*blake2sHash)
		if !ok {
			t.Fatalf("NewBLAKE2s128MAC returned %T, not *blake2sHash", h)
		}
		if len(mac.keyed) == 0 {
			t.Fatal("the keyed MAC holds no key copy, so this test would pass vacuously")
		}
		// It is a COPY, so zeroing it must not reach the caller's slice.
		if &mac.keyed[0] == &key[0] {
			t.Fatal("the MAC aliases the caller's key rather than owning a copy")
		}
		if err := mac.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for i, b := range mac.keyed {
			if b != 0 {
				t.Fatalf("Close left byte %d of the owned key as %#x", i, b)
			}
		}
		if bytes.Equal(key, make([]byte, len(key))) {
			t.Error("Close zeroed the caller's key as well as its own copy")
		}
	})

	t.Run("hmac-blake2s", func(t *testing.T) {
		h, err := NewBLAKE2sHMAC(unhex(t, katHMACKey))
		if err != nil {
			t.Fatalf("NewBLAKE2sHMAC: %v", err)
		}
		mac, ok := h.(*blake2sHMAC)
		if !ok {
			t.Fatalf("NewBLAKE2sHMAC returned %T, not *blake2sHMAC", h)
		}
		if err := mac.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for i, b := range mac.key {
			if b != 0 {
				t.Fatalf("Close left byte %d of the owned key as %#x", i, b)
			}
		}
	})
}
