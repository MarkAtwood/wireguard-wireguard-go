package suite

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"hash"
	"testing"

	"golang.zx2c4.com/wireguard/handshakename"
	"golang.zx2c4.com/wireguard/initialstate"
)

// This package contains no cryptography, so its tests use stubs. The real
// implementations are exercised in suitestd and suitewolf, which cannot be
// imported here: they import this package, and a test binary holding that pair
// would be an import cycle.

const (
	legacyName  = "Noise_IKpsk2_SECP256R1_AesGcm_SHA256"
	dynamicName = ":P-256:HKDF-SHA-256:AEAD_AES_256_GCM"
	identifier  = "WolfGuard v1 info@wolfssl.com"
)

// stubKEX is a key exchange that does no cryptography.
type stubKEX struct{ pubLen, privLen int }

var _ KEX = stubKEX{}

func (k stubKEX) PublicKeySize() int  { return k.pubLen }
func (k stubKEX) PrivateKeySize() int { return k.privLen }

func (k stubKEX) GenerateKey() (priv, pub []byte, err error) {
	return bytes.Repeat([]byte{1}, k.privLen), bytes.Repeat([]byte{2}, k.pubLen), nil
}

func (k stubKEX) PublicKey(priv []byte) ([]byte, error) {
	return bytes.Repeat([]byte{2}, k.pubLen), nil
}

func (k stubKEX) SharedSecret(priv, peerPub []byte) ([]byte, error) {
	return bytes.Repeat([]byte{3}, 32), nil
}

// stubHash is a fixed-size hash that ignores its input, which is enough to
// exercise dispatch and sizing.
type stubHash struct{ n int }

func (h stubHash) Write(p []byte) (int, error) { return len(p), nil }
func (h stubHash) Sum(b []byte) []byte         { return append(b, make([]byte, h.n)...) }
func (h stubHash) Reset()                      {}
func (h stubHash) Size() int                   { return h.n }
func (h stubHash) BlockSize() int              { return 64 }

type stubAEAD struct{ overhead int }

func (a stubAEAD) NonceSize() int { return 12 }
func (a stubAEAD) Overhead() int  { return a.overhead }

func (a stubAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return append(append(dst, plaintext...), make([]byte, a.overhead)...)
}

func (a stubAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < a.overhead {
		return nil, errors.New("short ciphertext")
	}
	return append(dst, ciphertext[:len(ciphertext)-a.overhead]...), nil
}

// clearTables empties the dispatch tables, which is also the state a build that
// registers no backend starts in.
func clearTables() {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	kexByName = map[string]KEX{}
	kdfByName = map[string]KDF{}
	aeadByName = map[string]AEAD{}
}

// registerStubs installs a complete stub backend for one test and clears it
// afterwards, so registrations cannot leak between tests.
func registerStubs(t *testing.T) {
	t.Helper()
	clearTables()
	RegisterKEX("P-256", stubKEX{pubLen: 65, privLen: 32})
	RegisterKDF("HKDF-SHA-256", KDF{
		NewHash: func() hash.Hash { return stubHash{n: 32} },
		NewHMAC: func(key []byte) (hash.Hash, error) { return stubHash{n: 32}, nil },
		NewMAC:  func(key []byte) (hash.Hash, error) { return stubHash{n: 32}, nil },
		MACSize: 32,
	})
	RegisterAEAD("AEAD_AES_256_GCM", AEAD{
		KeySize:   32,
		New:       func(key []byte) (cipher.AEAD, error) { return stubAEAD{overhead: 16}, nil },
		NewCookie: func(key []byte) (cipher.AEAD, error) { return stubAEAD{overhead: 16}, nil },
	})
	t.Cleanup(clearTables)
}

// TestNoBackendResolvesNothing is the property that lets wolfGuard ship without
// non-approved algorithms rather than merely decline to use them.
//
// With no backend registered, every name is refused. A build that registers
// only approved primitives cannot be talked into a non-approved one, because
// the implementation is not in the binary: the name is unreachable, not
// reachable-but-declined.
func TestNoBackendResolvesNothing(t *testing.T) {
	clearTables()
	t.Cleanup(clearTables)

	for _, name := range []string{"X25519", "P-256", "P-384"} {
		if _, err := Resolve(name, "HKDF-SHA-256", "AEAD_AES_256_GCM"); !errors.Is(err, ErrUnknownKEX) {
			t.Errorf("Resolve(%q) error = %v, want %v", name, err, ErrUnknownKEX)
		}
	}

	for _, n := range []string{
		":X25519:HKDF-BLAKE2S-256:AEAD_CHACHA20_POLY1305",
		":P-256:HKDF-SHA-256:AEAD_AES_256_GCM",
	} {
		s, err := Accept([]byte(n), []byte(identifier))
		if err == nil {
			t.Errorf("Accept(%q) succeeded with no backend registered", n)
		}
		/* And handed back nothing. This used to assert Registry.Len() == 0;
		 * with the registry gone, what a failed Accept must not do is return
		 * a half-built suite (WOLFGUARD-AGILITY-ru33.2). */
		if s != nil {
			t.Errorf("Accept(%q) failed but returned a suite", n)
		}
	}
}

// TestPartialBackendRefusesTheRest is the realistic FIPS shape: the approved
// primitives are registered and nothing else is, so a peer naming a
// non-approved one is refused by name.
func TestPartialBackendRefusesTheRest(t *testing.T) {
	registerStubs(t)

	if _, err := Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM"); err != nil {
		t.Fatalf("the registered suite does not resolve: %v", err)
	}

	tests := []struct {
		name           string
		kex, kdf, aead string
		want           error
	}{
		{name: "non-approved key exchange", kex: "X25519", kdf: "HKDF-SHA-256", aead: "AEAD_AES_256_GCM", want: ErrUnknownKEX},
		{name: "non-approved hash", kex: "P-256", kdf: "HKDF-BLAKE2S-256", aead: "AEAD_AES_256_GCM", want: ErrUnknownKDF},
		{name: "non-approved aead", kex: "P-256", kdf: "HKDF-SHA-256", aead: "AEAD_CHACHA20_POLY1305", want: ErrUnknownAEAD},
		{name: "weaker aes", kex: "P-256", kdf: "HKDF-SHA-256", aead: "AEAD_AES_128_GCM", want: ErrUnknownAEAD},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Resolve(tt.kex, tt.kdf, tt.aead); !errors.Is(err, tt.want) {
				t.Errorf("Resolve error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestResolveRejectsUnknownPrimitives(t *testing.T) {
	registerStubs(t)

	tests := []struct {
		name           string
		kex, kdf, aead string
		want           error
	}{
		{name: "unknown kex", kex: "P-521", kdf: "HKDF-SHA-256", aead: "AEAD_AES_256_GCM", want: ErrUnknownKEX},
		{name: "unknown kdf", kex: "P-256", kdf: "HKDF-SHA3-256", aead: "AEAD_AES_256_GCM", want: ErrUnknownKDF},
		{name: "unknown aead", kex: "P-256", kdf: "HKDF-SHA-256", aead: "AEAD_AES_256_CCM", want: ErrUnknownAEAD},
		{
			name: "legacy vocabulary is not the registry vocabulary",
			kex:  "SECP256R1", kdf: "SHA256", aead: "AesGcm", want: ErrUnknownKEX,
		},
		{name: "empty", kex: "", kdf: "", aead: "", want: ErrUnknownKEX},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Resolve(tt.kex, tt.kdf, tt.aead)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Resolve error = %v, want %v", err, tt.want)
			}
			if s != nil {
				t.Error("Resolve returned a suite alongside an error")
			}
		})
	}
}

func TestAcceptRejectsMalformedName(t *testing.T) {
	registerStubs(t)

	for _, c := range []struct {
		name string
		want error
	}{
		{legacyName, handshakename.ErrNoLead},
		{":P-256:HKDF-SHA-256", handshakename.ErrFieldCount},
	} {
		s, err := Accept([]byte(c.name), []byte(identifier))
		if !errors.Is(err, c.want) {
			t.Errorf("Accept(%q) error = %v, want %v", c.name, err, c.want)
		}
		if s != nil {
			t.Errorf("Accept(%q) failed but returned a suite", c.name)
		}
	}
}

// TestAcceptDerivesTheSuite covers what Accept produces: a dynamic name
// resolves to the named primitives and carries the opening state that name and
// identifier derive.
//
// It used to also check Registry.Lookup, which no longer exists: the registry
// was a second copy of the accept set with no reader, never pruned by
// UnacceptSuite, behind a doc comment claiming a miss meant the device did not
// accept the suite (WOLFGUARD-AGILITY-ru33.2).
func TestAcceptDerivesTheSuite(t *testing.T) {
	registerStubs(t)

	s, err := Accept([]byte(dynamicName), []byte(identifier))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if got := string(s.Name()); got != dynamicName {
		t.Errorf("Name() = %q, want %q", got, dynamicName)
	}
	if s.KEX.PublicKeySize() != 65 {
		t.Errorf("PublicKeySize = %d, want the stub's 65", s.KEX.PublicKeySize())
	}
	if len(s.State.ChainKey) != 32 {
		t.Errorf("ChainKey is %d bytes, want the stub hash's 32", len(s.State.ChainKey))
	}

	/* Two Accepts of the same name are independent values, not one shared
	 * entry. That is what replaced the registry: resolution is a pure
	 * function of the name and the identifier, so there is nothing to keep. */
	again, err := Accept([]byte(dynamicName), []byte(identifier))
	if err != nil {
		t.Fatalf("Accept again: %v", err)
	}
	if again == s {
		t.Error("two Accepts returned the same pointer, so something is still being retained")
	}
	if !bytes.Equal(again.State.ChainKey, s.State.ChainKey) || !bytes.Equal(again.State.Hash, s.State.Hash) {
		t.Error("two Accepts of the same name derived different opening states")
	}
}

func TestAcceptLegacyStatesItsPrimitives(t *testing.T) {
	registerStubs(t)

	s, err := AcceptLegacy([]byte(legacyName), "P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM", []byte(identifier))
	if err != nil {
		t.Fatalf("AcceptLegacy: %v", err)
	}
	if got := string(s.Name()); got != legacyName {
		t.Errorf("Name() = %q, want %q", got, legacyName)
	}

	// The legacy spellings must not resolve, which is why a legacy suite's
	// primitives have to be stated rather than parsed out of its name.
	if _, err := AcceptLegacy([]byte(legacyName), "SECP256R1", "SHA256", "AesGcm", []byte(identifier)); !errors.Is(err, ErrUnknownKEX) {
		t.Errorf("AcceptLegacy with legacy spellings error = %v, want %v", err, ErrUnknownKEX)
	}
}

func TestAcceptRejectsEmptyIdentifier(t *testing.T) {
	registerStubs(t)

	s, err := Accept([]byte(dynamicName), nil)
	if !errors.Is(err, initialstate.ErrEmptyIdentifier) {
		t.Errorf("Accept with no identifier error = %v, want %v", err, initialstate.ErrEmptyIdentifier)
	}
	if s != nil {
		t.Error("a failed Accept returned a suite")
	}
}

// TestAEADKeyLengthGuardAppliesToEveryBackend checks that registration wraps
// whatever constructor it is given, so no backend can be driven with a key
// length its name does not describe.
//
// BOTH constructors are driven. RegisterAEAD wraps New and NewCookie alike,
// but this test registered a constructor that accepts any key length for both
// fields and then exercised only NewAEAD, and nothing else in the tree drove
// NewCookieAEAD with a wrong-length key: the suitestd and suitewolfstock tests
// that come close either use New or pass a correct key, and device/cookie_test
// builds its constructors by hand, bypassing registration. So dropping the
// wrapper from NewCookie left the whole suite green, and a backend could seal
// cookie replies under a 16-byte key while its registered name said AES-256 --
// the silent downgrade exactKey's own doc comment describes. jd8h.24 recorded
// exactKey-at-registration as a GOOD decision; this is the test that holds it.
func TestAEADKeyLengthGuardAppliesToEveryBackend(t *testing.T) {
	clearTables()
	t.Cleanup(clearTables)
	RegisterKEX("P-256", stubKEX{pubLen: 65, privLen: 32})
	RegisterKDF("HKDF-SHA-256", KDF{
		NewHash: func() hash.Hash { return stubHash{n: 32} },
		NewHMAC: func(key []byte) (hash.Hash, error) { return stubHash{n: 32}, nil },
		NewMAC:  func(key []byte) (hash.Hash, error) { return stubHash{n: 32}, nil },
		MACSize: 32,
	})

	// A constructor that would accept any key length at all.
	RegisterAEAD("AEAD_AES_256_GCM", AEAD{
		KeySize:   32,
		New:       func(key []byte) (cipher.AEAD, error) { return stubAEAD{overhead: 16}, nil },
		NewCookie: func(key []byte) (cipher.AEAD, error) { return stubAEAD{overhead: 16}, nil },
	})

	s, err := Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for _, c := range []struct {
		name string
		new  func(key []byte) (cipher.AEAD, error)
	}{
		{"NewAEAD", s.NewAEAD},
		{"NewCookieAEAD", s.NewCookieAEAD},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := c.new(make([]byte, 32)); err != nil {
				t.Errorf("the declared key length was rejected: %v", err)
			}
			for _, n := range []int{0, 16, 24, 33} {
				if _, err := c.new(make([]byte, n)); !errors.Is(err, ErrKeySize) {
					t.Errorf("a %d byte key gave %v, want %v", n, err, ErrKeySize)
				}
			}
		})
	}
}

// erringStubHash is a stubHash whose primitive failed: Sum returns zeros and
// the reason is available only from Err, which is how every fallible backend
// in this tree behaves.
//
// The assertion below is declared against ErrHash itself rather than against a
// local copy of its shape, and that is half of what TestInitialstateHonours-
// ErrHash is for.
type erringStubHash struct{ stubHash }

func (erringStubHash) Err() error { return errStubPrimitiveFailed }

var errStubPrimitiveFailed = errors.New("suite_test: the primitive is not compiled in")

var (
	_ hash.Hash = erringStubHash{}
	_ ErrHash   = erringStubHash{}
)

// TestInitialstateHonoursErrHash pins the two copies of the fallible-hash
// interface to each other.
//
// initialstate declares its own `errHash interface { Err() error }` and must:
// suite imports initialstate, so suite.ErrHash cannot be referenced there, and
// declaring the interface at the point of consumption is what Go wants anyway.
// What was missing is anything checking that the two still agree. Rename or
// re-sign ErrHash's method and every wolfCrypt hash stops satisfying
// initialstate's copy, hashErr returns nil for all of them, and Derive builds
// a State from an all-zero ChainKey and reports success -- the jd8h.2 class,
// and precisely what the derivation's own comment says every check is there to
// prevent. The compiler sees two unrelated interfaces and go vet sees nothing.
//
// initialstate's own TestDeriveRefusesAFailedHash cannot witness that drift,
// because its failing hash is declared in that package's test file and so
// satisfies the local interface by construction. This package is the one place
// that imports both, which is why the contract test lives here.
//
// mxp3.15 pinned each backend to suite.ErrHash with a compile-time assertion.
// This is the other half: suite.ErrHash to initialstate's consumption of it.
func TestInitialstateHonoursErrHash(t *testing.T) {
	newHash := func() hash.Hash { return erringStubHash{stubHash{n: 32}} }

	st, err := initialstate.Derive(newHash, []byte(dynamicName), []byte(identifier))
	if err == nil {
		t.Fatalf("Derive accepted a hash that reports a failed primitive, "+
			"returning ChainKey %x and Hash %x: initialstate no longer recognises suite.ErrHash",
			st.ChainKey, st.Hash)
	}
	if !errors.Is(err, errStubPrimitiveFailed) {
		t.Fatalf("error %v does not wrap the failure the hash reported through ErrHash", err)
	}
	if st.ChainKey != nil || st.Hash != nil {
		t.Fatalf("Derive returned state alongside an error: %+v", st)
	}

	// The same value through this package's own accessor, so the two readings
	// of one interface are asserted side by side.
	if got := HashErr(newHash()); !errors.Is(got, errStubPrimitiveFailed) {
		t.Fatalf("HashErr returned %v, want the reported failure", got)
	}
}

// TestResolveRejectsAnIncompleteFamily exercises the two sentinels nothing
// referenced.
//
// Both report a build defect rather than anything a peer did, which is why
// they are reported at resolution and never reached on a packet path. The KDF
// half worked, because RegisterKDF stores its struct verbatim. The AEAD half
// could not fire at all: RegisterAEAD wrapped each constructor in a closure
// and a closure literal is never a nil func value, so a backend that omitted
// New or NewCookie resolved with a nil error and nil-panicked at the first
// construction -- for NewCookie, on the pre-authentication cookie-reply path,
// in a goroutine.
//
// Every member is covered rather than one of each, because the point of the
// guard is the whole family and the arms are independent.
func TestResolveRejectsAnIncompleteFamily(t *testing.T) {
	newAEAD := func(key []byte) (cipher.AEAD, error) { return stubAEAD{overhead: 16}, nil }
	newHash := func() hash.Hash { return stubHash{n: 32} }
	newKeyed := func(key []byte) (hash.Hash, error) { return stubHash{n: 32}, nil }

	completeKDF := KDF{NewHash: newHash, NewHMAC: newKeyed, NewMAC: newKeyed, MACSize: 32}
	completeAEAD := AEAD{KeySize: 32, New: newAEAD, NewCookie: newAEAD}

	for _, tc := range []struct {
		name string
		kdf  KDF
		aead AEAD
		want error
	}{
		{
			name: "a kdf without NewHash",
			kdf:  KDF{NewHMAC: newKeyed, NewMAC: newKeyed, MACSize: 32},
			aead: completeAEAD, want: ErrIncompleteKDF,
		},
		{
			name: "a kdf without NewHMAC",
			kdf:  KDF{NewHash: newHash, NewMAC: newKeyed, MACSize: 32},
			aead: completeAEAD, want: ErrIncompleteKDF,
		},
		{
			// The member a backend written before mac1 existed would omit, and
			// a nil one would panic inside a mac1 over an unauthenticated
			// packet.
			name: "a kdf without NewMAC",
			kdf:  KDF{NewHash: newHash, NewHMAC: newKeyed, MACSize: 32},
			aead: completeAEAD, want: ErrIncompleteKDF,
		},
		{
			name: "a kdf without a mac size",
			kdf:  KDF{NewHash: newHash, NewHMAC: newKeyed, NewMAC: newKeyed},
			aead: completeAEAD, want: ErrIncompleteKDF,
		},
		{
			name: "an aead without New",
			kdf:  completeKDF,
			aead: AEAD{KeySize: 32, NewCookie: newAEAD}, want: ErrIncompleteAEAD,
		},
		{
			// The dangerous one: its first construction is on the cookie-reply
			// path.
			name: "an aead without NewCookie",
			kdf:  completeKDF,
			aead: AEAD{KeySize: 32, New: newAEAD}, want: ErrIncompleteAEAD,
		},
		{
			name: "an aead without a key size",
			kdf:  completeKDF,
			aead: AEAD{New: newAEAD, NewCookie: newAEAD}, want: ErrIncompleteAEAD,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearTables()
			t.Cleanup(clearTables)
			RegisterKEX("P-256", stubKEX{pubLen: 65, privLen: 32})
			RegisterKDF("HKDF-SHA-256", tc.kdf)
			RegisterAEAD("AEAD_AES_256_GCM", tc.aead)

			s, err := Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Resolve error = %v, want %v", err, tc.want)
			}
			if s != nil {
				t.Errorf("Resolve returned a suite alongside the error: %+v", s)
			}
		})
	}
}
