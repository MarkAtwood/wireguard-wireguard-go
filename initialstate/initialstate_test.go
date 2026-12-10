package initialstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2s"
)

// Identifiers as deployed. Both are per-peer configuration, not wire data.
const (
	wolfGuardID = "WolfGuard v1 info@wolfssl.com"
	wireGuardID = "WireGuard v1 zx2c4 Jason@zx2c4.com"
)

// Handshake names: the two compiled-in constants in the field, and one dynamic
// name carried on the wire.
const (
	legacyFIPSName  = "Noise_IKpsk2_SECP256R1_AesGcm_SHA256"
	legacyStockName = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	dynamicFIPSName = ":P-256:HKDF-SHA-256:AEAD_AES_256_GCM"
)

func newSHA256() hash.Hash { return sha256.New() }

func newBLAKE2s() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic("blake2s.New256 with a nil key cannot fail: " + err.Error())
	}
	return h
}

// TestDeriveMatchesExternalOracle is the compatibility proof. Every expected
// value was computed outside Go, so this checks the derivation against the
// protocol rather than against itself:
//
//	ck=$(printf '%s' "$NAME" | sha256sum | cut -d' ' -f1)
//	{ printf '%s' "$ck" | xxd -r -p; printf '%s' "$ID"; } | sha256sum
//
// and with 'openssl dgst -blake2s256 -r' in place of sha256sum for the BLAKE2s
// case. The BLAKE2s row therefore also cross-validates two independent
// implementations, OpenSSL's and x/crypto's.
//
// The legacy rows are the values deployed wolfGuard and stock WireGuard peers
// actually use. If this test fails, the change breaks interoperability with
// every peer in the field.
func TestDeriveMatchesExternalOracle(t *testing.T) {
	tests := []struct {
		name         string
		newHash      func() hash.Hash
		hsName       string
		identifier   string
		wantChainKey string
		wantHash     string
	}{
		{
			name:         "deployed wolfGuard FIPS, SHA-256",
			newHash:      newSHA256,
			hsName:       legacyFIPSName,
			identifier:   wolfGuardID,
			wantChainKey: "082dafe0b19fee706a69f2b95ca6e1369fabd5365f0e91622574735b7f24be48",
			wantHash:     "05b688c3b96ec779407780baecbf198e39a13d2c427445ef2839cb5e211b6a00",
		},
		{
			name:         "deployed stock WireGuard, BLAKE2s-256",
			newHash:      newBLAKE2s,
			hsName:       legacyStockName,
			identifier:   wireGuardID,
			wantChainKey: "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36",
			wantHash:     "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3",
		},
		{
			name:         "dynamic FIPS name, SHA-256",
			newHash:      newSHA256,
			hsName:       dynamicFIPSName,
			identifier:   wolfGuardID,
			wantChainKey: "dbcd34997320f3f623e325b2b8c4bd902d7f70b7e650796c2031c54a3294ecac",
			wantHash:     "6dd3756245b01c8dbe52a11fa04b857d3fae3eb0b6fa70b3df44f6093f91376d",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := Derive(tt.newHash, []byte(tt.hsName), []byte(tt.identifier))
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			if got := hex.EncodeToString(st.ChainKey); got != tt.wantChainKey {
				t.Errorf("ChainKey = %s, want %s", got, tt.wantChainKey)
			}
			if got := hex.EncodeToString(st.Hash); got != tt.wantHash {
				t.Errorf("Hash = %s, want %s", got, tt.wantHash)
			}
		})
	}
}

// TestHashIsNotHardwired guards the agnosticism the package exists for: the
// same name under two different hashes must produce different state, so nothing
// has quietly hardwired SHA-256.
func TestHashIsNotHardwired(t *testing.T) {
	sha, err := Derive(newSHA256, []byte(legacyFIPSName), []byte(wolfGuardID))
	if err != nil {
		t.Fatalf("Derive with SHA-256: %v", err)
	}
	b2, err := Derive(newBLAKE2s, []byte(legacyFIPSName), []byte(wolfGuardID))
	if err != nil {
		t.Fatalf("Derive with BLAKE2s: %v", err)
	}
	if hex.EncodeToString(sha.ChainKey) == hex.EncodeToString(b2.ChainKey) {
		t.Error("SHA-256 and BLAKE2s produced the same chaining key; the hash is hardwired")
	}
}

// TestDistinctInputsDeriveDistinctState is the domain-separation property.
// Suites, and the legacy and dynamic forms of one suite, must never share a
// chaining key, and changing only the identifier must still change the hash.
func TestDistinctInputsDeriveDistinctState(t *testing.T) {
	inputs := []struct{ name, id string }{
		{legacyFIPSName, wolfGuardID},
		{dynamicFIPSName, wolfGuardID},
		{legacyStockName, wolfGuardID},
		{legacyFIPSName, wireGuardID},
	}

	chainKeys := make(map[string]string, len(inputs))
	hashes := make(map[string]string, len(inputs))
	for _, in := range inputs {
		st, err := Derive(newSHA256, []byte(in.name), []byte(in.id))
		if err != nil {
			t.Fatalf("Derive(%q, %q): %v", in.name, in.id, err)
		}
		label := in.name + " / " + in.id

		hk := hex.EncodeToString(st.Hash)
		if prev, ok := hashes[hk]; ok {
			t.Errorf("%s and %s derive the same hash", prev, label)
		}
		hashes[hk] = label

		// The chaining key does not depend on the identifier, so the two rows
		// sharing a name are expected to collide there. Only flag a collision
		// between different names.
		ck := hex.EncodeToString(st.ChainKey)
		if prev, ok := chainKeys[ck]; ok && prev != in.name {
			t.Errorf("names %q and %q derive the same chaining key", prev, in.name)
		}
		chainKeys[ck] = in.name
	}
}

func TestDeriveRejects(t *testing.T) {
	tests := []struct {
		name       string
		newHash    func() hash.Hash
		hsName     string
		identifier string
		want       error
	}{
		{name: "nil hash constructor", newHash: nil, hsName: legacyFIPSName, identifier: wolfGuardID, want: ErrNoHash},
		{name: "empty name", newHash: newSHA256, hsName: "", identifier: wolfGuardID, want: ErrEmptyName},
		{name: "empty identifier", newHash: newSHA256, hsName: legacyFIPSName, identifier: "", want: ErrEmptyIdentifier},
		{
			name:    "constructor returns nil",
			newHash: func() hash.Hash { return nil },
			hsName:  legacyFIPSName, identifier: wolfGuardID,
			want: ErrNilHash,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := Derive(tt.newHash, []byte(tt.hsName), []byte(tt.identifier))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Derive error = %v, want %v", err, tt.want)
			}
			if st.ChainKey != nil || st.Hash != nil {
				t.Error("Derive returned usable state alongside an error")
			}
		})
	}
}

// TestDeriveDoesNotAliasAcrossCalls matters because each suite's state is held
// for the life of the device; two suites sharing a backing array would be a
// cross-suite key corruption.
func TestDeriveDoesNotAliasAcrossCalls(t *testing.T) {
	a, err := Derive(newSHA256, []byte(legacyFIPSName), []byte(wolfGuardID))
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	b, err := Derive(newSHA256, []byte(dynamicFIPSName), []byte(wolfGuardID))
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}

	before := hex.EncodeToString(b.ChainKey)
	for i := range a.ChainKey {
		a.ChainKey[i] = 0xff
	}
	for i := range a.Hash {
		a.Hash[i] = 0xff
	}
	if got := hex.EncodeToString(b.ChainKey); got != before {
		t.Errorf("overwriting one state changed another: %s became %s", before, got)
	}
}

// failingHash is a hash.Hash whose primitive failed: Sum returns zeros and
// reports nothing, the reason being available only from Err. That is how the
// wolfCrypt backends behave, and a wolfSSL built without SHA-384 returns
// NOT_COMPILED_IN from every call, so it is a reachable state.
type failingHash struct{ size int }

func (f *failingHash) Write(p []byte) (int, error) { return len(p), nil }
func (f *failingHash) Sum(b []byte) []byte         { return append(b, make([]byte, f.size)...) }
func (f *failingHash) Reset()                      {}
func (f *failingHash) Size() int                   { return f.size }
func (f *failingHash) BlockSize() int              { return 64 }
func (f *failingHash) Err() error                  { return errFailingPrimitive }

var errFailingPrimitive = errors.New("the primitive is not compiled in")

// failingOnSecond returns a constructor whose SECOND instance reports a failed
// primitive, the first being a sound SHA-256.
//
// Derive checks hashErr after each of the two digests it takes, over a fresh
// hash each time, and a constructor that fails EVERY instance can only ever
// reach the first check. So the second had no test that could witness it:
// deleting it left the suite green, while a backend whose second instance
// failed -- the asymmetric NOT_COMPILED_IN case the derivation's own comment
// contemplates -- would hand back a State with a valid ChainKey and an
// all-zero Hash, that Hash being the opening transcript hash which binds the
// ephemeral, the static and the timestamp.
//
// The sound instance is the same type as the failing one, so the only
// difference between the two is the error it reports.
func failingOnSecond() func() hash.Hash {
	built, discarded := 0, 0
	return func() hash.Hash {
		built++
		h := countingHash{Hash: sha256.New(), closes: &discarded}
		if built == 2 {
			h.err = errFailingPrimitive
		}
		return h
	}
}

// TestDeriveRefusesAFailedHash is the regression guard for a suite being
// accepted with an all-zero ChainKey. Before the fix Derive ignored both the
// write errors and the unreportable Sum failure, so the state was built from
// zeros and nothing logged it.
//
// Both checks are driven, and each case asserts WHICH stage reported the
// failure -- without that, the second case would pass on the first check
// firing and prove nothing about the one it is there for.
func TestDeriveRefusesAFailedHash(t *testing.T) {
	for _, tc := range []struct {
		name    string
		newHash func() hash.Hash
		stage   string
	}{
		{
			name:    "every instance fails, so the chain-key check fires",
			newHash: func() hash.Hash { return &failingHash{size: 48} },
			stage:   "chain key",
		},
		{
			name:    "only the second fails, so the opening-hash check fires",
			newHash: failingOnSecond(),
			stage:   "opening hash",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := Derive(tc.newHash, []byte("Noise_IKpsk2_TEST"), []byte("identifier"))
			if err == nil {
				t.Fatalf("Derive accepted a failed hash and returned ChainKey %x, Hash %x",
					st.ChainKey, st.Hash)
			}
			if !errors.Is(err, errFailingPrimitive) {
				t.Fatalf("error %v does not wrap the backend failure", err)
			}
			if st.ChainKey != nil || st.Hash != nil {
				t.Fatalf("Derive returned state alongside an error: %+v", st)
			}
			if !strings.Contains(err.Error(), tc.stage) {
				t.Fatalf("error %q does not name the %s stage, so a different check fired",
					err, tc.stage)
			}
		})
	}
}

// TestValidIdentifier pins the grammar. The deployed values must pass and
// anything that breaks the UAPI round trip must not.
func TestValidIdentifier(t *testing.T) {
	for _, tt := range []struct {
		name string
		id   string
		ok   bool
	}{
		{name: "the deployed wolfGuard identifier", id: "WolfGuard v1 info@wolfssl.com", ok: true},
		{name: "stock WireGuard's identifier", id: "WireGuard v1 zx2c4 Jason@zx2c4.com", ok: true},
		{name: "a single printable byte", id: "x", ok: true},
		{name: "an equals sign, which UAPI round trips", id: "a=b", ok: true},
		{name: "the full printable range", id: " !~", ok: true},
		{name: "empty", id: "", ok: false},
		{name: "a newline, which injects a config line", id: "x\nlisten_port=9", ok: false},
		{name: "a bare newline", id: "x\n", ok: false},
		{name: "a carriage return", id: "x\r", ok: false},
		{name: "a tab", id: "x\ty", ok: false},
		{name: "a NUL", id: "x\x00", ok: false},
		{name: "a DEL", id: "x\x7f", ok: false},
		{name: "non-ASCII", id: "wolfGuard é", ok: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidIdentifier([]byte(tt.id))
			if tt.ok && err != nil {
				t.Fatalf("ValidIdentifier(%q) = %v, want nil", tt.id, err)
			}
			if !tt.ok && err == nil {
				t.Fatalf("ValidIdentifier(%q) = nil, want an error", tt.id)
			}
		})
	}

	t.Run("at the cap", func(t *testing.T) {
		if err := ValidIdentifier(bytes.Repeat([]byte("x"), MaxIdentifierLen)); err != nil {
			t.Fatalf("an identifier of exactly the cap was refused: %v", err)
		}
	})
	t.Run("one over the cap", func(t *testing.T) {
		err := ValidIdentifier(bytes.Repeat([]byte("x"), MaxIdentifierLen+1))
		if !errors.Is(err, ErrIdentifierGrammar) {
			t.Fatalf("error = %v, want ErrIdentifierGrammar", err)
		}
	})

	t.Run("Derive refuses one too", func(t *testing.T) {
		// Defence in depth: a state must never be derived from an identifier
		// that cannot be configured or round tripped.
		_, err := Derive(sha256.New, []byte("Noise_IKpsk2_TEST"), []byte("x\nlisten_port=9"))
		if !errors.Is(err, ErrIdentifierGrammar) {
			t.Fatalf("Derive error = %v, want ErrIdentifierGrammar", err)
		}
	})
}

// countingHash is a hash.Hash that records its releases and can be told to
// report a failed primitive, which is the pair of behaviours the wolfCrypt
// backends have and the pure-Go ones do not.
//
// The embedded hash does the real work, so this is a wrapper and not a second
// implementation: the digests it produces are SHA-256's.
type countingHash struct {
	hash.Hash
	err    error
	closes *int
}

func (c countingHash) Err() error { return c.err }

func (c countingHash) Close() error {
	*c.closes++
	return nil
}

// TestDeriveReleasesEveryHashItBuilds is the guard for the one per-handshake
// site the "release every hash backend" sweep missed.
//
// Derive builds TWO contexts and released neither. It is reached on every
// outbound initiation including retries, and the wolfCrypt backends' contexts
// are C allocations the Go collector never reclaims, so on a build where
// wc_InitSha256 allocates this was two unreclaimed contexts per initiation for
// as long as a peer stayed unreachable.
//
// The failure path is covered too: a release that only happened on the way out
// of a successful derivation would miss exactly the case where a backend is
// failing, which is when Derive is called most often.
func TestDeriveReleasesEveryHashItBuilds(t *testing.T) {
	name := []byte("Noise_IKpsk2_TEST")

	t.Run("both contexts on the success path", func(t *testing.T) {
		closes := 0
		newHash := func() hash.Hash {
			return countingHash{Hash: sha256.New(), closes: &closes}
		}
		if _, err := Derive(newHash, name, []byte(wolfGuardID)); err != nil {
			t.Fatalf("Derive: %v", err)
		}
		if closes != 2 {
			t.Errorf("Derive released %d of the 2 hash contexts it built", closes)
		}
	})

	t.Run("the first context when the derivation fails", func(t *testing.T) {
		closes := 0
		newHash := func() hash.Hash {
			return countingHash{Hash: sha256.New(), err: errFailingPrimitive, closes: &closes}
		}
		_, err := Derive(newHash, name, []byte(wolfGuardID))
		if !errors.Is(err, errFailingPrimitive) {
			t.Fatalf("Derive error = %v, want it to wrap the backend failure", err)
		}
		// Derive returns at the first hashErr, so exactly one context exists
		// to release. Nothing may be left behind on the way out.
		if closes != 1 {
			t.Errorf("a failed derivation released %d of the 1 hash context it built", closes)
		}
	})
}
