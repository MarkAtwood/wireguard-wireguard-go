package suite

import (
	"errors"
	"testing"
)

func TestSplitKEX(t *testing.T) {
	for _, c := range []struct {
		name          string
		classical, pq string
		ok            bool
	}{
		{"P-256", "P-256", "", true},
		{"X25519", "X25519", "", true},
		{"P-256+ML-KEM-512", "P-256", "ML-KEM-512", true},
		{"X25519+ML-KEM-768", "X25519", "ML-KEM-768", true},
		{"+ML-KEM-512", "", "", false}, // no classical half
		{"P-256+", "", "", false},      // no pq half
		{"A+B+C", "", "", false},       // more than one hybrid marker
		{"", "", "", true},             // empty classical, caught later as ErrUnknownKEX
	} {
		classical, pq, ok := splitKEX(c.name)
		if ok != c.ok || classical != c.classical || pq != c.pq {
			t.Errorf("splitKEX(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.name, classical, pq, ok, c.classical, c.pq, c.ok)
		}
	}
}

// stubKEM does no cryptography; it exists so Resolve's hybrid wiring can be
// tested without a real post-quantum backend. It verifies that Ephemeral is
// populated for a hybrid name and nil for a plain one. The cryptography is the
// business of the ML-KEM implementation and its own oracle.
type stubKEM struct{}

var _ KEM = stubKEM{}

func (stubKEM) EncapsulationKeySize() int { return 800 }
func (stubKEM) CiphertextSize() int       { return 768 }
func (stubKEM) SharedSecretSize() int     { return 32 }
func (stubKEM) GenerateKey() (dk, ek []byte, err error) {
	return make([]byte, 1632), make([]byte, 800), nil
}
func (stubKEM) Encapsulate(ek []byte) (ct, ss []byte, err error) {
	return make([]byte, 768), make([]byte, 32), nil
}
func (stubKEM) Decapsulate(dk, ct []byte) (ss []byte, err error) { return make([]byte, 32), nil }

func TestResolvePopulatesEphemeralForHybrid(t *testing.T) {
	registerStubs(t)
	RegisterKEM("ML-KEM-512", stubKEM{})

	plain, err := Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if err != nil {
		t.Fatalf("Resolve(plain): %v", err)
	}
	if plain.Ephemeral != nil {
		t.Error("a plain suite has a non-nil Ephemeral KEM")
	}

	hybrid, err := Resolve("P-256+ML-KEM-512", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if err != nil {
		t.Fatalf("Resolve(hybrid): %v", err)
	}
	if hybrid.Ephemeral == nil {
		t.Error("a hybrid suite has a nil Ephemeral KEM")
	}
	if hybrid.KEX == nil {
		t.Error("a hybrid suite lost its classical KEX")
	}
}

func TestResolveHybridWithUnknownKEMFails(t *testing.T) {
	registerStubs(t) // registers P-256 but no KEM

	_, err := Resolve("P-256+NO-SUCH-KEM", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if !errors.Is(err, ErrUnknownKEX) {
		t.Errorf("Resolve of a hybrid with an unknown KEM = %v, want ErrUnknownKEX", err)
	}
}
