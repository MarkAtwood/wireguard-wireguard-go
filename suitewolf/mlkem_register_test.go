package suitewolf

import (
	"errors"
	"testing"

	"golang.zx2c4.com/wireguard/suite"
)

// TestRegisterResolvesHybrid confirms that once the wolf backend is registered,
// the default build resolves P-256+ML-KEM-512: the classical KEX is P-256 and
// the suite carries a non-nil Ephemeral KEM. A pure P-256 suite carries none.
// This is what makes the hybrid acceptable on a device.
func TestRegisterResolvesHybrid(t *testing.T) {
	Register()

	hybrid, err := suite.Resolve("P-256+ML-KEM-512", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if err != nil {
		t.Fatalf("Resolve(P-256+ML-KEM-512): %v", err)
	}
	if hybrid.Ephemeral == nil {
		t.Error("the hybrid resolved without an Ephemeral KEM")
	}
	if hybrid.Ephemeral.EncapsulationKeySize() != mlkem512EncapKeySize {
		t.Error("the hybrid's Ephemeral KEM is not ML-KEM-512")
	}

	plain, err := suite.Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM")
	if err != nil {
		t.Fatalf("Resolve(P-256): %v", err)
	}
	if plain.Ephemeral != nil {
		t.Error("the plain P-256 suite carries an Ephemeral KEM")
	}

	// A KEM this backend does not provide still fails cleanly.
	if _, err := suite.Resolve("P-256+ML-KEM-1024", "HKDF-SHA-256", "AEAD_AES_256_GCM"); !errors.Is(err, suite.ErrUnknownKEX) {
		t.Errorf("Resolve(P-256+ML-KEM-1024) = %v, want ErrUnknownKEX", err)
	}
}
