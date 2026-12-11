package suitewolf

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestMLKEM512DecapsulationKAT runs wolfCrypt's ML-KEM-512 decapsulation
// against NIST ACVP FIPS 203 known-answer vectors. This is the independent
// oracle: the vectors' decapsulation keys, ciphertexts and expected shared
// secrets come from NIST's reference, not from wolfCrypt, so agreement shows
// wolfCrypt's ML-KEM-512 matches the standard rather than merely agreeing with
// its own encapsulation (which the round-trip test in mlkem_test.go checks, and
// which cannot by itself prove spec conformance).
//
// Decapsulation is the deterministic direction, so it is the one a key-answer
// vector can pin. Key generation and encapsulation draw randomness and are
// covered by the round trip and the full handshake instead.
func TestMLKEM512DecapsulationKAT(t *testing.T) {
	raw, err := os.ReadFile("testdata/mlkem512_decap_acvp.json")
	if err != nil {
		t.Fatalf("reading the ACVP vectors: %v", err)
	}
	var file struct {
		Source  string `json:"source"`
		Vectors []struct {
			TcID int    `json:"tcId"`
			DK   string `json:"dk"`
			C    string `json:"c"`
			K    string `json:"k"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parsing the ACVP vectors: %v", err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors loaded")
	}

	kem := MLKEM512{}
	for _, v := range file.Vectors {
		dk := mustHex(t, v.DK)
		ct := mustHex(t, v.C)
		want := mustHex(t, v.K)

		got, err := kem.Decapsulate(dk, ct)
		if err != nil {
			t.Errorf("tcId %d: Decapsulate: %v", v.TcID, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("tcId %d: shared secret = %x, want %x", v.TcID, got, want)
		}
	}
	// A tampered ciphertext must not decapsulate to the vector's secret. ML-KEM
	// decapsulation never errors (a bad ciphertext is implicitly rejected to a
	// pseudo-random secret), so the check is that the result DIFFERS from k, not
	// that it fails. This shows the KAT binds the exact ciphertext rather than
	// passing for any input.
	v0 := file.Vectors[0]
	dk, ct, want := mustHex(t, v0.DK), mustHex(t, v0.C), mustHex(t, v0.K)
	ct[0] ^= 0x01
	got, err := kem.Decapsulate(dk, ct)
	if err != nil {
		t.Fatalf("Decapsulate(tampered): %v", err)
	}
	if bytes.Equal(got, want) {
		t.Error("a tampered ciphertext decapsulated to the expected secret")
	}

	t.Logf("verified %d ML-KEM-512 decapsulation vectors against NIST ACVP FIPS 203", len(file.Vectors))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex in vector: %v", err)
	}
	return b
}
