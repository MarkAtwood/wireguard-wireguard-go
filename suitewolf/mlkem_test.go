package suitewolf

import (
	"bytes"
	"errors"
	"testing"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

// TestMLKEM512SizesMatchWolfCrypt asserts the FIPS 203 constants this file
// reports equal the sizes wolfCrypt reports for a real ML-KEM-512 key. If the
// linked library ever disagreed, the wire layout built from these constants
// would be wrong and this fails rather than shipping a mismatched frame.
func TestMLKEM512SizesMatchWolfCrypt(t *testing.T) {
	var key wolfSSL.MlKemKey
	if ret := wolfSSL.Wc_MlKemKey_Init(&key, wolfSSL.WC_ML_KEM_512, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		t.Fatalf("Wc_MlKemKey_Init: %d", ret)
	}
	defer wolfSSL.Wc_MlKemKey_Free(&key)

	for _, c := range []struct {
		what string
		got  func() (int, int)
		want int
	}{
		{"encapsulation key", func() (int, int) { var n int; r := wolfSSL.Wc_MlKemKey_PublicKeySize(&key, &n); return n, r }, mlkem512EncapKeySize},
		{"decapsulation key", func() (int, int) { var n int; r := wolfSSL.Wc_MlKemKey_PrivateKeySize(&key, &n); return n, r }, mlkem512DecapKeySize},
		{"ciphertext", func() (int, int) { var n int; r := wolfSSL.Wc_MlKemKey_CipherTextSize(&key, &n); return n, r }, mlkem512CiphertextSize},
		{"shared secret", func() (int, int) { var n int; r := wolfSSL.Wc_MlKemKey_SharedSecretSize(&key, &n); return n, r }, mlkem512SharedSecretSize},
	} {
		n, ret := c.got()
		if ret != 0 {
			t.Errorf("%s size query returned %d", c.what, ret)
			continue
		}
		if n != c.want {
			t.Errorf("wolfCrypt reports %s = %d bytes, this file uses %d", c.what, n, c.want)
		}
	}
}

// TestMLKEM512RoundTrip is a binding sanity check: a secret encapsulated to a
// freshly generated public key decapsulates, with the kept private key, to the
// same secret. It proves the encode/decode/encapsulate/decapsulate calls are
// wired correctly and is NOT the independent oracle; the NIST FIPS 203
// known-answer vectors are a separate test (epic x2qj, issue 7).
func TestMLKEM512RoundTrip(t *testing.T) {
	kem := MLKEM512{}

	dk, ek, err := kem.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(ek) != mlkem512EncapKeySize || len(dk) != mlkem512DecapKeySize {
		t.Fatalf("GenerateKey sizes: ek=%d dk=%d", len(ek), len(dk))
	}

	ct, ssEnc, err := kem.Encapsulate(ek)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if len(ct) != mlkem512CiphertextSize || len(ssEnc) != mlkem512SharedSecretSize {
		t.Fatalf("Encapsulate sizes: ct=%d ss=%d", len(ct), len(ssEnc))
	}

	ssDec, err := kem.Decapsulate(dk, ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}

	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("encapsulated and decapsulated secrets differ")
	}
	allZero := true
	for _, b := range ssEnc {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("the shared secret is all zeros")
	}

	// Two encapsulations to the same key give different ciphertexts and
	// different secrets: ML-KEM encapsulation draws fresh randomness.
	ct2, ss2, err := kem.Encapsulate(ek)
	if err != nil {
		t.Fatalf("Encapsulate (second): %v", err)
	}
	if bytes.Equal(ct, ct2) {
		t.Error("two encapsulations produced identical ciphertexts")
	}
	if bytes.Equal(ssEnc, ss2) {
		t.Error("two encapsulations produced identical secrets")
	}
}

func TestMLKEM512RejectsWrongSizes(t *testing.T) {
	kem := MLKEM512{}
	dk, ek, err := kem.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, _, err := kem.Encapsulate(ek)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	if _, _, err := kem.Encapsulate(ek[:len(ek)-1]); !errors.Is(err, errMLKEMSize) {
		t.Errorf("Encapsulate(short ek) = %v, want errMLKEMSize", err)
	}
	if _, err := kem.Decapsulate(dk[:len(dk)-1], ct); !errors.Is(err, errMLKEMSize) {
		t.Errorf("Decapsulate(short dk) = %v, want errMLKEMSize", err)
	}
	if _, err := kem.Decapsulate(dk, ct[:len(ct)-1]); !errors.Is(err, errMLKEMSize) {
		t.Errorf("Decapsulate(short ct) = %v, want errMLKEMSize", err)
	}
}
