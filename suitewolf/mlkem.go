package suitewolf

import (
	"errors"
	"fmt"

	wolfSSL "github.com/wolfssl/go-wolfssl"

	"golang.zx2c4.com/wireguard/internal/wcadapt"
	"golang.zx2c4.com/wireguard/suite"
)

// NameMLKEM512 is the canonical name of the ML-KEM-512 key-encapsulation
// mechanism, the post-quantum half of the hybrid key exchange
// "P-256+ML-KEM-512". It is not registered on its own; it joins a suite only
// through that hybrid name. See DESIGN-2026-pq-hybrid-mlkem.md.
const NameMLKEM512 = "ML-KEM-512"

// ML-KEM-512 wire and secret sizes, from FIPS 203. The interface reports these
// as constants because the wire layout needs them before any key exists; the
// test asserts them against wolfCrypt's own reported sizes so a library that
// disagreed could not pass silently.
const (
	mlkem512EncapKeySize     = 800  // encapsulation (public) key, sent by the initiator
	mlkem512CiphertextSize   = 768  // ciphertext, sent by the responder
	mlkem512SharedSecretSize = 32   // the agreed secret
	mlkem512DecapKeySize     = 1632 // decapsulation (private) key, never sent
)

// errMLKEMSize marks an ML-KEM input whose length is not the one FIPS 203 fixes
// for ML-KEM-512. It is distinct from suite.ErrKeySize, which is about AEAD
// keys, so a wrong ciphertext or encapsulation-key length reads as what it is.
var errMLKEMSize = errors.New("suitewolf: ml-kem-512 input has the wrong length")

// MLKEM512 is wolfCrypt's ML-KEM-512, exposed as a suite.KEM. Being a KEM, not
// a Diffie-Hellman, it is used only in the ephemeral exchange of the hybrid
// suite; the authenticated static operations stay P-256.
//
// A fresh wolfCrypt key object is created, used and freed within each call, so
// nothing is shared across goroutines. wolfCrypt's MlKemKey is not safe for
// concurrent use, and the handshake workers run in parallel, so a shared key
// would be a data race in C memory; a per-call key avoids it. Each call that
// needs randomness initialises its own WC_RNG for the same reason.
//
// ponytail: a per-call WC_RNG re-runs wc_GenerateSeed, the DRBG instantiate and
// the health-test KATs every time (7-8us, the same cost cookie.go measured).
// That is dwarfed by ML-KEM keygen and encapsulation here, so it is left
// simple; if a profile ever shows it mattering, a pooled per-worker RNG is the
// upgrade, as on the cookie path.
type MLKEM512 struct{}

var _ suite.KEM = MLKEM512{}

func (MLKEM512) EncapsulationKeySize() int { return mlkem512EncapKeySize }
func (MLKEM512) CiphertextSize() int       { return mlkem512CiphertextSize }
func (MLKEM512) SharedSecretSize() int     { return mlkem512SharedSecretSize }

// GenerateKey makes an ephemeral ML-KEM-512 keypair. The encapsulation key ek
// is sent in the initiation; the decapsulation key dk is kept for Decapsulate
// and never transmitted.
func (MLKEM512) GenerateKey() (dk, ek []byte, err error) {
	var key wolfSSL.MlKemKey
	if ret := wolfSSL.Wc_MlKemKey_Init(&key, wolfSSL.WC_ML_KEM_512, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_Init", ret)
	}
	defer wolfSSL.Wc_MlKemKey_Free(&key)

	var rng wolfSSL.WC_RNG
	if ret := wolfSSL.Wc_InitRng(&rng); ret != 0 {
		return nil, nil, wcErr("Wc_InitRng", ret)
	}
	defer wolfSSL.Wc_FreeRng(&rng)

	if ret := wolfSSL.Wc_MlKemKey_MakeKey(&key, &rng); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_MakeKey", ret)
	}

	ek = make([]byte, mlkem512EncapKeySize)
	// dkBuf is the private decapsulation key. It is held in a LOCAL, not the
	// named return dk, because every error path below does `return nil, ...`,
	// which sets the named return to nil before this defer runs; a defer that
	// wiped the named return would then wipe nil and leave the partially
	// encoded private key on the heap. The local still points at the buffer
	// whatever is returned. This mirrors P256.GenerateKey's privBuf
	// (WOLFGUARD-AGILITY-93b4.2).
	dkBuf := make([]byte, mlkem512DecapKeySize)
	defer func() {
		if err != nil {
			wcadapt.Zero(dkBuf)
		}
	}()

	if ret := wolfSSL.Wc_MlKemKey_EncodePublicKey(&key, ek); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_EncodePublicKey", ret)
	}
	if ret := wolfSSL.Wc_MlKemKey_EncodePrivateKey(&key, dkBuf); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_EncodePrivateKey", ret)
	}
	return dkBuf, ek, nil
}

// Encapsulate produces a ciphertext and shared secret for a peer's
// encapsulation key. The ciphertext is sent in the response.
func (MLKEM512) Encapsulate(ek []byte) (ciphertext, ss []byte, err error) {
	if len(ek) != mlkem512EncapKeySize {
		return nil, nil, fmt.Errorf("encapsulation key is %d bytes, want %d: %w",
			len(ek), mlkem512EncapKeySize, errMLKEMSize)
	}

	var key wolfSSL.MlKemKey
	if ret := wolfSSL.Wc_MlKemKey_Init(&key, wolfSSL.WC_ML_KEM_512, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_Init", ret)
	}
	defer wolfSSL.Wc_MlKemKey_Free(&key)

	if ret := wolfSSL.Wc_MlKemKey_DecodePublicKey(&key, ek, len(ek)); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_DecodePublicKey", ret)
	}

	var rng wolfSSL.WC_RNG
	if ret := wolfSSL.Wc_InitRng(&rng); ret != 0 {
		return nil, nil, wcErr("Wc_InitRng", ret)
	}
	defer wolfSSL.Wc_FreeRng(&rng)

	ciphertext = make([]byte, mlkem512CiphertextSize)
	// ssBuf is held in a local, not the named return ss, so the error return
	// below (`return nil, ...`) cannot detach it from this defer before the
	// wipe runs (WOLFGUARD-AGILITY-93b4.2).
	ssBuf := make([]byte, mlkem512SharedSecretSize)
	defer func() {
		if err != nil {
			wcadapt.Zero(ssBuf)
		}
	}()

	if ret := wolfSSL.Wc_MlKemKey_Encapsulate(&key, ciphertext, ssBuf, &rng); ret != 0 {
		return nil, nil, wcErr("Wc_MlKemKey_Encapsulate", ret)
	}
	return ciphertext, ssBuf, nil
}

// Decapsulate recovers the shared secret from a ciphertext and the
// decapsulation key kept from GenerateKey.
func (MLKEM512) Decapsulate(dk, ciphertext []byte) (ss []byte, err error) {
	if len(dk) != mlkem512DecapKeySize {
		return nil, fmt.Errorf("decapsulation key is %d bytes, want %d: %w",
			len(dk), mlkem512DecapKeySize, errMLKEMSize)
	}
	if len(ciphertext) != mlkem512CiphertextSize {
		return nil, fmt.Errorf("ciphertext is %d bytes, want %d: %w",
			len(ciphertext), mlkem512CiphertextSize, errMLKEMSize)
	}

	var key wolfSSL.MlKemKey
	if ret := wolfSSL.Wc_MlKemKey_Init(&key, wolfSSL.WC_ML_KEM_512, nil, wolfSSL.INVALID_DEVID); ret != 0 {
		return nil, wcErr("Wc_MlKemKey_Init", ret)
	}
	defer wolfSSL.Wc_MlKemKey_Free(&key)

	if ret := wolfSSL.Wc_MlKemKey_DecodePrivateKey(&key, dk, len(dk)); ret != 0 {
		return nil, wcErr("Wc_MlKemKey_DecodePrivateKey", ret)
	}

	// ssBuf is held in a local, not the named return ss, so the error return
	// below cannot detach it from this defer before the wipe runs
	// (WOLFGUARD-AGILITY-93b4.2).
	ssBuf := make([]byte, mlkem512SharedSecretSize)
	defer func() {
		if err != nil {
			wcadapt.Zero(ssBuf)
		}
	}()

	if ret := wolfSSL.Wc_MlKemKey_Decapsulate(&key, ssBuf, ciphertext, len(ciphertext)); ret != 0 {
		return nil, wcErr("Wc_MlKemKey_Decapsulate", ret)
	}
	return ssBuf, nil
}
