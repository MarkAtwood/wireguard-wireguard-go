package suitewolf

import (
	"testing"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

// payload is a full-MTU transport packet, padded to the multiple of 16 the
// transport path pads to.
const payload = 1424

// BenchmarkSealInPlaceRaw calls go-wolfssl's APPENDED-TAG entry point, which
// is NOT the one the transport path uses.
//
// Kept because it brackets the cgo cost of a context per packet, but it is
// about 1.8x the real path for a reason that has nothing to do with aliasing:
// the transport calls Wc_AesGcmEncrypt, this calls
// Wc_AesGcm_Appended_Tag_Encrypt, and that wrapper allocates whenever
// outCipher is shorter than len+16, which is how this benchmark calls it. Do
// not read the gap between this and the AEAD benchmarks as the cost of going
// through cipher.AEAD.
//
// Every one of the four results is checked, which for a benchmark is not
// pedantry: a build that omits AES-GCM returns NOT_COMPILED_IN from each of
// these calls, and an unchecked loop then times a sequence of failing no-ops
// and reports a plausible ns/op and MB/s. A comparison against that number
// measures nothing. An --enable-fips build omits more algorithms, not fewer,
// so this is the likelier case rather than the exotic one. The cost is one
// branch against a cgo call, which does not move the number.
func BenchmarkSealInPlaceRaw(b *testing.B) {
	key := make([]byte, 32)
	nonce := make([]byte, 16)
	buf := make([]byte, payload, payload+16)

	b.SetBytes(payload)
	for i := 0; i < b.N; i++ {
		aes := wolfSSL.Wc_AesAllocAligned()
		if aes == nil {
			b.Fatal("Wc_AesAllocAligned returned nil")
		}
		if ret := wolfSSL.Wc_AesInit(aes, nil, wolfSSL.INVALID_DEVID); ret != 0 {
			b.Fatalf("Wc_AesInit: %d", ret)
		}
		if ret := wolfSSL.Wc_AesGcmSetKey(aes, key, len(key)); ret != 0 {
			b.Fatalf("Wc_AesGcmSetKey: %d", ret)
		}
		if _, ret := wolfSSL.Wc_AesGcm_Appended_Tag_Encrypt(aes, buf, buf[:payload],
			nonce, nil); ret != 0 {
			b.Fatalf("Wc_AesGcm_Appended_Tag_Encrypt: %d", ret)
		}
		wolfSSL.Wc_AesFree(aes)
		wolfSSL.Wc_AesFreeAllocAligned(aes)
	}
}

// BenchmarkSealThroughAEAD seals through the suite's cipher.AEAD with a dst
// that HAS spare capacity, so SliceForAppend takes the cap branch.
//
// It and BenchmarkSealInPlaceAEAD therefore report the same number and have
// to: the only difference between them is whether the appended region aliases
// the input, which is free. Neither brackets jd8h.7 on its own -- see
// BenchmarkSealAllocatingDst, which is the shape that change removed.
func BenchmarkSealThroughAEAD(b *testing.B) {
	Register()
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	plaintext := make([]byte, payload)
	dst := make([]byte, 0, payload+aead.Overhead())

	b.SetBytes(payload)
	for i := 0; i < b.N; i++ {
		_ = aead.Seal(dst[:0], nonce, plaintext, nil)
	}
}

// BenchmarkSealInPlaceAEAD is the transport send path exactly as send.go calls
// it: dst is the packet buffer's own prefix, so the ciphertext and tag are
// written over the plaintext with no allocation.
func BenchmarkSealInPlaceAEAD(b *testing.B) {
	Register()
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	buf := make([]byte, payload, payload+aead.Overhead())

	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = aead.Seal(buf[:0], nonce, buf[:payload], nil)
	}
}

// BenchmarkOpenInPlaceAEAD is the transport receive path as receive.go calls
// it, content[:0] over content. The ciphertext is re-sealed each iteration
// because Open consumes it in place.
func BenchmarkOpenInPlaceAEAD(b *testing.B) {
	Register()
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	plain := make([]byte, payload)
	buf := make([]byte, 0, payload+aead.Overhead())
	sealed := aead.Seal(buf[:0], nonce, plain, nil)

	work := make([]byte, len(sealed), len(sealed))
	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		copy(work, sealed)
		if _, err := aead.Open(work[:0], nonce, work, nil); err != nil {
			b.Fatalf("open: %v", err)
		}
	}
}

// BenchmarkSealAllocatingDst is the shape jd8h.7 removed: a dst with no spare
// capacity, so SliceForAppend must allocate and copy.
//
// This is the benchmark that brackets the change, and the file had none. The
// two in-place benchmarks above both pass a dst WITH capacity, so reverting
// the backend to a scratch buffer would move no number in this file and the
// per-packet path -- the one loop whose throughput is the product -- would
// have no committed guard.
//
// What distinguishes it is ALLOCATION, not in-place-ness, which is what the
// name says. Compare its B/op against the two above rather than its ns/op:
// this machine swings two to three times on identical code, which is why
// ed18277's claimed "~1250 to ~720 ns/op" is not reproducible and should not
// have been reported as a result. The allocation half of that claim is
// reproducible and is the substance.
func BenchmarkSealAllocatingDst(b *testing.B) {
	Register()
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	plaintext := make([]byte, payload)

	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		// nil dst: no capacity to append into, so the backend allocates the
		// payload plus the tag, once per packet, exactly as the pre-jd8h.7
		// scratch buffer did.
		_ = aead.Seal(nil, nonce, plaintext, nil)
	}
}

// BenchmarkOpenAllocatingDst is the same bracket for the receive direction.
func BenchmarkOpenAllocatingDst(b *testing.B) {
	Register()
	aead, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	sealed := aead.Seal(nil, nonce, make([]byte, payload), nil)

	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := aead.Open(nil, nonce, sealed, nil); err != nil {
			b.Fatalf("open: %v", err)
		}
	}
}
