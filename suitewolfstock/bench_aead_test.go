package suitewolfstock

import "testing"

// payload is a full-MTU transport packet, the same size suitewolf's
// bench_aead_test.go uses so the two backends' numbers are comparable.
const payload = 1424

// The stock suite's TRANSPORT AEAD is AEAD_CHACHA20_POLY1305, so chachaPoly's
// Seal and Open are on the per-packet path of every interop deployment -- the
// stockinterop build is the one that talks to stock WireGuard. Both go through
// wcadapt.SliceForAppend and are in place today, and nothing in this package
// would notice if someone put them back on a scratch buffer: no test here
// asserts allocation behaviour, and the three in-place AEAD benchmarks that do
// exist live in suitewolf, measuring a different cipher through a different
// wolfCrypt entry point. jd8h.7 was exactly that regression, in the other
// backend.
//
// Compare B/op across the three, not ns/op: this machine swings two to three
// times on identical code, which is why only the allocation column is quoted
// as a figure to hold. Measured on an Intel Core Ultra 5 125H with
// -tags stockinterop, -benchmem -count=3:
//
//	Seal in place  1236-1256 ns/op  0 B/op     0 allocs/op
//	Open in place  1233-1606 ns/op  0 B/op     0 allocs/op
//	Seal nil dst   1692-2885 ns/op  1536 B/op  1 allocs/op
//
// Deliberately not extended to xchachaPoly: the cookie AEAD allocates on
// purpose, for the reason its own comment gives, and a benchmark asserting
// 0 B/op there would contradict it.

// BenchmarkSealInPlaceAEAD is the transport send path exactly as send.go calls
// it: dst is the packet buffer's own prefix, so the ciphertext and tag are
// written over the plaintext with no allocation.
func BenchmarkSealInPlaceAEAD(b *testing.B) {
	aead, err := NewChaCha20Poly1305(make([]byte, chachaKeySize))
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
	aead, err := NewChaCha20Poly1305(make([]byte, chachaKeySize))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	buf := make([]byte, 0, payload+aead.Overhead())
	sealed := aead.Seal(buf[:0], nonce, make([]byte, payload), nil)

	work := make([]byte, len(sealed))
	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		copy(work, sealed)
		if _, err := aead.Open(work[:0], nonce, work, nil); err != nil {
			b.Fatalf("open: %v", err)
		}
	}
}

// BenchmarkSealAllocatingDst is the shape that would come back: a dst with no
// spare capacity, so SliceForAppend must allocate and copy once per packet.
//
// It is the bracket. The two benchmarks above pass a dst WITH capacity, so on
// their own they would report the same numbers whether or not the backend
// allocated internally; what distinguishes this one is ALLOCATION, which is
// what its name says.
func BenchmarkSealAllocatingDst(b *testing.B) {
	aead, err := NewChaCha20Poly1305(make([]byte, chachaKeySize))
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	plaintext := make([]byte, payload)

	b.SetBytes(payload)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = aead.Seal(nil, nonce, plaintext, nil)
	}
}
