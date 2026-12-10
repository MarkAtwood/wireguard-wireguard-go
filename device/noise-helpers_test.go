/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"testing"

	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitewolf"
)

// closeCounter is a hash.Hash that records how often it was closed.
//
// It implements io.Closer, which is what closeHash tests for. The wolfCrypt
// backends hold a C context that the Go collector never reclaims, so a
// construction site that does not close one leaks C heap driven, on the mac1
// path, by an unauthenticated sender.
type closeCounter struct {
	hash.Hash
	closes int
	// shared counts into a total the caller owns, for the cases that build
	// many of these and care how many were released rather than which. One
	// double serves both; there used to be a second type for this alone.
	shared *int
	err    error
}

func (c *closeCounter) Close() error {
	c.closes++
	if c.shared != nil {
		*c.shared++
	}
	return c.err
}

// plainHash implements hash.Hash and nothing else, standing in for the pure-Go
// backends, which allocate nothing outside the Go heap and so have no Close.
type plainHash struct{ hash.Hash }

func TestCloseHash(t *testing.T) {
	errClose := errors.New("release failed")

	tests := []struct {
		name string
		h    hash.Hash
		want int
	}{
		{name: "closes a hash that holds a backend context", h: &closeCounter{}, want: 1},
		{
			name: "closes it even when releasing reports an error",
			h:    &closeCounter{err: errClose},
			want: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			closeHash(tt.h)
			got := tt.h.(*closeCounter).closes
			if got != tt.want {
				t.Fatalf("closeHash called Close %d times, want %d", got, tt.want)
			}
		})
	}

	t.Run("leaves a hash with no backend context alone", func(t *testing.T) {
		// The assertion here is only that this does not panic: a hash that
		// does not implement io.Closer must pass through untouched.
		closeHash(&plainHash{})
	})

	t.Run("tolerates a nil hash", func(t *testing.T) {
		// Reachable if a construction site ever defers before checking its
		// error. Dropping a context is a leak; panicking on the mac1 path
		// would be a remote crash, so this must not be the louder failure.
		closeHash(nil)
	})
}

// TestKDFClosesEveryContext checks that the KDF helpers release the contexts
// they build. It is the regression guard for the leak: hmacSum is called twice
// per KDF1, three times per KDF2 and four times per KDF3, so a missing close
// here multiplies by the handshake rate.
func TestKDFClosesEveryContext(t *testing.T) {
	var built, closed int

	newHMAC := func(key []byte) (hash.Hash, error) {
		built++
		inner, err := testHMAC()(key)
		if err != nil {
			return nil, err
		}
		return &closeCounter{Hash: inner, shared: &closed}, nil
	}

	key := []byte("key material for the kdf helpers")
	input := []byte("input")

	var t0, t1, t2 [32]byte
	if err := KDF1(newHMAC, t0[:], key, input); err != nil {
		t.Fatalf("KDF1: %v", err)
	}
	if err := KDF2(newHMAC, t0[:], t1[:], key, input); err != nil {
		t.Fatalf("KDF2: %v", err)
	}
	if err := KDF3(newHMAC, t0[:], t1[:], t2[:], key, input); err != nil {
		t.Fatalf("KDF3: %v", err)
	}

	if built == 0 {
		t.Fatal("no hmac contexts were built, so this proves nothing")
	}
	if closed != built {
		t.Fatalf("built %d hmac contexts and closed %d; every one must be released", built, closed)
	}
}

// errBackendFailed stands in for a wolfCrypt return code.
var errBackendFailed = errors.New("the primitive is not compiled in")

// failingHash behaves exactly as the wolfCrypt-backed hashes do when their
// primitive fails: Sum returns a correctly sized digest of zeros and reports
// nothing, because hash.Hash has no error return, and the reason is available
// only from Err.
//
// This is not hypothetical. A wolfSSL built without SHA-384 returns
// NOT_COMPILED_IN from every call, which device/backend_stockinterop.go
// already documents.
type failingHash struct{ size int }

func (f *failingHash) Write(p []byte) (int, error) { return len(p), nil }
func (f *failingHash) Sum(b []byte) []byte         { return append(b, make([]byte, f.size)...) }
func (f *failingHash) Reset()                      {}
func (f *failingHash) Size() int                   { return f.size }
func (f *failingHash) BlockSize() int              { return 64 }
func (f *failingHash) Err() error                  { return errBackendFailed }

// TestFailedDigestIsNotTakenAsKeyMaterial is the regression guard for the
// silent all-zero key. Before the fix every one of these produced zeros and
// reported success, so the handshake completed with all-zero session keys that
// both peers agreed on.
func TestFailedDigestIsNotTakenAsKeyMaterial(t *testing.T) {
	newFailing := func() hash.Hash { return &failingHash{size: 32} }
	newFailingHMAC := func(key []byte) (hash.Hash, error) { return &failingHash{size: 32}, nil }

	var t0, t1, t2 [32]byte
	key := []byte("key")
	input := []byte("input")

	t.Run("hmacSum", func(t *testing.T) {
		out, err := hmacSum(newFailingHMAC, key, input)
		if err == nil {
			t.Fatalf("hmacSum returned %x and no error", out)
		}
		if !errors.Is(err, errBackendFailed) {
			t.Fatalf("error %v does not wrap the backend failure", err)
		}
	})

	t.Run("KDF1", func(t *testing.T) {
		if err := KDF1(newFailingHMAC, t0[:], key, input); err == nil {
			t.Fatalf("KDF1 succeeded, t0 = %x", t0)
		}
	})
	t.Run("KDF2", func(t *testing.T) {
		if err := KDF2(newFailingHMAC, t0[:], t1[:], key, input); err == nil {
			t.Fatalf("KDF2 succeeded, t0 = %x t1 = %x", t0, t1)
		}
	})
	t.Run("KDF3", func(t *testing.T) {
		if err := KDF3(newFailingHMAC, t0[:], t1[:], t2[:], key, input); err == nil {
			t.Fatalf("KDF3 succeeded, t0 = %x t1 = %x t2 = %x", t0, t1, t2)
		}
	})

	t.Run("mixHash", func(t *testing.T) {
		var dst [32]byte
		err := mixHash(newFailing, dst[:], []byte("transcript"), []byte("data"))
		if err == nil {
			t.Fatalf("mixHash succeeded and froze the transcript at %x", dst)
		}
		if !errors.Is(err, errBackendFailed) {
			t.Fatalf("error %v does not wrap the backend failure", err)
		}
	})

	t.Run("a working wolfCrypt backend is still accepted", func(t *testing.T) {
		// testHMAC is the real suitewolf backend, which does implement Err.
		// It must report nil, or the check would reject every handshake.
		out, err := hmacSum(testHMAC(), key, input)
		if err != nil {
			t.Fatalf("a working backend was rejected: %v", err)
		}
		if len(out) == 0 {
			t.Fatal("a working backend produced nothing")
		}
	})

	t.Run("a hash with no Err method at all is accepted", func(t *testing.T) {
		// The pure-Go backends have no fallible primitive and so do not
		// implement the interface. Absence must not read as failure.
		noErr := func(key []byte) (hash.Hash, error) { return &plainHash{Hash: sha256.New()}, nil }
		if _, err := hmacSum(noErr, key, input); err != nil {
			t.Fatalf("a backend without an Err method was rejected: %v", err)
		}
	})
}

// TestEveryHashBackendIsReleasable covers the release path now that all five
// hash types implement it.
//
// device.closeHash reaches Close by interface assertion, so a type that lacks
// it is silently never released. Three of the five had no Close at all: the
// wolfCrypt-backed plain hashes free a context in Reset and on the Sum
// snapshot, so an instance that was constructed, written, summed and dropped
// -- which is every mixHash and every cookieLabelHash -- released nothing.
func TestEveryHashBackendIsReleasable(t *testing.T) {
	registerWolfForTest()
	s, err := suite.Resolve(suitewolf.NameP256, suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256)
	if err != nil {
		t.Fatalf("resolving a suite: %v", err)
	}

	t.Run("the suite's hash is releasable", func(t *testing.T) {
		h := s.NewHash()
		if _, ok := h.(io.Closer); !ok {
			t.Fatalf("%T does not implement io.Closer, so closeHash would never release it", h)
		}
		closeHash(h) // must not panic, and must be safe on a fresh hash
	})

	t.Run("the suite's hmac is releasable", func(t *testing.T) {
		h, err := s.NewHMAC([]byte("a key"))
		if err != nil {
			t.Fatalf("NewHMAC: %v", err)
		}
		if _, ok := h.(io.Closer); !ok {
			t.Fatalf("%T does not implement io.Closer", h)
		}
		closeHash(h)
	})

	t.Run("closing twice is safe", func(t *testing.T) {
		// mixHash defers a close and a caller may close explicitly, so the
		// second must be a no-op rather than a double free.
		h := s.NewHash()
		closeHash(h)
		closeHash(h)
	})

	t.Run("a released hash reports rather than returning a zero digest", func(t *testing.T) {
		h := s.NewHash()
		if _, err := h.Write([]byte("x")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		closeHash(h)
		_ = h.Sum(nil)
		if suite.HashErr(h) == nil {
			t.Error("a released hash summed with no error reported, so zeros would look like a digest")
		}
	})

	t.Run("mixHash still works, so the deferred release is not premature", func(t *testing.T) {
		/* Against crypto/sha256, not against itself.
		 *
		 * This used to compare dst with a copy of dst taken while dst was a
		 * fresh zero slice, and then call isZero on it -- which is the same
		 * check twice, and the only thing either established is "not all
		 * zeros". mixHash hashing only data, only h, data||h instead of
		 * h||data, or returning a truncated digest all passed, and no other
		 * test in device/ pins a transcript hash value: TestNoiseHandshake
		 * runs two in-repo ends of the same code, so a symmetric mixing bug
		 * cancels out (WOLFGUARD-AGILITY-ru33.57).
		 *
		 * The suite under test is P-256/HKDF-SHA-256/AES-GCM-256, whose hash
		 * is SHA-256, so H_s(h || data) is exactly sha256(h || data) and the
		 * standard library is an independent oracle for it. mixHash goes
		 * through wolfCrypt; crypto/sha256 does not. */
		const (
			transcript = "transcript"
			data       = "data"
		)
		want := sha256.Sum256([]byte(transcript + data))

		dst := make([]byte, len(want))
		if err := mixHash(s.NewHash, dst, []byte(transcript), []byte(data)); err != nil {
			t.Fatalf("mixHash: %v", err)
		}
		if !bytes.Equal(dst, want[:]) {
			t.Fatalf("mixHash = %x, want sha256(h || data) = %x", dst, want)
		}

		// The release happens at function exit, after Sum. If it were early
		// the transcript would be zeros, which the comparison above already
		// catches; named separately because that is the regression this
		// subtest was added for.
		if isZero(dst) {
			t.Fatal("mixHash produced zeros, so the hash was released before Sum")
		}
	})
}
