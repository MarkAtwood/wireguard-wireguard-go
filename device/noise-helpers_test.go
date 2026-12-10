/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"hash"
	"testing"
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
	err    error
}

func (c *closeCounter) Close() error {
	c.closes++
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
		return &countingCloser{Hash: inner, closed: &closed}, nil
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

type countingCloser struct {
	hash.Hash
	closed *int
}

func (c *countingCloser) Close() error {
	*c.closed++
	return nil
}
