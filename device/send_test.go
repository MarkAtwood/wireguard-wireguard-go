/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"testing"
)

// TestFrameSealedWidensWithoutCopying covers both ways the ciphertext can
// reach the datagram.
//
// The fast path is the one that matters for throughput: RoutineEncryption
// seals with the buffer's content offset as its destination, so the ciphertext
// is already in place and framing it is a bounds change. The old code appended
// the packet onto itself there, a full-packet memmove whose source and
// destination were the same bytes (WOLFGUARD-AGILITY-ru33.1).
//
// The fallback is the one that must not be dropped: cipher.AEAD permits a
// backend to encrypt in place but does not require it, and suitewolf went
// through a scratch buffer until jd8h.7. A backend that returns a fresh slice
// has to be copied in, or the header-inclusive slice would carry whatever the
// buffer pool last left in those bytes out onto the wire.
//
// The oracle is held separately from the buffer in both cases: the expected
// datagram is built from a copy of the header and a copy of the ciphertext
// taken before frameSealed runs, so a frame that lost or duplicated bytes
// cannot match.
func TestFrameSealedWidensWithoutCopying(t *testing.T) {
	const payload = 1436 // an MTU-sized packet plus a 16 byte tag

	header := make([]byte, MessageTransportHeaderSize)
	for i := range header {
		header[i] = byte(0xa0 + i)
	}
	ciphertext := make([]byte, payload)
	for i := range ciphertext {
		ciphertext[i] = byte(i*31 + 7)
	}
	want := append(append([]byte(nil), header...), ciphertext...)

	t.Run("in place, where the backend honoured the aliasing", func(t *testing.T) {
		var buffer [MaxMessageSize]byte
		// Poison the whole buffer first, so a frame that fails to cover the
		// ciphertext shows up as poison rather than as zeros.
		for i := range buffer {
			buffer[i] = 0xee
		}
		copy(buffer[:], header)
		sealed := buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+payload]
		copy(sealed, ciphertext)

		got := frameSealed(&buffer, sealed)
		if !bytes.Equal(got, want) {
			t.Fatalf("frame is %d bytes starting %x, want %d starting %x",
				len(got), got[:8], len(want), want[:8])
		}
		// No copy: the result must be the buffer itself, not a duplicate.
		if &got[0] != &buffer[0] {
			t.Error("frameSealed copied a ciphertext that was already in place")
		}
	})

	t.Run("copied, where the backend returned a fresh slice", func(t *testing.T) {
		var buffer [MaxMessageSize]byte
		for i := range buffer {
			buffer[i] = 0xee
		}
		copy(buffer[:], header)
		// A separately allocated ciphertext, which is what a backend that
		// declines the in-place optimization hands back.
		sealed := append([]byte(nil), ciphertext...)

		got := frameSealed(&buffer, sealed)
		if !bytes.Equal(got, want) {
			t.Fatalf("frame is %d bytes starting %x, want %d starting %x",
				len(got), got[:8], len(want), want[:8])
		}
		// And the poison is gone, i.e. it really was copied in rather than
		// the bounds merely widened over stale pool contents.
		if bytes.Contains(got[MessageTransportHeaderSize:], []byte{0xee, 0xee, 0xee, 0xee}) {
			t.Error("the framed datagram still carries buffer-pool contents")
		}
	})

	t.Run("an empty seal frames to the header alone", func(t *testing.T) {
		var buffer [MaxMessageSize]byte
		copy(buffer[:], header)
		got := frameSealed(&buffer, nil)
		if !bytes.Equal(got, header) {
			t.Errorf("frame is %x, want the header %x", got, header)
		}
	})
}
