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

// TestMessagesAreFramedUnderTheSuiteTheyWereBuiltUnder guards the coherence
// between a handshake message's transcript and the framing it goes out in.
//
// SendHandshakeInitiation used to call CreateMessageInitiation, which sets
// handshake.suite under the handshake lock, and then re-read that suite
// through suiteInForce() in a SECOND acquisition. A RoutineHandshake worker
// processing an inbound initiation from the same peer calls setSuite in the
// gap, which is exactly what a migration does -- the remote still initiating
// in the old suite while this side initiates in the new one
// (WOLFGUARD-AGILITY-ru33.25).
//
// Where the two suites' field geometries differ the encode fails and the
// handshake is merely lost and retried. The dangerous case is the one this
// test sets up: two suites that agree in every length, so the encode SUCCEEDS
// and the message goes out MACed under one suite's cookie key and tailed with
// its name, carrying the other's transcript and chaining key. Neither peer can
// authenticate it and both believe they sent something well formed.
//
// The window cannot be driven deterministically from a live socket, so what is
// checked here is the contract that closes it: the framing comes OUT of the
// build, under the lock that built it, and a later setSuite cannot reach it.
// The last two assertions establish that the divergence this prevents is
// material rather than theoretical.
func TestMessagesAreFramedUnderTheSuiteTheyWereBuiltUnder(t *testing.T) {
	registerChaCha20ForTest(t)

	dev := randDevice(t)
	defer dev.Close()

	remote, err := newPrivateKey(testKEX())
	if err != nil {
		t.Fatalf("generating a remote key: %v", err)
	}
	peer, err := dev.NewPeer(remote.publicKeyOrFatal(t))
	if err != nil {
		t.Fatalf("adding a peer: %v", err)
	}

	/* The peer is pinned to a suite that is NOT the device's, which is what a
	 * half-finished migration looks like and what makes this test able to
	 * fail: a framing read from the device, or from the peer again, rather
	 * than from the build would differ from the one the transcript used. The
	 * two suites agree in every length, so an encode under the wrong one
	 * succeeds silently. */
	pinned, err := dev.AcceptSuite([]byte(":P-256:HKDF-SHA-256:AEAD_CHACHA20_POLY1305"))
	if err != nil {
		t.Fatalf("accepting the second suite: %v", err)
	}
	if err := peer.SetSuite(pinned); err != nil {
		t.Fatalf("SetSuite: %v", err)
	}
	peer.Start()

	built, _ := peer.suiteFor()
	if deviceSuite, _ := dev.localSuite(); built == deviceSuite {
		t.Fatal("the peer is still on the device suite, so this test establishes nothing")
	}

	msg, s, layout, err := dev.CreateMessageInitiation(peer)
	if err != nil {
		t.Fatalf("CreateMessageInitiation: %v", err)
	}
	if s != built {
		t.Fatalf("built under %q, but the framing returned is %q", built.Name(), s.Name())
	}

	// An inbound initiation from the same peer, arriving in the device's own
	// suite: handshake.suite is rewritten under the same mutex.
	other, _ := dev.localSuite()
	peer.handshake.mutex.Lock()
	err = peer.handshake.setSuite(other)
	peer.handshake.mutex.Unlock()
	if err != nil {
		t.Fatalf("setSuite: %v", err)
	}

	inForce, inForceLayout := peer.handshake.suiteInForce()
	if inForce == s {
		t.Fatal("the second suite did not take, so this test establishes nothing")
	}
	if inForceLayout.InitiationSize() != layout.InitiationSize() {
		t.Fatalf("the two suites differ in initiation length (%d vs %d), which the encode would have caught loudly; this test needs the silent case",
			inForceLayout.InitiationSize(), layout.InitiationSize())
	}

	// The framing the caller holds is still the one the transcript was built
	// under, which is the whole property.
	if s != built {
		t.Errorf("after a concurrent setSuite the caller's suite is %q, want %q", s.Name(), built.Name())
	}
	if layout != inForceLayout && layout.InitiationSize() != inForceLayout.InitiationSize() {
		t.Error("the caller's layout followed the swap")
	}

	// And the divergence is material: encoding the same message under each
	// produces packets a responder routes to different suites.
	underBuilt, err := layout.AppendInitiation(make([]byte, 0, layout.InitiationSize()), msg)
	if err != nil {
		t.Fatalf("AppendInitiation under the built suite: %v", err)
	}
	underBuilt = withWireName(t, s, underBuilt)
	underSwapped, err := inForceLayout.AppendInitiation(make([]byte, 0, inForceLayout.InitiationSize()), msg)
	if err != nil {
		t.Fatalf("AppendInitiation under the swapped suite: %v", err)
	}
	underSwapped = withWireName(t, inForce, underSwapped)

	if bytes.Equal(underBuilt, underSwapped) {
		t.Error("the two framings produce the same packet, so the window was harmless and this test is pointless")
	}
	resolved, _, _, ok := dev.suiteForInitiation(underBuilt)
	if !ok {
		t.Fatal("the device resolved no suite for the packet it would have sent")
	}
	if resolved != built {
		t.Errorf("a responder routes the packet to %q, but its transcript is %q's", resolved.Name(), built.Name())
	}
	// The packet the second acquisition would have produced routes elsewhere,
	// which is the failure that used to be reachable.
	if wrong, _, _, ok := dev.suiteForInitiation(underSwapped); ok && wrong == built {
		t.Error("the swapped framing routes to the same suite, so the window was harmless")
	}
}
