/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/wire"
)

func TestCookieMAC1(t *testing.T) {
	// setup generator / checker

	var (
		generator CookieGenerator
		checker   CookieChecker
	)

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKeyOrFatal(t)

	generator.Init(pk)
	checker.Init(pk)

	/* The suite supplies the MAC and its length. The byte arrays below are
	 * INPUT messages whose mac1 and mac2 slots AddMacs overwrites, so this
	 * test establishes that the generator and the checker agree with each
	 * other over a range of message lengths -- not that either produces the
	 * deployed suite's bytes. The bytes themselves are pinned against an
	 * external oracle by TestCookieMACsAgainstExternalVectors below. */
	s := testLegacySuite(t)

	// check mac1

	src := []byte{192, 168, 13, 37, 10, 10, 10}

	checkMAC1 := func(msg []byte) {
		if err := generator.AddMacs(s, msg); err != nil {
			t.Fatal("AddMacs:", err)
		}
		if !checker.CheckMAC1(s, msg) {
			t.Fatal("MAC1 generation/verification failed")
		}
		/* False because this checker has issued no cookie, so its mac2
		 * secret is still the zero time and CheckMAC2 returns at its
		 * staleness check. It is a statement about the state, not a check of
		 * the mac2 construction; TestCookieMACsAgainstExternalVectors and the
		 * CreateReply round trip below cover that. */
		if checker.CheckMAC2(s, msg, src) {
			t.Fatal("mac2 verified against a checker that has issued no cookie")
		}
	}

	checkMAC1([]byte{
		0x99, 0xbb, 0xa5, 0xfc, 0x99, 0xaa, 0x83, 0xbd,
		0x7b, 0x00, 0xc5, 0x9a, 0x4c, 0xb9, 0xcf, 0x62,
		0x40, 0x23, 0xf3, 0x8e, 0xd8, 0xd0, 0x62, 0x64,
		0x5d, 0xb2, 0x80, 0x13, 0xda, 0xce, 0xc6, 0x91,
		0x61, 0xd6, 0x30, 0xf1, 0x32, 0xb3, 0xa2, 0xf4,
		0x7b, 0x43, 0xb5, 0xa7, 0xe2, 0xb1, 0xf5, 0x6c,
		0x74, 0x6b, 0xb0, 0xcd, 0x1f, 0x94, 0x86, 0x7b,
		0xc8, 0xfb, 0x92, 0xed, 0x54, 0x9b, 0x44, 0xf5,
		0xc8, 0x7d, 0xb7, 0x8e, 0xff, 0x49, 0xc4, 0xe8,
		0x39, 0x7c, 0x19, 0xe0, 0x60, 0x19, 0x51, 0xf8,
		0xe4, 0x8e, 0x02, 0xf1, 0x7f, 0x1d, 0xcc, 0x8e,
		0xb0, 0x07, 0xff, 0xf8, 0xaf, 0x7f, 0x66, 0x82,
		0x83, 0xcc, 0x7c, 0xfa, 0x80, 0xdb, 0x81, 0x53,
		0xad, 0xf7, 0xd8, 0x0c, 0x10, 0xe0, 0x20, 0xfd,
		0xe8, 0x0b, 0x3f, 0x90, 0x15, 0xcd, 0x93, 0xad,
		0x0b, 0xd5, 0x0c, 0xcc, 0x88, 0x56, 0xe4, 0x3f,
	})

	checkMAC1([]byte{
		0x33, 0xe7, 0x2a, 0x84, 0x9f, 0xff, 0x57, 0x6c,
		0x2d, 0xc3, 0x2d, 0xe1, 0xf5, 0x5c, 0x97, 0x56,
		0xb8, 0x93, 0xc2, 0x7d, 0xd4, 0x41, 0xdd, 0x7a,
		0x4a, 0x59, 0x3b, 0x50, 0xdd, 0x7a, 0x7a, 0x8c,
		0x9b, 0x96, 0xaf, 0x55, 0x3c, 0xeb, 0x6d, 0x0b,
		0x13, 0x0b, 0x97, 0x98, 0xb3, 0x40, 0xc3, 0xcc,
		0xb8, 0x57, 0x33, 0x45, 0x6e, 0x8b, 0x09, 0x2b,
		0x81, 0x2e, 0xd2, 0xb9, 0x66, 0x0b, 0x93, 0x05,
	})

	// exchange cookie reply

	func() {
		msg := []byte{
			0x6d, 0xd7, 0xc3, 0x2e, 0xb0, 0x76, 0xd8, 0xdf,
			0x30, 0x65, 0x7d, 0x62, 0x3e, 0xf8, 0x9a, 0xe8,
			0xe7, 0x3c, 0x64, 0xa3, 0x78, 0x48, 0xda, 0xf5,
			0x25, 0x61, 0x28, 0x53, 0x79, 0x32, 0x86, 0x9f,
			0xa0, 0x27, 0x95, 0x69, 0xb6, 0xba, 0xd0, 0xa2,
			0xf8, 0x68, 0xea, 0xa8, 0x62, 0xf2, 0xfd, 0x1b,
			0xe0, 0xb4, 0x80, 0xe5, 0x6b, 0x3a, 0x16, 0x9e,
			0x35, 0xf6, 0xa8, 0xf2, 0x4f, 0x9a, 0x7b, 0xe9,
			0x77, 0x0b, 0xc2, 0xb4, 0xed, 0xba, 0xf9, 0x22,
			0xc3, 0x03, 0x97, 0x42, 0x9f, 0x79, 0x74, 0x27,
			0xfe, 0xf9, 0x06, 0x6e, 0x97, 0x3a, 0xa6, 0x8f,
			0xc9, 0x57, 0x0a, 0x54, 0x4c, 0x64, 0x4a, 0xe2,
			0x4f, 0xa1, 0xce, 0x95, 0x9b, 0x23, 0xa9, 0x2b,
			0x85, 0x93, 0x42, 0xb0, 0xa5, 0x53, 0xed, 0xeb,
			0x63, 0x2a, 0xf1, 0x6d, 0x46, 0xcb, 0x2f, 0x61,
			0x8c, 0xe1, 0xe8, 0xfa, 0x67, 0x20, 0x80, 0x6d,
		}
		if err := generator.AddMacs(s, msg); err != nil {
			t.Fatal("AddMacs:", err)
		}
		reply, err := checker.CreateReply(s, msg, 1377, src)
		if err != nil {
			t.Fatal("Failed to create cookie reply:", err)
		}
		if !generator.ConsumeReply(s, reply) {
			t.Fatal("Failed to consume cookie reply")
		}
	}()

	// check mac2

	checkMAC2 := func(msg []byte) {
		if err := generator.AddMacs(s, msg); err != nil {
			t.Fatal("AddMacs:", err)
		}

		if !checker.CheckMAC1(s, msg) {
			t.Fatal("MAC1 generation/verification failed")
		}
		if !checker.CheckMAC2(s, msg, src) {
			t.Fatal("MAC2 generation/verification failed")
		}

		msg[5] ^= 0x20

		if checker.CheckMAC1(s, msg) {
			t.Fatal("MAC1 generation/verification failed")
		}
		if checker.CheckMAC2(s, msg, src) {
			t.Fatal("MAC2 generation/verification failed")
		}

		msg[5] ^= 0x20

		srcBad1 := []byte{192, 168, 13, 37, 40, 1}
		if checker.CheckMAC2(s, msg, srcBad1) {
			t.Fatal("MAC2 generation/verification failed")
		}

		srcBad2 := []byte{192, 168, 13, 38, 40, 1}
		if checker.CheckMAC2(s, msg, srcBad2) {
			t.Fatal("MAC2 generation/verification failed")
		}
	}

	checkMAC2([]byte{
		0x03, 0x31, 0xb9, 0x9e, 0xb0, 0x2a, 0x54, 0xa3,
		0xc1, 0x3f, 0xb4, 0x96, 0x16, 0xb9, 0x25, 0x15,
		0x3d, 0x3a, 0x82, 0xf9, 0x58, 0x36, 0x86, 0x3f,
		0x13, 0x2f, 0xfe, 0xb2, 0x53, 0x20, 0x8c, 0x3f,
		0xba, 0xeb, 0xfb, 0x4b, 0x1b, 0x22, 0x02, 0x69,
		0x2c, 0x90, 0xbc, 0xdc, 0xcf, 0xcf, 0x85, 0xeb,
		0x62, 0x66, 0x6f, 0xe8, 0xe1, 0xa6, 0xa8, 0x4c,
		0xa0, 0x04, 0x23, 0x15, 0x42, 0xac, 0xfa, 0x38,
	})

	checkMAC2([]byte{
		0x0e, 0x2f, 0x0e, 0xa9, 0x29, 0x03, 0xe1, 0xf3,
		0x24, 0x01, 0x75, 0xad, 0x16, 0xa5, 0x66, 0x85,
		0xca, 0x66, 0xe0, 0xbd, 0xc6, 0x34, 0xd8, 0x84,
		0x09, 0x9a, 0x58, 0x14, 0xfb, 0x05, 0xda, 0xf5,
		0x90, 0xf5, 0x0c, 0x4e, 0x22, 0x10, 0xc9, 0x85,
		0x0f, 0xe3, 0x77, 0x35, 0xe9, 0x6b, 0xc2, 0x55,
		0x32, 0x46, 0xae, 0x25, 0xe0, 0xe3, 0x37, 0x7a,
		0x4b, 0x71, 0xcc, 0xfc, 0x91, 0xdf, 0xd6, 0xca,
		0xfe, 0xee, 0xce, 0x3f, 0x77, 0xa2, 0xfd, 0x59,
		0x8e, 0x73, 0x0a, 0x8d, 0x5c, 0x24, 0x14, 0xca,
		0x38, 0x91, 0xb8, 0x2c, 0x8c, 0xa2, 0x65, 0x7b,
		0xbc, 0x49, 0xbc, 0xb5, 0x58, 0xfc, 0xe3, 0xd7,
		0x02, 0xcf, 0xf7, 0x4c, 0x60, 0x91, 0xed, 0x55,
		0xe9, 0xf9, 0xfe, 0xd1, 0x44, 0x2c, 0x75, 0xf2,
		0xb3, 0x5d, 0x7b, 0x27, 0x56, 0xc0, 0x48, 0x4f,
		0xb0, 0xba, 0xe4, 0x7d, 0xd0, 0xaa, 0xcd, 0x3d,
		0xe3, 0x50, 0xd2, 0xcf, 0xb9, 0xfa, 0x4b, 0x2d,
		0xc6, 0xdf, 0x3b, 0x32, 0x98, 0x45, 0xe6, 0x8f,
		0x1c, 0x5c, 0xa2, 0x20, 0x7d, 0x1c, 0x28, 0xc2,
		0xd4, 0xa1, 0xe0, 0x21, 0x52, 0x8f, 0x1c, 0xd0,
		0x62, 0x97, 0x48, 0xbb, 0xf4, 0xa9, 0xcb, 0x35,
		0xf2, 0x07, 0xd3, 0x50, 0xd8, 0xa9, 0xc5, 0x9a,
		0x0f, 0xbd, 0x37, 0xaf, 0xe1, 0x45, 0x19, 0xee,
		0x41, 0xf3, 0xf7, 0xe5, 0xe0, 0x30, 0x3f, 0xbe,
		0x3d, 0x39, 0x64, 0x00, 0x7a, 0x1a, 0x51, 0x5e,
		0xe1, 0x70, 0x0b, 0xb9, 0x77, 0x5a, 0xf0, 0xc4,
		0x8a, 0xa1, 0x3a, 0x77, 0x1a, 0xe0, 0xc2, 0x06,
		0x91, 0xd5, 0xe9, 0x1c, 0xd3, 0xfe, 0xab, 0x93,
		0x1a, 0x0a, 0x4c, 0xbb, 0xf0, 0xff, 0xdc, 0xaa,
		0x61, 0x73, 0xcb, 0x03, 0x4b, 0x71, 0x68, 0x64,
		0x3d, 0x82, 0x31, 0x41, 0xd7, 0x8b, 0x22, 0x7b,
		0x7d, 0xa1, 0xd5, 0x85, 0x6d, 0xf0, 0x1b, 0xaa,
	})
}

// TestCookieRejectsMessagesTooShortForItsMACs covers the only behaviour the
// suite-sized cookie MACs added that the deployed code did not have.
//
// Every offset in cookie.go is measured backwards from the end of the packet,
// so a message that cannot hold the suite's two MAC fields would slice out of
// range. The deployed code had no such check and panicked.
//
// No production caller can reach the guard. receive.go settles the suite from
// the packet's length before any MAC is touched, so a packet arriving at
// CheckMAC1 is exactly an InitiationSize or ResponseSize, both of which are
// 8 or 12 header bytes plus a key and ciphertext beyond their two MAC fields;
// AddMacs is only ever handed a buffer the layout has just sized. The guard is
// kept because these are exported methods whose length precondition cannot be
// stated in their signatures, and what it prevents is a panic in a receive
// goroutine rather than a dropped packet. Asserting it here is what stops it
// being untested code: a future caller added without the length dispatch is
// rejected, not fatal.
func TestCookieRejectsMessagesTooShortForItsMACs(t *testing.T) {
	s := testLegacySuite(t)
	macSize := s.NewHash().Size()

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKeyOrFatal(t)

	var (
		generator CookieGenerator
		checker   CookieChecker
	)
	generator.Init(pk)
	checker.Init(pk)

	src := []byte{192, 168, 13, 37}

	/* Issue a cookie first, so the checker holds a current mac2 secret.
	 *
	 * Without this the CheckMAC2 assertion below establishes nothing. Init
	 * leaves mac2.secretSet at the zero time, so time.Since is about two
	 * thousand years and CheckMAC2 returns at its staleness check -- which
	 * means the length guard could be DELETED and the subtests would stay
	 * green. With a fresh secret the guard is load-bearing: for a 0 or 1 byte
	 * message smac2 is negative, and msg[:smac2] panics without it
	 * (WOLFGUARD-AGILITY-ru33.55). */
	warm := make([]byte, 2*macSize+MinTransportOverhead)
	if _, err := checker.CreateReply(s, warm, 1, src); err != nil {
		t.Fatalf("issuing a cookie to make the mac2 secret current: %v", err)
	}
	checker.RLock()
	fresh := time.Since(checker.mac2.secretSet) <= CookieRefreshTime
	checker.RUnlock()
	if !fresh {
		t.Fatal("the mac2 secret is still stale, so CheckMAC2 would return before its length guard")
	}

	for _, n := range []int{0, 1, macSize, 2*macSize - 1} {
		t.Run(strconv.Itoa(n)+" bytes", func(t *testing.T) {
			msg := make([]byte, n)
			if err := generator.AddMacs(s, msg); err == nil {
				t.Error("AddMacs accepted a message too short for two mac fields")
			}
			if checker.CheckMAC1(s, msg) {
				t.Error("CheckMAC1 accepted a message too short for two mac fields")
			}
			if checker.CheckMAC2(s, msg, src) {
				t.Error("CheckMAC2 accepted a message too short for two mac fields")
			}
			if _, err := checker.CreateReply(s, msg, 1, src); err == nil {
				t.Error("CreateReply accepted a message too short for two mac fields")
			}
		})
	}

	// The boundary is admissible rather than rejected: two MAC fields and
	// nothing else is the shortest message the offsets can describe, and the
	// shortest vector above is exactly that length.
	exact := make([]byte, 2*macSize)
	if err := generator.AddMacs(s, exact); err != nil {
		t.Errorf("AddMacs refused a message of exactly two mac fields: %v", err)
	}
	if !checker.CheckMAC1(s, exact) {
		t.Error("CheckMAC1 rejected a message of exactly two mac fields")
	}
}

// testSuite resolves a suite by handshake name the way a device does, so it
// carries its name, its precomputed initial state and its layout.
func testSuite(tb testing.TB, name string) (*suite.Suite, wire.Layout) {
	tb.Helper()

	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		tb.Fatalf("initSuites: %v", err)
	}
	s, err := device.AcceptSuite([]byte(name))
	if err != nil {
		tb.Fatalf("accepting %q: %v", name, err)
	}
	layout, err := wire.LayoutFor(s)
	if err != nil {
		tb.Fatalf("LayoutFor %q: %v", name, err)
	}
	return s, layout
}

// TestCookieReplyIsFramedAndSealedBySuite runs a cookie reply end to end under
// two suites whose AEADs differ.
//
// Before this the reply was a fixed 72 bytes sealed with AES-GCM called
// directly, so a suite naming ChaCha20-Poly1305 had its cookie encrypted with
// a cipher its name did not mention, which is the defect the transport phase
// had before the suite drove it. The deployed suite must still produce exactly
// 72 bytes, or a reply stops being recognised in the field.
//
// The oracle for the cookie surviving the AEAD is not the reply itself. The
// generator opens the reply and MACs with what it recovered; the checker
// recomputes the cookie from its own rotating secret and verifies that MAC. The
// checker never sees the generator's copy, so mac2 verifying is two
// independent derivations of the cookie meeting.
func TestCookieReplyIsFramedAndSealedBySuite(t *testing.T) {
	registerChaCha20ForTest(t)

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKeyOrFatal(t)
	src := []byte{192, 168, 13, 37}

	for _, c := range []struct {
		label     string
		name      string
		wantReply int
		wantNonce int
	}{
		{"deployed", LegacyHandshakeName, 72, 16},
		// 96 = 4 + 4 + 24 + (48 + 16). The nonce is 24 because a cookie reply
		// is sealed with XChaCha20-Poly1305 where the handshake uses
		// ChaCha20-Poly1305 at 12, and the cookie is 48 because it is a MAC
		// output and this suite's MAC is SHA-384.
		{"chacha20", chachaSuiteName, 96, 24},
		// 88 = 4 + 4 + 16 + (48 + 16): AES-GCM nonce 16, a 48-byte SHA-384
		// cookie, a 16-byte GCM tag. The deployed agile suite, and the only
		// create -> consume -> CheckMAC2 round trip run under AES-GCM at a
		// SHA-384 width. What this row alone pins:
		//   - WOLFGUARD-AGILITY-6ytx.55: the reply is 88 bytes with a 16-byte
		//     nonce, the number the kernel frames, not the 72 Go and Rust once
		//     pinned for every suite. The chacha20 row above is 96/24 (XChaCha),
		//     so this is the only row that fixes 88.
		//   - WOLFGUARD-AGILITY-ru33.71: ConsumeReply slices the cookie out of
		//     the 88-byte reply; the round trip closing with CheckMAC2 is what
		//     exercises that slice at this layout. Verified to fail: a seal-time
		//     AAD transposition leaves ConsumeReply unable to open the reply.
		//   - WOLFGUARD-AGILITY-3wbj: that AES-256-GCM takes the 48-byte SHA-384
		//     digest cut to 32 and seals with it. The 48->32 cut itself is now
		//     guarded one layer up by exactKey (ru33.59), which refuses a
		//     mismatched key for ANY cipher, so chacha20 catches that too; this
		//     row adds that AES-GCM specifically accepts the truncated key and
		//     completes the reply, which 3wbj's wc_AesGcmSetKey once refused.
		{"sha384-aesgcm", sha384SuiteName, 88, 16},
	} {
		t.Run(c.label, func(t *testing.T) {
			s, layout := testSuite(t, c.name)

			var (
				generator CookieGenerator
				checker   CookieChecker
			)
			generator.Init(pk)
			checker.Init(pk)

			/* An initiation-shaped message, MAC'd so the generator holds the
			 * mac1 the reply is bound to. */
			msg := make([]byte, layout.InitiationSize())
			if err := generator.AddMacs(s, msg); err != nil {
				t.Fatalf("AddMacs: %v", err)
			}
			if checker.CheckMAC2(s, msg, src) {
				t.Fatal("mac2 verified before any cookie had been issued")
			}

			const sender = uint32(0x01020304)
			reply, err := checker.CreateReply(s, msg, sender, src)
			if err != nil {
				t.Fatalf("CreateReply: %v", err)
			}
			if got := len(reply.Nonce); got != c.wantNonce {
				t.Errorf("the reply's nonce is %d bytes, the suite's COOKIE aead takes %d", got, c.wantNonce)
			}

			packet, err := layout.AppendCookieReply(nil, reply)
			if err != nil {
				t.Fatalf("AppendCookieReply: %v", err)
			}
			if len(packet) != c.wantReply {
				t.Errorf("the encoded reply is %d bytes, want %d", len(packet), c.wantReply)
			}

			/* Decoded the way the receive path decodes it: the index out of the
			 * bytes alone, then the body under the peer's layout. */
			if got, ok := wire.CookieReplyReceiver(packet); !ok || got != sender {
				t.Errorf("CookieReplyReceiver = %d, %v; want %d, true", got, ok, sender)
			}
			decoded, err := layout.ParseCookieReply(packet)
			if err != nil {
				t.Fatalf("ParseCookieReply: %v", err)
			}

			if !generator.ConsumeReply(s, decoded) {
				t.Fatal("the initiator could not open the cookie reply")
			}

			if err := generator.AddMacs(s, msg); err != nil {
				t.Fatalf("AddMacs after the cookie: %v", err)
			}
			if !checker.CheckMAC2(s, msg, src) {
				t.Error("mac2 does not verify under the cookie the reply carried")
			}
		})
	}

	/* A reply sealed under one suite must not open under another. What
	 * separates them is the encryption key, derived with the suite's own hash,
	 * and that is why a reply is routed by the index it carries rather than by
	 * anything suite-dependent in the packet.
	 *
	 * This case used to require the two suites to frame IDENTICAL replies, on
	 * the grounds that a length collision is what makes routing by length
	 * impossible. That precondition can no longer be met and the requirement
	 * is dropped rather than worked around: once the cookie follows the MAC,
	 * every registered KDF gives a different MAC length, 32, 48 and 16, so no
	 * two suites frame the same reply at all. Legacy is 72, SHA-384 is 88 and
	 * stock is 64.
	 *
	 * Routing by index stays right, and is NOT merely belt and braces. The
	 * uniqueness above is a coincidence of the primitives registered today,
	 * not a property of the protocol: two suites differing only in key
	 * exchange would frame identical replies, since a public key does not
	 * appear in one. Depending on the coincidence is the guessing this design
	 * removed. */
	t.Run("a reply does not open under another suite", func(t *testing.T) {
		a, aLayout := testSuite(t, LegacyHandshakeName)
		b, _ := testSuite(t, sha384SuiteName)

		var (
			generator CookieGenerator
			checker   CookieChecker
		)
		generator.Init(pk)
		checker.Init(pk)

		msg := make([]byte, aLayout.InitiationSize())
		if err := generator.AddMacs(a, msg); err != nil {
			t.Fatalf("AddMacs: %v", err)
		}
		reply, err := checker.CreateReply(a, msg, 7, src)
		if err != nil {
			t.Fatalf("CreateReply: %v", err)
		}

		if generator.ConsumeReply(b, reply) {
			t.Error("a reply sealed under one suite opened under another")
		}
		if !generator.ConsumeReply(a, reply) {
			t.Error("the same reply did not open under its own suite either, so the check above proves nothing")
		}
	})
}

// TestCookieStateIsClearedOnASuiteChange covers the mac2 state that belongs to
// the suite a peer has just left.
//
// The keys beside it are cached per suite, but the cookie and lastMAC1 were
// single values shared across every suite the generator ever used. Carried
// across a change, each produces a syntactically valid wrong answer rather
// than an error: AddMacs keys mac2 with the previous suite's cookie and asks
// for the new suite's width, which HMAC and keyed BLAKE2s both accept, and
// ConsumeReply passes the previous suite's mac1 as the AEAD's additional data.
func TestCookieStateIsClearedOnASuiteChange(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	second, err := device.AcceptSuite([]byte(sha384SuiteName))
	if err != nil {
		t.Fatalf("accepting a second suite: %v", err)
	}

	peerSK, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a peer identity: %v", err)
	}
	peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
	if err != nil {
		t.Fatalf("NewPeer: %v", err)
	}

	// Plant the state a completed cookie exchange would have left.
	plant := func() {
		peer.cookieGenerator.Lock()
		peer.cookieGenerator.mac2.cookie = bytes.Repeat([]byte{0xAB}, 32)
		peer.cookieGenerator.mac2.cookieSet = time.Now()
		peer.cookieGenerator.mac2.hasLastMAC1 = true
		peer.cookieGenerator.mac2.lastMAC1 = bytes.Repeat([]byte{0xCD}, 32)
		peer.cookieGenerator.Unlock()
	}
	stale := func(t *testing.T, what string) {
		t.Helper()
		peer.cookieGenerator.RLock()
		defer peer.cookieGenerator.RUnlock()
		if peer.cookieGenerator.mac2.cookie != nil {
			t.Errorf("%s: the previous suite's cookie survived", what)
		}
		if !peer.cookieGenerator.mac2.cookieSet.IsZero() {
			t.Errorf("%s: cookieSet survived, so the stale cookie would still be considered fresh", what)
		}
		if peer.cookieGenerator.mac2.hasLastMAC1 || peer.cookieGenerator.mac2.lastMAC1 != nil {
			t.Errorf("%s: the previous suite's mac1 survived as the reply's additional data", what)
		}
	}

	t.Run("SetSuite clears it", func(t *testing.T) {
		plant()
		if err := peer.SetSuite(second); err != nil {
			t.Fatalf("SetSuite: %v", err)
		}
		stale(t, "after SetSuite")
	})

	t.Run("Init clears it, so a re-key does not keep the old identity's mac1", func(t *testing.T) {
		plant()
		peer.cookieGenerator.Init(peerSK.publicKeyOrFatal(t))
		stale(t, "after Init")
	})

	t.Run("ReplaceSuites clears it when it unpins", func(t *testing.T) {
		if err := peer.SetSuite(second); err != nil {
			t.Fatalf("SetSuite: %v", err)
		}
		plant()
		device.ReplaceSuites()
		stale(t, "after ReplaceSuites")
	})

	t.Run("setting the same suite again leaves a live cookie alone", func(t *testing.T) {
		// The reset is for a CHANGE. Discarding a valid cookie on every
		// re-apply of the same configuration would cost a round trip under
		// load for no reason.
		/* Re-accept first: the previous subtest ran ReplaceSuites, which
		 * emptied the accept set, and SetSuite now refuses a suite the device
		 * does not accept. */
		again, err := device.AcceptSuite([]byte(sha384SuiteName))
		if err != nil {
			t.Fatalf("re-accepting: %v", err)
		}
		if err := peer.SetSuite(again); err != nil {
			t.Fatalf("pinning the re-accepted suite: %v", err)
		}
		second = again
		plant()
		if err := peer.SetSuite(second); err != nil {
			t.Fatalf("SetSuite with the same suite: %v", err)
		}
		peer.cookieGenerator.RLock()
		kept := peer.cookieGenerator.mac2.cookie != nil
		peer.cookieGenerator.RUnlock()
		if !kept {
			t.Error("re-pinning the same suite discarded a live cookie")
		}
	})
}

// cookiePanicSuite builds a suite whose COOKIE AEAD cannot encrypt while
// everything else works, which is the shape a libwolfssl without
// --enable-xchacha produces: go-wolfssl guards HAVE_XCHACHA separately from
// the HAVE_CHACHA that gates the handshake and transport AEAD, so the stock
// suite comes up fully functional and only its cookie reply cannot be sealed.
type cookiePanicAEAD struct{ cipher.AEAD }

func (cookiePanicAEAD) NonceSize() int { return 24 }
func (cookiePanicAEAD) Overhead() int  { return 16 }
func (cookiePanicAEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	panic("suitewolfstock: XChaCha20-Poly1305 seal failed: NOT_COMPILED_IN")
}

// TestACookieAEADThatCannotSealIsRefusedNotFatal covers a full remote DoS.
//
// CreateReply's Seal runs in RoutineHandshake, a goroutine with no recover, so
// a wolfCrypt failure there exits the process. The whole path is
// pre-authentication: mac1 is keyed on this device's PUBLIC static key, so any
// off-path sender computes it with no key material, and mac2 must fail before
// a sender holds a cookie. So an unauthenticated sender that knows the public
// key floods the device into under-load and the first cookie reply kills the
// daemon.
//
// The cookie AEAD was also the one role never trial-sealed: wire.LayoutFor
// constructs it but reads only NonceSize and Overhead, which are pure-Go
// constants that succeed with no algorithm compiled in, and
// checkTransportAEAD's trial covers NewAEAD only.
func TestACookieAEADThatCannotSealIsRefusedNotFatal(t *testing.T) {
	probe := randDevice(t)
	base, ok := probe.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	probe.Close()

	t.Run("such a suite is refused at acceptance", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()

		crafted := *base
		crafted.NewCookieAEAD = func(key []byte) (cipher.AEAD, error) {
			return cookiePanicAEAD{}, nil
		}

		device.suites.Lock()
		_, err := device.accept(&crafted)
		device.suites.Unlock()
		if err == nil {
			t.Fatal("a suite whose cookie AEAD cannot seal was accepted, so a flood would kill the daemon")
		}
		if !strings.Contains(err.Error(), "cannot encrypt") {
			t.Errorf("error %q does not say the cookie aead cannot encrypt", err)
		}
	})

	t.Run("CreateReply refuses rather than unwinding the worker", func(t *testing.T) {
		// Defence in depth: even reached directly, the reply is dropped and
		// the goroutine survives.
		crafted := *base
		crafted.NewCookieAEAD = func(key []byte) (cipher.AEAD, error) {
			return cookiePanicAEAD{}, nil
		}

		var checker CookieChecker
		var pk NoisePublicKey
		raw := make([]byte, 65)
		raw[0] = 4
		if err := pk.SetBytes(raw); err != nil {
			t.Fatalf("building a public key: %v", err)
		}
		checker.Init(pk)

		msg := make([]byte, 148)
		reply, err := checker.CreateReply(&crafted, msg, 1, []byte{10, 0, 0, 1, 0, 80})
		if err == nil {
			t.Fatal("CreateReply returned no error for a cookie AEAD that panics")
		}
		if reply != nil {
			t.Error("CreateReply returned a reply alongside an error")
		}
		/* Matched by identity, which no test did before. All three
		 * Seal-panic recover sites exist for one condition and this one used
		 * to wrap it in errNoSuite -- documented as a peer being given no
		 * suite to use, which points an operator at the configuration when
		 * the suite is present and correct and the cipher inside it is what
		 * failed. errAEADConstruction is the sentinel the log-level
		 * classifier matches on (WOLFGUARD-AGILITY-ru33.12). */
		if !errors.Is(err, errAEADConstruction) {
			t.Errorf("error %v does not wrap errAEADConstruction", err)
		}
		if errors.Is(err, errNoSuite) {
			t.Errorf("error %v is reported as a missing suite, but the suite is present and its cipher failed", err)
		}
	})

	t.Run("a working cookie AEAD is still accepted", func(t *testing.T) {
		// The trial must not refuse every suite, or no device would serve.
		device := randDevice(t)
		defer device.Close()
		if _, err := device.AcceptSuite([]byte(sha384SuiteName)); err != nil {
			t.Fatalf("a working suite was refused: %v", err)
		}
	})
}

// TestCookieMACsAgainstExternalVectors pins the mac1 and mac2 CONSTRUCTIONS
// against values computed outside this project.
//
// TestCookieMAC1 above runs the generator against the checker, which
// establishes that the two agree with each other and nothing more: both route
// through the same cookieLabelHash and the same fieldMAC, so a wrong label
// string, a wrong key derivation, or a keyed MAC and an HMAC substituted for
// one another would leave both halves agreeing on the wrong answer. Every Go
// test would pass and every deployed peer would reject every initiation, which
// is the shape cookie.go's own header comment names as "what made the bug
// invisible" (WOLFGUARD-AGILITY-ru33.53).
//
// The vectors come from oracles/cookie-mac-oracle.py: Python's hashlib and
// hmac for SHA-256 and HMAC-SHA-256, and pyca/cryptography for the P-256
// point. None of those is wolfCrypt and none of them is this project, so this
// is an independent oracle rather than a second copy of the code under test.
//
// The secret and the cookie are written straight into the unexported fields
// because they are normally DRBG output, and a vector cannot be pinned against
// a fresh random value. Everything derived FROM them is the suite's own work.
func TestCookieMACsAgainstExternalVectors(t *testing.T) {
	s := testLegacySuite(t)

	// The oracle computed these for a 32-byte MAC. If a rebase changed the
	// deployed suite's MAC width, the vectors describe a different suite and
	// must be regenerated rather than silently compared at the wrong offsets.
	if s.MACSize != len(cookieWantMAC1) {
		t.Fatalf("the deployed suite's mac is %d bytes, the vectors are for %d: regenerate them with oracles/cookie-mac-oracle.py",
			s.MACSize, len(cookieWantMAC1))
	}

	var pk NoisePublicKey
	if err := pk.SetBytes(cookiePK[:]); err != nil {
		t.Fatal("SetBytes:", err)
	}

	var (
		generator CookieGenerator
		checker   CookieChecker
	)
	generator.Init(pk)
	checker.Init(pk)

	// Init resets the mac2 state, so the fixed values go in afterwards.
	generator.mac2.cookie = append(generator.mac2.cookie[:0], cookieWantCookie[:]...)
	generator.mac2.cookieSet = time.Now()
	checker.mac2.secret = cookieSecretVector
	checker.mac2.secretSet = time.Now()

	msg := append([]byte(nil), cookieMsgVector[:]...)
	smac2 := len(msg) - s.MACSize
	smac1 := smac2 - s.MACSize

	if err := generator.AddMacs(s, msg); err != nil {
		t.Fatal("AddMacs:", err)
	}

	if got := msg[smac1:smac2]; !bytes.Equal(got, cookieWantMAC1[:]) {
		t.Errorf("mac1 = %x, want %x", got, cookieWantMAC1[:])
	}
	if got := msg[smac2:]; !bytes.Equal(got, cookieWantMAC2[:]) {
		t.Errorf("mac2 = %x, want %x", got, cookieWantMAC2[:])
	}

	// The checker derives the cookie itself from the secret and the source
	// address. Pinning that separately is what makes the mac2 vector above a
	// check of the construction and not just of one opaque key.
	cookie, err := checker.cookie(s, cookieSrcVector[:])
	if err != nil {
		t.Fatal("cookie:", err)
	}
	if !bytes.Equal(cookie, cookieWantCookie[:]) {
		t.Errorf("cookie = %x, want %x", cookie, cookieWantCookie[:])
	}

	// The cookie reply's AEAD key shares cookieLabelHash with mac1 but uses
	// the other label, so a swapped pair of labels needs both pinned to show.
	keys, err := checker.keys(s)
	if err != nil {
		t.Fatal("keys:", err)
	}
	if !bytes.Equal(keys.encryption, cookieWantEncryptionKey[:]) {
		t.Errorf("cookie encryption key = %x, want %x", keys.encryption, cookieWantEncryptionKey[:])
	}

	// And the checker accepts what the generator wrote, so the two agree with
	// each other AND with the external bytes, not merely with each other.
	if !checker.CheckMAC1(s, msg) {
		t.Error("CheckMAC1 rejected a message carrying the expected mac1")
	}
	if !checker.CheckMAC2(s, msg, cookieSrcVector[:]) {
		t.Error("CheckMAC2 rejected a message carrying the expected mac2")
	}
}

// Generated by oracles/cookie-mac-oracle.py. Do not edit by hand.
var (
	cookiePK = [...]byte{
		0x04, 0x56, 0x7e, 0x06, 0x1a, 0x62, 0x8b, 0xbf,
		0x98, 0x62, 0x1d, 0xa9, 0xdd, 0x5c, 0xf6, 0x2a,
		0xde, 0x55, 0x4f, 0xf2, 0xe3, 0x3d, 0x11, 0x9d,
		0x2d, 0xc3, 0x8d, 0xa0, 0xb5, 0xe0, 0x14, 0x42,
		0x56, 0x71, 0xa5, 0x9a, 0x2f, 0xdf, 0x48, 0x36,
		0x3a, 0x92, 0x67, 0xc0, 0x13, 0xe4, 0xb1, 0xc8,
		0xdc, 0x1a, 0xc1, 0x6d, 0x94, 0x0c, 0x3c, 0x39,
		0x18, 0x03, 0xd8, 0x17, 0x81, 0x56, 0x22, 0xf9,
		0x3a,
	}
	cookieSecretVector = [...]byte{
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
		0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
	}
	cookieSrcVector = [...]byte{
		0xc0, 0xa8, 0x0d, 0x25, 0x0a, 0x0a, 0x0a,
	}
	cookieMsgVector = [...]byte{
		0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34,
		0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c,
		0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4,
		0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce, 0xd5, 0xdc,
		0xe3, 0xea, 0xf1, 0xf8, 0xff, 0x06, 0x0d, 0x14,
		0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c,
		0x53, 0x5a, 0x61, 0x68, 0x6f, 0x76, 0x7d, 0x84,
		0x8b, 0x92, 0x99, 0xa0, 0xa7, 0xae, 0xb5, 0xbc,
		0xc3, 0xca, 0xd1, 0xd8, 0xdf, 0xe6, 0xed, 0xf4,
		0xfb, 0x02, 0x09, 0x10, 0x17, 0x1e, 0x25, 0x2c,
		0x33, 0x3a, 0x41, 0x48, 0x4f, 0x56, 0x5d, 0x64,
		0x6b, 0x72, 0x79, 0x80, 0x87, 0x8e, 0x95, 0x9c,
		0xa3, 0xaa, 0xb1, 0xb8, 0xbf, 0xc6, 0xcd, 0xd4,
		0xdb, 0xe2, 0xe9, 0xf0, 0xf7, 0xfe, 0x05, 0x0c,
		0x13, 0x1a, 0x21, 0x28, 0x2f, 0x36, 0x3d, 0x44,
		0x4b, 0x52, 0x59, 0x60, 0x67, 0x6e, 0x75, 0x7c,
		0x83, 0x8a, 0x91, 0x98, 0x9f, 0xa6, 0xad, 0xb4,
		0xbb, 0xc2, 0xc9, 0xd0, 0xd7, 0xde, 0xe5, 0xec,
		0xf3, 0xfa, 0x01, 0x08,
	}
	cookieWantMAC1 = [...]byte{
		0xd8, 0x78, 0x45, 0x6e, 0x6b, 0x3d, 0x2e, 0x43,
		0x8d, 0x5e, 0xc9, 0x87, 0xe5, 0x08, 0xf0, 0xe5,
		0xd1, 0x86, 0x07, 0x5a, 0x82, 0xa5, 0x02, 0x83,
		0x9a, 0x0a, 0x76, 0x26, 0xd6, 0x6a, 0x0b, 0x05,
	}
	cookieWantCookie = [...]byte{
		0x9b, 0x8c, 0x7d, 0x9c, 0xe8, 0x97, 0xcb, 0xa8,
		0xe2, 0xc9, 0x58, 0x6b, 0xf4, 0x5d, 0x94, 0x5e,
		0xdc, 0x9f, 0x06, 0xd5, 0x52, 0x64, 0x54, 0xe3,
		0xfd, 0x69, 0x8a, 0x9d, 0x38, 0x53, 0x2b, 0x91,
	}
	cookieWantMAC2 = [...]byte{
		0x00, 0xf4, 0xb6, 0x4d, 0x15, 0x7e, 0xfe, 0x9e,
		0xa0, 0x27, 0xd2, 0xe8, 0xa1, 0xe7, 0x70, 0x63,
		0x58, 0xcf, 0xc3, 0x7f, 0x52, 0x0a, 0x5d, 0xf5,
		0xfd, 0x68, 0x29, 0xfd, 0xea, 0xe9, 0x93, 0xaa,
	}
	cookieWantEncryptionKey = [...]byte{
		0x08, 0x16, 0x0d, 0xd7, 0xfc, 0x9b, 0x41, 0xa8,
		0xa4, 0x6c, 0x80, 0x80, 0x5b, 0x91, 0x26, 0x9f,
		0xa4, 0xf2, 0xa4, 0x46, 0x77, 0x38, 0x48, 0xd2,
		0x85, 0xfb, 0xf0, 0xb8, 0xc6, 0xd0, 0xc9, 0xff,
	}
)

// TestCookieCheckerDRBGIsReusedNotReinstantiated covers the DRBG the cookie
// path now keeps for the life of the checker.
//
// Both random values the cookie mechanism needs are produced on the under-load
// path, which is the one moment the anti-DoS machinery has to be cheap, and
// wc_InitRng runs a seed, a DRBG instantiate and the health-test KATs every
// time it is called (WOLFGUARD-AGILITY-ru33.27).
func TestCookieCheckerDRBGIsReusedNotReinstantiated(t *testing.T) {
	var checker CookieChecker
	t.Cleanup(checker.Close)

	first := make([]byte, 32)
	if err := checker.randomBytes(first); err != nil {
		t.Fatalf("randomBytes: %v", err)
	}
	if isZero(first) {
		t.Fatal("randomBytes returned zeros, so the generator produced nothing")
	}
	// Instantiated once and kept.
	checker.rngMu.Lock()
	reused := checker.rng
	checker.rngMu.Unlock()
	if reused == nil {
		t.Fatal("the drbg was not retained after a successful generate")
	}

	second := make([]byte, 32)
	if err := checker.randomBytes(second); err != nil {
		t.Fatalf("randomBytes: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two generates returned identical bytes")
	}
	checker.rngMu.Lock()
	same := checker.rng == reused
	checker.rngMu.Unlock()
	if !same {
		t.Error("the second generate re-instantiated the drbg instead of reusing it")
	}

	// Close releases it, and a later generate instantiates a fresh one rather
	// than handing wolfCrypt a freed context.
	checker.Close()
	checker.rngMu.Lock()
	cleared := checker.rng == nil
	checker.rngMu.Unlock()
	if !cleared {
		t.Fatal("Close left the drbg in place")
	}
	third := make([]byte, 32)
	if err := checker.randomBytes(third); err != nil {
		t.Fatalf("randomBytes after Close: %v", err)
	}
	if isZero(third) {
		t.Error("randomBytes after Close returned zeros")
	}
	// Close twice is safe, since Device.Close is not the only caller shape.
	checker.Close()
	checker.Close()
}

// BenchmarkCookieReply is the guard for the cost of the under-load path.
//
// It is the whole of CreateReply -- cookie derivation, the mac over the source
// address, the AEAD seal and the nonce -- rather than the RNG in isolation, so
// a future change that reintroduces a per-call wc_InitRng shows up here.
func BenchmarkCookieReply(b *testing.B) {
	s := testLegacySuite(b)

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		b.Fatal(err)
	}
	var checker CookieChecker
	checker.Init(sk.publicKeyOrFatal(b))
	b.Cleanup(checker.Close)

	msg := make([]byte, 2*s.MACSize+MinTransportOverhead)
	src := []byte{192, 168, 13, 37, 10, 10}

	// Outside the loop, so the measurement is a steady-state reply and not
	// dominated by the one secret rotation.
	if _, err := checker.CreateReply(s, msg, 1, src); err != nil {
		b.Fatalf("CreateReply: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := checker.CreateReply(s, msg, uint32(i), src); err != nil {
			b.Fatalf("CreateReply: %v", err)
		}
	}
}

// TestCookieReplyNonceIsGeneratedNotConstant pins that the reply nonce is
// actually generated, which nothing asserted.
//
// The cookie AEAD's key is H("cookie--" || pk), derived from the responder's
// own static public key, so it is the same for every reply the device will
// ever send -- cookie.go:494-496 says so in as many words. The nonce is the
// only thing separating those invocations, and under AES-256-GCM a repeated
// (key, nonce) pair leaks the GHASH subkey and from there forges replies.
//
// Before this test, deleting the randomBytes call in CreateReply left the
// nonce all-zero from its make() and every test in the tree still passed:
// cookie_test.go:382 asserted len(reply.Nonce) and nothing else, and no test
// anywhere compared two replies. Interop cannot catch it either, at any suite
// and under any load, because the nonce travels on the wire and Open uses
// whatever Seal used -- so both ends agree however constant it is. That makes
// this one of the few surfaces where no oracle outside the package can help
// and a unit assertion is the only available guard.
//
// Two replies to the SAME source address are the sharp case. The cookie
// plaintext is MAC(secret, src) and the secret rotates only every
// CookieRefreshTime, so within one test both replies seal identical bytes
// under an identical key. Any difference in the sealed output is the nonce
// doing its job, and identical sealed output is exactly the nonce-reuse
// condition rather than a proxy for it.
func TestCookieReplyNonceIsGeneratedNotConstant(t *testing.T) {
	registerChaCha20ForTest(t)

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKeyOrFatal(t)
	src := []byte{192, 168, 13, 37}

	s, layout := testSuite(t, LegacyHandshakeName)

	var (
		generator CookieGenerator
		checker   CookieChecker
	)
	generator.Init(pk)
	checker.Init(pk)
	t.Cleanup(checker.Close)

	msg := make([]byte, layout.InitiationSize())
	if err := generator.AddMacs(s, msg); err != nil {
		t.Fatalf("AddMacs: %v", err)
	}

	const sender = uint32(0x01020304)
	first, err := checker.CreateReply(s, msg, sender, src)
	if err != nil {
		t.Fatalf("CreateReply: %v", err)
	}
	second, err := checker.CreateReply(s, msg, sender, src)
	if err != nil {
		t.Fatalf("CreateReply, second: %v", err)
	}

	// Catches the nonce never being written at all.
	if isZero(first.Nonce) {
		t.Error("the reply nonce is all zeros, so it was never generated")
	}
	// Catches a nonce that is written once and then fixed, which all-zero
	// alone would miss.
	if bytes.Equal(first.Nonce, second.Nonce) {
		t.Error("two replies carry the same nonce, so the key is reused under one nonce")
	}
	// The consequence itself: one key, one plaintext, two seals.
	if bytes.Equal(first.Cookie, second.Cookie) {
		t.Error("two replies to one source sealed identically, which is (key, nonce) reuse")
	}
}

// TestCookieMAC2SecretIsRandomizedNotZero pins that the mac2 secret is
// generated, which nothing asserted either.
//
// The cookie a responder issues is MAC(secret, src), and mac2 is keyed by that
// cookie. The secret is the whole proof-of-address: an all-zero secret makes
// every cookie computable by anyone who knows the construction, so an off-path
// sender can produce a valid mac2 without ever having received a reply, which
// is the entire property the under-load path exists to establish.
//
// Deleting the randomBytes call at cookie.go:460 while keeping the
// secretSet timestamp left every test in the tree passing. The external-vector
// test writes the secret itself (cookie_test.go:718), the round-trip tests only
// need both halves to agree, negative_handshake_test.go:435 asserts CheckMAC2
// is false, and the freshness probe reads secretSet rather than the bytes. As
// with the reply nonce, interop is no help: only the responder ever touches the
// secret, so a zero secret changes nothing observable between two peers.
//
// A fresh checker's secret is legitimately zero -- Init does not seed it, and
// it is never used in that state, because CheckMAC2 gates on secretSet's age
// and CreateReply rotates before deriving. So the assertion has to follow a
// rotation, which the zero-valued secretSet on a new checker guarantees the
// first CreateReply performs.
func TestCookieMAC2SecretIsRandomizedNotZero(t *testing.T) {
	registerChaCha20ForTest(t)

	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKeyOrFatal(t)
	src := []byte{10, 0, 0, 1}

	s, layout := testSuite(t, LegacyHandshakeName)

	var (
		generator CookieGenerator
		checker   CookieChecker
	)
	generator.Init(pk)
	checker.Init(pk)
	t.Cleanup(checker.Close)

	msg := make([]byte, layout.InitiationSize())
	if err := generator.AddMacs(s, msg); err != nil {
		t.Fatalf("AddMacs: %v", err)
	}

	checker.RLock()
	unseeded := isZero(checker.mac2.secret[:])
	checker.RUnlock()
	if !unseeded {
		t.Fatal("Init seeded the secret; this test can no longer prove the rotation generated it")
	}

	if _, err := checker.CreateReply(s, msg, 0x01020304, src); err != nil {
		t.Fatalf("CreateReply: %v", err)
	}

	checker.RLock()
	secret := bytes.Clone(checker.mac2.secret[:])
	set := checker.mac2.secretSet
	checker.RUnlock()

	if isZero(secret) {
		t.Error("the mac2 secret is all zeros after a rotation, so any sender can compute a cookie")
	}
	if set.IsZero() {
		t.Error("the rotation did not record a time, so freshness cannot be judged")
	}
}
