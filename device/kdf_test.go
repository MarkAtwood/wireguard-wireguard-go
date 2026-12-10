/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	wolfSSL "github.com/wolfssl/go-wolfssl"
	"strings"
	"testing"
)

type KDFTest struct {
	key   string
	input string
	t0    string
	t1    string
	t2    string
}

func assertEquals(t *testing.T, a, b string) {
	if a != b {
		t.Fatal("expected", a, "=", b)
	}
}

// TestKDF checks the KDF against fixed vectors AND against an independent
// HKDF built from crypto/hmac in this file.
//
// PROVENANCE OF THE TABLE, which had none. The nine digests are HKDF-SHA-256
// per RFC 5869's construction:
//
//	prk = HMAC(key, input)
//	t0  = HMAC(prk, 0x01)
//	t1  = HMAC(prk, t0 || 0x02)
//	t2  = HMAC(prk, t1 || 0x03)
//
// They were verified against that recipe computed with Python's hmac and
// hashlib, outside this tree and without running any of this code. Reproduce
// with:
//
//	python3 -c 'import hmac,hashlib;k=bytes.fromhex("746573742d6b6579746573742d6b6579");i=bytes.fromhex("746573742d696e707574");p=hmac.new(k,i,hashlib.sha256).digest();t0=hmac.new(p,b"\x01",hashlib.sha256).digest();print(t0.hex())'
//
// WHY THE CROSS-CHECK IS HERE AS WELL. The table alone is a frozen artifact:
// correct today, but the next change to the hash invites regenerating it from
// KDF3's own output, at which point this stops being a check on the KDF and
// becomes a transcript of it. That matters more here than anywhere else in the
// tree, because this is the test standing between it and the SHA-384 defect
// this project already shipped once, where the pseudorandom key was sized
// from the output length and chaining used a truncated T(1), each end
// agreeing with itself and with nothing else. crypto/hmac is a second
// implementation and is not the code under test, so a regenerated table that
// matched the implementation but not HKDF would now fail.
func TestKDF(t *testing.T) {
	tests := []KDFTest{
		{
			key:   "746573742d6b6579746573742d6b6579",
			input: "746573742d696e707574",
			t0:    "5b90fd04556584e37c2b13872408e3a7ddbc303cea7e10f816554b799c1517e8",
			t1:    "d09676437f04ef6e06e3fc599ccaa9bc57c4415e03594bc1a2cd7218e4bcc0d4",
			t2:    "e4f67a96717884d4205ae6c8f952c1d796c1cacf541f3b9f2c2ad5cb707a8dd3",
		},
		{
			key:   "776972656775617264776972656775617264",
			input: "776972656775617264",
			t0:    "bf54f6436b6134a0c162e8716411c8a6f0b0d0dd1cf871bb581910dc7a66f370",
			t1:    "7e996023f2ac54e99beda32ed1605ddcedcc3814946832ec1bf83fee8b2d08b1",
			t2:    "a7c47264f76e086d918de1f49977c300fba44f8f4bd3df1f92dd770bb18f3196",
		},
		{
			key:   "905804385040348509438509843095844540398492344",
			input: "",
			t0:    "cedf0605fba3be2d92b8a9c5a3d12e4364eb318db6ca7f95ada86e6c90f4c614",
			t1:    "e9ce078d50d5b8a5eaa13463da723d6378b5fa82da11db27975856748ffaa267",
			t2:    "dfa65a06bda265cc193d31405f82177bb79fb9403e808a60da74de6b3989527b",
		},
	}

	var t0, t1, t2 [wolfSSL.WC_SHA256_DIGEST_SIZE]byte

	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		input, _ := hex.DecodeString(test.input)
		KDF3(testHMAC(), t0[:], t1[:], t2[:], key, input)
		t0s := hex.EncodeToString(t0[:])
		t1s := hex.EncodeToString(t1[:])
		t2s := hex.EncodeToString(t2[:])
		assertEquals(t, t0s, test.t0)
		assertEquals(t, t1s, test.t1)
		assertEquals(t, t2s, test.t2)
	}

	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		input, _ := hex.DecodeString(test.input)
		KDF2(testHMAC(), t0[:], t1[:], key, input)
		t0s := hex.EncodeToString(t0[:])
		t1s := hex.EncodeToString(t1[:])
		assertEquals(t, t0s, test.t0)
		assertEquals(t, t1s, test.t1)
	}

	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		input, _ := hex.DecodeString(test.input)
		KDF1(testHMAC(), t0[:], key, input)
		t0s := hex.EncodeToString(t0[:])
		assertEquals(t, t0s, test.t0)
	}
}

// hkdfExpandSHA256 is RFC 5869's expand step over crypto/hmac, written out
// rather than taken from the code under test.
//
// It deliberately does NOT share a line with the implementation: no suite, no
// hmacFunc, no wolfCrypt. If the two ever disagree, one of them is wrong and
// the test says which values each produced.
func hkdfExpandSHA256(t *testing.T, key, input []byte, n int) [][]byte {
	t.Helper()

	prk := hmac.New(sha256.New, key)
	prk.Write(input)
	secret := prk.Sum(nil)

	out := make([][]byte, 0, n)
	var prev []byte
	for i := 1; i <= n; i++ {
		h := hmac.New(sha256.New, secret)
		h.Write(prev)
		h.Write([]byte{byte(i)})
		prev = h.Sum(nil)
		out = append(out, prev)
	}
	return out
}

// TestKDFMatchesAnIndependentHKDF is the structural half of the guard: the
// implementation is compared against HKDF built here from crypto/hmac, over
// inputs the frozen table does not cover.
func TestKDFMatchesAnIndependentHKDF(t *testing.T) {
	for _, tt := range []struct {
		name  string
		key   string
		input string
	}{
		{name: "the table's first row", key: "746573742d6b6579746573742d6b6579", input: "746573742d696e707574"},
		{name: "an empty input", key: "0102030405060708", input: ""},
		{name: "a key longer than the block", key: strings.Repeat("ab", 100), input: "cafe"},
		{name: "a single byte of each", key: "00", input: "ff"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key, err := hex.DecodeString(tt.key)
			if err != nil {
				t.Fatalf("key: %v", err)
			}
			input, err := hex.DecodeString(tt.input)
			if err != nil {
				t.Fatalf("input: %v", err)
			}

			want := hkdfExpandSHA256(t, key, input, 3)

			var t0, t1, t2 [wolfSSL.WC_SHA256_DIGEST_SIZE]byte
			if err := KDF3(testHMAC(), t0[:], t1[:], t2[:], key, input); err != nil {
				t.Fatalf("KDF3: %v", err)
			}
			for i, got := range [][]byte{t0[:], t1[:], t2[:]} {
				if !bytes.Equal(got, want[i]) {
					t.Errorf("t%d\n  KDF3     %x\n  crypto/hmac %x", i, got, want[i])
				}
			}
		})
	}
}
