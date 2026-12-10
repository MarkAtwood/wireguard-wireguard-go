/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.zx2c4.com/wireguard/suite"
)

/* KDF related functions.
 * HMAC-based Key Derivation Function (HKDF)
 * https://tools.ietf.org/html/rfc5869
 */

/* The key derivation below takes its MAC from the suite rather than calling
 * wolfCrypt with a hardcoded hash. The handshake's KDF is HKDF, and HKDF is
 * HMAC, so a suite that names SHA-384 must derive with HMAC-SHA-384 or its name
 * would not describe what produced the keys.
 *
 * Errors are reported rather than ignored: a MAC that failed to compute leaves
 * a zero buffer, and deriving a session key from zeros would be catastrophic
 * and silent.
 */

type hmacFunc func(key []byte) (hash.Hash, error)

// closeHash releases a hash's backend resources, if it holds any.
//
// The wolfCrypt backends allocate their context with wc_HmacAllocAligned,
// which is C memory the Go collector never reclaims, so a context that is only
// dropped leaks. Those backends implement io.Closer; the pure-Go backends
// allocate nothing outside the Go heap and do not, which is why this tests for
// the interface rather than widening hmacFunc's return type.
//
// Every construction site calls this with defer, on the failure paths too: a
// Write or Sum that failed still leaves a context to release.
//
// The close error is discarded deliberately. Releasing a context cannot fail
// in a way a caller can act on, these call sites are per-packet, and the
// context is unusable either way.
func closeHash(h hash.Hash) {
	if c, ok := h.(io.Closer); ok {
		_ = c.Close()
	}
}

/* The KDFs below keep every value they chain on at the hash's own length and
 * copy only the leading bytes into the caller's buffers.
 *
 * That distinction is the whole of HKDF-Expand. The pseudorandom key and each
 * intermediate T(i) are one hash long; truncation happens where a value is
 * USED, never where it is fed back in as a key or appended as input. These
 * functions used to size the pseudorandom key from len(t0) and then chain on
 * the already-truncated T(1), which is the same thing only while the hash and
 * the output are the same width.
 *
 * Under SHA-256 they are: every output here is 32 bytes and so is the hash, so
 * nothing is truncated and the bytes are unchanged. Under SHA-384 they are not,
 * and BeginSymmetricSession asks for two 32-byte transport keys from a 48-byte
 * hash. Go and Rust completed a SHA-384 handshake and then passed no traffic
 * because of it, each agreeing with itself and with nothing else
 * (WOLFGUARD-AGILITY-6ytx.36).
 */

// hmacSum is HMAC(key, in...) at the hash's natural length.
func hmacSum(newHMAC hmacFunc, key []byte, ins ...[]byte) ([]byte, error) {
	h, err := newHMAC(key)
	if err != nil {
		return nil, fmt.Errorf("keying hmac: %w", err)
	}
	defer closeHash(h)
	for _, in := range ins {
		if _, err := h.Write(in); err != nil {
			return nil, fmt.Errorf("hmac update: %w", err)
		}
	}
	out := h.Sum(nil)
	// Sum cannot report a failure, so ask. Without this a failed finalisation
	// returns zeros that the KDF treats as a pseudorandom key: prk becomes
	// zeros, every expansion of it becomes a constant, and the handshake
	// completes with all-zero session keys that both peers agree on.
	if err := suite.HashErr(h); err != nil {
		return nil, fmt.Errorf("hmac finalise: %w", err)
	}
	return out, nil
}

// fillLeading copies the leading len(dst) bytes of a full-length hmac output,
// which is what HKDF-Expand's "first L octets" means, and refuses a hash too
// short to supply them rather than returning a partly written key.
func fillLeading(dst, full []byte) error {
	if len(full) < len(dst) {
		return fmt.Errorf("hmac produced %d bytes, need %d: %w", len(full), len(dst), errKeySize)
	}
	copy(dst, full)
	return nil
}

func KDF1(newHMAC hmacFunc, t0 []byte, key, input []byte) error {
	prk, err := hmacSum(newHMAC, key, input)
	if err != nil {
		return err
	}
	defer setZero(prk)

	f0, err := hmacSum(newHMAC, prk, []byte{0x1})
	if err != nil {
		return err
	}
	defer setZero(f0)

	return fillLeading(t0, f0)
}

func KDF2(newHMAC hmacFunc, t0, t1 []byte, key, input []byte) error {
	prk, err := hmacSum(newHMAC, key, input)
	if err != nil {
		return err
	}
	defer setZero(prk)

	f0, err := hmacSum(newHMAC, prk, []byte{0x1})
	if err != nil {
		return err
	}
	defer setZero(f0)

	/* f0 whole, not t0: the next value chains on the full T(1). */
	f1, err := hmacSum(newHMAC, prk, f0, []byte{0x2})
	if err != nil {
		return err
	}
	defer setZero(f1)

	if err := fillLeading(t0, f0); err != nil {
		return err
	}
	return fillLeading(t1, f1)
}

func KDF3(newHMAC hmacFunc, t0, t1, t2 []byte, key, input []byte) error {
	prk, err := hmacSum(newHMAC, key, input)
	if err != nil {
		return err
	}
	defer setZero(prk)

	f0, err := hmacSum(newHMAC, prk, []byte{0x1})
	if err != nil {
		return err
	}
	defer setZero(f0)

	f1, err := hmacSum(newHMAC, prk, f0, []byte{0x2})
	if err != nil {
		return err
	}
	defer setZero(f1)

	f2, err := hmacSum(newHMAC, prk, f1, []byte{0x3})
	if err != nil {
		return err
	}
	defer setZero(f2)

	if err := fillLeading(t0, f0); err != nil {
		return err
	}
	if err := fillLeading(t1, f1); err != nil {
		return err
	}
	return fillLeading(t2, f2)
}

func isZero(val []byte) bool {
	acc := byte(0)
	for _, b := range val {
		acc |= b
	}
	return acc == 0
}

/* This function is not used as pervasively as it should because this is mostly impossible in Go at the moment */
func setZero(arr []byte) {
	for i := range arr {
		arr[i] = 0
	}
}

/* The three key operations below delegate to the suite's key exchange rather
 * than calling wolfCrypt with a hardcoded curve. That is what lets a peer on a
 * different suite use a different key exchange; which implementation backs a
 * given name is decided by registration, not here.
 */

// newKeyPair generates an ephemeral key and returns BOTH halves.
//
// suite.KEX.GenerateKey returns the public key alongside the private one, and
// this used to discard it -- after which both callers recomputed it through
// kex.PublicKey on the next line but one. For P-256 that is
// Wc_ecc_import_private_key_ex, Wc_ecc_make_pub_in_priv and
// Wc_ecc_export_x963_ex: a full scalar multiplication repeating one
// Wc_ecc_make_key had just performed. Measured at about 10.8 microseconds,
// 4948 bytes and 3 allocations thrown away per ephemeral, a ~55% surcharge on
// generating the key at all, and it scales with the curve -- P-384 is a
// registered key exchange (WOLFGUARD-AGILITY-ru33.61).
//
// The responder side is the one that matters: CreateMessageResponse runs for
// every initiation that gets past mac1, the rate limiter and the Noise
// checks, so a flood of valid-looking initiations paid this per response.
//
// Upstream has the two-step shape because curve25519 offers no combined
// generate. This fork defined a KEX interface that does return both.
//
// NoisePrivateKey.publicKey stays, for the configured static key, where no
// GenerateKey ran.
func newKeyPair(kex suite.KEX) (sk NoisePrivateKey, pk NoisePublicKey, err error) {
	if kex == nil {
		return sk, pk, errNoSuite
	}
	priv, pub, err := kex.GenerateKey()
	if err != nil {
		return sk, pk, fmt.Errorf("generating a private key: %w", err)
	}
	if err := sk.SetBytes(priv); err != nil {
		return sk, pk, err
	}
	if err := pk.SetBytes(pub); err != nil {
		return sk, pk, fmt.Errorf("the key exchange returned an unusable public key: %w", err)
	}
	return sk, pk, nil
}

func (sk *NoisePrivateKey) publicKey(kex suite.KEX) (pk NoisePublicKey, err error) {
	if kex == nil {
		return pk, errNoSuite
	}
	pub, err := kex.PublicKey(sk.Bytes())
	if err != nil {
		return pk, fmt.Errorf("deriving a public key: %w", err)
	}
	if err := pk.SetBytes(pub); err != nil {
		return pk, err
	}
	return pk, nil
}

func (sk *NoisePrivateKey) sharedSecret(kex suite.KEX, pk NoisePublicKey) (ss []byte, err error) {
	if kex == nil {
		return nil, errNoSuite
	}
	ss, err = kex.SharedSecret(sk.Bytes(), pk.Bytes())
	if err != nil {
		return nil, fmt.Errorf("computing a shared secret: %w", err)
	}
	return ss, nil
}

var errInvalidPublicKey = errors.New("invalid public key")

/* ---------- handshake AEAD ---------- */
/*
 * Here rather than in suites.go, beside mixHash, mixKey and the KDFs, which
 * are the same kind of thing: a reader who has just read KDF2 and wants to see
 * how the AEAD is called greps this file.
 */

// errAEADConstruction marks a failure to BUILD the suite's AEAD rather than a
// failure to authenticate with it.
//
// The two arrive through one return and are not the same kind of event. A
// libwolfssl built without the suite's algorithm answers NOT_COMPILED_IN from
// NewAEAD, which is this build's defect and the thing an operator needs told;
// aead.Open failing is the packet's problem and must tell a sender nothing. A
// caller that reports both at the same level reports one of them wrongly.
var errAEADConstruction = errors.New("constructing the suite's aead")

// aeadSeal encrypts with the suite's AEAD under the all-zero nonce the
// handshake uses, returning ciphertext with the tag appended.
//
// The handshake's AEAD comes from the suite rather than a hardcoded wolfCrypt
// call, so a suite naming ChaCha20-Poly1305 would encrypt with it.
//
// The nonce is zero because every handshake AEAD key is used exactly once,
// which is the existing protocol's property and not something this changes. Its
// LENGTH comes from the AEAD rather than from a constant: deployed wolfGuard
// uses a 16-byte IV with AES-GCM, while ChaCha20-Poly1305 takes 12 and has no
// 16-byte variant, so a fixed-size nonce cannot serve both.
func aeadSeal(s *suite.Suite, key, plaintext, aad []byte) (out []byte, err error) {
	if s == nil {
		return nil, errNoSuite
	}
	aead, err := s.NewAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errAEADConstruction, err)
	}
	/* cipher.AEAD gives Seal no error return, so a backend whose wolfCrypt
	 * call fails can only panic. This runs in the handshake workers, which are
	 * goroutines, and a panic in a goroutine takes the process down rather
	 * than failing one handshake -- and a remote peer drives it by completing
	 * a handshake against a build whose libwolfssl lacks the algorithm.
	 *
	 * Recovered here, narrowly around the one call known to panic, rather than
	 * at the top of the worker: a blanket recover would also swallow genuine
	 * defects in everything else those goroutines do. The panic stays in the
	 * AEAD, which is the right shape for the interface. */
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("suite %q could not seal: %v: %w", s.Name(), r, errAEADConstruction)
		}
	}()
	return aead.Seal(nil, make([]byte, aead.NonceSize()), plaintext, aad), nil
}

// aeadOpen authenticates and decrypts with the suite's AEAD.
//
// A failure is returned rather than logged: the caller drops the handshake, and
// an authentication failure is indistinguishable from a mechanical one by
// design, since neither should tell a peer anything.
func aeadOpen(s *suite.Suite, key, ciphertext, aad []byte) ([]byte, error) {
	if s == nil {
		return nil, errNoSuite
	}
	aead, err := s.NewAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errAEADConstruction, err)
	}
	return aead.Open(nil, make([]byte, aead.NonceSize()), ciphertext, aad)
}
