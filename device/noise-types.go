/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/hex"
	"errors"
	"fmt"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

const (
	// NoiseMaxPublicKeySize and NoiseMaxPrivateKeySize bound the key material
	// of any suite this build can resolve. P-384 is the largest registered key
	// exchange: 97 bytes uncompressed, with a 48 byte scalar.
	//
	// Keys are stored in arrays of this size and carry their real length, so a
	// key remains comparable and can be a map key, while the crypto only ever
	// sees the bytes that are actually part of the key. Storing the maximum
	// costs memory per peer and nothing on the wire.
	NoiseMaxPublicKeySize  = 97
	NoiseMaxPrivateKeySize = 48

	/* FrozenPublicKeySize and FrozenPrivateKeySize are the key lengths of the
	 * deployed frozen construction, P-256.
	 *
	 * Named Frozen rather than Noise for the reason mxp3.24 renamed the
	 * message sizes: upstream declares NoisePublicKeySize and
	 * NoisePrivateKeySize as 32 and 32, and has seven live reference sites.
	 * Five of them do (*[NoisePublicKeySize]byte)(&pk), which cannot compile
	 * against this fork's struct type, so a rebase surfaces them loudly. Two
	 * are plain array declarations in noise-protocol.go that do not involve
	 * the NoisePublicKey type at all --
	 *
	 *   Static [NoisePublicKeySize + poly1305.TagSize]byte
	 *   precomputedStaticStatic [NoisePublicKeySize]byte
	 *
	 * -- and those would rebase cleanly at 32 instead of 81 and 65, with no
	 * conflict and no compile error, on the file upstream edits most. Under
	 * these names such a hunk does not compile (WOLFGUARD-AGILITY-ru33.26).
	 *
	 * Nothing in production reads them; they are the lengths new keys are
	 * created at, asserted by the tests, until the length comes from a peer's
	 * suite instead. */
	FrozenPublicKeySize  = 65
	FrozenPrivateKeySize = 32

	NoisePresharedKeySize = 32
)

// errKeySize is reported when key material does not match the length its suite
// prescribes.
var errKeySize = errors.New("key length does not match the suite")

// errNoSuite is reported when a peer is given no suite to use.
var errNoSuite = errors.New("no cipher suite")

// errSuiteNotAccepted is reported when a suite is named in configuration but is
// not in the set this device accepts.
//
// Both directions of the handshake are routed by message length out of the
// accept set, so a suite outside it can neither be served nor initiated with.
var errSuiteNotAccepted = errors.New("this device does not accept that suite")

// errSuiteInForce is reported when a suite cannot be dropped from the accept
// set because this device or one of its peers still initiates with it.
var errSuiteInForce = errors.New("the suite is still in use")

// errEmptyIdentifier is reported when an identifier is set to nothing. An
// empty identifier is not a default: initialstate.Derive refuses it, because a
// suite with no identifier has no domain separation at all.
var errEmptyIdentifier = errors.New("the identifier is empty")

// errStaticIdentityKEX is reported when a suite's key exchange is not the one
// this device's static key pair belongs to.
//
// This is the boundary of key-exchange agility, and it is a property of
// identity rather than of the protocol. A device has one static key pair, and
// all three Diffie-Hellman operations in the handshake involve it, so a peer
// whose suite names a different curve cannot be spoken to until the device
// itself is re-keyed. Re-keying is an out-of-band orchestrator operation, not a
// migration knob: the hash and the AEAD can be moved per peer freely, the key
// exchange cannot.
var errStaticIdentityKEX = errors.New("the suite's key exchange is not this device's static identity's")

type (
	// NoisePublicKey is a public key of any suite's key exchange.
	//
	// It is a comparable value, so it still works as a map key and still passes
	// by value, which is how the rest of the package uses it. Bytes is the only
	// way to reach the key material, so no caller can accidentally hand the
	// zero padding to a hash or a key exchange.
	NoisePublicKey struct {
		b [NoiseMaxPublicKeySize]byte
		n int
	}

	// NoisePrivateKey is a private key of any suite's key exchange.
	NoisePrivateKey struct {
		b [NoiseMaxPrivateKeySize]byte
		n int
	}

	// NoisePresharedKey is the optional pre-shared symmetric key. Its length is
	// fixed by the protocol rather than by the suite, so it stays an array.
	NoisePresharedKey [NoisePresharedKeySize]byte

	NoiseNonce uint64 // padded to 12-bytes
)

func loadExactHex(dst []byte, src string) error {
	slice, err := hex.DecodeString(src)
	if err != nil {
		return err
	}
	if len(slice) != len(dst) {
		return errors.New("hex string does not fit the slice")
	}
	copy(dst, slice)
	return nil
}

// Bytes returns the key material, without the storage padding.
//
// The slice aliases the key's own storage, so it must not be modified. Every
// hash, MAC and key exchange input goes through here.
func (key NoisePublicKey) Bytes() []byte { return key.b[:key.n] }

// Len is the key's length in bytes.
func (key NoisePublicKey) Len() int { return key.n }

// SetBytes installs key material of any length a suite may use.
//
// The storage beyond the key is zeroed, which is required rather than tidy: a
// NoisePublicKey is used as a map key, so two keys holding the same material
// must compare equal, and stale bytes past the length would break that.
func (key *NoisePublicKey) SetBytes(b []byte) error {
	if len(b) == 0 || len(b) > NoiseMaxPublicKeySize {
		return fmt.Errorf("public key is %d bytes, the maximum is %d: %w",
			len(b), NoiseMaxPublicKeySize, errKeySize)
	}
	key.b = [NoiseMaxPublicKeySize]byte{}
	copy(key.b[:], b)
	key.n = len(b)
	return nil
}

// FromHex decodes a configured public key of whatever length the hex gives.
//
// It used to insist on FrozenPublicKeySize, this build's P-256 length, which
// made a 32 byte X25519 peer impossible to configure at all. The length now
// comes from the string, which is not the same thing as guessing a suite from
// it: nothing here selects an algorithm. Hex is two characters per byte, so a
// key's encoded length is unambiguous, and what the key must AGREE with is
// checked where the suite is known, by staticIdentityUsableWith for this
// device and by the key exchange itself for a peer.
//
// SetBytes bounds it at NoiseMaxPublicKeySize and rejects empty.
func (key *NoisePublicKey) FromHex(src string) error {
	buf, err := hex.DecodeString(src)
	if err != nil {
		return err
	}
	return key.SetBytes(buf)
}

func (key NoisePublicKey) IsZero() bool {
	if key.n == 0 {
		return true
	}
	var zero NoisePublicKey
	if err := zero.SetBytes(make([]byte, key.n)); err != nil {
		return false
	}
	return key.Equals(zero)
}

func (key NoisePublicKey) Equals(tar NoisePublicKey) bool {
	if key.n != tar.n {
		return false
	}
	return wolfSSL.ConstantCompare(key.Bytes(), tar.Bytes(), key.n) == 1
}

// Bytes returns the key material, without the storage padding.
func (key NoisePrivateKey) Bytes() []byte { return key.b[:key.n] }

// Len is the key's length in bytes.
func (key NoisePrivateKey) Len() int { return key.n }

// SetBytes installs key material of any length a suite may use.
func (key *NoisePrivateKey) SetBytes(b []byte) error {
	if len(b) == 0 || len(b) > NoiseMaxPrivateKeySize {
		return fmt.Errorf("private key is %d bytes, the maximum is %d: %w",
			len(b), NoiseMaxPrivateKeySize, errKeySize)
	}
	key.b = [NoiseMaxPrivateKeySize]byte{}
	copy(key.b[:], b)
	key.n = len(b)
	return nil
}

func (key NoisePrivateKey) IsZero() bool {
	if key.n == 0 {
		return true
	}
	var zero NoisePrivateKey
	if err := zero.SetBytes(make([]byte, key.n)); err != nil {
		return false
	}
	return key.Equals(zero)
}

func (key NoisePrivateKey) Equals(tar NoisePrivateKey) bool {
	if key.n != tar.n {
		return false
	}
	return wolfSSL.ConstantCompare(key.Bytes(), tar.Bytes(), key.n) == 1
}

// FromHex takes the length from the string, as the public half does.
//
// Insisting on exactly FrozenPrivateKeySize made every key exchange but
// P-256 unconfigurable: this is the only path by which private_key= reaches
// the device, SetBytes accepts 1 to NoiseMaxPrivateKeySize, and P-384's
// scalar is 48 bytes. The get side already emits Bytes() at whatever length
// the identity has, so a 48-byte key was dumped as 96 hex characters that the
// set path then refused -- a device whose own configuration would not re-apply.
//
// Nothing here selects an algorithm. Hex is two characters per byte, so the
// encoded length is unambiguous, and what the key must AGREE with is checked
// where the suite is known: staticIdentityUsableWith for this device, and the
// key exchange itself for a peer.
func (key *NoisePrivateKey) FromHex(src string) (err error) {
	buf, err := hex.DecodeString(src)
	if err != nil {
		return err
	}
	return key.SetBytes(buf)
}

// FromMaybeZeroHex accepts the all-zero key that wg uses to mean "no key".
//
// It is a thin alias for FromHex. Upstream clamped Curve25519 scalars inside a
// non-zero branch here; the clamp went with P-256 and the empty branch stayed,
// returning the same value as the fall-through while costing an IsZero, which
// allocates and runs a constant-time compare.
func (key *NoisePrivateKey) FromMaybeZeroHex(src string) error {
	return key.FromHex(src)
}

// clear zeroes the key material in place.
func (key *NoisePublicKey) clear() {
	setZero(key.b[:])
	key.n = 0
}

// clear zeroes the key material in place.
func (key *NoisePrivateKey) clear() {
	setZero(key.b[:])
	key.n = 0
}

func (key *NoisePresharedKey) FromHex(src string) error {
	return loadExactHex(key[:], src)
}
