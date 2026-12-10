// Package wcadapt holds the mechanical scaffolding the wolfCrypt backends
// share.
//
// It exists because suitewolf and suitewolfstock cannot be merged and must not
// be. A FIPS artifact must not CONTAIN non-approved algorithms, and exclusion
// from the import graph is the only mechanism that delivers that:
// device/backend_default.go does not import suitewolfstock, so BLAKE2s,
// ChaCha20-Poly1305 and X25519 are absent from the default binary rather than
// present and refused at runtime. Merging the two packages would destroy that
// property, so the duplication between them cannot be removed that way.
//
// What can be shared is the part that carries no cryptography. THIS PACKAGE
// MUST STAY THAT WAY: it names no algorithm, holds no key material and calls
// no primitive, so importing it into a FIPS build adds no algorithm to the
// binary. Anything algorithm-specific belongs in the backend.
//
// It deliberately does not abstract the hash.Hash skeleton or the AEAD
// Seal/Open bodies. Those have the same SHAPE in both backends but differ in
// substance -- a snapshotting context against a consuming one, three nonce
// widths, an incremental path for empty payloads -- and a skeleton with the
// algorithm calls injected would hide exactly the differences a reader of a
// FIPS crypto path needs to see. The backends cross-reference each other in
// comments instead, so the next editor knows a counterpart exists.
package wcadapt

import "fmt"

// NotCompiledIn is wolfCrypt's NOT_COMPILED_IN.
//
// Hardcoded rather than taken from go-wolfssl so that this package needs no
// cgo and no libwolfssl to link against, which is what keeps it free of any
// algorithm. The value is part of wolfSSL's stable public error enumeration.
const NotCompiledIn = -174

// Err wraps a wolfCrypt return code, diagnosing NOT_COMPILED_IN.
//
// That diagnosis is the whole reason this is shared. Both backends had their
// own copy and only the stock one explained -174, which is backwards: an
// --enable-fips build omits MORE algorithms than a default one, so the FIPS
// backend is where "libwolfssl was built without this algorithm" is most
// likely to be the answer and was where it was missing.
//
// sentinel is the caller's package-level error, so errors.Is still identifies
// which backend failed.
func Err(op string, ret int, sentinel error) error {
	if ret == NotCompiledIn {
		return fmt.Errorf("%s returned %d, NOT_COMPILED_IN: libwolfssl was built without this algorithm, see the package comment: %w",
			op, ret, sentinel)
	}
	return fmt.Errorf("%s returned %d: %w", op, ret, sentinel)
}

// SliceForAppend extends dst by n bytes, returning the whole slice and just
// the appended region. It is the pattern crypto/cipher's own GCM uses.
//
// This is what lets an AEAD write through dst's spare capacity instead of a
// scratch buffer. cipher.AEAD lets a caller pass buf[:0] as dst and buf as the
// input, and the transport paths do exactly that, so the appended region
// aliases the input and the cipher works in the packet buffer. Without it a
// backend allocates and copies the whole payload once per packet.
//
// When dst has no room it allocates and copies, which is what a nil dst wants.
func SliceForAppend(dst []byte, n int) (head, tail []byte) {
	if total := len(dst) + n; cap(dst) >= total {
		head = dst[:total]
	} else {
		head = make([]byte, total)
		copy(head, dst)
	}
	return head, head[len(dst):]
}

// Zero overwrites a buffer that held key material or an intermediate digest.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
