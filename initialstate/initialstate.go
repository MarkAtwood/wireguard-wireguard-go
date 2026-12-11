// Package initialstate derives the Noise initial chaining key and initial hash
// for one cipher suite, and precomputes them for the suites a device accepts.
//
// WireGuard computes these two values once, into package-level variables, from
// constants fixed at compile time:
//
//	InitialChainKey = H(handshake name)
//	InitialHash     = H(InitialChainKey || identifier)
//
// A device that speaks more than one suite cannot hold them in globals, because
// each suite has its own handshake name and its own H. This package turns that
// pair into a value, derived once per suite rather than once per process, so a
// handshake selects a precomputed pair instead of hashing anything.
//
// The derivation is deliberately hash-agnostic: H arrives as a constructor, so
// a suite naming SHA-256 and a suite naming BLAKE2s share this code and differ
// only in what they pass. Resolving a suite's name to that constructor belongs
// elsewhere; so does deciding whether a suite is permitted at all.
//
// The identifier is not derived from anything on the wire. It is per-peer
// configuration distributed out of band, like a public key, which is why it is
// a parameter here rather than a constant.
//
// See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.
package initialstate

import (
	"errors"
	"fmt"
	"hash"
	"io"
)

// Errors reported when a suite's initial state cannot be derived. Each one
// indicates a local wiring mistake rather than a hostile peer: a name reaching
// this package has already been validated as syntax.
var (
	ErrNoHash          = errors.New("initialstate: hash constructor is nil")
	ErrEmptyName       = errors.New("initialstate: handshake name is empty")
	ErrEmptyIdentifier = errors.New("initialstate: identifier is empty")
	ErrNilHash         = errors.New("initialstate: hash constructor returned nil")
	// ErrIdentifierGrammar reports an identifier outside the grammar below.
	ErrIdentifierGrammar = errors.New("initialstate: identifier is outside the permitted grammar")
)

// State is the precomputed Noise initial state for one suite.
//
// Both slices are owned by the State and must not be modified. A handshake
// copies them into its own working buffers, exactly as the single-suite code
// assigned from the package-level variables.
type State struct {
	// ChainKey is H(handshake name).
	ChainKey []byte
	// Hash is H(ChainKey || identifier).
	Hash []byte
}

// Derive computes the initial state for one suite.
//
// name is the handshake name exactly as it appears on the wire, or the
// compiled-in constant for a peer that sends none. Passing anything other than
// those bytes yields a chaining key that no peer will agree with, which is why
// callers hand over what they received rather than a re-rendering of it.
func Derive(newHash func() hash.Hash, name, identifier []byte) (State, error) {
	switch {
	case newHash == nil:
		return State{}, ErrNoHash
	case len(name) == 0:
		return State{}, ErrEmptyName
	}
	// Checked here as well as at the setters, so a state is never derived
	// from an identifier that cannot be configured or round tripped.
	if err := ValidIdentifier(identifier); err != nil {
		return State{}, fmt.Errorf("deriving for name %q: %w", name, err)
	}

	// Every write and every finalisation is checked. A backend over a
	// fallible primitive reports a failure through suite.HashErr rather than
	// from Sum, which has no error return, and an unchecked failure here is
	// an accepted suite whose ChainKey is all zeros: a wolfSSL built without
	// SHA-384 returns NOT_COMPILED_IN from every call, so this is reachable.
	h := newHash()
	if h == nil {
		return State{}, ErrNilHash
	}
	defer closeHash(h)
	if _, err := h.Write(name); err != nil {
		return State{}, fmt.Errorf("hashing name %q: %w", name, err)
	}
	chainKey := h.Sum(nil)
	if err := hashErr(h); err != nil {
		return State{}, fmt.Errorf("deriving the chain key for %q: %w", name, err)
	}

	h = newHash()
	if h == nil {
		return State{}, ErrNilHash
	}
	// A deferred call's arguments are evaluated where it is written, so this
	// releases the second context and the defer above still releases the
	// first, despite both naming h.
	defer closeHash(h)
	if _, err := h.Write(chainKey); err != nil {
		return State{}, fmt.Errorf("hashing the chain key for %q: %w", name, err)
	}
	if _, err := h.Write(identifier); err != nil {
		return State{}, fmt.Errorf("hashing the identifier for %q: %w", name, err)
	}
	opening := h.Sum(nil)
	if err := hashErr(h); err != nil {
		return State{}, fmt.Errorf("deriving the opening hash for %q: %w", name, err)
	}

	return State{ChainKey: chainKey, Hash: opening}, nil
}

// closeHash releases a hash backend that owns a resource the Go collector
// cannot reclaim.
//
// The wolfCrypt backends allocate a C context per instance -- every hmacHash
// through wc_HmacAllocAligned, and the plain hashes too on a build defining
// WOLFSSL_SMALL_STACK_CACHE, which is the ordinary choice for small-stack and
// embedded targets. A dropped context grows the C heap without creating the
// Go-heap pressure that would trigger a collection, so the release has to be
// deterministic rather than left to a finalizer.
//
// Derive is the per-handshake site: it is reached on every outbound initiation
// including every retry, and it is the only site that builds TWO contexts, so
// a peer that stays down leaves two per RekeyTimeout indefinitely. It was
// missed by the sweep that fixed mixHash and cookieLabelHash because Derive
// takes its constructor as a parameter and calls newHash(), which a grep for
// the suite's method name cannot reach.
//
// io.Closer is used directly, unlike errHash below, because it is in the
// standard library and carries no import cycle. The error is dropped
// deliberately: every backend's Close returns nil, the value being there only
// to satisfy the interface, and a failure to release is not something Derive's
// caller can act on.
func closeHash(h hash.Hash) {
	if c, ok := h.(io.Closer); ok {
		_ = c.Close()
	}
}

// errHash is a hash.Hash whose primitive can fail. suite.HashErr is the
// canonical version and carries the full explanation; it cannot be used here
// because suite imports this package, so the interface is declared at the
// point of consumption instead, which is where Go wants it anyway.
type errHash interface {
	Err() error
}

// hashErr reports a failure the hash could not return from Sum. It is nil for
// a backend with no fallible primitive, such as the pure-Go ones.
func hashErr(h hash.Hash) error {
	if e, ok := h.(errHash); ok {
		return e.Err()
	}
	return nil
}

// MaxIdentifierLen caps the identifier.
//
// There is no protocol reason for a limit -- the identifier is hashed, so any
// length derives a state -- so this is a configuration-sanity bound. It is
// generous against the two deployed values, which are 29 and 34 bytes.
const MaxIdentifierLen = 128

// ValidIdentifier reports whether an identifier may be configured.
//
// WHY THERE IS A GRAMMAR AT ALL. UAPI is a newline-delimited key=value stream
// and the identifier is emitted back verbatim by IpcGetOperation, so a value
// carrying a newline produces a dump that no longer parses as the
// configuration it came from: identifier="x\nlisten_port=9" comes back as two
// lines and the second is applied as a device directive on the next set.
//
// Two things break even with no attacker. The identifier is hashed into the
// initial chaining key and the transcript hash, so it has to match the far end
// byte for byte, and a value that does not survive a get/set round trip leaves
// the restored device deriving a different opening state, after which no peer
// completes a handshake. And orchestrator-mediated configuration is the stated
// deployment model, so a management plane permitted to set identifiers and not
// ports or keys would be able to set all of them by composing one line.
//
// Printable ASCII, 0x20 to 0x7E, admits both deployed values with their
// spaces, '@' and '.', and excludes every control character including CR and
// LF. '=' is permitted deliberately: UAPI splits on the FIRST '=', so a value
// containing one round trips unchanged.
//
// Enforced here, at the point the identifier is consumed, rather than at the
// UAPI layer, so a programmatic caller of the exported setters cannot bypass
// it. Note the contrast this closes: handshake names get a deliberately
// hostile grammar with a length cap and a restricted character set, and the
// identifier travels the same path into the same transcript state.
func ValidIdentifier(identifier []byte) error {
	if len(identifier) == 0 {
		return ErrEmptyIdentifier
	}
	if len(identifier) > MaxIdentifierLen {
		return fmt.Errorf("identifier is %d bytes, the limit is %d: %w",
			len(identifier), MaxIdentifierLen, ErrIdentifierGrammar)
	}
	for i, b := range identifier {
		if b < 0x20 || b > 0x7E {
			return fmt.Errorf("identifier byte %d is %#02x, outside printable ASCII: %w",
				i, b, ErrIdentifierGrammar)
		}
	}
	return nil
}
