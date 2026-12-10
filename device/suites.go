/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"

	"golang.zx2c4.com/wireguard/initialstate"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/wire"
)

// LegacyHandshakeName and LegacyIdentifier are the strings this build has
// always hashed into its initial chaining key and hash. They are frozen by
// deployment: a peer in the field computes its keys from exactly these bytes,
// so changing either one makes this device unable to talk to any of them.
//
// They are not parsed. The legacy vocabulary is not the registry vocabulary,
// SECP256R1 against P-256 and AesGcm against AEAD_AES_256_GCM, so the suite's
// primitives are stated in legacySuitePrimitives rather than read out of the
// name.
const (
	LegacyHandshakeName = "Noise_IKpsk2_SECP256R1_AesGcm_SHA256"
	LegacyIdentifier    = "WolfGuard v1 info@wolfssl.com"
)

// legacySuitePrimitives names, in registry terms, what the legacy handshake
// name means.
var legacySuitePrimitives = struct{ kex, kdf, aead string }{
	kex:  "P-256",
	kdf:  "HKDF-SHA-256",
	aead: "AEAD_AES_256_GCM",
}

// StockIdentifier is stock WireGuard's identifier string.
//
// Unlike LegacyIdentifier this is not a deployment choice and cannot be
// configured. It is part of stock WireGuard's construction, hashed into the
// opening state as H(H(name) || identifier), so a device that substituted its
// own would compute a different transcript and no stock peer would complete a
// handshake with it. Upstream declares it as a 34 byte array with no
// terminator, which is what strlen semantics here reproduce.
const StockIdentifier = "WireGuard v1 zx2c4 Jason@zx2c4.com"

// stockSuitePrimitives names, in registry terms, what the stock handshake name
// means. Its vocabulary is no more the registry's than the legacy name's is:
// "25519" against X25519, "ChaChaPoly" against AEAD_CHACHA20_POLY1305 and
// "BLAKE2s" against HKDF-BLAKE2S-256.
var stockSuitePrimitives = struct{ kex, kdf, aead string }{
	kex:  "X25519",
	kdf:  "HKDF-BLAKE2S-256",
	aead: "AEAD_CHACHA20_POLY1305",
}

// deviceSuites holds the suites a device accepts and the one it initiates with.
//
// A suite supplies the handshake name, the precomputed initial state, the
// message layout, and the primitives the handshake runs on: the hash and HMAC
// of its transcript, the AEAD that seals the static key and the timestamp, and
// the key exchange. mac1 and mac2 take their hash and their length from it as
// well. The handshake reaches none of those directly, which is what
// TestHandshakeFileCallsNoCryptoDirectly asserts.
//
// Carrying the primitives does not cost the FIPS path, which was the worry
// while they were still called directly. registerBackend points the suite
// package's tables at wolfCrypt, so a resolved name yields wolfCrypt
// implementations and the validated module computes what the handshake
// computes.
//
// What is still reached directly lies outside the handshake transcript: the
// cookie reply's own AES-GCM and the random bytes it needs (cookie.go), random
// session indices (indextable.go), and constant-time comparison. The cookie
// reply is also still compile-time sized, for a reason of its own (6ytx.18).
type deviceSuites struct {
	sync.RWMutex

	// registry holds every suite this device will accept.
	registry *suite.Registry
	// local is the suite used when initiating, and the default for a peer.
	local *suite.Suite
	// localLayout is local's message layout, cached so the send path does not
	// recompute it per handshake.
	localLayout wire.Layout
	// accepted holds every accepted suite by handshake name.
	accepted map[string]suiteEntry
	// initiationSizes counts, per length that arrives on the wire, how many
	// accepted suites arrive with it. The receive path knows a packet's length
	// before it knows which peer sent it, so it cannot ask a peer for its
	// layout, and this is the gate that says the length is plausible at all.
	//
	// A count rather than a name, because two suites may now arrive with the
	// same length: they are told apart by the name each initiation carries, not
	// by this map. Holding one name per length would mean that removing either
	// suite stripped the entry the other still needs, or left behind an entry
	// for a suite no longer served.
	initiationSizes map[int]int
	// responseSizes is the same for responses.
	responseSizes map[int]int
	// identifier is this device's own identifier, the one it derives its
	// accepted suites' initial state with and therefore the one it answers
	// handshakes under. See deviceIdentifier.
	identifier []byte
}

// suiteEntry is a suite this device accepts, with its layout computed once.
//
// Named suiteEntry rather than acceptedSuite because Device.acceptedSuite is a
// method, and one grep returning both a type and an unrelated method is a
// navigation cost: the type is what you want when reading accept(), the method
// is what you want when reading the UAPI path.
type suiteEntry struct {
	suite  *suite.Suite
	layout wire.Layout
}

// errSuiteLengthCollision is reported when a suite cannot be accepted because
// an already-accepted suite produces messages of the same length.
var errSuiteLengthCollision = errors.New("another accepted suite has the same message length")

// errFrozenIdentifier reports an attempt to give a per-peer identifier to a
// suite whose identifier is fixed by the protocol.
var errFrozenIdentifier = errors.New("the suite's identifier is fixed by the protocol")

// StockHandshakeName is stock WireGuard's construction string. It is the second
// and last suite permitted to omit its name on the wire.
const StockHandshakeName = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"

// namelessWireNames is the closed set of suites that may arrive with no name.
//
// Both are deployed and neither string can ever change, which is what makes
// this list closed rather than merely short. Those two are told apart by
// initiation length, and every suite added from here on carries its name, so
// the length comparison cannot grow into the routing table it replaced. A third
// nameless suite is a design error, not a configuration choice.
var namelessWireNames = map[string]bool{
	LegacyHandshakeName: true, // wolfGuard FIPS: P-256, AES-GCM, SHA-256
	StockHandshakeName:  true, // stock WireGuard: X25519, BLAKE2s, ChaCha20-Poly1305
}

var errNamelessNotFrozen = errors.New("a suite with no dynamic name must be one of the two frozen constructions")
var errNamedLooksNameless = errors.New("this suite framed with its name would have the length of a nameless initiation")

// carriesWireName reports whether a suite announces itself in every initiation.
//
// A dynamic name leads with a colon; the two legacy strings do not, and no
// legacy string can begin with one. That single character is what separates the
// named world from the frozen one without a table or a version field.
func carriesWireName(name string) bool {
	return len(name) > 0 && name[0] == ':'
}

/* ---------- wire-length bookkeeping ---------- */

// framedInitiationSize is the length an initiation of this suite has on the
// wire, which for a named suite is longer than the message its layout
// describes: the name and its length byte ride after the MACs.
//
// A suite's name is fixed, so this is one exact value per suite and the
// pre-authentication length gate stays an exact set membership test rather than
// widening into a range.
func framedInitiationSize(layout wire.Layout, name string) int {
	if !carriesWireName(name) {
		return layout.InitiationSize()
	}
	return layout.InitiationSize() + len(name) + 1
}

// claimSizes records the wire lengths this suite makes plausible.
//
// Must be called with device.suites held for writing.
func (device *Device) claimSizes(layout wire.Layout, name string) {
	device.suites.initiationSizes[framedInitiationSize(layout, name)]++
	device.suites.responseSizes[layout.ResponseSize()]++
}

// releaseSizes gives them back, dropping a length once no accepted suite
// arrives with it.
//
// Must be called with device.suites held for writing.
func (device *Device) releaseSizes(layout wire.Layout, name string) {
	release(device.suites.initiationSizes, framedInitiationSize(layout, name))
	release(device.suites.responseSizes, layout.ResponseSize())
}

func release(counts map[int]int, n int) {
	if counts[n] <= 1 {
		delete(counts, n)
		return
	}
	counts[n]--
}

/* ---------- configuration ---------- */

// accept records a suite as acceptable, refusing one whose message lengths
// collide with a suite already accepted.
//
// Two refusals, both about the boundary with the nameless pair. Inbound
// initiations are routed by the name each one carries, so two named suites of
// equal length are now perfectly distinguishable and no longer refused: that
// ceiling went away with the router that imposed it. What must still be refused
// is anything that makes the nameless path ambiguous, since those two are told
// apart by length alone. Re-accepting the same handshake name replaces its
// entry and is not a collision.
//
// Must be called with device.suites held for writing.
func (device *Device) accept(s *suite.Suite) (wire.Layout, error) {
	name := string(s.Name())

	layout, err := wire.LayoutFor(s)
	if err != nil {
		return wire.Layout{}, fmt.Errorf("deriving the layout for %q: %w", name, err)
	}

	// Suites are told apart by the name each initiation carries, so two named
	// suites may now share a length and the old blanket refusal is gone with
	// the router that needed it. Two refusals replace it, both about the
	// boundary with the nameless pair.
	/* Both branches compare the same quantity, the length each suite's
	 * initiation ACTUALLY arrives with, and both get it from
	 * framedInitiationSize so they cannot drift apart. The relation is
	 * symmetric, so it has to be checked from whichever side is arriving:
	 * checking it in one branch only made the refusal depend on the order the
	 * suites were accepted in.
	 *
	 * The order that skipped the check is the one the device itself produces.
	 * suiteConfig sorts the accept set before emission, a dynamic name leads
	 * with ':' (0x3A) and both frozen names with 'N' (0x4E), so replaying a
	 * get accepts every named suite before the nameless ones. */
	framed := framedInitiationSize(layout, name)
	if !carriesWireName(name) {
		// Anything without a dynamic name is resolved by length, so admitting
		// an arbitrary one would rebuild the routing table this removes.
		if !namelessWireNames[name] {
			return wire.Layout{}, fmt.Errorf("%q has no leading colon: %w", name, errNamelessNotFrozen)
		}
		for other, c := range device.suites.accepted {
			if other == name {
				continue
			}
			otherFramed := framedInitiationSize(c.layout, other)
			if !carriesWireName(other) && otherFramed == framed {
				return wire.Layout{}, fmt.Errorf("%q and %q are both nameless and both frame a %d byte initiation: %w",
					other, name, framed, errSuiteLengthCollision)
			}
			/* The named branch's refusal, seen from the other side: an
			 * already-accepted named suite whose framed length is this
			 * nameless suite's would be resolved as this one, because
			 * suiteForInitiation matches the nameless pair by exact length
			 * before it looks for a name tail at all. Its peers would go
			 * silently unreachable, their initiations parsed as this layout
			 * with the name tail still attached. */
			if carriesWireName(other) && otherFramed == framed {
				return wire.Layout{}, fmt.Errorf("%q framed with its name is %d bytes, the length of nameless %q: %w",
					other, otherFramed, name, errNamedLooksNameless)
			}
		}
	} else {
		// Presence of a name is decided by total length, so a named suite whose
		// framing plus its name plus the length byte lands exactly on a
		// nameless initiation size would be read as nameless and fail to
		// authenticate. Refuse it here, where the mistake is being made.
		for other, c := range device.suites.accepted {
			if !carriesWireName(other) && c.layout.InitiationSize() == framed {
				return wire.Layout{}, fmt.Errorf("%q framed with its name is %d bytes, the length of nameless %q: %w",
					name, framed, other, errNamedLooksNameless)
			}
		}
	}

	/* The cookie AEAD has to be able to ENCRYPT, not merely report its
	 * geometry.
	 *
	 * wire.LayoutFor constructs it but reads only NonceSize and Overhead,
	 * which are pure-Go constants and succeed with no algorithm compiled in,
	 * and checkTransportAEAD's trial covers NewAEAD only. So the cookie AEAD
	 * was the one role never sealed before its first real use -- and that use
	 * is on an unauthenticated path in a goroutine, where a wolfCrypt failure
	 * is a panic and therefore a remote process kill.
	 *
	 * Checked at ACCEPTANCE rather than per session, because the cookie path
	 * needs no session: a device under flood answers from the accept set
	 * alone. Refusing the suite here is failing closed at configuration time,
	 * which is where an operator can see it.
	 *
	 * Not hypothetical for the stock suite: go-wolfssl stubs
	 * wc_XChaCha20Poly1305_Encrypt under HAVE_XCHACHA, guarded SEPARATELY
	 * from the HAVE_CHACHA that gates the handshake and transport AEAD, so a
	 * build can hold a fully working stock suite whose cookie reply cannot be
	 * sealed. */
	if cookieAEAD, err := s.NewCookieAEAD(make([]byte, s.AEADKeySize)); err != nil {
		return wire.Layout{}, fmt.Errorf("%q cannot construct its cookie aead: %w", name, err)
	} else if err := trialSeal(s.Name(), cookieAEAD); err != nil {
		return wire.Layout{}, fmt.Errorf("%q: %w", name, err)
	}

	/* Re-accepting a suite replaces its entry, so release the lengths it
	 * already holds before claiming them again. Without this a configuration
	 * reload inflates the counts and the length gate outlives the suite. */
	if old, ok := device.suites.accepted[name]; ok {
		device.releaseSizes(old.layout, name)
	}
	device.suites.accepted[name] = suiteEntry{suite: s, layout: layout}
	device.claimSizes(layout, name)
	return layout, nil
}

// AcceptSuite registers a dynamic handshake name as acceptable, so a device
// mid-migration can serve both the old suite and the new one.
//
// It refuses a suite whose message lengths collide with one already accepted.
// The identifier is NOT a parameter. It is a property of the device, read
// under the same acquisition of the suites lock that the derivation and the
// insertion happen under.
//
// Taking it from the caller was a race: the UAPI path read it through
// deviceIdentifier(), which acquires and releases the suites lock, and then
// called this, which acquires it again. A SetIdentifier landing between the
// two re-derived every already-accepted suite under the new identifier and
// stored it, after which this one derived the newcomer under the old one. The
// result was a single suite in the accept set whose transcript state disagreed
// with every other suite and with device.suites.identifier, which nothing
// detects and which shows up only as handshakes in that one suite never
// authenticating, against a configuration that looks correct.
//
// A per-suite identifier is not the model either: SetIdentifier re-derives the
// whole accept set under one value, so a suite accepted under a different one
// would be undone by the next SetIdentifier anyway.
func (device *Device) AcceptSuite(name []byte) (*suite.Suite, error) {
	/* Static identity before suites, which is the order SetPrivateKey takes
	 * them in: it holds the identity while asking the device for its suite. */
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	device.suites.Lock()
	defer device.suites.Unlock()

	s, err := device.resolveSuite(name, device.identifierLocked())
	if err != nil {
		return nil, fmt.Errorf("accepting suite %q: %w", name, err)
	}

	/* A suite whose key exchange is not this device's identity's can never
	 * complete a handshake, so accepting it would do more than waste work: it
	 * takes a message-length routing slot, where it would both swallow every
	 * packet of that length and block a usable suite of the same length
	 * through the collision guard. */
	if err := device.staticIdentityUsableWith(s.KEX); err != nil {
		return nil, fmt.Errorf("accepting suite %q: %w", name, err)
	}

	if _, err := device.accept(s); err != nil {
		return nil, err
	}
	return s, nil
}

// resolveSuite turns a handshake name into a suite, parsing a dynamic name or
// stating the legacy one's primitives.
//
// The legacy name is the exception the suite package documents: "SECP256R1"
// where the registries say P-256, so its primitives cannot be read out of it.
// Keeping that exception here, rather than at the call sites, is what makes the
// accept set expressible as configuration. An operator, and the device's own
// get output, names every accepted suite the same way, and the legacy suite can
// be retired from the accept set and put back like any other.
//
// Must be called with device.suites held for writing.
func (device *Device) resolveSuite(name, identifier []byte) (*suite.Suite, error) {
	if string(name) == LegacyHandshakeName {
		return device.suites.registry.AcceptLegacy(name,
			legacySuitePrimitives.kex,
			legacySuitePrimitives.kdf,
			legacySuitePrimitives.aead,
			identifier)
	}
	// The stock name is the other construction string whose vocabulary is not
	// the registry's, so it takes the same route. It differs from legacy in
	// one way that matters: the identifier handed in is ignored, because
	// stock's is part of its construction rather than a deployment choice.
	// AcceptFrozenIdentifier records that, so a later SetIdentifier does not
	// re-derive this suite's opening state out from under it.
	if string(name) == StockHandshakeName {
		return device.suites.registry.AcceptFrozenIdentifier(name,
			stockSuitePrimitives.kex,
			stockSuitePrimitives.kdf,
			stockSuitePrimitives.aead,
			[]byte(StockIdentifier))
	}
	return device.suites.registry.Accept(name, identifier)
}

// UnacceptSuite removes a suite from the set this device accepts.
//
// This is the step that ends a migration. Until it runs, a device mid-migration
// serves both suites, and the old one is still reachable by anything that can
// reach the device at all.
//
// It refuses to remove a suite that is still in force, either as this device's
// local suite or as some peer's pinned one. Such a device would go on
// initiating in that suite while no longer being able to route the response
// back, since responses are routed by length out of the accept set, so every
// handshake would fail with nothing in the configuration to say why.
//
// The suite stays resolvable in the registry, which is a factory here rather
// than the accept set: nothing in this package looks a suite up by name through
// it, and leaving the entry makes accepting the suite again a re-derivation
// rather than a re-resolution.
func (device *Device) UnacceptSuite(name string) error {
	/* The identity lock for WRITING, outermost, and it is what makes the
	 * pinned-peer refusal below mean anything.
	 *
	 * The scan and the delete are two steps, and nothing this function used to
	 * hold excluded a concurrent Peer.SetSuite: device.peers.RLock does not,
	 * because SetSuite never touches device.peers. So a SetSuite landing
	 * between them left a peer pinned to a suite that is no longer accepted --
	 * exactly the state this refusal exists to prevent, and one nothing
	 * detects afterwards.
	 *
	 * A READ lock would not fix it. SetSuite takes staticIdentity.RLock, and
	 * two readers do not exclude one another; the mechanism that works is the
	 * one SetPrivateKey uses, which holds this for writing and thereby blocks
	 * SetSuite at its first acquisition. That is why SetPrivateKey's own
	 * three-phase judge/unpin/delete is safe and this was not.
	 *
	 * Outermost keeps the documented order: identity, then peers, then
	 * suites. Nothing reached from here re-enters the identity lock. */
	device.staticIdentity.Lock()
	defer device.staticIdentity.Unlock()

	/* Peers before suites, which is the order SetPrivateKey takes them in. */
	device.peers.RLock()
	defer device.peers.RUnlock()

	for _, peer := range device.peers.keyMap {
		peer.suiteMu.RLock()
		pinned := peer.suite
		peer.suiteMu.RUnlock()
		if pinned != nil && string(pinned.Name()) == name {
			return fmt.Errorf("%v still initiates with %q: %w", peer, name, errSuiteInForce)
		}
	}

	device.suites.Lock()
	defer device.suites.Unlock()

	c, ok := device.suites.accepted[name]
	if !ok {
		return fmt.Errorf("%q: %w", name, errSuiteNotAccepted)
	}
	if c.suite == device.suites.local {
		return fmt.Errorf("this device initiates with %q: %w", name, errSuiteInForce)
	}

	delete(device.suites.accepted, name)
	device.releaseSizes(c.layout, name)
	return nil
}

// ReplaceSuites empties the accept set and clears the suite this device
// initiates with.
//
// It exists so a configuration can STATE the accept set rather than add to it.
// initSuites seeds the deployed suite on every NewDevice, and the set path is
// otherwise additive, so without this a dump that omits a retired suite does
// not retire it: the restored device accepts it again because the seed put it
// back and nothing in the configuration says to take it away. Retiring a suite
// is the operation this product exists to perform, so "the old suite silently
// returns after a restart" is not an acceptable round trip.
//
// It is the suite analogue of replace_peers, and the dump emits it ahead of the
// accept_suite lines for the same reason that one is used: a replacement is the
// only way to express absence.
//
// Peers pinned to a suite are unpinned rather than left dangling, which is the
// same invariant UnacceptSuite enforces by refusing: a peer pinned to a suite
// the device does not accept goes on initiating in it while the device can no
// longer route the response. Refusing is not available here, because the whole
// point is to clear the set before it is restated, so unpinning is what keeps
// the invariant. An unpinned peer uses the device's local suite, which the
// configuration restates immediately after.
//
// The device is left with NO local suite until one is set, and cannot
// initiate until then. That is the same transient replace_peers creates, and
// the dump always follows this with accept_suite and local_suite lines.
func (device *Device) ReplaceSuites() {
	/* Peers, then each peer's suite, then the device's suites. That is the
	 * order SetPrivateKey takes them in, and peer.suiteMu is above
	 * device.suites, so the pins have to be cleared before the set is. */
	device.peers.RLock()
	defer device.peers.RUnlock()

	for _, peer := range device.peers.keyMap {
		peer.suiteMu.Lock()
		unpinned := peer.suite != nil
		if unpinned {
			device.log.Verbosef("UAPI: %v - unpinning %q, the accept set is being replaced", peer, peer.suite.Name())
			peer.suite = nil
			peer.layout = wire.Layout{}
		}
		peer.suiteMu.Unlock()
		if unpinned {
			peer.cookieGenerator.ResetForSuiteChange()
		}
	}

	device.suites.Lock()
	defer device.suites.Unlock()

	for name, c := range device.suites.accepted {
		delete(device.suites.accepted, name)
		device.releaseSizes(c.layout, name)
	}
	device.suites.local = nil
	device.suites.localLayout = wire.Layout{}
}

// SetLocalSuite chooses the suite this device initiates with, which is also the
// suite every peer that has no pinned suite of its own uses.
//
// The suite must already be accepted. A device has to route the response to its
// own initiation back by length, and the accept set is what the receive path
// routes out of, so initiating in an unaccepted suite could never complete.
//
// Unpinned peers keep the static-static secret they already hold. Every
// accepted suite derives this device's own public key from its own private key,
// which is what staticIdentityUsableWith checks, and two key exchanges cannot
// agree on that unless they are the same curve, so the secret has the same
// value under all of them.
func (device *Device) SetLocalSuite(name string) error {
	/* Static identity before suites, the order AcceptSuite takes them in. */
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	device.suites.Lock()
	defer device.suites.Unlock()

	c, ok := device.suites.accepted[name]
	if !ok {
		return fmt.Errorf("%q: %w", name, errSuiteNotAccepted)
	}
	if err := device.staticIdentityUsableWith(c.suite.KEX); err != nil {
		return fmt.Errorf("this device cannot initiate with %q: %w", name, err)
	}

	device.suites.local = c.suite
	device.suites.localLayout = c.layout
	return nil
}

// suiteConfig is this device's suite configuration as the configuration surface
// reports it: the accept set, sorted, and the handshake name this device
// initiates with.
//
// The two are read under one lock. Reported separately they could disagree, and
// a local suite absent from the accept set reported beside it is configuration
// that does not re-apply.
//
// Sorting is what makes reading the configuration back deterministic, since the
// accept set is a map.
func (device *Device) suiteConfig() (accepted []string, local string) {
	device.suites.RLock()
	defer device.suites.RUnlock()

	accepted = make([]string, 0, len(device.suites.accepted))
	for name := range device.suites.accepted {
		accepted = append(accepted, name)
	}
	sort.Strings(accepted)

	if device.suites.local != nil {
		local = string(device.suites.local.Name())
	}
	return accepted, local
}

// acceptedSuite returns an accepted suite by handshake name.
//
// Pinning a peer goes through this rather than through the registry, so a peer
// can only be moved onto a suite the device also accepts.
func (device *Device) acceptedSuite(name string) (*suite.Suite, bool) {
	device.suites.RLock()
	defer device.suites.RUnlock()
	c, ok := device.suites.accepted[name]
	return c.suite, ok
}

// deviceIdentifier is this device's own identifier.
//
// It is the identifier this device answers handshakes under, and it is
// necessarily one per device rather than one per peer. A responder has to know
// the identifier before it knows who is speaking: ChainKey is H(name) and
// carries no identifier, but Hash is H(ChainKey || identifier) and is the
// additional data for the AEAD that opens encrypted_static, and the peer is
// only identified from the static key that open yields. So the only identifier
// a responder can use is one it knows without knowing the peer.
//
// The per-peer half lives on the initiator, which does know the peer and must
// use whatever identifier the far end will compute with. That is Peer's own
// identifier, and the two halves are not in tension: see Peer.SetIdentifier.
//
// Must NOT be called with device.suites held, in either mode.
func (device *Device) deviceIdentifier() []byte {
	device.suites.RLock()
	defer device.suites.RUnlock()
	return device.identifierLocked()
}

// identifierLocked is deviceIdentifier for callers that already hold
// device.suites.
//
// It falls back to the deployment constant rather than returning nothing, so a
// device whose suites have not been initialised still derives the state every
// wolfGuard in the field computes.
//
// Must be called with device.suites held, at least for reading.
func (device *Device) identifierLocked() []byte {
	if len(device.suites.identifier) == 0 {
		return []byte(LegacyIdentifier)
	}
	return device.suites.identifier
}

// SetIdentifier sets the identifier this device answers handshakes under, which
// re-derives the initial state of every suite it accepts.
//
// The state is re-derived in place rather than by re-accepting each suite,
// because a suite's identity here is its pointer: ConsumeMessageResponse decides
// whether a response answers a handshake by comparing the suite it was routed to
// against the one the handshake is running under, and a peer's pinned suite is a
// pointer too. Replacing the instances would break both.
//
// In-place mutation of a shared suite is safe because of the identity lock taken
// below, not because of the suites lock. Both readers of a suite's State,
// ConsumeMessageInitiation and beginTranscript by way of
// CreateMessageInitiation, hold staticIdentity for reading across their whole
// bodies, so holding it for writing here excludes every one of them. This is the
// same arrangement that makes SetPrivateKey's writes safe.
//
// Every state is derived before any is installed, so a failure part way through
// cannot leave the accept set half converted.
func (device *Device) SetIdentifier(identifier []byte) error {
	/* Grammar before anything else. The identifier is emitted back verbatim
	 * by IpcGetOperation into a newline-delimited key=value stream, so a
	 * value carrying a newline yields a dump that no longer parses as the
	 * configuration it came from, and it is hashed into the transcript state,
	 * so it has to match the far end byte for byte. Checked here rather than
	 * at the UAPI layer so a programmatic caller cannot bypass it. */
	if err := initialstate.ValidIdentifier(identifier); err != nil {
		return err
	}

	device.staticIdentity.Lock()
	defer device.staticIdentity.Unlock()

	device.suites.Lock()
	defer device.suites.Unlock()

	owned := bytes.Clone(identifier)

	derived := make(map[string]initialstate.State, len(device.suites.accepted))
	for name, c := range device.suites.accepted {
		// A suite whose identifier is part of its construction is skipped,
		// not re-derived. Stock WireGuard is the only one: its identifier is
		// as fixed as its handshake name, and re-deriving its opening state
		// under this device's identifier would quietly end its ability to
		// talk to stock WireGuard while every other suite kept working.
		if c.suite.IdentifierIsFrozen() {
			continue
		}
		st, err := initialstate.Derive(c.suite.NewHash, c.suite.Name(), owned)
		if err != nil {
			return fmt.Errorf("re-deriving the initial state for %q: %w", name, err)
		}
		derived[name] = st
	}
	for name, st := range derived {
		device.suites.accepted[name].suite.State = st
	}
	device.suites.identifier = owned
	return nil
}

// registerBackend runs registerSuiteBackends once per process. What that
// installs, and why it is an explicit call rather than an import side effect,
// is documented where it is defined: backend_default.go and, under the
// stockinterop tag, backend_stockinterop.go.
//
// This used to carry a function's doc comment -- the mxp3.3 shape at a new
// site -- and the claim inside it was the INVERSE of the design: "without it
// the suite package's stdlib backends would be used". There is no such
// fallback. The suite package's dispatch tables start empty and it implements
// no cryptography at all, so without registration Resolve returns
// ErrUnknownKEX, ErrUnknownKDF or ErrUnknownAEAD and nothing resolves. The
// stdlib backends live in suitestd, which only test files import.
//
// That mattered in the dangerous direction: the FIPS property of the default
// build is that the non-approved primitives are not IN the binary, because the
// package implementing them is not imported. A comment at the registration
// hook saying a FIPS build could fall back to non-validated stdlib crypto
// invites exactly the simplification that would break it
// (WOLFGUARD-AGILITY-ru33.4).
var registerBackend sync.Once

// initSuites registers the legacy suite and makes it the local one.
//
// This reproduces the single-suite behaviour the build has today: the same
// handshake name, the same initial state, the same message sizes. A second
// suite becomes reachable by registering it here or through configuration,
// without anything else changing.
func (device *Device) initSuites() error {
	registerBackend.Do(registerSuiteBackends)

	device.suites.Lock()
	defer device.suites.Unlock()

	device.suites.registry = suite.NewRegistry()
	device.suites.accepted = make(map[string]suiteEntry)
	device.suites.initiationSizes = make(map[int]int)
	device.suites.responseSizes = make(map[int]int)
	device.suites.identifier = []byte(LegacyIdentifier)

	s, err := device.resolveSuite([]byte(LegacyHandshakeName), device.identifierLocked())
	if err != nil {
		return fmt.Errorf("registering the legacy suite: %w", err)
	}

	layout, err := device.accept(s)
	if err != nil {
		return fmt.Errorf("accepting the legacy suite: %w", err)
	}

	device.suites.local = s
	device.suites.localLayout = layout
	return nil
}

// localSuite is the suite this device initiates with, and its layout.
func (device *Device) localSuite() (*suite.Suite, wire.Layout) {
	device.suites.RLock()
	defer device.suites.RUnlock()
	return device.suites.local, device.suites.localLayout
}

// kex is the key exchange of the suite this device initiates with.
func (device *Device) kex() suite.KEX {
	s, _ := device.localSuite()
	if s == nil {
		return nil
	}
	return s.KEX
}

/* ---------- pre-authentication length gates ---------- */

// acceptsInitiationSize reports whether any accepted suite produces an
// initiation that arrives with this length, the name tail included.
//
// This is the pre-authentication length check, and it is a sanity gate rather
// than a router: it says the packet is a plausible length for something this
// device serves, and nothing about which suite framed it. That question is
// answered after this, by the name the packet carries. It is a set membership
// test rather than an equality test because a device mid-migration accepts more
// than one suite, and the sender is not yet known.
func (device *Device) acceptsInitiationSize(n int) bool {
	device.suites.RLock()
	defer device.suites.RUnlock()
	_, ok := device.suites.initiationSizes[n]
	return ok
}

// acceptsResponseSize reports whether any accepted suite produces a response of
// this length.
func (device *Device) acceptsResponseSize(n int) bool {
	device.suites.RLock()
	defer device.suites.RUnlock()
	_, ok := device.suites.responseSizes[n]
	return ok
}

// acceptsCookieReplySize reports whether any accepted suite frames a cookie
// reply of this length.
//
// This is a sanity gate and not a router, which is the difference between it
// and the two above. An initiation's length selects its suite; a cookie reply's
// does not, because suites whose AEADs agree on nonce and tag length frame
// replies of the same size. The suite comes from the peer the reply names, so
// all this has to do is keep a datagram of the wrong length out of the queue.
//
// It scans rather than indexing a map. The accept set is small, this runs only
// for cookie-reply datagrams, and a reply's length does not select a suite
// anyway, so an index would be state to keep in step with accept and
// UnacceptSuite for no measurable gain.
//
// It is NOT because the accept set holds one suite per length. It does not:
// accept refuses only nameless-versus-nameless and named-versus-nameless
// length collisions, because suiteForInitiation tells two named suites apart by
// the name on the wire. That is exactly why initiationSizes and responseSizes
// are map[int]int rather than sets and why release decrements before deleting.
// The comment here used to claim the uniqueness, which is a licence to
// "simplify" those counting maps into sets -- an edit that compiles, passes
// every test that accepts one suite per length, and then makes UnacceptSuite
// delete a length two named suites share, so the pre-authentication gate
// starts dropping every initiation of the suite still accepted
// (WOLFGUARD-AGILITY-ru33.47).
func (device *Device) acceptsCookieReplySize(n int) bool {
	device.suites.RLock()
	defer device.suites.RUnlock()
	for _, c := range device.suites.accepted {
		if c.layout.CookieReplySize() == n {
			return true
		}
	}
	return false
}

/* ---------- per-peer suite and identifier ---------- */

// suiteFor returns the suite a peer uses, and its layout.
//
// A peer without an explicitly configured suite uses the device's, which is how
// every peer behaves until an orchestrator sets one.
func (peer *Peer) suiteFor() (*suite.Suite, wire.Layout) {
	peer.suiteMu.RLock()
	s, l := peer.suite, peer.layout
	peer.suiteMu.RUnlock()
	if s != nil {
		return s, l
	}
	return peer.device.localSuite()
}

// initialState is the Noise initial state a handshake this peer initiates
// begins from.
//
// The identifier in force for a handshake is the responder's, so an initiator
// has to use the one configured for that peer. A peer with none shares this
// device's identifier, and the suite in force already carries the state derived
// from it, which is what keeps every deployed handshake byte-identical.
//
// Derived on demand rather than cached. A cache would have to be invalidated
// when the peer's suite, the peer's identifier, this device's suite or this
// device's identifier changed, and two hash computations against a five second
// rekey timeout does not buy that complexity.
func (peer *Peer) initialState(s *suite.Suite) (initialstate.State, error) {
	if s == nil {
		return initialstate.State{}, errNoSuite
	}

	peer.suiteMu.RLock()
	identifier := peer.identifier
	peer.suiteMu.RUnlock()

	/* A frozen identifier wins over a per-peer one, which is the same rule
	 * the device-level path applies when it re-derives the accept set. Stock
	 * WireGuard's identifier is fixed by the protocol, so deriving its
	 * opening state under anything else quietly ends its ability to talk to
	 * stock WireGuard while every other suite keeps working. SetIdentifier
	 * refuses to set one against such a suite, but a peer can be given an
	 * identifier before it is pinned, so the authoritative check is here. */
	if len(identifier) == 0 || s.IdentifierIsFrozen() {
		return s.State, nil
	}
	st, err := initialstate.Derive(s.NewHash, s.Name(), identifier)
	if err != nil {
		return initialstate.State{}, fmt.Errorf("peer %v: deriving the initial state under its identifier: %w", peer, err)
	}
	return st, nil
}

// SetIdentifier records the identifier a peer's far end answers under, which is
// what this device must begin a transcript with when it initiates to that peer.
//
// It is per-peer for the same reason the public key is: it is a property of the
// remote device, and an orchestrator distributes it. Clearing it is not offered;
// a peer either has an identifier of its own or shares this device's, and
// "shares this device's" is the absence of one.
func (peer *Peer) SetIdentifier(identifier []byte) error {
	/* Same grammar as the device's, and for the same reasons: this one is
	 * emitted verbatim inside the peer block of a dump. */
	if err := initialstate.ValidIdentifier(identifier); err != nil {
		return fmt.Errorf("peer %v: %w", peer, err)
	}

	owned := bytes.Clone(identifier)

	/* Derived once here so that a peer is never left holding an identifier its
	 * suite cannot derive a state from. */
	s, _ := peer.suiteFor()
	if s == nil {
		return fmt.Errorf("peer %v: %w", peer, errNoSuite)
	}
	/* Refused rather than silently ignored, so the mistake surfaces where it
	 * is made. A suite whose identifier is frozen has it fixed by the
	 * protocol -- stock WireGuard is the only one -- and initialState would
	 * discard this value anyway, which would leave a configuration that
	 * reports an identifier the device does not use. */
	if s.IdentifierIsFrozen() {
		return fmt.Errorf("peer %v uses %q, whose identifier is fixed by the protocol: %w",
			peer, s.Name(), errFrozenIdentifier)
	}
	if _, err := initialstate.Derive(s.NewHash, s.Name(), owned); err != nil {
		return fmt.Errorf("peer %v: %q is not a usable identifier: %w", peer, identifier, err)
	}

	peer.suiteMu.Lock()
	peer.identifier = owned
	peer.suiteMu.Unlock()
	return nil
}

// identifierFor is the identifier configured for this peer, or nothing when it
// shares the device's.
func (peer *Peer) identifierFor() []byte {
	peer.suiteMu.RLock()
	stored := peer.identifier
	pinned := peer.suite
	peer.suiteMu.RUnlock()

	if len(stored) == 0 {
		return nil
	}
	/* A value this device has decided not to use must not be reported as
	 * configuration. initialState ignores a stored identifier when the suite
	 * in force has a frozen one, so reporting it would emit a dump whose own
	 * set path refuses it: SetIdentifier answers errFrozenIdentifier for that
	 * suite, and the configuration would not round trip.
	 *
	 * Resolved rather than read off the pin, because an UNPINNED peer takes
	 * the device's local suite, which can itself be the frozen one -- and
	 * that path SetSuite cannot see. */
	s := pinned
	if s == nil {
		s, _ = peer.device.localSuite()
	}
	if s != nil && s.IdentifierIsFrozen() {
		return nil
	}
	return stored
}

// SetSuite pins the suite a peer initiates with, which is how an orchestrator
// sequences a migration: it moves peers onto the new suite one at a time, while
// the device continues to accept both.
//
// Moving a peer also recomputes its static-static shared secret, because that
// secret is computed with the peer's key exchange. It comes out unchanged
// whenever the new suite names the same key exchange, which is every case this
// build can currently reach, but relying on that would leave the value silently
// stale the moment a second curve is registered.
//
// A suite whose key exchange is not this device's identity's is refused here
// rather than failing later in a handshake. See errStaticIdentityKEX.
func (peer *Peer) SetSuite(s *suite.Suite) error {
	if s == nil {
		return fmt.Errorf("peer %v: %w", peer, errNoSuite)
	}
	layout, err := wire.LayoutFor(s)
	if err != nil {
		return fmt.Errorf("peer %v: %w", peer, err)
	}

	device := peer.device

	/* Locks are taken static identity, then handshake, then suite. That is the
	 * order CreateMessageInitiation takes them in, holding the handshake while
	 * it reads the peer's suite, so taking the suite first here would invert
	 * it. */
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	if err := device.staticIdentityUsableWith(s.KEX); err != nil {
		return fmt.Errorf("peer %v cannot use suite %q: %w", peer, s.Name(), err)
	}

	peer.handshake.mutex.Lock()
	defer peer.handshake.mutex.Unlock()

	/* Computed before anything is stored, so a peer is never left holding a
	 * new suite with the previous suite's shared secret. */
	ss, err := device.staticStatic(s.KEX, peer.handshake.remoteStatic)
	if err != nil {
		return fmt.Errorf("peer %v cannot use suite %q: %w", peer, s.Name(), err)
	}

	/* Accept-set membership, checked HERE rather than only at the UAPI call
	 * site.
	 *
	 * UnacceptSuite refuses to remove a suite a peer is pinned to, and
	 * ReplaceSuites and SetPrivateKey unpin rather than leave a dangling pin,
	 * all three for the same reason: a peer pinned to a suite the device does
	 * not accept goes on initiating in it while the device can no longer route
	 * the response, so every handshake fails with nothing in the configuration
	 * to say why. Peer and SetSuite are both exported, so leaving the check at
	 * the one call site left a programmatic caller able to create exactly that
	 * state, and a test in this tree did it by accident.
	 *
	 * LAST of the gates deliberately. The identity-exchange refusal above is
	 * the more specific answer and a test exists to reach it with a suite
	 * resolved directly, so this must not short-circuit it.
	 *
	 * Taken and released rather than held across the pin, because
	 * device.suites and peer.suiteMu are never held simultaneously anywhere in
	 * this package and nesting them here would invent an ordering no other
	 * site observes. The residual window against a concurrent UnacceptSuite is
	 * mxp3.18, a separate decision; IpcSetOperation serialises the UAPI paths,
	 * so reaching it needs two programmatic callers. */
	if _, ok := device.acceptedSuite(string(s.Name())); !ok {
		return fmt.Errorf("peer %v: %q: %w", peer, s.Name(), errSuiteNotAccepted)
	}

	peer.suiteMu.Lock()
	changed := peer.suite != s
	peer.suite = s
	peer.layout = layout
	/* A stored identifier cannot apply to a suite whose identifier is fixed by
	 * the protocol, so it is dropped here rather than left as hidden state
	 * that would silently come back into force if the peer were later moved to
	 * a suite that does honour one. Logged, because this discards something an
	 * operator configured. */
	droppedIdentifier := ""
	if s.IdentifierIsFrozen() && len(peer.identifier) != 0 {
		droppedIdentifier = string(peer.identifier)
		peer.identifier = nil
	}
	peer.suiteMu.Unlock()
	if droppedIdentifier != "" {
		device.log.Verbosef("%v - dropping identifier %q: %q fixes its identifier by the protocol",
			peer, droppedIdentifier, s.Name())
	}

	peer.handshake.precomputedStaticStatic = ss

	/* The mac2 state belongs to the suite being left: the cached cookie is
	 * the old suite's MAC width and lastMAC1 is the mac1 of a message framed
	 * under it. Both would produce a syntactically valid wrong answer rather
	 * than an error. Taken after the suite lock is released, because the
	 * generator has its own. */
	if changed {
		peer.cookieGenerator.ResetForSuiteChange()
	}
	return nil
}

/* ---------- resolving an inbound packet ---------- */

// suiteForInitiation resolves an inbound initiation to the accepted suite that
// framed it, returning the suite, its layout and the message body with any
// name tail removed.
//
// The suite and the layout are returned together because the receive path
// needs both, the layout to parse the packet and the suite to validate it, and
// resolving them separately would let the two disagree.
//
// Resolution is BY NAME, not by length. The packet carries its suite's name
// after the MACs, so two accepted named suites may share a length and be told
// apart perfectly. The length gate that runs before this is a plausibility
// check rather than a router.
//
// The exception is the frozen nameless pair, stock WireGuard's suite and the
// deployed one, which carry no name and so are resolved by exact length.
// accept() therefore refuses a nameless suite colliding with another nameless
// one, and refuses either a named or a nameless suite whose framed length
// equals an accepted nameless suite's -- in both directions, since that
// relation is symmetric.
func (device *Device) suiteForInitiation(packet []byte) (*suite.Suite, wire.Layout, []byte, bool) {
	device.suites.RLock()
	defer device.suites.RUnlock()

	// The nameless pair first, by exact length. These are the two frozen
	// constructions and nothing else reaches this branch, so the comparison
	// cannot grow.
	for name, c := range device.suites.accepted {
		if !carriesWireName(name) && len(packet) == c.layout.InitiationSize() {
			return c.suite, c.layout, packet, true
		}
	}

	body, name, err := wire.SplitNameTail(packet)
	if err != nil {
		return nil, wire.Layout{}, nil, false
	}

	// Resolved by exact bytes. The map is keyed on the suite's own name and a
	// suite's precomputed initial chaining key is the hash of exactly those
	// bytes, so a hit here means the state seeded below is the hash of what the
	// peer actually sent, never of a re-rendering of it.
	c, ok := device.suites.accepted[string(name)]
	if !ok || !carriesWireName(string(name)) {
		return nil, wire.Layout{}, nil, false
	}
	if len(body) != c.layout.InitiationSize() {
		return nil, wire.Layout{}, nil, false
	}
	return c.suite, c.layout, body, true
}

// suiteForResponsePacket resolves the suite of a response from the index it
// names rather than from its length.
//
// A response names the index its recipient chose, so the handshake is found by
// that index and the suite read off the handshake. Type, Sender and Receiver
// sit at offsets 0, 4 and 8 under every suite, which is what makes the index
// readable before the framing is known; the cookie reply path already depended
// on the same property. This is why only the initiation carries a name: it is
// the one handshake message that creates the association the others look up.
func (device *Device) suiteForResponsePacket(packet []byte) (*suite.Suite, wire.Layout, bool) {
	if len(packet) < 12 {
		return nil, wire.Layout{}, false
	}
	handshake := device.indexTable.Lookup(binary.LittleEndian.Uint32(packet[8:12])).handshake
	if handshake == nil {
		return nil, wire.Layout{}, false
	}
	s, layout := handshake.suiteInForce()
	if s == nil {
		return nil, wire.Layout{}, false
	}
	/* The length has to match the suite the INDEX resolved to, not merely some
	 * accepted suite's.
	 *
	 * The pre-queue gate is a set membership test over every accepted suite's
	 * ResponseSize, and this resolves by receiver index, so the two are
	 * different quantities: with a SHA-256 and a SHA-384 suite both accepted,
	 * which is the migration this product exists to perform, a response of one
	 * suite's length passes the gate and reaches a handshake running the
	 * other. Without this check it got as far as ParseResponse, whose only
	 * failure mode is that same length, and the decode failure was reported at
	 * a log level that is on by default -- an unauthenticated sender could
	 * drive it, since mac1 is keyed on this device's public static key.
	 *
	 * Rejecting here puts it on the same quiet path as every other
	 * unresolvable packet, and leaves the decode failure below genuinely
	 * unreachable from the wire, which is what makes reporting THAT one as a
	 * defect correct. suiteForInitiation has always checked its body length
	 * for the same reason. */
	if len(packet) != layout.ResponseSize() {
		return nil, wire.Layout{}, false
	}
	return s, layout, true
}
