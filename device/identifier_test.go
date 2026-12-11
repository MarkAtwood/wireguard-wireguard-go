/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/initialstate"
	"golang.zx2c4.com/wireguard/suite"
)

// otherIdentifier is a second fleet's identifier. Nothing about its value
// matters beyond being different from the deployment constant.
const otherIdentifier = "WolfGuard test fleet two"

// initiateOnce runs the initiation leg the way the receive path runs it and
// returns the peer the responder attributed it to, or nil.
//
// It differs from exchange in not failing the test when the responder rejects
// the initiation, because a rejection is the expected outcome of half of what
// this file tests.
func initiateOnce(t *testing.T, initiator, responder *Device, peerOfResponder *Peer) *Peer {
	t.Helper()

	msg, _, _, err := initiator.CreateMessageInitiation(peerOfResponder)
	if err != nil {
		t.Fatalf("CreateMessageInitiation: %v", err)
	}
	sendSuite, sendLayout := peerOfResponder.handshake.suiteInForce()
	packet, err := sendLayout.AppendInitiation(nil, msg)
	if err != nil {
		t.Fatalf("AppendInitiation: %v", err)
	}
	if err := peerOfResponder.cookieGenerator.AddMacs(sendSuite, packet); err != nil {
		t.Fatalf("AddMacs: %v", err)
	}

	packet = withWireName(t, sendSuite, packet)

	recvSuite, recvLayout, body, ok := responder.suiteForInitiation(packet)
	if !ok {
		t.Fatalf("the responder resolved no suite for a %d byte initiation", len(packet))
	}

	/* mac1 is keyed on the responder's static public key and has no identifier
	 * in it, so it has to verify whichever identifier the transcript was begun
	 * under. Asserting it here is what localises a failure below to the
	 * transcript rather than to the cookie MACs. */
	if !responder.cookieChecker.CheckMAC1(recvSuite, body) {
		t.Fatal("the responder rejected mac1, so the identifier reached the cookie keys")
	}

	decoded, err := recvLayout.ParseInitiation(body)
	if err != nil {
		t.Fatalf("ParseInitiation: %v", err)
	}
	return responder.ConsumeMessageInitiation(recvSuite, decoded)
}

// TestPerPeerIdentifierReachesTheTranscript is both halves of the identifier at
// once, with the handshake as the oracle.
//
// The identifier in force for a handshake is the responder's. A responder has
// to know it before it knows who is speaking, since Hash is
// H(ChainKey || identifier) and that hash is the additional data for the AEAD
// that opens encrypted_static, from which the peer is identified. So a
// responder uses one of its own, and an initiator has to be told which one each
// of its peers answers under.
//
// The negative and the positive are the same handshake, differing only in
// whether the initiator was told. Without the pair, the failure could be any of
// a dozen things.
func TestPerPeerIdentifierReachesTheTranscript(t *testing.T) {
	responder := randDevice(t)
	defer responder.Close()
	initiator := randDevice(t)
	defer initiator.Close()

	// The device half: the responder answers under an identifier of its own,
	// which re-derives the initial state of every suite it accepts.
	if err := responder.SetIdentifier([]byte(otherIdentifier)); err != nil {
		t.Fatalf("SetIdentifier: %v", err)
	}

	peerOfInitiator, err := responder.NewPeer(initiator.staticIdentity.privateKey.publicKeyOrFatal(t))
	if err != nil {
		t.Fatal(err)
	}
	peerOfResponder, err := initiator.NewPeer(responder.staticIdentity.privateKey.publicKeyOrFatal(t))
	if err != nil {
		t.Fatal(err)
	}
	peerOfInitiator.Start()
	peerOfResponder.Start()
	defer peerOfInitiator.Stop()
	defer peerOfResponder.Stop()

	if consumed := initiateOnce(t, initiator, responder, peerOfResponder); consumed != nil {
		t.Fatal("the responder accepted an initiation begun under the wrong identifier")
	}

	// The peer half: told what its far end answers under, the initiator begins
	// the transcript with it and the same handshake completes.
	if err := peerOfResponder.SetIdentifier([]byte(otherIdentifier)); err != nil {
		t.Fatalf("peer SetIdentifier: %v", err)
	}
	consumed := initiateOnce(t, initiator, responder, peerOfResponder)
	if consumed == nil {
		t.Fatal("the responder rejected an initiation begun under its own identifier")
	}
	if consumed != peerOfInitiator {
		t.Fatal("the initiation was attributed to the wrong peer")
	}
}

// TestUnsetPeerIdentifierLeavesTheDeployedStateAlone is why none of this moves
// a byte for anything in the field.
//
// A peer with no identifier of its own shares the device's, and the suite in
// force already carries the state derived from it, so the initiator path
// returns that state rather than re-deriving an equal one.
func TestUnsetPeerIdentifierLeavesTheDeployedStateAlone(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	peer, err := device.NewPeer(newTestPublicKey(t))
	if err != nil {
		t.Fatal(err)
	}

	s, _ := device.localSuite()
	st, err := peer.initialState(s)
	if err != nil {
		t.Fatalf("initialState: %v", err)
	}
	if !bytes.Equal(st.ChainKey, s.State.ChainKey) || !bytes.Equal(st.Hash, s.State.Hash) {
		t.Error("an unconfigured peer does not begin from the suite's own initial state")
	}

	/* And once configured with the identifier it was already using, the state
	 * has to come out the same, which is what says the derivation and the
	 * precomputation agree. */
	if err := peer.SetIdentifier([]byte(LegacyIdentifier)); err != nil {
		t.Fatalf("SetIdentifier: %v", err)
	}
	again, err := peer.initialState(s)
	if err != nil {
		t.Fatalf("initialState: %v", err)
	}
	if !bytes.Equal(again.ChainKey, s.State.ChainKey) || !bytes.Equal(again.Hash, s.State.Hash) {
		t.Error("deriving under the deployment identifier disagrees with the precomputed state")
	}
}

// TestSetIdentifierRedereivesTheAcceptSet covers the device half on its own: it
// is not enough to record the identifier, every accepted suite's initial state
// has to move with it.
func TestSetIdentifierRederivesTheAcceptSet(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	second, err := device.AcceptSuite([]byte(sha384SuiteName))
	if err != nil {
		t.Fatalf("AcceptSuite: %v", err)
	}
	local, _ := device.localSuite()

	/* Chain keys as well as hashes. Only the hashes used to be cloned, which
	 * made the chain-key invariant below not merely unchecked but uncheckable:
	 * no pre-SetIdentifier chain key was ever captured
	 * (WOLFGUARD-AGILITY-ru33.79). */
	beforeLocal := bytes.Clone(local.State.Hash)
	beforeSecond := bytes.Clone(second.State.Hash)
	beforeLocalChain := bytes.Clone(local.State.ChainKey)
	beforeSecondChain := bytes.Clone(second.State.ChainKey)

	if err := device.SetIdentifier([]byte(otherIdentifier)); err != nil {
		t.Fatalf("SetIdentifier: %v", err)
	}

	/* Against a fresh derivation, not merely "it moved". The old assertions
	 * were satisfied by any change, so a SetIdentifier that moved the hash to
	 * a wrong value passed. The oracle is the one the sibling test in this
	 * file already uses. */
	for _, c := range []struct {
		name  string
		suite *suite.Suite
		was   []byte
	}{
		{LegacyHandshakeName, local, beforeLocal},
		{sha384SuiteName, second, beforeSecond},
	} {
		want, err := initialstate.Derive(c.suite.NewHash, []byte(c.name), []byte(otherIdentifier))
		if err != nil {
			t.Fatalf("deriving the expected state for %q: %v", c.name, err)
		}
		if !bytes.Equal(c.suite.State.Hash, want.Hash) {
			t.Errorf("%q transcript hash = %x, want a derivation under %q = %x",
				c.name, c.suite.State.Hash, otherIdentifier, want.Hash)
		}
		if bytes.Equal(c.suite.State.Hash, c.was) {
			t.Errorf("%q initial state did not move with the identifier", c.name)
		}
	}

	/* The chain key is H(name) and has no identifier in it, so it must not
	 * move. If it did, the identifier would be separating keys rather than
	 * only the transcript, and the AEAD key would change with it.
	 *
	 * This was prose only: the three statements that used to follow it
	 * re-accepted the suite and compared the device's reported identifier,
	 * neither of which touches a chain key. */
	if !bytes.Equal(local.State.ChainKey, beforeLocalChain) {
		t.Errorf("the local suite's chain key moved with the identifier: %x, was %x",
			local.State.ChainKey, beforeLocalChain)
	}
	if !bytes.Equal(second.State.ChainKey, beforeSecondChain) {
		t.Errorf("the second suite's chain key moved with the identifier: %x, was %x",
			second.State.ChainKey, beforeSecondChain)
	}

	if _, err := device.AcceptSuite([]byte(sha384SuiteName)); err != nil {
		t.Fatalf("re-accepting: %v", err)
	}
	if got, want := device.deviceIdentifier(), []byte(otherIdentifier); !bytes.Equal(got, want) {
		t.Errorf("deviceIdentifier = %q, want %q", got, want)
	}

	// The suite instances must be the same pointers, since a handshake and a
	// pinned peer both identify a suite by pointer.
	nowLocal, _ := device.localSuite()
	if nowLocal != local {
		t.Error("the local suite was replaced rather than re-derived in place")
	}

	/* ErrEmptyIdentifier specifically. It is NOT wrapped in
	 * ErrIdentifierGrammar, so err == nil could not distinguish "refused for
	 * being empty" from "refused for being over the length limit" or "for a
	 * non-printable byte" -- and this file matches ErrIdentifierGrammar
	 * elsewhere (WOLFGUARD-AGILITY-ru33.81). */
	if err := device.SetIdentifier(nil); !errors.Is(err, initialstate.ErrEmptyIdentifier) {
		t.Errorf("SetIdentifier(nil) error = %v, want %v", err, initialstate.ErrEmptyIdentifier)
	}
}

// TestUAPIRoundTripsIdentifiers checks the configuration surface, including the
// order the lines come back in: the identifier has to precede the accept set,
// because accepting a suite derives its state from the identifier in force.
func TestUAPIRoundTripsIdentifiers(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	peerKey := newTestPublicKey(t)
	conf := uapiCfg(
		"identifier", otherIdentifier,
		"accept_suite", sha384SuiteName,
	) + peerLine(t, peerKey, "peer_identifier="+otherIdentifier)

	if err := device.IpcSet(conf); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}

	var out bytes.Buffer
	if err := device.IpcGetOperation(&out); err != nil {
		t.Fatalf("IpcGetOperation: %v", err)
	}
	got := out.String()

	wantDevice := "identifier=" + otherIdentifier
	if !strings.Contains(got, wantDevice) {
		t.Errorf("the configuration does not report %q\n%s", wantDevice, got)
	}

	idAt := strings.Index(got, "identifier="+otherIdentifier)
	acceptAt := strings.Index(got, "accept_suite=")
	if idAt < 0 || acceptAt < 0 || idAt > acceptAt {
		t.Errorf("the identifier is reported at %d and the accept set at %d; the identifier has to come first or a re-applied configuration derives the wrong state", idAt, acceptAt)
	}

	/* The peer's is reported too, and only because it was set -- under its
	 * own spelling, so a reader can tell which scope a line belongs to
	 * without tracking position. */
	if n := strings.Count(got, "\nidentifier="+otherIdentifier); n != 1 {
		t.Errorf("want the device identifier reported exactly once, got %d\n%s", n, got)
	}
	if n := strings.Count(got, "peer_identifier="+otherIdentifier); n != 1 {
		t.Errorf("want the peer identifier reported exactly once, got %d\n%s", n, got)
	}

	/* A peer that was never given one must report nothing, or reading the
	 * configuration back would turn the default into a pin. */
	plain := randDevice(t)
	defer plain.Close()
	if _, err := plain.NewPeer(newTestPublicKey(t)); err != nil {
		t.Fatal(err)
	}
	var plainOut bytes.Buffer
	if err := plain.IpcGetOperation(&plainOut); err != nil {
		t.Fatalf("IpcGetOperation: %v", err)
	}
	if n := strings.Count(plainOut.String(), "peer_identifier="); n != 0 {
		t.Errorf("want no peer identifier reported, got %d occurrences\n%s", n, plainOut.String())
	}

	// The UAPI handler wraps errEmptyIdentifier into the IPC error, so
	// errors.Is reaches it; see WOLFGUARD-AGILITY-ru33.81.
	if err := device.IpcSet(peerLine(t, peerKey, "peer_identifier=")); !errors.Is(err, errEmptyIdentifier) {
		t.Errorf("an empty peer identifier error = %v, want errEmptyIdentifier", err)
	}

	/* The two spellings are now distinct, which restores the safety net every
	 * other UAPI key has: a misplaced line is an error rather than a silent
	 * retarget to the wrong scope. */
	if err := device.IpcSet(peerLine(t, peerKey, "identifier="+otherIdentifier)); err == nil {
		t.Error("identifier= was accepted in a peer section, so a misplaced device line still retargets a peer")
	}
	if err := device.IpcSet("peer_identifier=" + otherIdentifier + "\n"); err == nil {
		t.Error("peer_identifier= was accepted in the device section")
	}
}

// TestAcceptSuiteUnderConcurrentSetIdentifier is the regression guard for a
// suite accepted under a stale identifier.
//
// AcceptSuite used to take the identifier as a parameter, and the UAPI path
// read it through deviceIdentifier(), which acquires and releases the suites
// lock, before calling AcceptSuite, which acquires it again. A SetIdentifier
// landing between the two re-derived every already-accepted suite under the
// new value, and then AcceptSuite inserted the newcomer derived under the old
// one.
//
// NOTE that -race cannot find this. Both accesses were individually, correctly
// locked; what was missing was atomicity across the pair. So the assertion is
// on the end state: every accepted suite's transcript state must match a fresh
// derivation under the identifier the device now reports. A suite left behind
// by a concurrent change does not.
//
// Two things used to erase that evidence before it was read
// (WOLFGUARD-AGILITY-ru33.76). The racing goroutine retired the newcomer at
// the end of every iteration, so the suite whose derivation the bug corrupts
// was not in the accept set when the assertion ran. And the test called
// SetIdentifier once more after wg.Wait(), which unconditionally re-derives
// the state of EVERY accepted suite -- so the assertion compared a freshly
// re-derived state against a fresh derivation, and passed with the bug
// reintroduced in its maximal form.
//
// The evidence survives only when an AcceptSuite insert is the LAST write, so
// the stress loop is followed by controlled attempts at the window: a single
// AcceptSuite released simultaneously with a single SetIdentifier, with
// nothing after them. The stress loop is kept because it exercises the
// repeated re-derivation, but it is not what makes this able to fail.
func TestAcceptSuiteUnderConcurrentSetIdentifier(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	const rounds = 200
	identifiers := [][]byte{[]byte(LegacyIdentifier), []byte("another.identifier")}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if err := device.SetIdentifier(identifiers[i%len(identifiers)]); err != nil {
				t.Errorf("SetIdentifier: %v", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			// Accept and retire repeatedly, so the newcomer is derived again
			// and again while the identifier moves underneath.
			if _, err := device.AcceptSuite([]byte(sha384SuiteName)); err != nil {
				t.Errorf("AcceptSuite: %v", err)
				return
			}
			if err := device.UnacceptSuite(sha384SuiteName); err != nil {
				t.Errorf("UnacceptSuite: %v", err)
				return
			}
		}
	}()

	wg.Wait()
	if t.Failed() {
		return
	}

	/* Controlled attempts at the window, each ending with the newcomer still
	 * accepted and NOTHING after it: one AcceptSuite and one SetIdentifier
	 * released together, then the assertion. A SetIdentifier here would
	 * re-derive the whole accept set and destroy whatever the race produced,
	 * which is what the old settle step did. */
	for attempt := 0; attempt < 50; attempt++ {
		if err := device.SetIdentifier(identifiers[0]); err != nil {
			t.Fatalf("attempt %d: SetIdentifier: %v", attempt, err)
		}
		if _, ok := device.acceptedSuite(sha384SuiteName); ok {
			if err := device.UnacceptSuite(sha384SuiteName); err != nil {
				t.Fatalf("attempt %d: UnacceptSuite: %v", attempt, err)
			}
		}

		/* AcceptSuite goes first and SetIdentifier follows a moment later,
		 * which biases the interleaving towards the dangerous one: the read
		 * of the identifier before the change, the insert after it. The order
		 * only affects how often the window is reached; correct code is
		 * atomic under every interleaving, so this cannot make the test pass
		 * when it should fail. Released simultaneously, the two orders are
		 * equally likely and the window is reached about three times in ten.
		 */
		var race sync.WaitGroup
		race.Add(2)
		go func() {
			defer race.Done()
			if _, err := device.AcceptSuite([]byte(sha384SuiteName)); err != nil {
				t.Errorf("attempt %d: AcceptSuite: %v", attempt, err)
			}
		}()
		time.Sleep(50 * time.Microsecond)
		go func() {
			defer race.Done()
			if err := device.SetIdentifier(identifiers[1]); err != nil {
				t.Errorf("attempt %d: SetIdentifier: %v", attempt, err)
			}
		}()
		race.Wait()
		if t.Failed() {
			return
		}

		assertEveryAcceptedSuiteMatchesTheIdentifier(t, device, attempt)
		if t.Failed() {
			return
		}
	}
}

// assertEveryAcceptedSuiteMatchesTheIdentifier is the end-state check: every
// suite in the accept set must carry a transcript state derived under the
// identifier the device reports.
//
// The identifier and the accept set are read first, and the derivation is done
// here rather than taken from the suite, so nothing in the device computes the
// expected value.
func assertEveryAcceptedSuiteMatchesTheIdentifier(t *testing.T, device *Device, attempt int) {
	t.Helper()

	id := device.deviceIdentifier()
	accepted, _ := device.suiteConfig()
	if len(accepted) < 2 {
		t.Fatalf("attempt %d: only %d suites accepted, so this proves little", attempt, len(accepted))
	}
	for _, name := range accepted {
		s, ok := device.acceptedSuite(name)
		if !ok {
			t.Fatalf("attempt %d: %q is listed but not accepted", attempt, name)
		}
		// Stock WireGuard's identifier is part of its construction and is
		// deliberately not re-derived, so it is not evidence either way.
		if s.IdentifierIsFrozen() {
			continue
		}
		want, err := initialstate.Derive(s.NewHash, []byte(name), id)
		if err != nil {
			t.Fatalf("attempt %d: deriving the expected state for %q: %v", attempt, name, err)
		}
		if !bytes.Equal(s.State.Hash, want.Hash) {
			t.Errorf("attempt %d: %q has a transcript hash derived from a different identifier than %q the device reports",
				attempt, name, id)
		}
		if !bytes.Equal(s.State.ChainKey, want.ChainKey) {
			t.Errorf("attempt %d: %q has a chain key that disagrees with a fresh derivation", attempt, name)
		}
	}
}

// TestIdentifierGrammarIsEnforcedAtBothSetters covers the UAPI round trip the
// grammar protects, at the device and at a peer.
//
// Enforcement is in the setters rather than in the UAPI parser, so a
// programmatic caller cannot bypass it; the UAPI cases below go through the
// same setters and so are covered by the same check.
func TestIdentifierGrammarIsEnforcedAtBothSetters(t *testing.T) {
	const injecting = "x\nlisten_port=9999"

	t.Run("the device setter refuses a newline", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()
		before := device.deviceIdentifier()

		if err := device.SetIdentifier([]byte(injecting)); !errors.Is(err, initialstate.ErrIdentifierGrammar) {
			t.Fatalf("SetIdentifier error = %v, want ErrIdentifierGrammar", err)
		}
		if got := device.deviceIdentifier(); !bytes.Equal(got, before) {
			t.Errorf("the identifier changed to %q despite the refusal", got)
		}
	})

	// What the grammar can and cannot do, stated as a test so the boundary is
	// not mistaken later.
	//
	// It CANNOT stop injection by whatever composes UAPI text. IpcSet splits
	// on newlines before any value reaches a setter, so "identifier=x\n
	// listen_port=9999" is simply two legal lines and the port is applied.
	// That is inherent to composing a line-oriented protocol from untrusted
	// pieces and belongs to the composer, which already holds UAPI access.
	//
	// What it DOES guarantee is that no path can store a value that breaks
	// the dump, so IpcGet output always re-parses as the configuration it
	// came from. That is the failure the bead is about: the identifier is
	// hashed into the transcript state, so a lossy round trip leaves the
	// restored device deriving a different opening state and no peer
	// completing a handshake.
	t.Run("a newline can never be stored, so the dump always re-parses", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()

		// Accepted, because the parser saw two lines rather than one value.
		if err := device.IpcSet("identifier=" + injecting + "\n"); err != nil {
			t.Fatalf("IpcSet: %v", err)
		}
		id := device.deviceIdentifier()
		if bytes.ContainsAny(id, "\n\r") {
			t.Fatalf("the stored identifier %q carries a line break", id)
		}

		conf, err := device.IpcGet()
		if err != nil {
			t.Fatalf("IpcGet: %v", err)
		}
		/* The DUMP is replayed, not a line the test builds. This used to
		 * append "identifier=" + the in-memory value, while uapiSuiteLines
		 * stripped the identifier line the dump had emitted -- so the
		 * assertion compared the in-memory value against itself and the
		 * emitted line was parsed by nothing. Any corruption of it that is
		 * not a prefix change went undetected, and the restored device would
		 * derive a different opening transcript with no peer completing a
		 * handshake, which is the failure this subtest names
		 * (WOLFGUARD-AGILITY-ru33.77). */
		restored := randDevice(t)
		defer restored.Close()
		if !strings.Contains(uapiSuiteLines(conf), "identifier=") {
			t.Fatal("the replay carries no identifier line, so this proves nothing")
		}
		if err := restored.IpcSet(uapiSuiteLines(conf)); err != nil {
			t.Fatalf("replaying the dump: %v", err)
		}
		if got := restored.deviceIdentifier(); !bytes.Equal(got, id) {
			t.Errorf("round trip gave %q, want %q", got, id)
		}
	})

	t.Run("the peer setter refuses a newline", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()

		peerSK, _, err := newKeyPair(testKEX())
		if err != nil {
			t.Fatalf("generating a peer identity: %v", err)
		}
		peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
		if err != nil {
			t.Fatalf("NewPeer: %v", err)
		}
		if err := peer.SetIdentifier([]byte(injecting)); !errors.Is(err, initialstate.ErrIdentifierGrammar) {
			t.Fatalf("Peer.SetIdentifier error = %v, want ErrIdentifierGrammar", err)
		}
	})

	t.Run("a dump still round trips after a legal identifier", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()
		if err := device.SetIdentifier([]byte("an.orchestrator chose this v2")); err != nil {
			t.Fatalf("SetIdentifier: %v", err)
		}
		conf, err := device.IpcGet()
		if err != nil {
			t.Fatalf("IpcGet: %v", err)
		}
		// The dump itself, for the reason the subtest above gives.
		restored := randDevice(t)
		defer restored.Close()
		if err := restored.IpcSet(uapiSuiteLines(conf)); err != nil {
			t.Fatalf("replaying: %v", err)
		}
		if got := restored.deviceIdentifier(); string(got) != "an.orchestrator chose this v2" {
			t.Errorf("restored identifier = %q", got)
		}
	})
}
