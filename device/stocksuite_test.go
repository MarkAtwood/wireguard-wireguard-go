package device

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitestd"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wire"
)

// registerStockPrimitivesForTest installs the three primitives stock WireGuard
// needs, each on its own.
//
// Not suitestd.Register, which would also replace P-256, SHA-256 and AES-GCM
// and move every other test in this binary off wolfCrypt. Same constraint as
// registerChaCha20ForTest and registerOtherCurvesForTest, for the same reason.
//
// That a test has to do this at all is the open part of serving stock: a
// shipped wolfGuard links suitewolf alone, which has none of these, and
// whether a FIPS artifact may carry them as non-approved services is the
// Security Policy question suitewolf's own doc comment declines to answer.
func registerStockPrimitivesForTest(tb testing.TB) {
	tb.Helper()
	suite.RegisterKEX(suitestd.NameX25519, suitestd.X25519KEX())
	suite.RegisterKDF(suitestd.NameHKDFBLAKE2s256, suitestd.KDFBLAKE2s256())
	suite.RegisterAEAD(suitestd.NameAEADChaCha20Poly1305, suitestd.AEADChaCha20Poly1305())
}

// stockDevice returns a device keyed on X25519 whose accept set is the stock
// suite, which is what "an X25519 wolfGuard device" means.
//
// The sequence matters and is the whole product shape in five calls: accept
// stock, make it local, then install an X25519 identity. The legacy suite is
// accepted by initSuites and is dropped by the identity change, because the key
// exchange is identity and one device has one static key pair.
func stockDevice(tb testing.TB) (*Device, *suite.Suite, wire.Layout) {
	tb.Helper()
	registerStockPrimitivesForTest(tb)

	// The key comes from the key exchange that will use it, rather than being
	// written out here. An X25519 scalar is 32 bytes, the same length as a
	// P-256 one, so a hand-made constant would be accepted by both and prove
	// nothing about which curve this device is on.
	priv, _, err := suitestd.X25519KEX().GenerateKey()
	if err != nil {
		tb.Fatalf("generating an X25519 key: %v", err)
	}
	var sk NoisePrivateKey
	if err := sk.SetBytes(priv); err != nil {
		tb.Fatalf("installing the X25519 key: %v", err)
	}

	// A whole device, not a bare struct with initSuites called on it: NewPeer
	// writes into maps that only full construction allocates.
	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	tb.Cleanup(device.Close)

	if _, err := device.AcceptSuite([]byte(StockHandshakeName)); err != nil {
		tb.Fatalf("accepting the stock suite: %v", err)
	}
	if err := device.SetLocalSuite(StockHandshakeName); err != nil {
		tb.Fatalf("SetLocalSuite(stock): %v", err)
	}
	if err := device.SetPrivateKey(sk); err != nil {
		tb.Fatalf("SetPrivateKey: %v", err)
	}

	s, layout := device.localSuite()
	if got := string(s.Name()); got != StockHandshakeName {
		tb.Fatalf("local suite is %q, want the stock construction", got)
	}
	return device, s, layout
}

// TestStockSuiteFramesStockLengths is the acceptance criterion for speaking
// stock WireGuard, and the numbers are not ours.
//
// 148, 92 and 64 were measured on the wire in 6ytx.49.1, between the in-tree
// kernel wireguard module and upstream wireguard-go, neither of which is this
// codebase. Until that measurement they were arithmetic over field widths read
// out of someone else's source.
func TestStockSuiteFramesStockLengths(t *testing.T) {
	_, s, layout := stockDevice(t)

	for _, c := range []struct {
		what string
		got  int
		want int
	}{
		{"initiation", layout.InitiationSize(), 148},
		{"response", layout.ResponseSize(), 92},
		{"cookie reply", layout.CookieReplySize(), 64},
	} {
		if c.got != c.want {
			t.Errorf("stock %s = %d bytes, want %d", c.what, c.got, c.want)
		}
	}

	// A 32 byte public key and a 16 byte MAC are the two that make the above
	// come out, and they are the two this build got wrong before: the MAC was
	// taken from the hash, which is 32 under BLAKE2s-256.
	if layout.PublicKeySize != 32 {
		t.Errorf("stock public key = %d bytes, want 32", layout.PublicKeySize)
	}
	if layout.MACSize != 16 {
		t.Errorf("stock mac = %d bytes, want 16; BLAKE2s-256 hashes to 32 and stock MACs to 16",
			layout.MACSize)
	}
	if layout.CookieSize() != 16 {
		t.Errorf("stock cookie = %d bytes, want 16", layout.CookieSize())
	}
	if layout.CookieNonceSize != 24 {
		t.Errorf("stock cookie nonce = %d bytes, want 24; the reply is XChaCha20 where the handshake is ChaCha20",
			layout.CookieNonceSize)
	}

	// Nameless on the wire, being one of the two frozen constructions. A
	// device that framed a name tail onto it would send 148 plus the name and
	// no stock peer would recognise it.
	if carriesWireName(string(s.Name())) {
		t.Error("the stock suite announces a name on the wire; it is a frozen nameless construction")
	}
}

// TestStockSuiteUsesStockIdentifier checks the wiring that no length can catch.
//
// The identifier is hashed into the opening state, not onto the wire, so
// getting it wrong produces a device that frames every message at exactly the
// right length and completes no handshake with stock WireGuard. The symptom
// would be an authentication failure, which is also what a wrong key looks
// like.
func TestStockSuiteUsesStockIdentifier(t *testing.T) {
	_, s, _ := stockDevice(t)

	// The same primitives under this deployment's identifier, for comparison.
	// Resolved separately, so it is a distinct suite value.
	wolf, err := suite.AcceptFrozenIdentifier([]byte(StockHandshakeName),
		stockSuitePrimitives.kex, stockSuitePrimitives.kdf, stockSuitePrimitives.aead,
		[]byte(LegacyIdentifier))
	if err != nil {
		t.Fatalf("resolving the comparison suite: %v", err)
	}

	if bytes.Equal(s.State.Hash, wolf.State.Hash) {
		t.Error("the stock suite's opening hash is the same under both identifiers, so the identifier is not reaching it")
	}
	if !bytes.Equal(s.State.ChainKey, wolf.State.ChainKey) {
		t.Error("the opening chain keys differ, but ChainKey is H(name) and carries no identifier")
	}
	if !s.IdentifierIsFrozen() {
		t.Error("the stock suite does not report a frozen identifier, so SetIdentifier would re-derive it")
	}
}

// TestSetIdentifierLeavesTheStockSuiteAlone is the reason a frozen identifier
// is recorded rather than merely passed in once.
//
// A device-level identifier re-derives the opening state of every accepted
// suite, which is right for suites whose identifier distinguishes one wolfGuard
// deployment from another and wrong for stock, whose identifier is part of the
// protocol. Without the skip, setting an identifier would silently end a
// device's ability to reach stock WireGuard while every other suite kept
// working.
func TestSetIdentifierLeavesTheStockSuiteAlone(t *testing.T) {
	device, s, _ := stockDevice(t)

	before := bytes.Clone(s.State.Hash)
	beforeCK := bytes.Clone(s.State.ChainKey)

	if err := device.SetIdentifier([]byte("Some Deployment v1 ops@example.com")); err != nil {
		t.Fatalf("SetIdentifier: %v", err)
	}

	after, _ := device.localSuite()
	if !bytes.Equal(after.State.Hash, before) {
		t.Error("a device identifier re-derived the stock suite's opening hash; no stock peer would complete a handshake")
	}
	if !bytes.Equal(after.State.ChainKey, beforeCK) {
		t.Error("a device identifier changed the stock suite's chain key")
	}
}

// TestStockHandshakeCompletesBetweenTwoX25519Devices runs a whole Noise_IKpsk2
// exchange under the stock suite, which is the first time anything here has
// done one on a curve other than P-256.
//
// It proves the suite is wired end to end rather than merely resolvable: the
// transcript opens under stock's identifier on both sides, all three
// Diffie-Hellman operations run on X25519 static and ephemeral keys, mac1 lands
// on the 16 byte field the layout reserved, and both messages encode at stock's
// lengths. A device that got any of those wrong would still resolve the suite
// and still frame the right number of bytes.
//
// What this does NOT prove is interoperation with stock WireGuard itself. Two
// of these devices agree with each other by construction, which is the failure
// mode this epic has hit three times. That proof is a rig row against the
// in-tree kernel module and upstream wireguard-go, and it needs a build that
// carries these primitives.
func TestStockHandshakeCompletesBetweenTwoX25519Devices(t *testing.T) {
	initiator, stockSuite, layout := stockDevice(t)
	responder, _, _ := stockDevice(t)

	// Each device's OWN derived public key, not publicKeyOrFatal, which
	// derives under the P-256 test KEX and would hand a 65 byte point to an
	// X25519 peer.
	peerOfInitiator, err := responder.NewPeer(initiator.staticIdentity.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerOfResponder, err := initiator.NewPeer(responder.staticIdentity.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerOfInitiator.Start()
	peerOfResponder.Start()
	defer peerOfInitiator.Stop()
	defer peerOfResponder.Stop()

	// Static keys are 32 bytes on both sides, which is what an X25519 identity
	// means and what the P-256 build could not hold.
	if got := initiator.staticIdentity.publicKey.Len(); got != 32 {
		t.Fatalf("the initiator's static public key is %d bytes, want 32", got)
	}

	got := exchange(t, initiator, responder, peerOfResponder, peerOfInitiator)
	if string(got.Name()) != StockHandshakeName {
		t.Errorf("the exchange ran under %q, want the stock construction", got.Name())
	}
	if !bytes.Equal(got.State.Hash, stockSuite.State.Hash) {
		t.Error("the exchange ran under a different opening state than the local stock suite")
	}
	t.Logf("stock exchange complete: initiation %d bytes, response %d bytes",
		layout.InitiationSize(), layout.ResponseSize())
}

// TestAnX25519IdentityDropsTheP256Suite is the one-curve-per-device rule,
// observed rather than asserted in a comment.
//
// initSuites accepts the legacy P-256 suite, and installing an X25519 identity
// has to remove it: all three Diffie-Hellman operations in Noise_IKpsk2 involve
// the static key, so a P-256 suite on an X25519 device could not complete a
// handshake with anyone. Keeping it would leave a suite in the accept set that
// is reachable and cannot work.
func TestAnX25519IdentityDropsTheP256Suite(t *testing.T) {
	device, _, _ := stockDevice(t)

	if _, ok := device.acceptedSuite(LegacyHandshakeName); ok {
		t.Error("the P-256 legacy suite survived an X25519 identity, and cannot work under it")
	}
	if _, ok := device.acceptedSuite(StockHandshakeName); !ok {
		t.Fatal("the stock suite did not survive, so the check above proves nothing")
	}
}

// TestFrozenIdentifierSurvivesAPerPeerIdentifier covers the one suite whose
// identifier is fixed by the protocol.
//
// Stock WireGuard's identifier is as much a part of its handshake as its name,
// so deriving its opening state under a local value quietly ends its ability
// to talk to stock WireGuard while every other suite keeps working. The
// device-level path skips frozen suites when it re-derives the accept set; the
// per-peer path honoured nothing.
func TestFrozenIdentifierSurvivesAPerPeerIdentifier(t *testing.T) {
	// An X25519-keyed device whose accept set is the stock suite, which is
	// the only configuration that can hold a frozen-identifier suite.
	device, stock, _ := stockDevice(t)
	defer device.Close()

	if !stock.IdentifierIsFrozen() {
		t.Fatal("the stock suite's identifier is not frozen, so this proves nothing")
	}

	peerPriv, peerPub, err := suitestd.X25519KEX().GenerateKey()
	if err != nil {
		t.Fatalf("generating an X25519 peer key: %v", err)
	}
	_ = peerPriv
	var pub NoisePublicKey
	if err := pub.SetBytes(peerPub); err != nil {
		t.Fatalf("building the peer key: %v", err)
	}
	peer, err := device.NewPeer(pub)
	if err != nil {
		t.Fatalf("NewPeer: %v", err)
	}

	t.Run("a stored identifier is ignored at derivation", func(t *testing.T) {
		/* Planted directly rather than through SetIdentifier, which now
		 * refuses it. That is deliberate: the setter can only judge the
		 * suite the peer resolves to WHEN IT IS CALLED, and a peer may be
		 * given an identifier while resolving to a non-frozen suite and then
		 * be moved onto a frozen one. So the derivation has to be
		 * authoritative, and this is the state that reaches it. */
		peer.suiteMu.Lock()
		peer.identifier = []byte("a.local.identifier")
		peer.suiteMu.Unlock()

		st, err := peer.initialState(stock)
		if err != nil {
			t.Fatalf("initialState: %v", err)
		}
		if !bytes.Equal(st.ChainKey, stock.State.ChainKey) || !bytes.Equal(st.Hash, stock.State.Hash) {
			t.Error("the peer's identifier re-seeded stock WireGuard's opening transcript")
		}

		peer.suiteMu.Lock()
		peer.identifier = nil
		peer.suiteMu.Unlock()
	})

	t.Run("setting one against a pinned frozen suite is refused", func(t *testing.T) {
		if err := peer.SetIdentifier([]byte("another.local.identifier")); !errors.Is(err, errFrozenIdentifier) {
			t.Fatalf("SetIdentifier error = %v, want errFrozenIdentifier", err)
		}
	})

	t.Run("UAPI refuses it too", func(t *testing.T) {
		conf := peerLine(t, pub, "peer_identifier=via.uapi")
		if err := device.IpcSet(conf); err == nil {
			t.Error("UAPI accepted a per-peer identifier for a frozen suite")
		}
	})

	t.Run("a non-frozen suite still takes one", func(t *testing.T) {
		// The refusal is specific to frozen suites, not to per-peer
		// identifiers, which are the stated deployment model.
		// A dynamic suite on the same curve, so the identity gate admits it
		// and the only difference from stock is that its identifier is not
		// frozen.
		other, err := device.AcceptSuite([]byte(":X25519:HKDF-SHA-256:AEAD_AES_256_GCM"))
		if err != nil {
			t.Skipf("this build cannot serve a dynamic X25519 suite: %v", err)
		}
		_, otherPub, err := suitestd.X25519KEX().GenerateKey()
		if err != nil {
			t.Fatalf("generating an X25519 peer key: %v", err)
		}
		var pub2 NoisePublicKey
		if err := pub2.SetBytes(otherPub); err != nil {
			t.Fatalf("building the peer key: %v", err)
		}
		p2, err := device.NewPeer(pub2)
		if err != nil {
			t.Fatalf("NewPeer: %v", err)
		}
		if err := p2.SetSuite(other); err != nil {
			t.Fatalf("SetSuite: %v", err)
		}
		if err := p2.SetIdentifier([]byte("a.local.identifier")); err != nil {
			t.Fatalf("a non-frozen suite refused a per-peer identifier: %v", err)
		}
		st, err := p2.initialState(other)
		if err != nil {
			t.Fatalf("initialState: %v", err)
		}
		if bytes.Equal(st.Hash, other.State.Hash) {
			t.Error("the per-peer identifier did not move the opening transcript")
		}
	})
}

// TestAFrozenPinDoesNotDumpAnIdentifierItRefuses reproduces the exact UAPI
// sequence from mxp3.14: a peer acquires an identifier while on a non-frozen
// suite, is then pinned to the frozen one, and the dump must still re-apply.
//
// jd8h.31 closed the forward direction, refusing an identifier at the setter
// and ignoring a stored one at derivation, and opened a reverse one: the value
// was still EMITTED, so the device produced a configuration its own set path
// answered IpcErrorInvalid for. Two layers that both decline to use a value,
// and a third that reports it anyway.
func TestAFrozenPinDoesNotDumpAnIdentifierItRefuses(t *testing.T) {
	device, stock, _ := stockDevice(t)
	defer device.Close()
	if !stock.IdentifierIsFrozen() {
		t.Fatal("the stock suite's identifier is not frozen, so this proves nothing")
	}

	// A dynamic suite on the same curve, whose identifier is NOT frozen, so a
	// per-peer identifier is legal while the peer sits on it.
	dynamic, err := device.AcceptSuite([]byte(":X25519:HKDF-SHA-256:AEAD_AES_256_GCM"))
	if err != nil {
		t.Skipf("this build cannot serve a dynamic X25519 suite: %v", err)
	}
	if err := device.SetLocalSuite(string(dynamic.Name())); err != nil {
		t.Fatalf("making the dynamic suite local: %v", err)
	}

	_, peerPub, err := suitestd.X25519KEX().GenerateKey()
	if err != nil {
		t.Fatalf("generating an X25519 peer key: %v", err)
	}
	var pub NoisePublicKey
	if err := pub.SetBytes(peerPub); err != nil {
		t.Fatalf("building the peer key: %v", err)
	}

	// Unpinned, so the peer resolves to the non-frozen local suite and the
	// identifier is accepted and stored.
	if err := device.IpcSet(peerLine(t, pub, "peer_identifier=foo")); err != nil {
		t.Fatalf("setting a peer identifier on a non-frozen suite: %v", err)
	}
	// Now pin the frozen suite.
	if err := device.IpcSet(peerLine(t, pub, "suite="+StockHandshakeName)); err != nil {
		t.Fatalf("pinning the frozen suite: %v", err)
	}

	conf, err := device.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if strings.Contains(conf, "peer_identifier=") {
		t.Errorf("the dump reports an identifier the device has decided not to use:\n%s", conf)
	}

	// The whole point: the dump has to re-apply.
	restored, _, _ := stockDevice(t)
	defer restored.Close()
	if _, err := restored.AcceptSuite([]byte(":X25519:HKDF-SHA-256:AEAD_AES_256_GCM")); err != nil {
		t.Fatalf("accepting the dynamic suite on the replay device: %v", err)
	}
	if err := restored.IpcSet(uapiSuiteLines(conf)); err != nil {
		t.Fatalf("the device's own dump does not re-apply: %v", err)
	}

	// And a peer still on a non-frozen suite keeps reporting its identifier,
	// so the omission is specific rather than blanket.
	_, otherPub, err := suitestd.X25519KEX().GenerateKey()
	if err != nil {
		t.Fatalf("generating a second peer key: %v", err)
	}
	var pub2 NoisePublicKey
	if err := pub2.SetBytes(otherPub); err != nil {
		t.Fatalf("building the second peer key: %v", err)
	}
	if err := device.IpcSet(peerLine(t, pub2, "peer_identifier=bar")); err != nil {
		t.Fatalf("setting an identifier on a second peer: %v", err)
	}
	conf2, err := device.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if !strings.Contains(conf2, "peer_identifier=bar") {
		t.Errorf("a peer on a non-frozen suite stopped reporting its identifier:\n%s", conf2)
	}

	/* And that emitted line re-applies. uapiSuiteLines used to be a five-key
	 * whitelist that dropped peer_identifier, so nothing in the tree ever
	 * fed a DUMPED peer_identifier back through IpcSet: the key was only
	 * ever set from a hand-built peerLine and only ever read back with a
	 * string match. Re-emit it under any other spelling or on a continuation
	 * line and the match still passed while the replay silently discarded it
	 * -- the device dumping a configuration its own IpcSet refuses, which is
	 * the jd8h.6 and mxp3.14 failure mode (WOLFGUARD-AGILITY-ru33.60). */
	replay := uapiSuiteLines(conf2)
	if !strings.Contains(replay, "peer_identifier=bar") {
		t.Fatalf("the replay carries no peer_identifier line, so this proves nothing:\n%s", replay)
	}
	restored2, _, _ := stockDevice(t)
	defer restored2.Close()
	if _, err := restored2.AcceptSuite([]byte(":X25519:HKDF-SHA-256:AEAD_AES_256_GCM")); err != nil {
		t.Fatalf("accepting the dynamic suite on the second replay device: %v", err)
	}
	if err := restored2.IpcSet(replay); err != nil {
		t.Fatalf("the dumped peer_identifier does not re-apply: %v", err)
	}
	restoredPeer := restored2.LookupPeer(pub2)
	if restoredPeer == nil {
		t.Fatal("the replay did not restore the second peer")
	}
	if got := restoredPeer.identifierFor(); string(got) != "bar" {
		t.Errorf("the restored peer's identifier is %q, want \"bar\"", got)
	}
}
