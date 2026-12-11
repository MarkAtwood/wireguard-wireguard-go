package device

import (
	"testing"

	"golang.zx2c4.com/wireguard/wire"
)

const hybridSuiteName = ":P-256+ML-KEM-512:HKDF-SHA-256:AEAD_AES_256_GCM"

// registerHybridForTest makes the P-256+ML-KEM-512 suite resolvable. The ML-KEM
// KEM is registered by suitewolf.Register alongside P-256, so this is just the
// wolf backend; the explicit KEM registration that was here while the backend
// did not yet register it is gone.
func registerHybridForTest(t *testing.T) {
	t.Helper()
	registerWolfForTest()
}

// TestHybridNoiseHandshake runs a full handshake under P-256+ML-KEM-512 and
// checks that both ends reach the same chain key, transcript hash and transport
// keys. That agreement is the proof the hybrid ephemeral exchange is symmetric:
// if the two secrets were mixed in a different order on each side, or the point
// and KEM halves of the ephemeral field were split wrong, the chain keys would
// diverge after the response and this would fail. It mirrors TestNoiseHandshake
// exactly, differing only in the suite.
func TestHybridNoiseHandshake(t *testing.T) {
	registerHybridForTest(t)

	dev1 := randDevice(t)
	dev2 := randDevice(t)
	defer dev1.Close()
	defer dev2.Close()

	for _, d := range []*Device{dev1, dev2} {
		if _, err := d.AcceptSuite([]byte(hybridSuiteName)); err != nil {
			t.Fatalf("AcceptSuite(%q): %v", hybridSuiteName, err)
		}
		if err := d.SetLocalSuite(hybridSuiteName); err != nil {
			t.Fatalf("SetLocalSuite(%q): %v", hybridSuiteName, err)
		}
	}

	peer1, err := dev2.NewPeer(dev1.staticIdentity.privateKey.publicKeyOrFatal(t))
	if err != nil {
		t.Fatal(err)
	}
	peer2, err := dev1.NewPeer(dev2.staticIdentity.privateKey.publicKeyOrFatal(t))
	if err != nil {
		t.Fatal(err)
	}
	peer1.Start()
	peer2.Start()

	// initiation
	msg1, sendSuite, sendLayout, err := dev1.CreateMessageInitiation(peer2)
	assertNil(t, err)
	if sendSuite.Ephemeral == nil {
		t.Fatal("the initiation did not run under a hybrid suite")
	}
	// The initiation ephemeral field must be the hybrid size: a 65-byte point
	// plus the 800-byte ML-KEM encapsulation key.
	if got := len(msg1.Ephemeral); got != 865 {
		t.Fatalf("hybrid initiation ephemeral is %d bytes, want 865", got)
	}
	packet, err := sendLayout.AppendInitiation(nil, msg1)
	assertNil(t, err)
	packet = withWireName(t, sendSuite, packet)

	recvSuite, recvLayout, body, ok := dev2.suiteForInitiation(packet)
	if !ok {
		t.Fatalf("dev2 resolved no suite for a %d byte initiation", len(packet))
	}
	decoded, err := recvLayout.ParseInitiation(body)
	assertNil(t, err)
	peer := dev2.ConsumeMessageInitiation(recvSuite, decoded)
	if peer == nil {
		t.Fatal("handshake failed at initiation")
	}
	assertEqual(t, peer1.handshake.chainKey, peer2.handshake.chainKey)

	// response
	msg2, _, respLayout, err := dev2.CreateMessageResponse(peer1)
	assertNil(t, err)
	if got := len(msg2.Ephemeral); got != 833 {
		t.Fatalf("hybrid response ephemeral is %d bytes, want 833", got)
	}
	respPacket, err := respLayout.AppendResponse(nil, msg2)
	assertNil(t, err)

	respSuite, respRecvLayout, ok := dev1.suiteForResponsePacket(respPacket)
	if !ok {
		t.Fatalf("dev1 accepts no suite framing a %d byte response", len(respPacket))
	}
	decodedResp, err := respRecvLayout.ParseResponse(respPacket)
	assertNil(t, err)
	peer = dev1.ConsumeMessageResponse(respSuite, decodedResp)
	if peer == nil {
		t.Fatal("handshake failed at response")
	}

	// The decisive check: after the hybrid ee on both sides, the chain keys
	// and transcript hashes agree. A wrong mixing order or a mis-split
	// ephemeral would diverge here.
	assertEqual(t, peer1.handshake.chainKey, peer2.handshake.chainKey)
	assertEqual(t, peer1.handshake.hash, peer2.handshake.hash)

	// The initiator (dev1, via peer2) holds the ML-KEM decapsulation key until
	// the session is established. Capture the slice so we can check its backing
	// array is scrubbed, not merely dropped, once BeginSymmetricSession runs.
	initiatorDK := peer2.handshake.localEphemeralKEM
	if len(initiatorDK) == 0 {
		t.Fatal("the initiator held no ML-KEM decapsulation key; the hybrid path did not run")
	}

	// transport keys
	if err := peer1.BeginSymmetricSession(); err != nil {
		t.Fatal("BeginSymmetricSession peer1:", err)
	}
	if err := peer2.BeginSymmetricSession(); err != nil {
		t.Fatal("BeginSymmetricSession peer2:", err)
	}

	// The decapsulation key must be wiped at session establishment, the same
	// moment the classical ephemeral is cleared (WOLFGUARD-AGILITY-93b4.1).
	if !isZero(initiatorDK) {
		t.Error("the ML-KEM decapsulation key was not zeroed when the session began")
	}
	if peer2.handshake.localEphemeralKEM != nil {
		t.Error("the decapsulation key field was not released at session establishment")
	}
	key1 := peer1.keypairs.next.Load()
	key2 := peer2.keypairs.current
	transportRoundTrip(t, key2, key1, 0, []byte("wireguard pq test message 1"))
	transportRoundTrip(t, key1, key2, 1, []byte("wireguard pq test message 2"))
}

// TestHybridFitsMTU resolves the registered P-256+ML-KEM-512 suite and asserts
// its handshake messages fit the IPv6 minimum MTU in one packet, which a suite
// whose initiation exceeded 1280 would not. 48 bytes allows for the IPv6 and
// UDP headers.
func TestHybridFitsMTU(t *testing.T) {
	registerHybridForTest(t)
	var dev Device
	dev.log = NewLogger(LogLevelSilent, "")
	if err := dev.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}
	s, err := dev.AcceptSuite([]byte(hybridSuiteName))
	if err != nil {
		t.Fatalf("AcceptSuite: %v", err)
	}
	layout, err := wire.LayoutFor(s)
	if err != nil {
		t.Fatalf("LayoutFor: %v", err)
	}
	const ipv6UDP = 48
	if got := layout.InitiationSize(); got != 1046 || got+ipv6UDP >= 1280 {
		t.Errorf("initiation = %d bytes (%d on the wire), want 1046 and under the 1280 MTU", got, got+ipv6UDP)
	}
	if got := layout.ResponseSize(); got != 925 || got+ipv6UDP >= 1280 {
		t.Errorf("response = %d bytes (%d on the wire), want 925 and under the 1280 MTU", got, got+ipv6UDP)
	}
}
