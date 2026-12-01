//go:build stockinterop

package device

import (
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/suitewolfstock"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// TestStockInteropBuildServesStockWithoutHelp is what the build tag is for.
//
// Every other stock test in this package registers the three primitives itself,
// because the default build does not have them. This one registers NOTHING: if
// the stock suite resolves here, it is because the binary carries X25519,
// BLAKE2s and ChaCha20-Poly1305 from suitewolfstock, which is the only thing
// that makes a shipped wolfGuard able to reach stock WireGuard at all.
//
// It is also the only test in the package whose stock cryptography is
// wolfCrypt's rather than Go's standard library. suitewolfstock's own tests
// check those primitives against external oracles; this one checks that the
// device is wired to them.
func TestStockInteropBuildServesStockWithoutHelp(t *testing.T) {
	priv, _, err := suitewolfstock.X25519{}.GenerateKey()
	if err != nil {
		t.Fatalf("generating an X25519 key through wolfCrypt: %v", err)
	}
	var sk NoisePrivateKey
	if err := sk.SetBytes(priv); err != nil {
		t.Fatalf("installing the key: %v", err)
	}

	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	t.Cleanup(device.Close)

	if _, err := device.AcceptSuite([]byte(StockHandshakeName), []byte(LegacyIdentifier)); err != nil {
		t.Fatalf("a stockinterop build could not accept the stock suite: %v", err)
	}
	if err := device.SetLocalSuite(StockHandshakeName); err != nil {
		t.Fatalf("SetLocalSuite(stock): %v", err)
	}
	if err := device.SetPrivateKey(sk); err != nil {
		t.Fatalf("SetPrivateKey: %v", err)
	}

	s, layout := device.localSuite()
	if string(s.Name()) != StockHandshakeName {
		t.Fatalf("local suite is %q, want the stock construction", s.Name())
	}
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

	// And a whole exchange, so this is not just a layout calculation.
	responderPriv, _, err := suitewolfstock.X25519{}.GenerateKey()
	if err != nil {
		t.Fatalf("generating the responder's key: %v", err)
	}
	var rsk NoisePrivateKey
	if err := rsk.SetBytes(responderPriv); err != nil {
		t.Fatalf("installing the responder's key: %v", err)
	}
	rtun := tuntest.NewChannelTUN()
	responder := NewDevice(rtun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	t.Cleanup(responder.Close)
	if _, err := responder.AcceptSuite([]byte(StockHandshakeName), []byte(LegacyIdentifier)); err != nil {
		t.Fatalf("the responder could not accept the stock suite: %v", err)
	}
	if err := responder.SetLocalSuite(StockHandshakeName); err != nil {
		t.Fatalf("responder SetLocalSuite: %v", err)
	}
	if err := responder.SetPrivateKey(rsk); err != nil {
		t.Fatalf("responder SetPrivateKey: %v", err)
	}

	peerOfInitiator, err := responder.NewPeer(device.staticIdentity.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerOfResponder, err := device.NewPeer(responder.staticIdentity.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerOfInitiator.Start()
	peerOfResponder.Start()
	defer peerOfInitiator.Stop()
	defer peerOfResponder.Stop()

	if got := exchange(t, device, responder, peerOfResponder, peerOfInitiator); string(got.Name()) != StockHandshakeName {
		t.Errorf("the exchange ran under %q, want the stock construction", got.Name())
	}
}
