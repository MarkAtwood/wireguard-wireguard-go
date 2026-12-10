//go:build stockinterop

package device

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/suitewolfstock"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// TestStockInteropBuildServesStockWithoutHelp is what the build tag is for.
//
// It is the only test in the package whose stock cryptography is wolfCrypt's
// rather than Go's standard library. suitewolfstock's own tests check those
// primitives against external oracles; this one checks that the device is
// wired to them.
//
// IT USED TO CLAIM it registered nothing, so that resolving the stock suite
// proved the binary carried suitewolfstock's primitives. That was false in a
// package run: device/stocksuite_test.go sorts first, three of its tests call
// registerStockPrimitivesForTest, and that replaces the same three public
// names with suitestd's standard-library implementations in a package-level
// dispatch table and never restores them. So by the time this ran, the names
// resolved to Go's crypto and the test's stated subject was not being
// exercised at all.
//
// Now it registers suitewolfstock itself, so ordering cannot defeat it, AND
// asserts the resolved key exchange is wolfCrypt's concrete type. The second
// is the part that actually pins the claim: registration order can change
// again, a type assertion cannot be silently redirected.
func TestStockInteropBuildServesStockWithoutHelp(t *testing.T) {
	suitewolfstock.Register()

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

	stock, err := device.AcceptSuite([]byte(StockHandshakeName))
	if err != nil {
		t.Fatalf("a stockinterop build could not accept the stock suite: %v", err)
	}
	/* The claim this test exists to make: the primitives behind the stock
	 * suite are wolfCrypt's, not the standard library's. */
	if _, ok := stock.KEX.(suitewolfstock.X25519); !ok {
		t.Fatalf("the stock suite's key exchange is %T, not suitewolfstock's; "+
			"this test is exercising Go's crypto rather than wolfCrypt's", stock.KEX)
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
	if _, err := responder.AcceptSuite([]byte(StockHandshakeName)); err != nil {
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

// TestStockRegistrationIsTheProductionWiring asserts that a stockinterop
// device serves the stock suite with the test registering NOTHING.
//
// That is the assertion mxp3.20 had to remove and nothing replaced. The test
// above registers suitewolfstock itself, deliberately, so that registration
// order cannot defeat its type assertion -- but the consequence was that
// registerSuiteBackends, the sole production caller of
// suitewolfstock.Register, had no test that could fail. Deleting that call
// from backend_stockinterop.go left the whole suite green
// (WOLFGUARD-AGILITY-ru33.42).
//
// It runs in a subprocess for the one reason that matters: suite registration
// is package-level, global and last-write-wins, so any assertion made in the
// shared test binary is at the mercy of whatever ran before it -- which is
// precisely how mxp3.20's defect arose. A child process running only this test
// has had nothing else touch the tables, so reaching the stock primitives
// proves initSuites put them there.
func TestStockRegistrationIsTheProductionWiring(t *testing.T) {
	const marker = "WG_STOCK_WIRING_CHILD"

	if os.Getenv(marker) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStockRegistrationIsTheProductionWiring$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the child process could not reach the stock suite through initSuites alone: %v\n%s", err, out)
		}
		if !bytes.Contains(out, []byte("PASS")) {
			t.Fatalf("the child process did not pass:\n%s", out)
		}
		return
	}

	// --- child: nothing here registers anything ---

	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	t.Cleanup(device.Close)

	stock, err := device.AcceptSuite([]byte(StockHandshakeName))
	if err != nil {
		t.Fatalf("a stockinterop device cannot accept the stock suite without help: %v", err)
	}
	if _, ok := stock.KEX.(suitewolfstock.X25519); !ok {
		t.Fatalf("the stock suite's key exchange is %T; registerSuiteBackends did not install suitewolfstock", stock.KEX)
	}
}
