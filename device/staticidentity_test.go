/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitestd"
	"golang.zx2c4.com/wireguard/suitewolf"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wire"
)

// registerOtherCurvesForTest makes X25519 and P-384 resolvable so a test can
// name a key exchange that is not this device's identity.
//
// Each curve is registered on its own rather than through suitestd.Register,
// which would also replace P-256 and move every other test in this binary off
// wolfCrypt. See registerChaCha20ForTest, which has the same constraint.
func registerOtherCurvesForTest(tb testing.TB) {
	tb.Helper()
	suite.RegisterKEX(suitestd.NameX25519, suitestd.X25519KEX())
	suite.RegisterKEX(suitestd.NameP384, suitestd.P384KEX())
}

// Suites naming a key exchange other than this build's P-256. X25519's private
// key is 32 bytes, the same as P-256's, so it gets as far as deriving a public
// key and is caught by that key differing. P-384's is 48, so it is refused
// before that.
const (
	x25519SuiteName = ":X25519:HKDF-SHA-256:AEAD_AES_256_GCM"
	p384SuiteName   = ":P-384:HKDF-SHA-384:AEAD_AES_256_GCM"
)

// TestSuiteWithAnotherKeyExchangeIsRefused pins the boundary of key-exchange
// agility.
//
// A device has one static key pair and all three Diffie-Hellman operations in
// the handshake involve it, so a peer whose suite names a different curve
// cannot be spoken to until the device is re-keyed, which is an out-of-band
// operation. The hash and the AEAD move per peer freely; the key exchange does
// not. That is refused at configuration time rather than discovered as an
// unexplained handshake failure.
func TestSuiteWithAnotherKeyExchangeIsRefused(t *testing.T) {
	registerOtherCurvesForTest(t)

	device := randDevice(t)
	defer device.Close()

	for _, c := range []struct {
		name  string
		suite string
	}{
		{"private key length matches, public key does not", x25519SuiteName},
		{"private key length does not match", p384SuiteName},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Accepting it is refused, since it could never complete and would
			// take a message-length routing slot.
			if _, err := device.AcceptSuite([]byte(c.suite)); !errors.Is(err, errStaticIdentityKEX) {
				t.Errorf("AcceptSuite error = %v, want %v", err, errStaticIdentityKEX)
			}

			// And so is pinning a peer to it. The suite is resolved directly,
			// bypassing AcceptSuite, so this tests SetSuite's own gate rather
			// than relying on the suite being unavailable.
			s, err := device.suites.registry.Accept([]byte(c.suite), []byte(LegacyIdentifier))
			if err != nil {
				t.Fatalf("resolving %q: %v", c.suite, err)
			}
			peer, err := device.NewPeer(newTestPublicKey(t))
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.SetSuite(s); !errors.Is(err, errStaticIdentityKEX) {
				t.Errorf("SetSuite error = %v, want %v", err, errStaticIdentityKEX)
			}

			// A refused SetSuite must leave the peer as it was, on the device
			// suite, rather than half-moved.
			got, _ := peer.suiteFor()
			deviceSuite, _ := device.localSuite()
			if got != deviceSuite {
				t.Errorf("the peer moved to %q despite the refusal", got.Name())
			}
		})
	}
}

// TestMovingAPeerKeepsItsSharedSecret is the other half: a suite that keeps the
// key exchange and changes only the hash is still allowed, and the peer's
// long-term shared secret survives the move.
//
// The secret is recomputed on every SetSuite because it is computed with the
// peer's key exchange. When the curve is unchanged the value is unchanged too,
// which is what this checks: recomputing must not clear it or compute it under
// something else.
func TestMovingAPeerKeepsItsSharedSecret(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	sha384, err := device.AcceptSuite([]byte(sha384SuiteName))
	if err != nil {
		t.Fatalf("AcceptSuite: %v", err)
	}

	peer, err := device.NewPeer(newTestPublicKey(t))
	if err != nil {
		t.Fatal(err)
	}

	peer.handshake.mutex.RLock()
	before := bytes.Clone(peer.handshake.precomputedStaticStatic)
	peer.handshake.mutex.RUnlock()

	if len(before) == 0 {
		t.Fatal("the new peer has no shared secret, so this test proves nothing")
	}
	if isZero(before) {
		t.Fatal("the new peer's shared secret is all zeros")
	}

	if err := peer.SetSuite(sha384); err != nil {
		t.Fatalf("SetSuite: %v", err)
	}

	peer.handshake.mutex.RLock()
	after := bytes.Clone(peer.handshake.precomputedStaticStatic)
	peer.handshake.mutex.RUnlock()

	if !bytes.Equal(before, after) {
		t.Errorf("the shared secret changed across a move that kept the key exchange:\n%x\n%x", before, after)
	}
}

// TestPeerBeforeAPrivateKeyHasNoSharedSecret covers the configuration order a
// device is allowed to be driven in.
//
// Peers may be added before the private key is set. The shared secret is empty
// until then, and the handshake refuses to run on an empty one, which is why
// leaving it empty is not reported as an error.
func TestPeerBeforeAPrivateKeyHasNoSharedSecret(t *testing.T) {
	// A real device, brought up the way NewDevice brings one up, but never
	// given a private key.
	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
	defer device.Close()

	peer, err := device.NewPeer(newTestPublicKey(t))
	if err != nil {
		t.Fatalf("a peer could not be added before the private key: %v", err)
	}

	peer.handshake.mutex.RLock()
	secret := peer.handshake.precomputedStaticStatic
	peer.handshake.mutex.RUnlock()

	if len(secret) != 0 {
		t.Errorf("the peer has a %d byte shared secret with no device private key", len(secret))
	}

	// The handshake refuses rather than deriving keys from nothing.
	if _, _, _, err := device.CreateMessageInitiation(peer); !errors.Is(err, errInvalidPublicKey) {
		t.Errorf("CreateMessageInitiation error = %v, want %v", err, errInvalidPublicKey)
	}
}

// newTestPublicKey is a fresh public key of this build's key exchange, for use
// as a peer's static key.
func newTestPublicKey(tb testing.TB) NoisePublicKey {
	tb.Helper()
	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		tb.Fatal(err)
	}
	return sk.publicKeyOrFatal(tb)
}

// TestSetPrivateKeyUnpinsPeersOnDroppedSuites is the regression guard for a
// peer stranded in a suite the device no longer accepts.
//
// SetPrivateKey drops accept-set entries its new identity cannot serve.
// UnacceptSuite refuses that removal while a peer is still pinned to the
// suite, because such a peer keeps initiating in it while the device can no
// longer route the response, but SetPrivateKey cannot refuse: the identity is
// already installed. So it must unpin instead, and the peer falls back to the
// device's local suite.
//
// It did not fail closed before: the pre-computation loop computes the
// static-static secret under the PEER's key exchange, and X25519 accepts the
// same 32-byte scalar P-256 does, so the secret stayed valid, the initiation
// went out, and only the response was discarded. Every handshake to that peer
// failed forever with nothing in the configuration to say why.
func TestSetPrivateKeyUnpinsPeersOnDroppedSuites(t *testing.T) {
	registerOtherCurvesForTest(t)

	// No private key yet, which is what admits a foreign-curve suite: suites
	// and peers may be configured before the key, and that is the order
	// wg-quick writes.
	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
	defer device.Close()

	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	var peerKey NoisePublicKey
	if err := peerKey.SetBytes(raw); err != nil {
		t.Fatalf("building a peer key: %v", err)
	}

	// One set operation, in the order the bead reports: accept the suite, pin
	// a peer to it, then install an identity that cannot serve it.
	sk, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating an identity: %v", err)
	}
	// Two operations, because UAPI puts every line after the first
	// public_key= in peer context, so a device-level private_key cannot
	// follow a peer in one set. Accepting suites and peers before the key
	// arrives and keying afterwards is ordinary operation either way.
	conf := "accept_suite=" + x25519SuiteName + "\n" +
		peerLine(t, peerKey, "suite="+x25519SuiteName)
	if err := device.IpcSet(conf); err != nil {
		t.Fatalf("configuring suites and the peer: %v", err)
	}
	if err := device.IpcSet("private_key=" + hex.EncodeToString(sk.Bytes()) + "\n"); err != nil {
		t.Fatalf("installing the identity: %v", err)
	}

	peer := device.LookupPeer(peerKey)
	if peer == nil {
		t.Fatal("the peer was not configured")
	}

	// The suite must be gone from the accept set, as before.
	if _, ok := device.acceptedSuite(x25519SuiteName); ok {
		t.Errorf("%q is still accepted by an identity that cannot serve it", x25519SuiteName)
	}

	// And the peer must no longer be pinned to it.
	peer.suiteMu.RLock()
	pinned := peer.suite
	layout := peer.layout
	peer.suiteMu.RUnlock()
	if pinned != nil {
		t.Fatalf("the peer is still pinned to %q, which the device no longer accepts", pinned.Name())
	}
	if layout != (wire.Layout{}) {
		t.Error("the peer kept the dropped suite's layout after being unpinned")
	}

	// An unpinned peer uses the device's local suite, so it has to resolve to
	// something usable rather than to nothing.
	s, _ := peer.suiteFor()
	if s == nil {
		t.Fatal("the unpinned peer resolves to no suite at all")
	}
	if err := device.staticIdentityUsableWith(s.KEX); err != nil {
		t.Errorf("the unpinned peer fell back to a suite this identity cannot serve: %v", err)
	}

	// The dump must be replayable. Before the fix it named the dropped suite
	// in the peer's suite= line while omitting it from accept_suite=, so the
	// set path rejected its own get output.
	conf2, err := device.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if strings.Contains(conf2, x25519SuiteName) {
		t.Errorf("the dump still names the dropped suite:\n%s", conf2)
	}
}

// TestPrivateKeyOfAnyRegisteredLengthIsConfigurable covers the only path by
// which private_key= reaches a device.
//
// FromHex insisted on exactly FrozenPrivateKeySize, so every key exchange but
// P-256 was unconfigurable: P-384's scalar is 48 bytes, SetBytes has always
// accepted 1 to NoiseMaxPrivateKeySize, and the get side already emitted
// Bytes() at whatever length the identity had. So a 48-byte identity was
// dumped as 96 hex characters that the set path then refused -- a device whose
// own configuration would not re-apply.
func TestPrivateKeyOfAnyRegisteredLengthIsConfigurable(t *testing.T) {
	registerOtherCurvesForTest(t)

	p384Priv, _, err := suitestd.P384KEX().GenerateKey()
	if err != nil {
		t.Fatalf("generating a P-384 key: %v", err)
	}
	if len(p384Priv) != 48 {
		t.Fatalf("P-384 scalar is %d bytes, expected 48", len(p384Priv))
	}

	p256Priv, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a P-256 key: %v", err)
	}

	for _, tt := range []struct {
		name string
		priv []byte
		// prefix puts the device on a suite the identity can serve. A key
		// whose curve is not the local suite's is refused by the identity
		// gate, correctly, so configuring a P-384 device means naming its
		// suite first -- which is the order wg-quick writes anyway.
		prefix string
	}{
		{name: "a 32 byte P-256 scalar", priv: p256Priv.Bytes()},
		{
			name: "a 48 byte P-384 scalar",
			priv: p384Priv,
			prefix: "accept_suite=" + p384SuiteName + "\n" +
				"local_suite=" + p384SuiteName + "\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tun := tuntest.NewChannelTUN()
			device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
			defer device.Close()

			line := "private_key=" + hex.EncodeToString(tt.priv) + "\n"
			if err := device.IpcSet(tt.prefix + line); err != nil {
				t.Fatalf("installing a %d byte identity: %v", len(tt.priv), err)
			}

			// The dump has to carry it back at the same length, and the set
			// path has to take what the get path produced.
			conf, err := device.IpcGet()
			if err != nil {
				t.Fatalf("IpcGet: %v", err)
			}
			want := "private_key=" + hex.EncodeToString(tt.priv)
			if !strings.Contains(conf, want) {
				t.Fatalf("the dump does not report the identity at its own length:\n%s", conf)
			}

			replay := tuntest.NewChannelTUN()
			restored := NewDevice(replay.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
			defer restored.Close()
			if err := restored.IpcSet(tt.prefix + line); err != nil {
				t.Fatalf("replaying the identity: %v", err)
			}
			if !bytes.Equal(restored.staticIdentity.privateKey.Bytes(), tt.priv) {
				t.Error("the replayed identity does not match")
			}
		})
	}

	t.Run("a key the local suite cannot serve is refused, not silently dropped", func(t *testing.T) {
		/* The UAPI handler used to discard SetPrivateKey's error, so this
		 * answered success while the device kept no key at all, which then
		 * surfaced as every handshake failing with a configuration that
		 * looked applied. */
		tun := tuntest.NewChannelTUN()
		device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
		defer device.Close()

		/* A 48 byte scalar against the seeded P-256 local suite, matched
		 * against the sentinel the way the subtests above match theirs.
		 *
		 * err == nil was satisfied by ANY error -- a hex length check, a
		 * maximum-size guard, a UAPI parse failure -- so it kept passing if
		 * the guard it names stopped firing, as long as something else failed
		 * first (WOLFGUARD-AGILITY-ru33.69).
		 *
		 * The guard is suitewolf's key-length check inside the public-key
		 * derivation, NOT errStaticIdentityKEX: SetPrivateKey derives the
		 * public key before any suite is consulted, so a scalar of the wrong
		 * length for the curve never reaches the identity gate. A scalar of
		 * the RIGHT length for the wrong curve does, and that is what the
		 * errStaticIdentityKEX subtests above cover. */
		err := device.IpcSet("private_key=" + hex.EncodeToString(p384Priv) + "\n")
		if !errors.Is(err, suitewolf.ErrKeySize) {
			t.Fatalf("IpcSet error = %v, want %v", err, suitewolf.ErrKeySize)
		}
		if n := len(device.staticIdentity.privateKey.Bytes()); n != 0 {
			t.Errorf("the device kept %d bytes of a refused key", n)
		}
	})

	t.Run("a key longer than the maximum is still refused", func(t *testing.T) {
		var key NoisePrivateKey
		tooLong := hex.EncodeToString(bytes.Repeat([]byte{1}, NoiseMaxPrivateKeySize+1))
		if err := key.FromHex(tooLong); err == nil {
			t.Error("a key over NoiseMaxPrivateKeySize was accepted")
		}
	})

	t.Run("an empty key is still refused", func(t *testing.T) {
		var key NoisePrivateKey
		if err := key.FromHex(""); err == nil {
			t.Error("an empty key was accepted")
		}
	})

	t.Run("malformed hex is still refused", func(t *testing.T) {
		var key NoisePrivateKey
		if err := key.FromHex("zz"); err == nil {
			t.Error("malformed hex was accepted")
		}
	})
}

// TestAllZeroPrivateKeyRemovesTheIdentity covers the UAPI contract that an
// all-zero private_key de-keys an interface, which is what wg and wgctrl send.
//
// It was broken and no test covered it, which is why it survived. The baseline
// installed the zero key because its publicKey() had no error return; this
// feature's error return made the derivation fail first, so SetPrivateKey
// returned before installing anything and the device kept the key an operator
// had asked to remove. Reporting that error rather than discarding it only
// made the refusal visible.
func TestAllZeroPrivateKeyRemovesTheIdentity(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	// A real peer with a live precomputed secret, so there is something that
	// de-keying has to tear down.
	peerSK, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a peer identity: %v", err)
	}
	peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
	if err != nil {
		t.Fatalf("NewPeer: %v", err)
	}
	peer.handshake.mutex.RLock()
	hadSecret := !isZero(peer.handshake.precomputedStaticStatic)
	peer.handshake.mutex.RUnlock()
	if !hadSecret {
		t.Fatal("the peer has no precomputed secret, so this proves nothing")
	}
	if device.staticIdentity.privateKey.IsZero() {
		t.Fatal("the device starts with no key, so this proves nothing")
	}

	// First, establish that wolfCrypt really does refuse a zero scalar, which
	// is the mechanism that made the derivation path fail. Stated in the bead
	// as unverified; verified here.
	var zeroSK NoisePrivateKey
	if err := zeroSK.SetBytes(make([]byte, 32)); err != nil {
		t.Fatalf("building an all-zero key: %v", err)
	}
	if !zeroSK.IsZero() {
		t.Fatal("a 32-byte zero key does not report IsZero")
	}
	if _, err := zeroSK.publicKey(testKEX()); err == nil {
		t.Error("wolfCrypt derived a public key from a zero scalar; the bead's mechanism is wrong")
	}

	// The UAPI line wg sends to de-key.
	if err := device.IpcSet("private_key=" + strings.Repeat("00", 32) + "\n"); err != nil {
		t.Fatalf("de-keying over UAPI: %v", err)
	}

	if !device.staticIdentity.privateKey.IsZero() {
		t.Error("the device kept its key after being asked to remove it")
	}
	if !device.staticIdentity.publicKey.IsZero() {
		t.Error("the device kept a public key with no private key behind it")
	}

	// De-keying has to disable the handshakes, not merely forget the key.
	peer.handshake.mutex.RLock()
	stillHasSecret := !isZero(peer.handshake.precomputedStaticStatic)
	peer.handshake.mutex.RUnlock()
	if stillHasSecret {
		t.Error("the peer kept a static-static secret computed under the removed key")
	}

	// The dump omits the key, so the configuration round trips.
	conf, err := device.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if strings.Contains(conf, "private_key=") {
		t.Errorf("the dump still reports a private key:\n%s", conf)
	}

	// And a real key can be installed again afterwards.
	fresh, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a replacement identity: %v", err)
	}
	if err := device.IpcSet("private_key=" + hex.EncodeToString(fresh.Bytes()) + "\n"); err != nil {
		t.Fatalf("re-keying after de-keying: %v", err)
	}
	if device.staticIdentity.privateKey.IsZero() {
		t.Error("the replacement key was not installed")
	}
}

// TestSetPrivateKeyReleasesEveryHandshakeOnAnEarlyReturn covers the per-peer
// read-lock window.
//
// SetPrivateKey read-locks every peer's handshake up front and used to release
// them with hand-placed loops at each exit. Upstream's window spans 31 lines
// with no early return inside it; this fork's grew to 196, taking in the
// identity gate, the three-phase drop and unpin, the suites lock and the
// precomputation loop, and the one early return had to be paired by hand. A
// return added anywhere in that region leaked every lock, and the next writer
// of any of those handshakes would block forever on something no watchdog
// sees (WOLFGUARD-AGILITY-ru33.31).
//
// The release is now deferred inside a closure, which is the idiom this fork
// built for exactly this hazard in consumeMessageInitiation and recorded as
// GOOD in mxp3.8. This test is what notices if that is undone, or if a return
// is added outside the closure.
func TestSetPrivateKeyReleasesEveryHandshakeOnAnEarlyReturn(t *testing.T) {
	registerOtherCurvesForTest(t)

	tun := tuntest.NewChannelTUN()
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
	/* Not closed if the test has already failed. A leaked read lock is
	 * exactly what makes Close block -- RemoveAllPeers takes each handshake
	 * for writing -- and go test's own -timeout panic discards buffered test
	 * output, so closing on the failure path would replace the diagnosis
	 * with a goroutine dump. That is the same trap rekey_concurrency_test
	 * records. */
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("not closing the device: a leaked handshake lock would block Close and lose this output")
			return
		}
		device.Close()
	})

	var peers []*Peer
	for i := 0; i < 3; i++ {
		sk, _, err := newKeyPair(testKEX())
		if err != nil {
			t.Fatalf("generating a peer identity: %v", err)
		}
		peer, err := device.NewPeer(sk.publicKeyOrFatal(t))
		if err != nil {
			t.Fatalf("NewPeer: %v", err)
		}
		peers = append(peers, peer)
	}

	/* A 48 byte scalar against the P-256 local suite, which is the one error
	 * raised inside the window today: the public-key derivation fails before
	 * anything is installed. */
	p384Priv, _, err := suitestd.P384KEX().GenerateKey()
	if err != nil {
		t.Fatalf("generating a P-384 scalar: %v", err)
	}
	if len(p384Priv) != 48 {
		t.Fatalf("P-384 scalar is %d bytes, expected 48", len(p384Priv))
	}
	var sk NoisePrivateKey
	if err := sk.SetBytes(p384Priv); err != nil {
		t.Fatalf("installing a 48 byte scalar: %v", err)
	}
	if err := device.SetPrivateKey(sk); err == nil {
		t.Fatal("a key the local suite cannot serve was accepted, so no early return was taken")
	} else if !errors.Is(err, suitewolf.ErrKeySize) {
		t.Fatalf("SetPrivateKey failed with %v, not the in-window derivation error; this test no longer drives the window", err)
	}

	// Every handshake must be free. TryLock rather than Lock, so a leak is a
	// failure rather than a hung test with no output.
	for i, peer := range peers {
		if !peer.handshake.mutex.TryLock() {
			t.Fatalf("peer %d's handshake is still read-locked after an early return inside the window", i)
		}
		peer.handshake.mutex.Unlock()
	}

	// And the device still works afterwards: a usable key installs.
	good, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a usable identity: %v", err)
	}
	if err := device.SetPrivateKey(good); err != nil {
		t.Fatalf("a usable key was refused after the early return: %v", err)
	}
}
