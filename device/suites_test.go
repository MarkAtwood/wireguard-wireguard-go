/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	wolfSSL "github.com/wolfssl/go-wolfssl"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitestd"
	"golang.zx2c4.com/wireguard/suitewolf"
	"golang.zx2c4.com/wireguard/wire"
)

// deployedInitialState recomputes the initial chaining key and transcript hash
// of the deployed build, directly with wolfCrypt and the compiled-in constants,
// exactly as the shipped code did before the suite computed them.
//
// This is the independent oracle for the whole suite mechanism. It must not be
// expressed in terms of a suite, a registry or the initialstate package, since
// those are what it checks. It lives in the test rather than in the package
// because production has no use for a hardcoded SHA-256 initial state any more:
// every handshake takes its own from its suite.
func deployedInitialState() (chainKey, hash []byte) {
	chainKey = make([]byte, wolfSSL.WC_SHA256_DIGEST_SIZE)
	hash = make([]byte, wolfSSL.WC_SHA256_DIGEST_SIZE)

	var sha wolfSSL.Wc_Sha256
	wolfSSL.Wc_InitSha256_ex(&sha, nil, wolfSSL.INVALID_DEVID)
	wolfSSL.Wc_Sha256Update(&sha, []byte(NoiseConstruction), len(NoiseConstruction))
	wolfSSL.Wc_Sha256Final(&sha, chainKey)
	wolfSSL.Wc_Sha256Free(&sha)

	var h2 wolfSSL.Wc_Sha256
	wolfSSL.Wc_InitSha256_ex(&h2, nil, wolfSSL.INVALID_DEVID)
	wolfSSL.Wc_Sha256Update(&h2, chainKey, len(chainKey))
	wolfSSL.Wc_Sha256Update(&h2, []byte(WGIdentifier), len(WGIdentifier))
	wolfSSL.Wc_Sha256Final(&h2, hash)
	wolfSSL.Wc_Sha256Free(&h2)

	return chainKey, hash
}

// TestLegacySuiteMatchesTheDeployedConstants is the compatibility check for the
// whole plumbing change.
//
// The deployed build hashed its initial chaining key and transcript hash from
// the compiled-in constants with SHA-256. The suite computes the same pair from
// the same handshake name and identifier. If the two ever disagree, a device
// built on the suite cannot talk to any peer in the field.
func TestLegacySuiteMatchesTheDeployedConstants(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	s, _ := device.localSuite()
	if s == nil {
		t.Fatal("no local suite after initSuites")
	}

	wantChainKey, wantHash := deployedInitialState()
	if !bytes.Equal(s.State.ChainKey, wantChainKey) {
		t.Errorf("suite chain key %x, deployed build computes %x", s.State.ChainKey, wantChainKey)
	}
	if !bytes.Equal(s.State.Hash, wantHash) {
		t.Errorf("suite hash %x, deployed build computes %x", s.State.Hash, wantHash)
	}
	if got := string(s.Name()); got != LegacyHandshakeName {
		t.Errorf("suite name = %q, want %q", got, LegacyHandshakeName)
	}
	if got := string(s.Name()); got != NoiseConstruction {
		t.Errorf("suite name = %q but the package constant is %q", got, NoiseConstruction)
	}
}

// TestLegacyLayoutMatchesThePackageConstants checks the other half: the sizes
// the suite's layout produces must be the sizes the message structs are.
func TestLegacyLayoutMatchesThePackageConstants(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	_, layout := device.localSuite()
	if got := layout.InitiationSize(); got != FrozenInitiationSize {
		t.Errorf("layout initiation size = %d, FrozenInitiationSize = %d", got, FrozenInitiationSize)
	}
	if got := layout.ResponseSize(); got != FrozenResponseSize {
		t.Errorf("layout response size = %d, FrozenResponseSize = %d", got, FrozenResponseSize)
	}
	if got := layout.PublicKeySize; got != FrozenPublicKeySize {
		t.Errorf("layout public key size = %d, FrozenPublicKeySize = %d", got, FrozenPublicKeySize)
	}
}

// TestAcceptedSizesGateOnLength covers the pre-authentication length check that
// replaces the single-constant equality test.
func TestAcceptedSizesGateOnLength(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	if !device.acceptsInitiationSize(FrozenInitiationSize) {
		t.Errorf("device rejects its own initiation size %d", FrozenInitiationSize)
	}
	if !device.acceptsResponseSize(FrozenResponseSize) {
		t.Errorf("device rejects its own response size %d", FrozenResponseSize)
	}
	for _, n := range []int{0, 1, FrozenInitiationSize - 1, FrozenInitiationSize + 1} {
		if device.acceptsInitiationSize(n) {
			t.Errorf("device accepts an initiation of %d bytes", n)
		}
	}
	if got, want := device.maxHandshakeSize(), FrozenInitiationSize; got != want {
		t.Errorf("maxHandshakeSize = %d, want %d", got, want)
	}
}

// TestPeerFollowsTheDeviceSuiteByDefault pins the default, since every peer
// relies on it until an orchestrator pins a suite.
func TestPeerFollowsTheDeviceSuiteByDefault(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	peer := &Peer{device: &device}
	s, layout := peer.suiteFor()
	deviceSuite, deviceLayout := device.localSuite()

	if s != deviceSuite {
		t.Error("a peer with no suite does not follow the device's")
	}
	if layout != deviceLayout {
		t.Errorf("peer layout %+v, device layout %+v", layout, deviceLayout)
	}
}

// TestSetSuitePinsAPeer is the migration mechanism: a peer can be moved to a
// different suite while the device keeps its own.
func TestSetSuitePinsAPeer(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	/* Through AcceptSuite, which also puts it in the accept set. Resolving
	 * straight off the registry left the suite pinnable but unaccepted, which
	 * SetSuite now refuses -- this test was relying on that hole. */
	sha384, err := device.AcceptSuite([]byte(":P-256:HKDF-SHA-384:AEAD_AES_256_GCM"))
	if err != nil {
		t.Fatalf("accepting a second suite: %v", err)
	}

	peer := &Peer{device: &device}
	if err := peer.SetSuite(sha384); err != nil {
		t.Fatalf("SetSuite: %v", err)
	}

	s, layout := peer.suiteFor()
	if s != sha384 {
		t.Error("SetSuite did not pin the peer's suite")
	}
	deviceSuite, deviceLayout := device.localSuite()
	if s == deviceSuite {
		t.Error("the pinned peer still reports the device suite")
	}
	if layout == deviceLayout {
		t.Error("the pinned peer still reports the device layout")
	}

	// The two suites must disagree on message size, which is the whole reason
	// the layout has to travel with the peer.
	expected, err := wire.LayoutFor(sha384)
	if err != nil {
		t.Fatalf("LayoutFor: %v", err)
	}
	if layout != expected {
		t.Errorf("peer layout %+v, want %+v", layout, expected)
	}
	if layout.InitiationSize() == deviceLayout.InitiationSize() {
		t.Errorf("both suites give initiation size %d", layout.InitiationSize())
	}
}

func TestSetSuiteRejectsNil(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	peer := &Peer{device: &device}
	/* The sentinel, not merely non-nil. SetSuite has four other refusal
	 * paths before any pin -- LayoutFor, staticIdentityUsableWith,
	 * staticStatic and accept-set membership -- so err == nil could not tell
	 * the nil guard from any of them, and this file matches
	 * errSuiteNotAccepted and errSuiteInForce elsewhere
	 * (WOLFGUARD-AGILITY-ru33.81). */
	if err := peer.SetSuite(nil); !errors.Is(err, errNoSuite) {
		t.Errorf("SetSuite(nil) error = %v, want errNoSuite", err)
	}
}

// deployedInitiation and deployedResponse are the handshake messages exactly as
// the deployed build declares them: fixed-size arrays, marshalled by
// encoding/binary.
//
// They are frozen here, as literal lengths, so this test has an oracle that is
// not the code under test. The package's own message types are now the wire
// package's, whose fields are slices sized from the suite, so encoding/binary
// cannot marshal them and the package can no longer produce these bytes any
// other way than through the codec being checked.
//
// The lengths are 65 for a P-256 public key in X9.63 uncompressed form, 16 for
// the AES-GCM tag, 12 for the tai64n timestamp and 32 for a SHA-256 MAC. They
// are written out rather than taken from constants because they are frozen by
// deployment: a peer in the field speaks these offsets whatever a constant
// elsewhere is later changed to.
type (
	deployedInitiation struct {
		Type      uint32
		Sender    uint32
		Ephemeral [65]byte
		Static    [65 + 16]byte
		Timestamp [12 + 16]byte
		MAC1      [32]byte
		MAC2      [32]byte
	}

	deployedResponse struct {
		Type      uint32
		Sender    uint32
		Receiver  uint32
		Ephemeral [65]byte
		Empty     [16]byte
		MAC1      [32]byte
		MAC2      [32]byte
	}
)

// TestLayoutEncodingMatchesTheDeployedFormat is the check that making the
// message fields suite-sized did not move the bytes on the wire.
//
// The send path encodes through the suite's layout. This builds the same
// message both ways, through the layout and through encoding/binary over the
// frozen deployed structs, and requires the two to be byte for byte identical
// for the legacy suite. It is asserted here, inside the package that sends the
// packets, rather than only in the wire package's own golden test, because this
// is the path a deployed peer's bytes actually travel.
func TestLayoutEncodingMatchesTheDeployedFormat(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}
	_, layout := device.localSuite()

	fill := func(b []byte, start byte) {
		for i := range b {
			b[i] = start + byte(i)
		}
	}

	t.Run("initiation", func(t *testing.T) {
		var frozen deployedInitiation
		frozen.Type = MessageInitiationType
		frozen.Sender = 0x0badc0de
		fill(frozen.Ephemeral[:], 0x40)
		fill(frozen.Static[:], 0x80)
		fill(frozen.Timestamp[:], 0xC0)
		fill(frozen.MAC1[:], 0x10)
		fill(frozen.MAC2[:], 0x20)

		var want bytes.Buffer
		if err := binary.Write(&want, binary.LittleEndian, frozen); err != nil {
			t.Fatalf("binary.Write: %v", err)
		}

		msg := MessageInitiation{
			Type:      frozen.Type,
			Sender:    frozen.Sender,
			Ephemeral: frozen.Ephemeral[:],
			Static:    frozen.Static[:],
			Timestamp: frozen.Timestamp[:],
			MAC1:      frozen.MAC1[:],
			MAC2:      frozen.MAC2[:],
		}
		got, err := layout.AppendInitiation(nil, &msg)
		if err != nil {
			t.Fatalf("AppendInitiation: %v", err)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("layout encoding differs from the deployed format\n got %x\nwant %x", got, want.Bytes())
		}

		// And the decode path must recover every field.
		back, err := layout.ParseInitiation(got)
		if err != nil {
			t.Fatalf("ParseInitiation: %v", err)
		}
		if back.Type != msg.Type || back.Sender != msg.Sender {
			t.Errorf("decoded header %d/%#x, want %d/%#x", back.Type, back.Sender, msg.Type, msg.Sender)
		}
		for _, f := range []struct {
			name      string
			got, want []byte
		}{
			{"ephemeral", back.Ephemeral, msg.Ephemeral},
			{"static", back.Static, msg.Static},
			{"timestamp", back.Timestamp, msg.Timestamp},
			{"mac1", back.MAC1, msg.MAC1},
			{"mac2", back.MAC2, msg.MAC2},
		} {
			if !bytes.Equal(f.got, f.want) {
				t.Errorf("decoded %s = %x, want %x", f.name, f.got, f.want)
			}
		}
	})

	t.Run("response", func(t *testing.T) {
		var frozen deployedResponse
		frozen.Type = MessageResponseType
		frozen.Sender = 0x11112222
		frozen.Receiver = 0x33334444
		fill(frozen.Ephemeral[:], 0x40)
		fill(frozen.Empty[:], 0x70)
		fill(frozen.MAC1[:], 0x10)
		fill(frozen.MAC2[:], 0x20)

		var want bytes.Buffer
		if err := binary.Write(&want, binary.LittleEndian, frozen); err != nil {
			t.Fatalf("binary.Write: %v", err)
		}

		msg := MessageResponse{
			Type:      frozen.Type,
			Sender:    frozen.Sender,
			Receiver:  frozen.Receiver,
			Ephemeral: frozen.Ephemeral[:],
			Empty:     frozen.Empty[:],
			MAC1:      frozen.MAC1[:],
			MAC2:      frozen.MAC2[:],
		}
		got, err := layout.AppendResponse(nil, &msg)
		if err != nil {
			t.Fatalf("AppendResponse: %v", err)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("layout encoding differs from the deployed format\n got %x\nwant %x", got, want.Bytes())
		}

		back, err := layout.ParseResponse(got)
		if err != nil {
			t.Fatalf("ParseResponse: %v", err)
		}
		if back.Type != msg.Type || back.Sender != msg.Sender || back.Receiver != msg.Receiver {
			t.Error("decoded response header does not match")
		}
		for _, f := range []struct {
			name      string
			got, want []byte
		}{
			{"ephemeral", back.Ephemeral, msg.Ephemeral},
			{"empty", back.Empty, msg.Empty},
			{"mac1", back.MAC1, msg.MAC1},
			{"mac2", back.MAC2, msg.MAC2},
		} {
			if !bytes.Equal(f.got, f.want) {
				t.Errorf("decoded %s = %x, want %x", f.name, f.got, f.want)
			}
		}
	})
}

// TestAcceptSuiteRejectsLengthCollision covers the guard.
//
// The case is not hypothetical and it is the awkward one: migrating from the
// legacy handshake name to the self-describing dynamic name, keeping the same
// algorithms, produces two suites with different chaining keys and IDENTICAL
// message lengths.
//
// A length router could not serve both: every packet of that length would decode
// under whichever was registered first, so registration refused the second. The
// name each initiation carries tells them apart, so both are servable at once.
// This is the ceiling the design removes, and the test is its demonstration.
func TestAcceptSuiteAdmitsSamePrimitivesUnderADynamicName(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	// Same primitives as the legacy suite, written as a dynamic name.
	same := ":P-256:HKDF-SHA-256:AEAD_AES_256_GCM"
	dynamic, err := device.AcceptSuite([]byte(same))
	if err != nil {
		t.Fatalf("AcceptSuite(%q): %v", same, err)
	}

	dynamicLayout, err := wire.LayoutFor(dynamic)
	if err != nil {
		t.Fatalf("LayoutFor: %v", err)
	}
	if dynamicLayout.InitiationSize() != FrozenInitiationSize {
		t.Fatalf("the dynamic suite frames %d bytes, not the legacy %d, so this test is not about a collision",
			dynamicLayout.InitiationSize(), FrozenInitiationSize)
	}

	legacySuite := device.suites.local
	if legacySuite == nil || string(legacySuite.Name()) != LegacyHandshakeName {
		t.Fatal("the legacy suite is no longer the local one")
	}
	if bytes.Equal(legacySuite.State.ChainKey, dynamic.State.ChainKey) {
		t.Fatal("the two suites share a chaining key, so nothing distinguishes them")
	}

	// Identical lengths, and each still resolves to itself: the legacy suite
	// because it arrives nameless, the dynamic one because it says who it is.
	nameless := make([]byte, FrozenInitiationSize)
	got, _, _, ok := device.suiteForInitiation(nameless)
	if !ok {
		t.Fatal("a nameless legacy-sized initiation resolved to nothing")
	}
	if name := string(got.Name()); name != LegacyHandshakeName {
		t.Errorf("a nameless initiation resolved to %q, want %q", name, LegacyHandshakeName)
	}

	named := withWireName(t, dynamic, make([]byte, dynamicLayout.InitiationSize()))
	got, _, body, ok := device.suiteForInitiation(named)
	if !ok {
		t.Fatal("an initiation carrying the dynamic name resolved to nothing")
	}
	if name := string(got.Name()); name != same {
		t.Errorf("a named initiation resolved to %q, want %q", name, same)
	}
	if len(body) != FrozenInitiationSize {
		t.Errorf("the body handed on is %d bytes, want %d", len(body), FrozenInitiationSize)
	}
}

// TestAcceptSuiteAllowsDifferentLengths is the migration that does work by
// length: different algorithms, so different message sizes.
func TestAcceptSuiteAllowsDifferentLengths(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	sha384 := ":P-256:HKDF-SHA-384:AEAD_AES_256_GCM"
	s, err := device.AcceptSuite([]byte(sha384))
	if err != nil {
		t.Fatalf("AcceptSuite: %v", err)
	}

	sha384Layout, err := wire.LayoutFor(s)
	if err != nil {
		t.Fatalf("LayoutFor: %v", err)
	}
	if sha384Layout.InitiationSize() == FrozenInitiationSize {
		t.Fatal("the test's two suites do not differ in length, so it proves nothing")
	}

	// Both are now accepted, and each resolves to its own layout from what
	// arrives on the wire rather than from a length alone.
	for _, c := range []struct {
		suite *suite.Suite
		want  wire.Layout
	}{
		{device.suites.local, device.suites.localLayout},
		{s, sha384Layout},
	} {
		packet := withWireName(t, c.suite, make([]byte, c.want.InitiationSize()))
		if !device.acceptsInitiationSize(len(packet)) {
			t.Errorf("device rejects an initiation of %d bytes", len(packet))
		}
		_, got, _, ok := device.suiteForInitiation(packet)
		if !ok {
			t.Fatalf("no layout resolved for a %d byte initiation", len(packet))
		}
		if got != c.want {
			t.Errorf("layout for %q = %+v, want %+v", c.suite.Name(), got, c.want)
		}
	}

	/* The buffer has to hold what arrives, not what the layout describes: a
	 * named suite's initiation carries its name and a length byte after the
	 * MACs. Sizing from the layout alone would truncate every initiation of the
	 * largest suite by the length of its own name. */
	want := sha384Layout.InitiationSize() + len(sha384) + 1
	if got := device.maxHandshakeSize(); got != want {
		t.Errorf("maxHandshakeSize = %d, want %d (the larger suite, framed with its name)", got, want)
	}
}

// TestReacceptingTheSameSuiteIsNotACollision checks a configuration reload does
// not trip the guard against the suite's own previous entry.
func TestReacceptingTheSameSuiteIsNotACollision(t *testing.T) {
	var device Device
	device.log = NewLogger(LogLevelSilent, "")
	if err := device.initSuites(); err != nil {
		t.Fatalf("initSuites: %v", err)
	}

	sha384 := []byte(":P-256:HKDF-SHA-384:AEAD_AES_256_GCM")
	if _, err := device.AcceptSuite(sha384); err != nil {
		t.Fatalf("first AcceptSuite: %v", err)
	}
	if _, err := device.AcceptSuite(sha384); err != nil {
		t.Errorf("re-accepting the same suite failed: %v", err)
	}
}

// TestNamelessCollisionGuardIsSymmetric covers the refusal that keeps a named
// suite from being read as a nameless one.
//
// The relation is symmetric but the check was not: the named branch scanned
// the accepted nameless suites, and the nameless branch scanned only other
// nameless ones. So a collision was caught when the nameless suite was
// accepted first and admitted when the named one was.
//
// The admitting order is the one the device itself produces. suiteConfig sorts
// the accept set before emission, a dynamic name leads with ':' and both
// frozen names with 'N', so replaying a get accepts every named suite before
// the nameless ones.
//
// Admitted, the damage is silent: suiteForInitiation matches the nameless pair
// by exact length before it looks for a name tail, so the nameless suite wins
// every packet of that length and the named suite's peers go unreachable with
// only "Received invalid initiation message" in the log.
func TestNamelessCollisionGuardIsSymmetric(t *testing.T) {
	registerOtherCurvesForTest(t)

	probe := randDevice(t)
	legacy, ok := probe.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	legacyLayout, err := wire.LayoutFor(legacy)
	if err != nil {
		t.Fatalf("layout for the deployed suite: %v", err)
	}
	probe.Close()
	target := legacyLayout.InitiationSize()

	// A named suite on a smaller curve, whose name is then sized so that its
	// framed initiation lands exactly on the nameless suite's length. The
	// length is computed rather than hardcoded so this keeps testing the
	// collision if any layout changes.
	const placeholder = ":placeholder"
	sized, err := suite.AcceptLegacy([]byte(placeholder), suitestd.NameX25519,
		suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256, []byte(LegacyIdentifier))
	if err != nil {
		t.Fatalf("building a probe suite: %v", err)
	}
	sizedLayout, err := wire.LayoutFor(sized)
	if err != nil {
		t.Fatalf("layout for the probe suite: %v", err)
	}
	nameLen := target - sizedLayout.InitiationSize() - 1
	if nameLen < 2 || nameLen > wire.MaxNameSize {
		/* Fatal, not Skip. The precondition is arithmetic over this repo's own
		 * layout constants, not missing infrastructure, so a change to a
		 * message size must fail this test rather than silently retire the
		 * only regression guard for the symmetric collision refusal -- which
		 * a skip does, behind one line of -v output and a green run. */
		t.Fatalf("no name length in [2,%d] makes a %d byte layout frame %d bytes (would need %d); "+
			"a layout changed and this guard needs a new candidate length",
			wire.MaxNameSize, sizedLayout.InitiationSize(), target, nameLen)
	}
	collidingName := ":" + strings.Repeat("x", nameLen-1)

	build := func(t *testing.T) (named, nameless *suite.Suite) {
		t.Helper()
		named, err := suite.AcceptLegacy([]byte(collidingName), suitestd.NameX25519,
			suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256, []byte(LegacyIdentifier))
		if err != nil {
			t.Fatalf("building the named suite: %v", err)
		}
		return named, legacy
	}

	// Sanity: the two really do collide, or neither order proves anything.
	named, nameless := build(t)
	namedLayout, err := wire.LayoutFor(named)
	if err != nil {
		t.Fatalf("layout for the named suite: %v", err)
	}
	if got := framedInitiationSize(namedLayout, string(named.Name())); got != target {
		t.Fatalf("the named suite frames %d bytes, the nameless one is %d; no collision to test", got, target)
	}

	accept := func(t *testing.T, d *Device, s *suite.Suite) error {
		t.Helper()
		d.suites.Lock()
		defer d.suites.Unlock()
		_, err := d.accept(s)
		return err
	}

	t.Run("nameless first, then named", func(t *testing.T) {
		d := randDevice(t)
		defer d.Close()
		d.ReplaceSuites()
		if err := accept(t, d, nameless); err != nil {
			t.Fatalf("accepting the nameless suite: %v", err)
		}
		if err := accept(t, d, named); !errors.Is(err, errNamedLooksNameless) {
			t.Fatalf("accepting the named suite second gave %v, want errNamedLooksNameless", err)
		}
	})

	t.Run("named first, then nameless", func(t *testing.T) {
		d := randDevice(t)
		defer d.Close()
		d.ReplaceSuites()
		if err := accept(t, d, named); err != nil {
			t.Fatalf("accepting the named suite: %v", err)
		}
		// This is the order that used to admit the collision.
		if err := accept(t, d, nameless); !errors.Is(err, errNamedLooksNameless) {
			t.Fatalf("accepting the nameless suite second gave %v, want errNamedLooksNameless", err)
		}
	})

	t.Run("a non-colliding pair is still accepted in both orders", func(t *testing.T) {
		// The guard must refuse a collision, not every mixture of named and
		// nameless suites.
		short, err := suite.AcceptLegacy([]byte(":short"), suitestd.NameX25519,
			suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256, []byte(LegacyIdentifier))
		if err != nil {
			t.Fatalf("building a short-named suite: %v", err)
		}
		shortLayout, err := wire.LayoutFor(short)
		if err != nil {
			t.Fatalf("layout: %v", err)
		}
		if framedInitiationSize(shortLayout, ":short") == target {
			t.Fatal("the short name collides too, so the control is not a control; pick another")
		}
		for _, order := range [][2]*suite.Suite{{nameless, short}, {short, nameless}} {
			d := randDevice(t)
			d.ReplaceSuites()
			if err := accept(t, d, order[0]); err != nil {
				t.Fatalf("accepting %q: %v", order[0].Name(), err)
			}
			if err := accept(t, d, order[1]); err != nil {
				t.Fatalf("accepting %q after %q: %v", order[1].Name(), order[0].Name(), err)
			}
			d.Close()
		}
	})
}

// maxHandshakeSize is the largest handshake message any accepted suite puts on
// the wire.
//
// TEST-ONLY, and it lives here rather than in suites.go because nothing in
// production calls it. Its doc comment used to claim it was "what a receive
// buffer has to accommodate", which was never true: receive.go and pools.go
// size their buffers from MaxMessageSize, a compile-time constant. A reader
// believed a bound was enforced that was not, and the four tests that call
// this proved nothing about the receive path.
//
// The quantity is still worth asserting, which TestEveryHandshakeFitsTheReceiveBuffer
// below now does against the constant the receive path really uses. For a
// named suite it exceeds the message its layout describes, since the name and
// its length byte ride after the MACs, so a bound taken from the layout alone
// would be one name short.
func (device *Device) maxHandshakeSize() int {
	device.suites.RLock()
	defer device.suites.RUnlock()
	max := 0
	for n := range device.suites.initiationSizes {
		if n > max {
			max = n
		}
	}
	for n := range device.suites.responseSizes {
		if n > max {
			max = n
		}
	}
	return max
}

// TestEveryHandshakeFitsTheReceiveBuffer asserts the bound the deleted doc
// comment merely asserted.
//
// The receive path sizes its buffers from MaxMessageSize rather than from the
// accept set, so the safety of a large suite's handshake is a property of that
// constant being generous rather than of anything checking. This checks it,
// across every suite the build can resolve, including the framed length that
// carries a name.
func TestEveryHandshakeFitsTheReceiveBuffer(t *testing.T) {
	registerOtherCurvesForTest(t)

	device := randDevice(t)
	defer device.Close()

	/* Fatal, not logged. An AcceptSuite failure used to be t.Logf, so the
	 * test proceeded on whatever remained and the only floor was "at least
	 * one suite" -- which the seeded deployed suite satisfies on its own.
	 * With both names unresolvable it still passed, reporting the loss of two
	 * thirds of its stated coverage in -v output only. This file sets the
	 * opposite standard 130 lines up, where a precondition failure is
	 * deliberately t.Fatalf because a skip "silently retires the only
	 * regression guard behind one line of -v output and a green run"
	 * (WOLFGUARD-AGILITY-ru33.78). */
	extra := []string{sha384SuiteName, legacyDynamicName}
	for _, name := range extra {
		if _, err := device.AcceptSuite([]byte(name)); err != nil {
			t.Fatalf("accepting %q: %v", name, err)
		}
	}

	accepted, _ := device.suiteConfig()
	if want := len(extra) + 1; len(accepted) != want {
		t.Fatalf("%d suites accepted (%v), want %d: the seeded suite plus %v",
			len(accepted), accepted, want, extra)
	}
	got := device.maxHandshakeSize()
	if got == 0 {
		t.Fatal("the largest handshake size is zero")
	}
	if got > MaxMessageSize {
		t.Errorf("the largest handshake across %v is %d bytes, over the %d byte receive buffer",
			accepted, got, MaxMessageSize)
	}
	t.Logf("largest handshake across %d accepted suites: %d bytes, receive buffer %d",
		len(accepted), got, MaxMessageSize)

	/* Recorded rather than asserted: the margin is about 200x, so no suite
	 * the registry can express can fail the check above. What this test is
	 * worth is therefore mostly the count assertion -- that every suite the
	 * build can resolve still resolves -- rather than the bound itself. The
	 * doc already concedes the property is a constant being generous. */
	if got*8 > MaxMessageSize {
		t.Logf("the margin has narrowed to %dx; the bound is becoming a real constraint",
			MaxMessageSize/got)
	}
}

// TestResponseResolutionChecksTheResolvedSuitesLength covers the gap between
// the pre-queue length gate and the per-handshake layout.
//
// acceptsResponseSize is a set test over EVERY accepted suite's ResponseSize,
// while suiteForResponsePacket resolves by receiver index. With two suites
// accepted -- the migration this product exists to perform -- a response of
// one suite's length therefore passed the gate and reached a handshake running
// the other, where ParseResponse failed on nothing but that length and the
// failure was reported at a log level that is on by default. mac1 is keyed on
// this device's public static key, so any sender could drive it.
func TestResponseResolutionChecksTheResolvedSuitesLength(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	legacy, ok := device.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	second, err := device.AcceptSuite([]byte(sha384SuiteName))
	if err != nil {
		t.Fatalf("accepting a second suite: %v", err)
	}

	legacyLayout, err := wire.LayoutFor(legacy)
	if err != nil {
		t.Fatalf("layout for the deployed suite: %v", err)
	}
	secondLayout, err := wire.LayoutFor(second)
	if err != nil {
		t.Fatalf("layout for the second suite: %v", err)
	}
	if legacyLayout.ResponseSize() == secondLayout.ResponseSize() {
		t.Skip("the two accepted suites have equal response sizes, so there is no mismatch to construct")
	}

	// Both lengths pass the pre-queue gate, which is the premise.
	if !device.acceptsResponseSize(legacyLayout.ResponseSize()) ||
		!device.acceptsResponseSize(secondLayout.ResponseSize()) {
		t.Fatal("the gate does not admit both accepted suites' response lengths")
	}

	// A peer with a handshake running the deployed suite, registered in the
	// index table so a response can resolve to it.
	peerSK, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating a peer identity: %v", err)
	}
	peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
	if err != nil {
		t.Fatalf("NewPeer: %v", err)
	}
	peer.Start()
	if _, _, _, err := device.CreateMessageInitiation(peer); err != nil {
		t.Fatalf("CreateMessageInitiation: %v", err)
	}
	peer.handshake.mutex.RLock()
	index := peer.handshake.localIndex
	inForce, _ := peer.handshake.suiteInForce()
	peer.handshake.mutex.RUnlock()
	if index == 0 {
		t.Fatal("the handshake has no local index, so no response can resolve to it")
	}
	if inForce != legacy {
		t.Fatalf("the handshake runs %q, expected the deployed suite", inForce.Name())
	}

	// A packet carrying that receiver index, but the OTHER suite's length.
	mismatched := make([]byte, secondLayout.ResponseSize())
	binary.LittleEndian.PutUint32(mismatched[0:4], MessageResponseType)
	binary.LittleEndian.PutUint32(mismatched[8:12], index)

	if _, _, ok := device.suiteForResponsePacket(mismatched); ok {
		t.Error("a response of another accepted suite's length resolved, so it would reach ParseResponse and an Errorf")
	}

	// The genuine length still resolves, so the check is not a blanket
	// refusal.
	wellFormed := make([]byte, legacyLayout.ResponseSize())
	binary.LittleEndian.PutUint32(wellFormed[0:4], MessageResponseType)
	binary.LittleEndian.PutUint32(wellFormed[8:12], index)
	if _, _, ok := device.suiteForResponsePacket(wellFormed); !ok {
		t.Error("a response of the resolved suite's own length was refused")
	}
}

// TestSetSuiteRefusesAnUnacceptedSuite covers the invariant three other
// functions already protect.
//
// UnacceptSuite refuses to remove a suite a peer is pinned to, and
// ReplaceSuites and SetPrivateKey unpin rather than leave a dangling pin, all
// three because a peer pinned to a suite the device does not accept goes on
// initiating in it while the device can no longer route the response, so every
// handshake fails with nothing in the configuration to say why. SetSuite is
// exported and did not check, so a programmatic caller could create exactly
// that state; two tests in this tree did it by accident.
func TestSetSuiteRefusesAnUnacceptedSuite(t *testing.T) {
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

	// Resolved but never accepted: usable by this identity, so it passes every
	// other gate in SetSuite and only membership can refuse it.
	unaccepted, err := suite.Accept(
		[]byte(sha384SuiteName), []byte(LegacyIdentifier))
	if err != nil {
		t.Fatalf("resolving a suite off the registry: %v", err)
	}
	if _, ok := device.acceptedSuite(sha384SuiteName); ok {
		t.Fatal("the suite is already accepted, so this proves nothing")
	}

	if err := peer.SetSuite(unaccepted); !errors.Is(err, errSuiteNotAccepted) {
		t.Fatalf("SetSuite error = %v, want errSuiteNotAccepted", err)
	}
	if s, _ := peer.suiteFor(); s == unaccepted {
		t.Error("the peer was pinned to a suite the device does not accept")
	}

	// Accepting it makes the same pin legal, so the refusal is about
	// membership and not about the suite.
	accepted, err := device.AcceptSuite([]byte(sha384SuiteName))
	if err != nil {
		t.Fatalf("AcceptSuite: %v", err)
	}
	if err := peer.SetSuite(accepted); err != nil {
		t.Fatalf("SetSuite refused an accepted suite: %v", err)
	}

	// And UnacceptSuite still refuses to remove it while the pin stands,
	// which is the invariant this check exists to keep whole.
	if err := device.UnacceptSuite(sha384SuiteName); !errors.Is(err, errSuiteInForce) {
		t.Errorf("UnacceptSuite error = %v, want errSuiteInForce", err)
	}
}

// TestUnacceptSuiteAgainstConcurrentSetSuite covers the gap between
// UnacceptSuite's pinned-peer scan and its delete.
//
// The refusal exists so that no peer is left pinned to a suite the device no
// longer accepts, which would have it go on initiating in that suite while the
// device could not route the response. Nothing the function held excluded a
// concurrent SetSuite -- device.peers.RLock does not, because SetSuite never
// touches device.peers -- so a pin landing between the scan and the delete
// produced exactly that state.
//
// -race alone does not find this: both sides lock correctly, and what was
// missing is exclusion across a pair of steps. So the assertion is on the end
// state, run many times to give the interleaving a chance.
//
// Measured, the interleaving is rare: SetSuite does two P-256 operations
// before its accept-set membership check while UnacceptSuite is a map delete,
// so UnacceptSuite wins about 199 rounds in 200. That is why this test is
// paired with TestUnacceptSuiteExcludesSetSuite below, which pins the
// mechanism deterministically rather than hoping for the window.
//
// Two things here used to make it unable to fail at all
// (WOLFGUARD-AGILITY-ru33.75). It read peer.suiteFor(), which falls back to
// the device's local suite when there is no pin -- so the variable named
// "pinned" was non-nil in 200 of 200 rounds and the check asserted that the
// DEVICE suite is accepted, an invariant UnacceptSuite keeps by a different
// refusal. And it discarded both errors, which hid the fact that the window
// was essentially never reached.
func TestUnacceptSuiteAgainstConcurrentSetSuite(t *testing.T) {
	for round := 0; round < 200; round++ {
		device := randDevice(t)

		second, err := device.AcceptSuite([]byte(sha384SuiteName))
		if err != nil {
			device.Close()
			t.Fatalf("accepting a second suite: %v", err)
		}
		peerSK, _, err := newKeyPair(testKEX())
		if err != nil {
			device.Close()
			t.Fatalf("generating a peer identity: %v", err)
		}
		peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
		if err != nil {
			device.Close()
			t.Fatalf("NewPeer: %v", err)
		}

		var (
			wg          sync.WaitGroup
			setErr      error
			unacceptErr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			setErr = peer.SetSuite(second)
		}()
		go func() {
			defer wg.Done()
			unacceptErr = device.UnacceptSuite(sha384SuiteName)
		}()
		wg.Wait()

		/* Exactly one of them may have succeeded. If both did, the pin
		 * landed between the scan and the delete, which is the defect. */
		if setErr == nil && unacceptErr == nil {
			device.Close()
			t.Fatalf("round %d: SetSuite and UnacceptSuite both succeeded, so the pin landed inside the window",
				round)
		}
		if setErr != nil && !errors.Is(setErr, errSuiteNotAccepted) {
			device.Close()
			t.Fatalf("round %d: SetSuite failed with %v, want errSuiteNotAccepted or success", round, setErr)
		}
		if unacceptErr != nil && !errors.Is(unacceptErr, errSuiteInForce) {
			device.Close()
			t.Fatalf("round %d: UnacceptSuite failed with %v, want errSuiteInForce or success", round, unacceptErr)
		}

		/* peer.suite, read the way UnacceptSuite's own scan reads it, NOT
		 * suiteFor(): that falls back to the device suite when there is no
		 * pin, which is not the quantity this invariant is about. */
		peer.suiteMu.RLock()
		pinned := peer.suite
		peer.suiteMu.RUnlock()
		if pinned != nil {
			if _, ok := device.acceptedSuite(string(pinned.Name())); !ok {
				device.Close()
				t.Fatalf("round %d: peer is pinned to %q, which the device does not accept",
					round, pinned.Name())
			}
		}
		device.Close()
	}
}

// TestUnacceptSuiteExcludesSetSuite pins the mechanism the mxp3.18 fix
// installed, deterministically.
//
// The fix was to hold staticIdentity for WRITING across UnacceptSuite's scan
// and delete. A read lock does not work: SetSuite takes staticIdentity.RLock,
// and two readers do not exclude one another. So the property to check is not
// an interleaving -- which is rare enough that the stress test above reaches it
// roughly once in 200 rounds -- but that UnacceptSuite is a writer.
//
// Holding the identity for reading, as SetSuite does, must block it. If
// UnacceptSuite were weakened back to RLock it would complete straight away,
// and the only shared lock left between the two would be device.peers, which
// SetSuite never touches (WOLFGUARD-AGILITY-ru33.75).
func TestUnacceptSuiteExcludesSetSuite(t *testing.T) {
	device := randDevice(t)
	defer device.Close()

	if _, err := device.AcceptSuite([]byte(sha384SuiteName)); err != nil {
		t.Fatalf("accepting a second suite: %v", err)
	}

	// A reader, which is what SetSuite holds while it does its two P-256
	// operations and then checks the accept set.
	device.staticIdentity.RLock()

	done := make(chan error, 1)
	go func() { done <- device.UnacceptSuite(sha384SuiteName) }()

	select {
	case err := <-done:
		device.staticIdentity.RUnlock()
		t.Fatalf("UnacceptSuite completed (%v) while the identity was held for reading, so it does not exclude a concurrent SetSuite",
			err)
	case <-time.After(100 * time.Millisecond):
		// Blocked, which is the whole point.
	}

	device.staticIdentity.RUnlock()
	if err := <-done; err != nil {
		t.Fatalf("UnacceptSuite failed once the identity was free: %v", err)
	}
	if _, ok := device.acceptedSuite(sha384SuiteName); ok {
		t.Error("UnacceptSuite returned nil but the suite is still accepted")
	}
}

// TestAcceptRefusesTheNamelessPairsBoundary covers the two accept() refusals
// that keep the nameless pair a closed set.
//
// Package-wide coverage profiles under both tag sets showed neither reached by
// any test: suites.go's errNamelessNotFrozen and errSuiteLengthCollision both
// counted 0, while errNamedLooksNameless is covered by
// TestNamelessCollisionGuardIsSymmetric above. A refactor could have deleted
// either and the suite stayed green (WOLFGUARD-AGILITY-ru33.80).
//
// They are reachable by configuration, through the same accept() every
// accept_suite line takes, so this is a coverage gap and not dead code.
//
// errNamelessNotFrozen is what stops a third nameless suite being admitted,
// which this file's own commentary calls a design error rather than a
// configuration choice: anything without a leading colon is resolved by
// length, so admitting an arbitrary one rebuilds the routing table the named
// design removes. errSuiteLengthCollision is the original length-collision
// refusal, the half jd8h.5 and mxp3.28 did not touch.
func TestAcceptRefusesTheNamelessPairsBoundary(t *testing.T) {
	// A fresh registry resolves from the globally registered backends, so they
	// have to be installed before one is built.
	registerWolfForTest()

	accept := func(t *testing.T, d *Device, s *suite.Suite) error {
		t.Helper()
		d.suites.Lock()
		defer d.suites.Unlock()
		_, err := d.accept(s)
		return err
	}

	t.Run("a nameless suite that is not one of the two frozen names", func(t *testing.T) {
		rogue, err := suite.AcceptLegacy([]byte("NotAFrozenName"), suitewolf.NameP256,
			suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256, []byte(LegacyIdentifier))
		if err != nil {
			t.Fatalf("building a nameless suite with an unfrozen name: %v", err)
		}
		if carriesWireName(string(rogue.Name())) {
			t.Fatalf("%q carries a wire name, so it would take the named branch and this proves nothing", rogue.Name())
		}

		d := randDevice(t)
		defer d.Close()
		d.ReplaceSuites()
		if err := accept(t, d, rogue); !errors.Is(err, errNamelessNotFrozen) {
			t.Errorf("accept(%q) error = %v, want errNamelessNotFrozen", rogue.Name(), err)
		}
	})

	t.Run("two nameless suites framing the same initiation length", func(t *testing.T) {
		/* The stock handshake name with the DEPLOYED suite's primitives. It
		 * is nameless, like the deployed name, and frames the same length
		 * because the primitives are the same -- so accepting both must be
		 * refused however they are ordered. */
		twin, err := suite.AcceptLegacy([]byte(StockHandshakeName), suitewolf.NameP256,
			suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256, []byte(LegacyIdentifier))
		if err != nil {
			t.Fatalf("building the twin suite: %v", err)
		}
		if carriesWireName(string(twin.Name())) {
			t.Fatalf("%q carries a wire name, so it would take the named branch", twin.Name())
		}

		d := randDevice(t)
		defer d.Close()
		legacy, ok := d.acceptedSuite(LegacyHandshakeName)
		if !ok {
			t.Fatal("a fresh device does not accept the deployed suite")
		}

		// Sanity: the two must really collide, or the refusal proves nothing.
		legacyLayout, err := wire.LayoutFor(legacy)
		if err != nil {
			t.Fatalf("layout for the deployed suite: %v", err)
		}
		twinLayout, err := wire.LayoutFor(twin)
		if err != nil {
			t.Fatalf("layout for the twin suite: %v", err)
		}
		a := framedInitiationSize(legacyLayout, LegacyHandshakeName)
		b := framedInitiationSize(twinLayout, StockHandshakeName)
		if a != b {
			t.Fatalf("%q frames %d bytes and %q frames %d; no collision to test",
				LegacyHandshakeName, a, StockHandshakeName, b)
		}

		if err := accept(t, d, twin); !errors.Is(err, errSuiteLengthCollision) {
			t.Errorf("accept(%q) alongside %q error = %v, want errSuiteLengthCollision",
				StockHandshakeName, LegacyHandshakeName, err)
		}
	})
}
