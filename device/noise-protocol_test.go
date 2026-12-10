/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitewolf"
)

// wideNonceAEAD reports a nonce wider than this build's transport array.
//
// It never encrypts anything: the point is the geometry it advertises, which
// is what the data-path workers slice their stack arrays against.
type wideNonceAEAD struct{ cipher.AEAD }

func (wideNonceAEAD) NonceSize() int { return MaxTransportNonceSize + 1 }
func (wideNonceAEAD) Overhead() int  { return MinTransportOverhead }

// TestBeginSymmetricSessionChecksBothAEADs covers the guard that keeps an
// out-of-bounds AEAD out of the data path.
//
// The receive direction is the one that matters most and was the one skipped.
// RoutineDecryption slices nonce[:aead.NonceSize()] out of a
// MaxTransportNonceSize stack array, in a worker goroutine with no recover, so
// an oversized nonce there takes the process down rather than dropping a
// packet. Nothing at the call site said receive had not been checked.
func TestBeginSymmetricSessionChecksBothAEADs(t *testing.T) {
	registerWolfForTest()
	base, err := suite.Resolve(suitewolf.NameP256, suitewolf.NameHKDFSHA256, suitewolf.NameAESGCM256)
	if err != nil {
		t.Fatalf("resolving a suite: %v", err)
	}

	for _, tt := range []struct {
		name    string
		badCall int // which NewAEAD call returns the oversized nonce: 1 send, 2 receive
		want    string
	}{
		{name: "send direction is rejected", badCall: 1, want: "transport send cipher"},
		{name: "receive direction is rejected", badCall: 2, want: "transport receive cipher"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			device := randDevice(t)
			defer device.Close()

			// A copy of a real suite with only NewAEAD replaced, so every
			// other derivation step behaves exactly as in production.
			crafted := *base
			calls := 0
			crafted.NewAEAD = func(key []byte) (cipher.AEAD, error) {
				calls++
				real, err := base.NewAEAD(key)
				if err != nil {
					return nil, err
				}
				if calls == tt.badCall {
					return wideNonceAEAD{AEAD: real}, nil
				}
				return real, nil
			}

			// A real P-256 public key: 65 bytes X9.63, not 32, and it has
			// to be on the curve for NewPeer's precomputation to succeed.
			peerSK, _, err := newKeyPair(testKEX())
			if err != nil {
				t.Fatalf("generating a peer identity: %v", err)
			}
			peer, err := device.NewPeer(peerSK.publicKeyOrFatal(t))
			if err != nil {
				t.Fatalf("NewPeer: %v", err)
			}

			peer.handshake.mutex.Lock()
			peer.handshake.suite = &crafted
			peer.handshake.state = handshakeResponseConsumed
			peer.handshake.chainKey = make([]byte, 32)
			peer.handshake.hash = make([]byte, 32)
			peer.handshake.mutex.Unlock()

			err = peer.BeginSymmetricSession()
			if err == nil {
				t.Fatal("BeginSymmetricSession accepted an AEAD whose nonce overruns the transport array")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not name the %s", err, tt.want)
			}
			if !errors.Is(err, errKeySize) {
				t.Errorf("error %v does not wrap errKeySize", err)
			}
		})
	}

	t.Run("a well-formed suite still begins a session", func(t *testing.T) {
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

		peer.handshake.mutex.Lock()
		peer.handshake.suite = base
		peer.handshake.state = handshakeResponseConsumed
		peer.handshake.chainKey = make([]byte, 32)
		peer.handshake.hash = make([]byte, 32)
		peer.handshake.mutex.Unlock()

		if err := peer.BeginSymmetricSession(); err != nil {
			t.Fatalf("a well-formed suite was rejected: %v", err)
		}
	})
}

// TestConsumeInitiationNamesItsRefusalsAndReleasesTheLock covers the two
// consequences of twenty unnamed exits.
//
// The reason is now returned rather than discarded, and classified: a refusal
// the packet caused wraps errRejected and is logged at Verbosef, because it is
// reachable by anyone who can send a datagram; anything else is a build or
// configuration defect and is logged at Errorf, because a device whose newly
// registered suite is broken used to drop every initiation from every peer
// with no log output at all.
//
// The lock half matters more. The read-lock window held six hand-placed
// RUnlocks and the function returned nil on every path, so a seventh early
// return would have deadlocked the device at the write lock below it. The
// window is now a closure with a deferred release, and these cases assert the
// lock is actually free afterwards.
func TestConsumeInitiationNamesItsRefusalsAndReleasesTheLock(t *testing.T) {
	/* From the accept set, not from suite.Resolve. Resolve does not derive
	 * the initial state -- the registry does that when a suite is accepted --
	 * so a Resolve'd suite has an empty ChainKey and the first mixKey fails
	 * as a DEFECT before any wire value is examined. Which is the correct
	 * classification, and not what these cases are about. */
	probe := randDevice(t)
	s, ok := probe.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	probe.Close()

	t.Run("a nil suite is a defect, not a rejection", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()
		_, err := device.consumeMessageInitiation(nil, &MessageInitiation{Type: MessageInitiationType})
		if err == nil {
			t.Fatal("a nil suite was accepted")
		}
		if errors.Is(err, errRejected) {
			t.Error("a nil suite is our defect and must not be classed as a packet refusal")
		}
	})

	t.Run("a wrong message type is a rejection", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()
		_, err := device.consumeMessageInitiation(s, &MessageInitiation{Type: MessageResponseType})
		if !errors.Is(err, errRejected) {
			t.Fatalf("error = %v, want one wrapping errRejected", err)
		}
	})

	t.Run("garbage from the wire is a rejection and names itself", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()
		msg := &MessageInitiation{
			Type:      MessageInitiationType,
			Ephemeral: []byte{1, 2, 3}, // not a P-256 point
			Static:    make([]byte, 80),
			Timestamp: make([]byte, 28),
		}
		_, err := device.consumeMessageInitiation(s, msg)
		if !errors.Is(err, errRejected) {
			t.Fatalf("error = %v, want one wrapping errRejected", err)
		}
		if err.Error() == "" {
			t.Error("the refusal has no reason")
		}
	})

	// The deadlock guard: an error raised INSIDE the read-lock window must
	// still leave the lock free, or the next handshake blocks forever holding
	// nothing a watchdog would notice.
	t.Run("an error inside the lock window still releases it", func(t *testing.T) {
		initiator := randDevice(t)
		responder := randDevice(t)
		defer initiator.Close()
		defer responder.Close()

		peerOfInitiator, err := initiator.NewPeer(responder.staticIdentity.privateKey.publicKeyOrFatal(t))
		if err != nil {
			t.Fatalf("NewPeer: %v", err)
		}
		peerOfResponder, err := responder.NewPeer(initiator.staticIdentity.privateKey.publicKeyOrFatal(t))
		if err != nil {
			t.Fatalf("NewPeer: %v", err)
		}
		peerOfInitiator.Start()
		peerOfResponder.Start()

		initiation, _, _, err := initiator.CreateMessageInitiation(peerOfInitiator)
		if err != nil {
			t.Fatalf("CreateMessageInitiation: %v", err)
		}

		// Clear the responder's precomputed secret, which is the first check
		// inside the window.
		peerOfResponder.handshake.mutex.Lock()
		peerOfResponder.handshake.precomputedStaticStatic = nil
		peerOfResponder.handshake.mutex.Unlock()

		sendSuite, _ := peerOfInitiator.handshake.suiteInForce()
		_, err = responder.consumeMessageInitiation(sendSuite, initiation)
		if err == nil {
			t.Fatal("an initiation was accepted with no precomputed secret")
		}
		/* The error has to be the one raised INSIDE the window, or the
		 * TryLock below is trivially true and the deadlock guard never ran.
		 * Several checks exit before the read lock is taken -- a suite or
		 * message-type mismatch, LookupPeer returning nil, a peer not running
		 * -- and any of them would make this subtest a silent no-op. mxp3.8
		 * recorded this lock window as a GOOD decision on the strength of
		 * this test, so it is load-bearing for a recorded judgement
		 * (WOLFGUARD-AGILITY-ru33.74). */
		if !strings.Contains(err.Error(), "no precomputed static-static secret") {
			t.Fatalf("the refusal came from outside the lock window, so this proves nothing about it: %v", err)
		}
		if !errors.Is(err, errRejected) {
			t.Errorf("error %v does not wrap errRejected", err)
		}

		// If the window leaked its read lock, this never returns.
		if !peerOfResponder.handshake.mutex.TryLock() {
			t.Fatal("the handshake lock was still held after an error inside the read-lock window")
		}
		peerOfResponder.handshake.mutex.Unlock()
	})
}

// TestAEADConstructionFailureIsADefectNotARejection covers the two aeadOpen
// call sites in consumeMessageInitiation.
//
// aeadOpen fails two ways through one return: NewAEAD could not build the
// cipher, which is this build's defect and the case a libwolfssl without the
// algorithm produces, or aead.Open could not authenticate, which is the
// packet's. Both were filed under errRejected, so a device unable to serve its
// own suite dropped every initiation from every peer while reporting it only
// below the default log level -- the exact outcome jd8h.16's classification
// was added to prevent.
func TestAEADConstructionFailureIsADefectNotARejection(t *testing.T) {
	probe := randDevice(t)
	base, ok := probe.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	probe.Close()

	errNoAlgorithm := errors.New("NOT_COMPILED_IN")

	// A real P-256 point, so execution reaches the AEAD rather than dying at
	// the key exchange on a zeroed ephemeral.
	ephSK, _, err := newKeyPair(testKEX())
	if err != nil {
		t.Fatalf("generating an ephemeral: %v", err)
	}
	ephemeral := ephSK.publicKeyOrFatal(t).Bytes()

	t.Run("a construction failure is not classed as a rejection", func(t *testing.T) {
		device := randDevice(t)
		defer device.Close()

		// A real suite whose AEAD cannot be built, which is what a
		// libwolfssl missing the algorithm looks like from here.
		crafted := *base
		crafted.NewAEAD = func(key []byte) (cipher.AEAD, error) { return nil, errNoAlgorithm }

		_, err := device.consumeMessageInitiation(&crafted, &MessageInitiation{
			Type:      MessageInitiationType,
			Ephemeral: ephemeral,
			Static:    make([]byte, 81),
			Timestamp: make([]byte, 28),
		})
		if err == nil {
			t.Fatal("an initiation was accepted with an unbuildable AEAD")
		}
		if !errors.Is(err, errAEADConstruction) {
			t.Fatalf("error %v does not wrap errAEADConstruction", err)
		}
		if errors.Is(err, errRejected) {
			t.Error("a build defect is classed as a packet rejection, so it logs below the default level")
		}
		if !strings.Contains(err.Error(), "NOT_COMPILED_IN") {
			t.Errorf("the underlying wolfCrypt reason was lost from %v", err)
		}
	})

	t.Run("an authentication failure is still a rejection", func(t *testing.T) {
		// The classification must still send a forged packet to the quiet
		// path, or the fix above would hand an unauthenticated sender a log.
		device := randDevice(t)
		defer device.Close()

		_, err := device.consumeMessageInitiation(base, &MessageInitiation{
			Type:      MessageInitiationType,
			Ephemeral: ephemeral,
			Static:    make([]byte, 81),
			Timestamp: make([]byte, 28),
		})
		if err == nil {
			t.Fatal("a garbage initiation was accepted")
		}
		if !errors.Is(err, errRejected) {
			t.Fatalf("error %v is not classed as a rejection", err)
		}
		if errors.Is(err, errAEADConstruction) {
			t.Error("an authentication failure is reported as a construction failure")
		}
	})
}

// panickingAEAD reports valid geometry and panics on Seal, which is what a
// wolfCrypt backend does when its algorithm is not compiled in: cipher.AEAD
// gives Seal no error return, so panicking is the only thing it can do.
type panickingAEAD struct{ cipher.AEAD }

func (panickingAEAD) NonceSize() int { return MinTransportNonceSize }
func (panickingAEAD) Overhead() int  { return MinTransportOverhead }
func (panickingAEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	panic("suitewolf: AES-GCM seal failed: NOT_COMPILED_IN")
}

// TestAnAEADThatCannotEncryptIsRefusedNotFatal covers the panic that used to
// kill the daemon.
//
// Seal runs in RoutineEncryption and in the handshake workers, all goroutines,
// and a panic in a goroutine takes the whole process down -- so the one
// NOT_COMPILED_IN that every other path turns into a logged error killed the
// daemon instead, driven by a remote peer completing a handshake.
func TestAnAEADThatCannotEncryptIsRefusedNotFatal(t *testing.T) {
	t.Run("the session is refused before the data path sees it", func(t *testing.T) {
		err := checkTransportAEAD([]byte("suite-that-cannot-encrypt"), panickingAEAD{})
		if err == nil {
			t.Fatal("an AEAD that panics on Seal was accepted for a session")
		}
		/* errAEADConstruction, which is the sentinel the Errorf-versus-
		 * Verbosef classifier matches identity on. This used to assert
		 * errKeySize -- documented as key material not matching the length
		 * its suite prescribes, which a library built without the algorithm
		 * has nothing to do with -- so the one failure all three recover
		 * sites exist for was not recognised as the build defect it is
		 * (WOLFGUARD-AGILITY-ru33.12). */
		if !errors.Is(err, errAEADConstruction) {
			t.Errorf("error %v does not wrap errAEADConstruction", err)
		}
		if errors.Is(err, errRejected) {
			t.Error("a build defect is classed as a packet rejection, so it logs below the default level")
		}
		if !strings.Contains(err.Error(), "cannot encrypt") {
			t.Errorf("error %q does not say what went wrong", err)
		}
	})

	t.Run("a working AEAD still passes", func(t *testing.T) {
		// The trial must not reject every backend, or it would refuse every
		// session rather than the broken ones.
		probe := randDevice(t)
		defer probe.Close()
		s, ok := probe.acceptedSuite(LegacyHandshakeName)
		if !ok {
			t.Fatal("a fresh device does not accept the deployed suite")
		}
		aead, err := s.NewAEAD(make([]byte, s.AEADKeySize))
		if err != nil {
			t.Fatalf("NewAEAD: %v", err)
		}
		if err := checkTransportAEAD(s.Name(), aead); err != nil {
			t.Fatalf("a working AEAD was refused: %v", err)
		}
	})

	t.Run("aeadSeal returns an error rather than unwinding the worker", func(t *testing.T) {
		probe := randDevice(t)
		defer probe.Close()
		base, ok := probe.acceptedSuite(LegacyHandshakeName)
		if !ok {
			t.Fatal("a fresh device does not accept the deployed suite")
		}
		crafted := *base
		crafted.NewAEAD = func(key []byte) (cipher.AEAD, error) { return panickingAEAD{}, nil }

		out, err := aeadSeal(&crafted, make([]byte, crafted.AEADKeySize), []byte("x"), nil)
		if err == nil {
			t.Fatal("aeadSeal returned no error for a backend that panics")
		}
		if out != nil {
			t.Errorf("aeadSeal returned %x alongside an error", out)
		}
		if !errors.Is(err, errAEADConstruction) {
			t.Errorf("error %v is not classed as a build defect", err)
		}
	})
}

// recordingAEAD captures the nonce trialSeal encrypts under. Valid geometry,
// no cryptography: the nonce is the only thing under test.
type recordingAEAD struct {
	cipher.AEAD
	nonces [][]byte
	lens   []int
}

func (a *recordingAEAD) NonceSize() int { return MinTransportNonceSize }
func (a *recordingAEAD) Overhead() int  { return MinTransportOverhead }
func (a *recordingAEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	a.nonces = append(a.nonces, append([]byte(nil), nonce...))
	a.lens = append(a.lens, len(plaintext))
	return append(dst, make([]byte, len(plaintext)+MinTransportOverhead)...)
}

// TestTrialSealUsesANonceTheCounterCannotProduce guards against reusing a
// (key, nonce) pair on the real session keys.
//
// checkTransportAEAD trials the live session AEADs: BeginSymmetricSession
// calls it on both keypair.send and keypair.receive, built from the derived
// sendKey and recvKey. So whatever nonce trialSeal picks is used under a key
// the data path then uses for real, and it must be one the data path cannot
// pick for itself.
//
// trialSeal used an all-zero nonce. A transport nonce is zero everywhere
// except the counter at TransportNonceCounterOffset, and the first packet of
// a session carries counter 0, so the trial encrypted under byte-for-byte the
// nonce the first real data packet then used, in both directions, for every
// session (WOLFGUARD-AGILITY-ru33.44).
//
// The oracle is the transport nonce layout itself, rebuilt here from
// RoutineEncryption's own rule rather than read back out of trialSeal: the
// data path writes ONLY counted[TransportNonceCounterOffset:], so the leading
// TransportNonceCounterOffset bytes of any nonce it can produce are zero. A
// trial nonce with a nonzero byte below that offset is therefore outside the
// counter's whole 2^64 range, which is the property no enumeration could
// check.
func TestTrialSealUsesANonceTheCounterCannotProduce(t *testing.T) {
	rec := &recordingAEAD{}
	if err := checkTransportAEAD([]byte("recording-suite"), rec); err != nil {
		t.Fatalf("checkTransportAEAD: %v", err)
	}
	/* Two seals: the transport path trials an empty keepalive and a data
	 * block, because go-wolfssl routes those through different wolfCrypt
	 * entry points (WOLFGUARD-AGILITY-ru33.22). Both lengths must be
	 * covered, and EVERY nonce used must be out of the counter's range. */
	if len(rec.nonces) != 2 {
		t.Fatalf("trialSeal sealed %d times, want 2 (an empty payload and a block)", len(rec.nonces))
	}
	if len(rec.lens) != 2 || rec.lens[0] != 0 || rec.lens[1] != MinTransportOverhead {
		t.Errorf("trialled payload lengths %v, want [0 %d]", rec.lens, MinTransportOverhead)
	}

	// A nonce the data path can produce, built the way send.go builds it, for
	// the counter value the first packet of a session carries.
	reachable := make([]byte, rec.NonceSize())
	binary.LittleEndian.PutUint64(reachable[TransportNonceCounterOffset:], 0)

	for i, trial := range rec.nonces {
		if len(trial) != rec.NonceSize() {
			t.Fatalf("trial %d nonce is %d bytes, the aead's is %d", i, len(trial), rec.NonceSize())
		}
		if bytes.Equal(trial, reachable) {
			t.Errorf("trial %d nonce %x is the nonce the first transport packet uses", i, trial)
		}
		// And outside the counter's entire range, not merely different from
		// counter 0: the data path never writes below
		// TransportNonceCounterOffset.
		if isZero(trial[:TransportNonceCounterOffset]) {
			t.Errorf("trial %d nonce %x has all-zero bytes below the counter offset, so some counter value reproduces it", i, trial)
		}
	}
}

// TestResponseRefusalsAreClassified covers the sibling of the mxp3.13 fix.
//
// consumeMessageInitiation separates "this packet is forged or not for us"
// from "this build is broken", so a libwolfssl without the suite's algorithm
// is reported at Errorf instead of being filed under the quiet path. The
// response path had none of it: thirteen bare "return false" statements in a
// closure, all arriving at the caller as one nil *Peer and logged once at
// Verbosef, which is off at the default level
// (WOLFGUARD-AGILITY-ru33.23).
//
// The initiator's own CreateMessageInitiation does not expose the same build
// defect, because the two paths seal different payload lengths and go-wolfssl
// branches on exactly that: the initiation seals a non-empty static key
// through the one-shot API, the response's empty field goes through the
// incremental one. So a build could emit initiations and silently drop every
// response.
func TestResponseRefusalsAreClassified(t *testing.T) {
	// An initiation leaves the handshake in handshakeInitiationCreated with a
	// suite and a receiver index, which is the state a response is consumed
	// against.
	setup := func(t *testing.T, breakAEAD bool) (*Device, *MessageResponse, *suite.Suite) {
		t.Helper()
		dev := randDevice(t)
		t.Cleanup(dev.Close)

		remote, _, err := newKeyPair(testKEX())
		if err != nil {
			t.Fatalf("generating a remote key: %v", err)
		}
		peer, err := dev.NewPeer(remote.publicKeyOrFatal(t))
		if err != nil {
			t.Fatalf("adding a peer: %v", err)
		}
		peer.Start()

		msg1, _, _, err := dev.CreateMessageInitiation(peer)
		if err != nil {
			t.Fatalf("creating an initiation: %v", err)
		}

		// The suite is compared by identity, so the crafted copy has to be
		// the one the handshake is running under.
		running, _ := peer.handshake.suiteInForce()
		crafted := *running
		if breakAEAD {
			/* Panicking rather than refusing construction. A suite whose
			 * NewAEAD fails outright never gets this far: setSuite derives
			 * the layout, and wire.LayoutFor builds the AEAD to read its
			 * overhead. What reaches the seal is a backend that constructs
			 * and then cannot encrypt, which is what wolfCrypt does when the
			 * algorithm is not compiled in -- cipher.AEAD gives Seal no error
			 * return, so panicking is the only thing it can do. aeadSeal
			 * recovers it and reports errAEADConstruction. */
			crafted.NewAEAD = func(key []byte) (cipher.AEAD, error) { return panickingAEAD{}, nil }
		}
		peer.handshake.mutex.Lock()
		err = peer.handshake.setSuite(&crafted)
		peer.handshake.mutex.Unlock()
		if err != nil {
			t.Fatalf("setting the crafted suite: %v", err)
		}
		_, craftedLayout := peer.handshake.suiteInForce()

		// A real point, so execution reaches the AEAD rather than dying at
		// the key exchange on a zeroed ephemeral.
		ephSK, _, err := newKeyPair(testKEX())
		if err != nil {
			t.Fatalf("generating an ephemeral: %v", err)
		}
		return dev, &MessageResponse{
			Type:      MessageResponseType,
			Receiver:  msg1.Sender,
			Ephemeral: ephSK.publicKeyOrFatal(t).Bytes(),
			Empty:     make([]byte, craftedLayout.AEADOverhead),
		}, &crafted
	}

	t.Run("a construction failure is not classed as a rejection", func(t *testing.T) {
		dev, msg, s := setup(t, true)
		_, err := dev.consumeMessageResponse(s, msg)
		if err == nil {
			t.Fatal("a response was accepted with an unbuildable AEAD")
		}
		if !errors.Is(err, errAEADConstruction) {
			t.Fatalf("error %v does not wrap errAEADConstruction", err)
		}
		if errors.Is(err, errRejected) {
			t.Error("a build defect is classed as a packet rejection, so it logs below the default level")
		}
		if !strings.Contains(err.Error(), "NOT_COMPILED_IN") {
			t.Errorf("the underlying wolfCrypt reason was lost from %v", err)
		}
	})

	t.Run("an authentication failure is still a rejection", func(t *testing.T) {
		// The classification must still send a forged packet to the quiet
		// path, or this would hand an unauthenticated sender a log it can
		// pace -- the defect jd8h.9 was about.
		dev, msg, s := setup(t, false)
		_, err := dev.consumeMessageResponse(s, msg)
		if err == nil {
			t.Fatal("a response with an all-zero empty field authenticated")
		}
		if !errors.Is(err, errRejected) {
			t.Errorf("a forged response is reported as %v, which does not wrap errRejected", err)
		}
		if errors.Is(err, errAEADConstruction) {
			t.Error("a forged response is reported as this build's defect")
		}
	})

	t.Run("an unknown receiver index is a rejection", func(t *testing.T) {
		dev, msg, s := setup(t, false)
		msg.Receiver = ^msg.Receiver
		_, err := dev.consumeMessageResponse(s, msg)
		if !errors.Is(err, errRejected) {
			t.Errorf("an unknown receiver index is reported as %v", err)
		}
	})
}

// emptyHostileAEAD seals a non-empty payload and panics on an empty one.
//
// That is a real library's failure mode, not an invented one: go-wolfssl
// routes an empty payload through the incremental ChaCha API and a non-empty
// one through the one-shot Wc_ChaCha20Poly1305_Encrypt, which refuses a NULL
// data pointer even at zero length. go.mod's replace exists partly to pin a
// revision whose zero-length incremental path advances the AEAD state.
type emptyHostileAEAD struct{ cipher.AEAD }

func (emptyHostileAEAD) NonceSize() int { return MinTransportNonceSize }
func (emptyHostileAEAD) Overhead() int  { return MinTransportOverhead }
func (emptyHostileAEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	if len(plaintext) == 0 {
		panic("suitewolfstock: ChaCha20-Poly1305 seal failed: BAD_FUNC_ARG")
	}
	return append(dst, make([]byte, len(plaintext)+MinTransportOverhead)...)
}

// TestTheTransportTrialCoversTheEmptyPayload covers the branch the protocol
// cannot avoid.
//
// Every keepalive is an empty transport packet, and SendKeepalive runs on
// every completed handshake. The transport Seal is in RoutineEncryption, which
// has no recover -- the only three in production code are in noise-helpers.go,
// noise-protocol.go and cookie.go -- so a backend that cannot seal an empty
// payload exits the process, driven by a remote peer completing a handshake.
//
// mxp3.19 moved the trial from a nil plaintext to one block, which inverted
// the blind spot rather than closing it: the uncovered branch became the one
// the data path reaches (WOLFGUARD-AGILITY-ru33.22). The session must be
// refused at setup instead.
func TestTheTransportTrialCoversTheEmptyPayload(t *testing.T) {
	err := checkTransportAEAD([]byte("suite-that-cannot-seal-empty"), emptyHostileAEAD{})
	if err == nil {
		t.Fatal("a session was accepted with an AEAD that cannot seal a keepalive")
	}
	if !errors.Is(err, errAEADConstruction) {
		t.Errorf("error %v does not wrap errAEADConstruction", err)
	}

	// And the converse: a backend that handles both is still accepted, or this
	// guard would refuse every session rather than the broken ones.
	probe := randDevice(t)
	defer probe.Close()
	s, ok := probe.acceptedSuite(LegacyHandshakeName)
	if !ok {
		t.Fatal("a fresh device does not accept the deployed suite")
	}
	aead, err := s.NewAEAD(make([]byte, s.AEADKeySize))
	if err != nil {
		t.Fatalf("building the deployed suite's aead: %v", err)
	}
	if err := checkTransportAEAD(s.Name(), aead); err != nil {
		t.Errorf("the deployed suite's aead was refused: %v", err)
	}
}
