/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/cipher"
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
	registerBackend.Do(suitewolf.Register)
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
			peerSK, err := newPrivateKey(testKEX())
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

		peerSK, err := newPrivateKey(testKEX())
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
