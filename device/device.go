/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/ratelimiter"
	"golang.zx2c4.com/wireguard/rwcancel"
	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wire"
)

type Device struct {
	state struct {
		// state holds the device's state. It is accessed atomically.
		// Use the device.deviceState method to read it.
		// device.deviceState does not acquire the mutex, so it captures only a snapshot.
		// During state transitions, the state variable is updated before the device itself.
		// The state is thus either the current state of the device or
		// the intended future state of the device.
		// For example, while executing a call to Up, state will be deviceStateUp.
		// There is no guarantee that that intended future state of the device
		// will become the actual state; Up can fail.
		// The device can also change state multiple times between time of check and time of use.
		// Unsynchronized uses of state must therefore be advisory/best-effort only.
		state atomic.Uint32 // actually a deviceState, but typed uint32 for convenience
		// stopping blocks until all inputs to Device have been closed.
		stopping sync.WaitGroup
		// mu protects state changes.
		sync.Mutex
	}

	net struct {
		stopping sync.WaitGroup
		sync.RWMutex
		bind          conn.Bind // bind interface
		netlinkCancel *rwcancel.RWCancel
		port          uint16 // listening port
		fwmark        uint32 // mark value (0 = disabled)
		brokenRoaming bool
	}

	staticIdentity struct {
		sync.RWMutex
		privateKey NoisePrivateKey
		publicKey  NoisePublicKey
	}

	peers struct {
		sync.RWMutex // protects keyMap
		keyMap       map[NoisePublicKey]*Peer
	}

	// suites holds the cipher suites this device accepts and the one it
	// initiates with. See suites.go.
	suites deviceSuites

	rate struct {
		underLoadUntil atomic.Int64
		limiter        ratelimiter.Ratelimiter
	}

	allowedips    AllowedIPs
	indexTable    IndexTable
	cookieChecker CookieChecker

	pool struct {
		inboundElementsContainer  *WaitPool
		outboundElementsContainer *WaitPool
		messageBuffers            *WaitPool
		inboundElements           *WaitPool
		outboundElements          *WaitPool
	}

	queue struct {
		encryption *outboundQueue
		decryption *inboundQueue
		handshake  *handshakeQueue
	}

	tun struct {
		device tun.Device
		mtu    atomic.Int32
	}

	ipcMutex sync.RWMutex
	closed   chan struct{}
	log      *Logger
}

// deviceState represents the state of a Device.
// There are three states: down, up, closed.
// Transitions:
//
//	down -----+
//	  ↑↓      ↓
//	  up -> closed
type deviceState uint32

//go:generate go run golang.org/x/tools/cmd/stringer -type deviceState -trimprefix=deviceState
const (
	deviceStateDown deviceState = iota
	deviceStateUp
	deviceStateClosed
)

// deviceState returns device.state.state as a deviceState
// See those docs for how to interpret this value.
func (device *Device) deviceState() deviceState {
	return deviceState(device.state.state.Load())
}

// isClosed reports whether the device is closed (or is closing).
// See device.state.state comments for how to interpret this value.
func (device *Device) isClosed() bool {
	return device.deviceState() == deviceStateClosed
}

// isUp reports whether the device is up (or is attempting to come up).
// See device.state.state comments for how to interpret this value.
func (device *Device) isUp() bool {
	return device.deviceState() == deviceStateUp
}

// Must hold device.peers.Lock()
func removePeerLocked(device *Device, peer *Peer, key NoisePublicKey) {
	// stop routing and processing of packets
	device.allowedips.RemoveByPeer(peer)
	peer.Stop()

	// remove from peer map
	delete(device.peers.keyMap, key)
}

// changeState attempts to change the device state to match want.
func (device *Device) changeState(want deviceState) (err error) {
	device.state.Lock()
	defer device.state.Unlock()
	old := device.deviceState()
	if old == deviceStateClosed {
		// once closed, always closed
		device.log.Verbosef("Interface closed, ignored requested state %s", want)
		return nil
	}
	switch want {
	case old:
		return nil
	case deviceStateUp:
		device.state.state.Store(uint32(deviceStateUp))
		err = device.upLocked()
		if err == nil {
			break
		}
		fallthrough // up failed; bring the device all the way back down
	case deviceStateDown:
		device.state.state.Store(uint32(deviceStateDown))
		errDown := device.downLocked()
		if err == nil {
			err = errDown
		}
	}
	device.log.Verbosef("Interface state was %s, requested %s, now %s", old, want, device.deviceState())
	return
}

// upLocked attempts to bring the device up and reports whether it succeeded.
// The caller must hold device.state.mu and is responsible for updating device.state.state.
func (device *Device) upLocked() error {
	if err := device.BindUpdate(); err != nil {
		device.log.Errorf("Unable to update bind: %v", err)
		return err
	}

	// The IPC set operation waits for peers to be created before calling Start() on them,
	// so if there's a concurrent IPC set request happening, we should wait for it to complete.
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Start()
		if peer.persistentKeepaliveInterval.Load() > 0 {
			peer.SendKeepalive()
		}
	}
	device.peers.RUnlock()
	return nil
}

// downLocked attempts to bring the device down.
// The caller must hold device.state.mu and is responsible for updating device.state.state.
func (device *Device) downLocked() error {
	err := device.BindClose()
	if err != nil {
		device.log.Errorf("Bind close failed: %v", err)
	}

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Stop()
	}
	device.peers.RUnlock()
	return err
}

func (device *Device) Up() error {
	return device.changeState(deviceStateUp)
}

func (device *Device) Down() error {
	return device.changeState(deviceStateDown)
}

func (device *Device) IsUnderLoad() bool {
	// check if currently under load
	now := time.Now()
	underLoad := len(device.queue.handshake.c) >= QueueHandshakeSize/8
	if underLoad {
		device.rate.underLoadUntil.Store(now.Add(UnderLoadAfterTime).UnixNano())
		return true
	}
	// check if recently under load
	return device.rate.underLoadUntil.Load() > now.UnixNano()
}

func (device *Device) SetPrivateKey(sk NoisePrivateKey) error {
	// lock required resources

	device.staticIdentity.Lock()
	defer device.staticIdentity.Unlock()

	if sk.Equals(device.staticIdentity.privateKey) {
		return nil
	}

	device.peers.Lock()
	defer device.peers.Unlock()

	/* The per-peer read locks are released by a deferred closure rather than
	 * by a hand-placed loop at every exit.
	 *
	 * Upstream's version of this function is 54 lines and the window spans
	 * 31 of them with no early return inside it. This one is 219 lines and
	 * the window spanned 196: the identity gate, the three-phase drop and
	 * unpin, the suites lock, and the precomputation loop all went inside it,
	 * and the one early return had to be paired by hand with its own unlock
	 * loop. A return added anywhere in that region leaked every peer's
	 * handshake.mutex.RLock, and the next writer of any of those handshakes
	 * would block forever on something no watchdog sees.
	 *
	 * That is verbatim the hazard this fork diagnosed in
	 * consumeMessageInitiation, fixed there with a closure and recorded as
	 * GOOD in mxp3.8 -- "a seventh early return added anywhere in it would
	 * have compiled, passed a review skim, and deadlocked the device the
	 * first time it was hit". The larger instance was left hand-held and
	 * grown sixfold in the same change (WOLFGUARD-AGILITY-ru33.31).
	 *
	 * A closure rather than a bare defer because the releases cannot wait for
	 * function exit: ExpireCurrentKeypairs below takes each handshake for
	 * WRITING, so it has to run after the read locks are gone. */
	expiredPeers, err := func() (expiredPeers []*Peer, err error) {
		lockedPeers := make([]*Peer, 0, len(device.peers.keyMap))
		for _, peer := range device.peers.keyMap {
			peer.handshake.mutex.RLock()
			lockedPeers = append(lockedPeers, peer)
		}
		defer func() {
			for _, peer := range lockedPeers {
				peer.handshake.mutex.RUnlock()
			}
		}()

		// remove peers with matching public keys

		/* An all-zero private key REMOVES this device's identity. That is the UAPI
		 * contract and it is what wg and wgctrl send to de-key an interface, so it
		 * has to be INSTALLED rather than derived from.
		 *
		 * Only the derivation is skipped, deliberately: the rest of this function
		 * is what de-keying means. The accept set is left alone, because
		 * staticIdentityUsableWith admits every suite while there is no key; the
		 * pre-computation loop below gets (nil, nil) from staticStatic for a zero
		 * key and so clears every peer's static-static secret, which is what makes
		 * the handshakes refuse; and ExpireCurrentKeypairs tears down the sessions
		 * already running under the key being removed.
		 *
		 * Deriving instead leaves the old key live. wolfCrypt refuses a zero
		 * scalar -- ecc_check_privkey_range returns ECC_PRIV_KEY_E on mp_iszero,
		 * citing SP 800-56Ar3 5.6.2.1.2, in the unconditional branch -- so
		 * publicKey() errors and this function used to return before installing
		 * anything. The baseline installed it, because its publicKey() had no
		 * error return; the error return this feature added is what broke
		 * de-keying, and reporting that error rather than discarding it only made
		 * the refusal visible. */
		kex := device.kex()
		var publicKey NoisePublicKey
		if !sk.IsZero() {
			publicKey, err = sk.publicKey(kex)
		}
		if err != nil {
			return nil, err
		}
		for key, peer := range device.peers.keyMap {
			if peer.handshake.remoteStatic.Equals(publicKey) {
				peer.handshake.mutex.RUnlock()
				removePeerLocked(device, peer, key)
				peer.handshake.mutex.RLock()
			}
		}

		// update key material

		device.staticIdentity.privateKey = sk
		device.staticIdentity.publicKey = publicKey
		device.cookieChecker.Init(publicKey)

		/* The identity gate has to run again over the whole accept set, not just
		 * over the suite this device initiates with.
		 *
		 * staticIdentityUsableWith admits any suite while the device has no private
		 * key, which it must: suites and peers may be configured before the key,
		 * and there is nothing to judge them against yet. accept_suite before
		 * private_key in one UAPI set operation is ordinary input, and the order
		 * wg-quick writes. So a suite on a foreign curve can be sitting in the
		 * accept set by the time a key arrives, against an identity that can never
		 * serve it, and that costs more than a handshake which never completes:
		 * inbound handshakes are routed by message length, so the entry swallows
		 * every packet of its length and blocks a usable suite of the same length
		 * through the collision guard.
		 *
		 * Dropped rather than refused, which is the choice the pre-computation loop
		 * below already makes for a peer whose shared secret cannot be computed.
		 * The identity is installed by this point and cannot be unwound, and
		 * failing the key change over a stale accept-set entry would leave an
		 * operator unable to install a key at all.
		 *
		 * The local suite cannot be dropped here. publicKey was derived from its
		 * key exchange a few lines above, so staticIdentityUsableWith recomputes
		 * the same value and agrees.
		 *
		 * Locks are identity, peers, handshakes, then suites, which is the order
		 * this function already takes them in through device.kex(). Nothing here
		 * may call kex(), localSuite() or acceptedSuite(): they take the suites
		 * lock for reading and it is held for writing. */
		/* Done in three phases because a peer's pin has to be cleared before the
		 * suite it names leaves the accept set, and peer.suiteMu is taken ABOVE
		 * device.suites, never below. Holding the suites write lock across the
		 * unpinning would invert the order.
		 *
		 * Leaving the pin is not an option. UnacceptSuite refuses to remove a
		 * suite that is still some peer's pinned one precisely because such a
		 * peer goes on initiating in it while the device can no longer route the
		 * response, so every handshake fails with nothing in the configuration to
		 * say why. Here the identity is already installed and the removal cannot
		 * be refused, which makes unpinning the only way to keep that invariant
		 * rather than a reason to abandon it. It does not fail closed either: the
		 * pre-computation loop below computes the static-static secret under the
		 * PEER's key exchange, and X25519 accepts the same 32-byte scalar P-256
		 * does, so the secret stays valid and the initiation goes out. */
		device.suites.RLock()
		dropping := make(map[string]suiteEntry)
		for name, c := range device.suites.accepted {
			if err := device.staticIdentityUsableWith(c.suite.KEX); err != nil {
				dropping[name] = c
			}
		}
		device.suites.RUnlock()

		if len(dropping) > 0 {
			/* An unpinned peer falls back to this device's local suite, which this
			 * loop cannot have dropped: publicKey was derived from its key
			 * exchange above, so staticIdentityUsableWith agrees about it. */
			var unpinned []*Peer
			for _, peer := range device.peers.keyMap {
				peer.suiteMu.Lock()
				if pinned := peer.suite; pinned != nil {
					if _, gone := dropping[string(pinned.Name())]; gone {
						peer.suite = nil
						peer.layout = wire.Layout{}
						unpinned = append(unpinned, peer)
						device.log.Errorf("%v - its pinned suite %q cannot serve this device's identity, unpinning it; it now uses this device's local suite",
							peer, pinned.Name())
					}
				}
				peer.suiteMu.Unlock()
			}

			device.suites.Lock()
			for name, c := range dropping {
				/* Re-read rather than trusting the snapshot: the entry is only
				 * removed if it is still the one that was judged. */
				if cur, ok := device.suites.accepted[name]; !ok || cur.suite != c.suite {
					continue
				}
				err := device.staticIdentityUsableWith(c.suite.KEX)
				device.log.Errorf("%q cannot serve this device's identity, dropping it from the accept set: %v",
					name, err)
				delete(device.suites.accepted, name)
				device.releaseSizes(c.layout, name)
			}
			device.suites.Unlock()

			/* The mac2 state is the departed suite's, so it goes with the pin.
			 * Taken after the suite locks are released, the generator having its
			 * own. */
			for _, peer := range unpinned {
				peer.cookieGenerator.ResetForSuiteChange()
			}
		}

		/* Static-static DH pre-computations.
		 *
		 * precomputedStaticStatic is written below while only a read lock on the
		 * handshake is held. That looks wrong and is not: the field is guarded by
		 * staticIdentity rather than by handshake.mutex. Both readers,
		 * CreateMessageInitiation and ConsumeMessageInitiation, and both other
		 * writers, NewPeer and SetSuite, hold staticIdentity at least for reading,
		 * and this function holds it for writing, so every access to the field is
		 * already exclusive of this one.
		 *
		 * The handshake read locks taken above do a different job. They exclude the
		 * handshake writers that take no identity lock at all, so that no peer
		 * advances its handshake while the identity is changing.
		 *
		 * Upgrading them to write locks would buy nothing and is not free. This
		 * function goes on to call ExpireCurrentKeypairs, which takes a handshake
		 * for writing while staticIdentity is still held, so the order here is
		 * identity then handshake, and every path that touches both has to keep to
		 * it. TestRekeyUnderHandshakeLoad is what notices when one does not. */

		expiredPeers = make([]*Peer, 0, len(device.peers.keyMap))
		for _, peer := range device.peers.keyMap {
			handshake := &peer.handshake
			/* Each peer's own key exchange, not this device's: a peer moved to
			 * another suite computes this secret on that suite's curve. */
			peerKEX, _ := peer.suiteFor()
			var peerKEXImpl suite.KEX
			if peerKEX != nil {
				peerKEXImpl = peerKEX.KEX
			}
			ss, err := device.staticStatic(peerKEXImpl, handshake.remoteStatic)
			if err != nil {
				/* The new key is already installed, so this cannot be unwound.
				 * Clearing the secret makes the handshake refuse rather than run
				 * on a stale one computed from the previous identity. */
				device.log.Errorf("%v - cannot precompute the shared secret under its suite, disabling it: %v", peer, err)
				ss = nil
			}
			/* The secret being replaced was derived from the identity now being
			 * retired, and it is the key input to the KDF2 that seals the
			 * initiation timestamp -- which is what authenticates the initiator.
			 * Holding a stale one lets an attacker who can read this process's
			 * memory forge initiations impersonating that peer, so it does not get
			 * to sit on recyclable heap with its bytes intact. */
			setZero(handshake.precomputedStaticStatic)
			handshake.precomputedStaticStatic = ss
			expiredPeers = append(expiredPeers, peer)
		}

		return expiredPeers, nil
	}()
	if err != nil {
		return err
	}

	for _, peer := range expiredPeers {
		peer.ExpireCurrentKeypairs()
	}

	return nil
}

func NewDevice(tunDevice tun.Device, bind conn.Bind, logger *Logger) *Device {
	device := new(Device)
	device.state.state.Store(uint32(deviceStateDown))
	device.closed = make(chan struct{})
	device.log = logger
	device.net.bind = bind
	device.tun.device = tunDevice
	mtu, err := device.tun.device.MTU()
	if err != nil {
		device.log.Errorf("Trouble determining MTU, assuming default: %v", err)
		mtu = DefaultMTU
	}
	device.tun.mtu.Store(int32(mtu))
	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
	if err := device.initSuites(); err != nil {
		/* The legacy suite is built from constants in this package, so a
		 * failure here means the build itself is inconsistent rather than
		 * anything a caller did. */
		device.log.Errorf("Failed to initialise cipher suites: %v", err)
	}
	device.rate.limiter.Init()
	device.indexTable.Init()

	device.PopulatePools()

	// create queues

	device.queue.handshake = newHandshakeQueue()
	device.queue.encryption = newOutboundQueue()
	device.queue.decryption = newInboundQueue()

	// start workers

	cpus := runtime.NumCPU()
	device.state.stopping.Wait()
	device.queue.encryption.wg.Add(cpus) // One for each RoutineHandshake
	for i := 0; i < cpus; i++ {
		go device.RoutineEncryption(i + 1)
		go device.RoutineDecryption(i + 1)
		go device.RoutineHandshake(i + 1)
	}

	device.state.stopping.Add(1)      // RoutineReadFromTUN
	device.queue.encryption.wg.Add(1) // RoutineReadFromTUN
	go device.RoutineReadFromTUN()
	go device.RoutineTUNEventReader()

	return device
}

// BatchSize returns the BatchSize for the device as a whole which is the max of
// the bind batch size and the tun batch size. The batch size reported by device
// is the size used to construct memory pools, and is the allowed batch size for
// the lifetime of the device.
func (device *Device) BatchSize() int {
	size := device.net.bind.BatchSize()
	dSize := device.tun.device.BatchSize()
	if size < dSize {
		size = dSize
	}
	return size
}

func (device *Device) LookupPeer(pk NoisePublicKey) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()

	return device.peers.keyMap[pk]
}

func (device *Device) RemovePeer(key NoisePublicKey) {
	device.peers.Lock()
	defer device.peers.Unlock()
	// stop peer and remove from routing

	peer, ok := device.peers.keyMap[key]
	if ok {
		removePeerLocked(device, peer, key)
	}
}

func (device *Device) RemoveAllPeers() {
	device.peers.Lock()
	defer device.peers.Unlock()

	for key, peer := range device.peers.keyMap {
		removePeerLocked(device, peer, key)
	}

	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
}

func (device *Device) Close() {
	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()
	if device.isClosed() {
		return
	}
	device.state.state.Store(uint32(deviceStateClosed))
	device.log.Verbosef("Device closing")

	device.tun.device.Close()
	device.downLocked()

	// Remove peers before closing queues,
	// because peers assume that queues are active.
	device.RemoveAllPeers()

	// We kept a reference to the encryption and decryption queues,
	// in case we started any new peers that might write to them.
	// No new peers are coming; we are done with these queues.
	device.queue.encryption.wg.Done()
	device.queue.decryption.wg.Done()
	device.queue.handshake.wg.Done()
	device.state.stopping.Wait()

	device.rate.limiter.Close()
	// Releases the one DRBG the cookie path instantiates per device.
	device.cookieChecker.Close()

	device.log.Verbosef("Device closed")
	close(device.closed)
}

func (device *Device) Wait() chan struct{} {
	return device.closed
}

func (device *Device) SendKeepalivesToPeersWithCurrentKeypair() {
	if !device.isUp() {
		return
	}

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.keypairs.RLock()
		sendKeepalive := peer.keypairs.current != nil && !peer.keypairs.current.created.Add(RejectAfterTime).Before(time.Now())
		peer.keypairs.RUnlock()
		if sendKeepalive {
			peer.SendKeepalive()
		}
	}
	device.peers.RUnlock()
}

// closeBindLocked closes the device's net.bind.
// The caller must hold the net mutex.
func closeBindLocked(device *Device) error {
	var err error
	netc := &device.net
	if netc.netlinkCancel != nil {
		netc.netlinkCancel.Cancel()
	}
	if netc.bind != nil {
		err = netc.bind.Close()
	}
	netc.stopping.Wait()
	return err
}

func (device *Device) Bind() conn.Bind {
	device.net.Lock()
	defer device.net.Unlock()
	return device.net.bind
}

func (device *Device) BindSetMark(mark uint32) error {
	device.net.Lock()
	defer device.net.Unlock()

	// check if modified
	if device.net.fwmark == mark {
		return nil
	}

	// update fwmark on existing bind
	device.net.fwmark = mark
	if device.isUp() && device.net.bind != nil {
		if err := device.net.bind.SetMark(mark); err != nil {
			return err
		}
	}

	// clear cached source addresses
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.markEndpointSrcForClearing()
	}
	device.peers.RUnlock()

	return nil
}

func (device *Device) BindUpdate() error {
	device.net.Lock()
	defer device.net.Unlock()

	// close existing sockets
	if err := closeBindLocked(device); err != nil {
		return err
	}

	// open new sockets
	if !device.isUp() {
		return nil
	}

	// bind to new port
	var err error
	var recvFns []conn.ReceiveFunc
	netc := &device.net

	recvFns, netc.port, err = netc.bind.Open(netc.port)
	if err != nil {
		netc.port = 0
		return err
	}

	netc.netlinkCancel, err = device.startRouteListener(netc.bind)
	if err != nil {
		netc.bind.Close()
		netc.port = 0
		return err
	}

	// set fwmark
	if netc.fwmark != 0 {
		err = netc.bind.SetMark(netc.fwmark)
		if err != nil {
			return err
		}
	}

	// clear cached source addresses
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.markEndpointSrcForClearing()
	}
	device.peers.RUnlock()

	// start receiving routines
	device.net.stopping.Add(len(recvFns))
	device.queue.decryption.wg.Add(len(recvFns)) // each RoutineReceiveIncoming goroutine writes to device.queue.decryption
	device.queue.handshake.wg.Add(len(recvFns))  // each RoutineReceiveIncoming goroutine writes to device.queue.handshake
	batchSize := netc.bind.BatchSize()
	for _, fn := range recvFns {
		go device.RoutineReceiveIncoming(batchSize, fn)
	}

	device.log.Verbosef("UDP bind has been updated")
	return nil
}

func (device *Device) BindClose() error {
	device.net.Lock()
	err := closeBindLocked(device)
	device.net.Unlock()
	return err
}

/* ---------- static identity and the suites it can serve ---------- */
/*
 * Here rather than in suites.go. These are about this device's static key
 * pair, not about the accept set; they took a suite.KEX parameter, which was
 * the only reason they sat with the suite code. staticStatic in particular is
 * the long-term shared secret, which a reader looks for near the identity.
 */

// staticIdentityUsableWith reports whether this device's static key pair
// belongs to a key exchange.
//
// It derives the public key from the device's private key under that key
// exchange and compares it against the device's own. Comparing key lengths
// would not be enough: this proves the scalar is a usable private key for that
// curve and that it is the one this device's identity names.
//
// A device with no static key yet is accepted. Peers and suites may be
// configured before the private key is, and the handshake refuses to run on an
// empty static-static secret, so nothing slips through by allowing it here.
//
// Must be called with staticIdentity held, at least for reading.
func (device *Device) staticIdentityUsableWith(kex suite.KEX) error {
	if kex == nil {
		return errNoSuite
	}
	if device.staticIdentity.privateKey.IsZero() {
		return nil
	}

	pub, err := device.staticIdentity.privateKey.publicKey(kex)
	if err != nil {
		return fmt.Errorf("this device's static key is unusable with that key exchange: %w: %w",
			err, errStaticIdentityKEX)
	}
	if !pub.Equals(device.staticIdentity.publicKey) {
		return fmt.Errorf("it derives %d bytes of public key where this device's identity is %d: %w",
			pub.Len(), device.staticIdentity.publicKey.Len(), errStaticIdentityKEX)
	}
	return nil
}

// staticStatic computes the long-term shared secret between this device's
// static private key and a peer's static public key, under a key exchange.
//
// The key exchange is the peer's suite's, not the device's. Every other key
// operation in the handshake comes from the suite in force, and this secret is
// an input to the handshake transcript, so taking it from the device's own
// suite would mix curves as soon as a peer were moved to a suite naming a
// different one.
//
// An empty result is not an error: a device may be given peers before it is
// given a private key, and a peer may exist before its static key is known.
// The handshake refuses to run on an empty secret, which is where that is
// caught.
//
// Must be called with staticIdentity held, at least for reading.
func (device *Device) staticStatic(kex suite.KEX, remoteStatic NoisePublicKey) ([]byte, error) {
	if kex == nil {
		return nil, errNoSuite
	}
	if device.staticIdentity.privateKey.IsZero() || remoteStatic.IsZero() {
		return nil, nil
	}
	return device.staticIdentity.privateKey.sharedSecret(kex, remoteStatic)
}
