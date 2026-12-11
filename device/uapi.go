/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/ipc"
)

type IPCError struct {
	code int64 // error code
	err  error // underlying/wrapped error
}

func (s IPCError) Error() string {
	return fmt.Sprintf("IPC error %d: %v", s.code, s.err)
}

func (s IPCError) Unwrap() error {
	return s.err
}

func (s IPCError) ErrorCode() int64 {
	return s.code
}

func ipcErrorf(code int64, msg string, args ...any) *IPCError {
	return &IPCError{code: code, err: fmt.Errorf(msg, args...)}
}

var byteBufferPool = &sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

// IpcGetOperation implements the WireGuard configuration protocol "get" operation.
// See https://www.wireguard.com/xplatform/#configuration-protocol for details.
func (device *Device) IpcGetOperation(w io.Writer) error {
	device.ipcMutex.RLock()
	defer device.ipcMutex.RUnlock()

	buf := byteBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer byteBufferPool.Put(buf)
	sendf := func(format string, args ...any) {
		fmt.Fprintf(buf, format, args...)
		buf.WriteByte('\n')
	}
	keyf := func(prefix string, key []byte) {
		buf.Grow(len(key)*2 + 2 + len(prefix))
		buf.WriteString(prefix)
		buf.WriteByte('=')
		const hex = "0123456789abcdef"
		for i := 0; i < len(key); i++ {
			buf.WriteByte(hex[key[i]>>4])
			buf.WriteByte(hex[key[i]&0xf])
		}
		buf.WriteByte('\n')
	}

	func() {
		// lock required resources

		device.net.RLock()
		defer device.net.RUnlock()

		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()

		device.peers.RLock()
		defer device.peers.RUnlock()

		/* Read HERE, inside the block, not hoisted above every lock.
		 *
		 * It was hoisted on the rationale that holding none of the locks at
		 * once leaves no order to get wrong. That protection was not real:
		 * the deviceIdentifier call below takes device.suites.RLock from
		 * inside this same block anyway, so the hoist bought nothing for the
		 * identifier while suggesting to the next editor that a suites-lock
		 * call here is protected.
		 *
		 * It also cost the only thing making the accept set and the rest of
		 * the dump mutually consistent. This block holds
		 * staticIdentity.RLock, which excludes UnacceptSuite because that
		 * takes staticIdentity.Lock -- but a read taken BEFORE that lock is
		 * acquired sits outside the exclusion. An UnacceptSuite(B) landing in
		 * the window produced a dump naming accept_suite=B for a suite the
		 * device no longer accepted, and re-applying that dump resurrected
		 * the retired suite: the round trip ReplaceSuites' own doc calls
		 * unacceptable (WOLFGUARD-AGILITY-ru33.30).
		 *
		 * Order-legal: device.suites is the innermost documented level and
		 * peers sits above it, which is the same nesting the
		 * deviceIdentifier call below already performs. */
		acceptedSuites, localSuite := device.suiteConfig()

		// serialize device related values

		if !device.staticIdentity.privateKey.IsZero() {
			keyf("private_key", ([]byte)(device.staticIdentity.privateKey.Bytes()))
		}

		if device.net.port != 0 {
			sendf("listen_port=%d", device.net.port)
		}

		if device.net.fwmark != 0 {
			sendf("fwmark=%d", device.net.fwmark)
		}

		/* The identifier before the accept set, because accepting a suite
		 * derives its initial state from the identifier in force. Read back in
		 * the other order, re-applying the configuration would derive every
		 * suite's state from the identifier that happened to be there first. */
		sendf("identifier=%s", device.deviceIdentifier())

		/* Stated as a replacement, not an addition. initSuites seeds the
		 * deployed suite on every NewDevice and the set path is additive, so
		 * without this line a dump that omits a retired suite would not
		 * retire it on the way back in. */
		sendf("replace_suites=true")

		/* The accept set before the suite this device initiates with, because
		 * that is the order the set operation needs them in: a local suite is
		 * only settable once it is accepted. */
		for _, name := range acceptedSuites {
			sendf("accept_suite=%s", name)
		}
		if localSuite != "" {
			sendf("local_suite=%s", localSuite)
		}

		for _, peer := range device.peers.keyMap {
			// Serialize peer state.
			peer.handshake.mutex.RLock()
			keyf("public_key", ([]byte)(peer.handshake.remoteStatic.Bytes()))
			keyf("preshared_key", ([]byte)(peer.handshake.presharedKey[:]))
			peer.handshake.mutex.RUnlock()
			peer.suiteMu.RLock()
			pinned := peer.suite
			peer.suiteMu.RUnlock()
			/* Only a pinned suite is reported. A peer with none follows the
			 * device's, and naming it here would turn the default into a
			 * pin the moment the configuration was read back. */
			if pinned != nil {
				sendf("suite=%s", pinned.Name())
			}
			/* As with the suite, only a configured identifier is reported. A
			 * peer with none shares this device's, and naming it here would
			 * turn that default into a pin as soon as the configuration was
			 * read back and re-applied. */
			if id := peer.identifierFor(); len(id) != 0 {
				sendf("peer_identifier=%s", id)
			}
			sendf("protocol_version=1")
			peer.endpoint.Lock()
			if peer.endpoint.val != nil {
				sendf("endpoint=%s", peer.endpoint.val.DstToString())
			}
			peer.endpoint.Unlock()

			nano := peer.lastHandshakeNano.Load()
			secs := nano / time.Second.Nanoseconds()
			nano %= time.Second.Nanoseconds()

			sendf("last_handshake_time_sec=%d", secs)
			sendf("last_handshake_time_nsec=%d", nano)
			sendf("tx_bytes=%d", peer.txBytes.Load())
			sendf("rx_bytes=%d", peer.rxBytes.Load())
			sendf("persistent_keepalive_interval=%d", peer.persistentKeepaliveInterval.Load())

			device.allowedips.EntriesForPeer(peer, func(prefix netip.Prefix) bool {
				sendf("allowed_ip=%s", prefix.String())
				return true
			})
		}
	}()

	// send lines (does not require resource locks)
	if _, err := w.Write(buf.Bytes()); err != nil {
		return ipcErrorf(ipc.IpcErrorIO, "failed to write output: %w", err)
	}

	return nil
}

// IpcSetOperation implements the WireGuard configuration protocol "set" operation.
// See https://www.wireguard.com/xplatform/#configuration-protocol for details.
func (device *Device) IpcSetOperation(r io.Reader) (err error) {
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	defer func() {
		if err != nil {
			device.log.Errorf("%v", err)
		}
	}()

	peer := new(ipcSetPeer)
	deviceConfig := true

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			// Blank line means terminate operation.
			peer.handlePostConfig()
			return nil
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return ipcErrorf(ipc.IpcErrorProtocol, "failed to parse line %q", line)
		}

		if key == "public_key" {
			if deviceConfig {
				deviceConfig = false
			}
			peer.handlePostConfig()
			// Load/create the peer we are now configuring.
			err := device.handlePublicKeyLine(peer, value)
			if err != nil {
				return err
			}
			continue
		}

		var err error
		if deviceConfig {
			err = device.handleDeviceLine(key, value)
		} else {
			err = device.handlePeerLine(peer, key, value)
		}
		if err != nil {
			return err
		}
	}
	peer.handlePostConfig()

	if err := scanner.Err(); err != nil {
		return ipcErrorf(ipc.IpcErrorIO, "failed to read input: %w", err)
	}
	return nil
}

func (device *Device) handleDeviceLine(key, value string) error {
	switch key {
	case "private_key":
		var sk NoisePrivateKey
		err := sk.FromMaybeZeroHex(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set private_key: %w", err)
		}
		device.log.Verbosef("UAPI: Updating private key")
		/* Reported, not discarded. SetPrivateKey fails whenever the key
		 * cannot serve this device's local suite -- a 48 byte P-384 scalar
		 * against a P-256 local suite, for instance -- and throwing the error
		 * away left private_key= answering success while the device kept no
		 * key at all, which then surfaced as every handshake failing. */
		if err := device.SetPrivateKey(sk); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set private_key: %w", err)
		}

	case "listen_port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse listen_port: %w", err)
		}

		// update port and rebind
		device.log.Verbosef("UAPI: Updating listen port")

		device.net.Lock()
		device.net.port = uint16(port)
		device.net.Unlock()

		if err := device.BindUpdate(); err != nil {
			return ipcErrorf(ipc.IpcErrorPortInUse, "failed to set listen_port: %w", err)
		}

	case "fwmark":
		mark, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "invalid fwmark: %w", err)
		}

		device.log.Verbosef("UAPI: Updating fwmark")
		if err := device.BindSetMark(uint32(mark)); err != nil {
			return ipcErrorf(ipc.IpcErrorPortInUse, "failed to update fwmark: %w", err)
		}

	case "identifier":
		device.log.Verbosef("UAPI: Setting this device's identifier to %q", value)
		if err := device.SetIdentifier([]byte(value)); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set identifier to %q: %w", value, err)
		}

	case "accept_suite":
		device.log.Verbosef("UAPI: Accepting suite %q", value)
		if _, err := device.AcceptSuite([]byte(value)); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to accept suite %q: %w", value, err)
		}

	case "unaccept_suite":
		device.log.Verbosef("UAPI: No longer accepting suite %q", value)
		if err := device.UnacceptSuite(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to stop accepting suite %q: %w", value, err)
		}

	case "local_suite":
		device.log.Verbosef("UAPI: Initiating with suite %q", value)
		if err := device.SetLocalSuite(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set local_suite to %q: %w", value, err)
		}

	case "replace_suites":
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set replace_suites, invalid value: %v", value)
		}
		device.log.Verbosef("UAPI: Replacing the accept set")
		device.ReplaceSuites()

	case "replace_peers":
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set replace_peers, invalid value: %v", value)
		}
		device.log.Verbosef("UAPI: Removing all peers")
		device.RemoveAllPeers()

	default:
		return ipcErrorf(ipc.IpcErrorInvalid, "invalid UAPI device key: %v", key)
	}

	return nil
}

// An ipcSetPeer is the current state of an IPC set operation on a peer.
type ipcSetPeer struct {
	*Peer        // Peer is the current peer being operated on
	dummy   bool // dummy reports whether this peer is a temporary, placeholder peer
	created bool // new reports whether this is a newly created peer
	pkaOn   bool // pkaOn reports whether the peer had the persistent keepalive turn on
}

func (peer *ipcSetPeer) handlePostConfig() {
	if peer.Peer == nil || peer.dummy {
		return
	}
	if peer.created {
		peer.endpoint.disableRoaming = peer.device.net.brokenRoaming && peer.endpoint.val != nil
	}
	if peer.device.isUp() {
		peer.Start()
		if peer.pkaOn {
			peer.SendKeepalive()
		}
		peer.SendStagedPackets()
	}
}

func (device *Device) handlePublicKeyLine(peer *ipcSetPeer, value string) error {
	// Load/create the peer we are configuring.
	var publicKey NoisePublicKey
	err := publicKey.FromHex(value)
	if err != nil {
		return ipcErrorf(ipc.IpcErrorInvalid, "failed to get peer by public key: %w", err)
	}

	// Ignore peer with the same public key as this device.
	device.staticIdentity.RLock()
	peer.dummy = device.staticIdentity.publicKey.Equals(publicKey)
	device.staticIdentity.RUnlock()

	if peer.dummy {
		peer.Peer = &Peer{}
	} else {
		peer.Peer = device.LookupPeer(publicKey)
	}

	peer.created = peer.Peer == nil
	if peer.created {
		peer.Peer, err = device.NewPeer(publicKey)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to create new peer: %w", err)
		}
		device.log.Verbosef("%v - UAPI: Created", peer.Peer)
	}
	return nil
}

func (device *Device) handlePeerLine(peer *ipcSetPeer, key, value string) error {
	switch key {
	case "update_only":
		// allow disabling of creation
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set update only, invalid value: %v", value)
		}
		if peer.created && !peer.dummy {
			device.RemovePeer(peer.handshake.remoteStatic)
			peer.Peer = &Peer{}
			peer.dummy = true
		}

	case "remove":
		// remove currently selected peer from device
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set remove, invalid value: %v", value)
		}
		if !peer.dummy {
			device.log.Verbosef("%v - UAPI: Removing", peer.Peer)
			device.RemovePeer(peer.handshake.remoteStatic)
		}
		peer.Peer = &Peer{}
		peer.dummy = true

	case "preshared_key":
		device.log.Verbosef("%v - UAPI: Updating preshared key", peer.Peer)

		peer.handshake.mutex.Lock()
		err := peer.handshake.presharedKey.FromHex(value)
		peer.handshake.mutex.Unlock()

		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set preshared key: %w", err)
		}

	case "suite":
		device.log.Verbosef("%v - UAPI: Updating suite", peer.Peer)

		/* Resolved out of the accept set rather than the registry, so a peer
		 * cannot be moved onto a suite this device would be unable to route
		 * the response to its own initiation back from. */
		s, ok := device.acceptedSuite(value)
		if !ok {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set peer suite to %q: %w", value, errSuiteNotAccepted)
		}
		if peer.dummy {
			return nil
		}
		if err := peer.SetSuite(s); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set peer suite: %w", err)
		}

	/* peer_identifier, not identifier.
	 *
	 * Dispatch between the device and peer sections is positional -- the
	 * first public_key= line flips it -- and every other key is valid in
	 * exactly one section, so a misplaced line is an error rather than a
	 * silent retarget. Spelling this one the same as the device's would have
	 * made it the first key valid in both with a different meaning, so an
	 * operator appending identifier=... to the end of a config file would
	 * have pinned the last peer instead of setting the device, with no error
	 * and nothing in the log to tell the two apart.
	 *
	 * Renamed while nothing consumed it: the key is read by no other
	 * implementation -- the kernel carries the identifier as a per-suite
	 * compile-time constant and wg-fips and the rig never send it -- so the
	 * cost of the distinct spelling is zero today and rises once anything
	 * does. */
	case "peer_identifier":
		device.log.Verbosef("%v - UAPI: Updating the peer's identifier", peer.Peer)

		/* The identifier of this peer's far end, which is what this device
		 * begins a transcript with when it initiates to it. Validated before
		 * the dummy check so that a malformed value is refused whether or not
		 * the peer is a placeholder, which is how the suite line behaves. */
		if len(value) == 0 {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set peer identifier: %w", errEmptyIdentifier)
		}
		if peer.dummy {
			return nil
		}
		if err := peer.SetIdentifier([]byte(value)); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set peer identifier: %w", err)
		}

	case "endpoint":
		device.log.Verbosef("%v - UAPI: Updating endpoint", peer.Peer)
		endpoint, err := device.net.bind.ParseEndpoint(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set endpoint %v: %w", value, err)
		}
		peer.endpoint.Lock()
		defer peer.endpoint.Unlock()
		peer.endpoint.val = endpoint

	case "persistent_keepalive_interval":
		device.log.Verbosef("%v - UAPI: Updating persistent keepalive interval", peer.Peer)

		secs, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set persistent keepalive interval: %w", err)
		}

		old := peer.persistentKeepaliveInterval.Swap(uint32(secs))

		// Send immediate keepalive if we're turning it on and before it wasn't on.
		peer.pkaOn = old == 0 && secs != 0

	case "replace_allowed_ips":
		device.log.Verbosef("%v - UAPI: Removing all allowedips", peer.Peer)
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to replace allowedips, invalid value: %v", value)
		}
		if peer.dummy {
			return nil
		}
		device.allowedips.RemoveByPeer(peer.Peer)

	case "allowed_ip":
		device.log.Verbosef("%v - UAPI: Adding allowedip", peer.Peer)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set allowed ip: %w", err)
		}
		if peer.dummy {
			return nil
		}
		device.allowedips.Insert(prefix, peer.Peer)

	case "protocol_version":
		if value != "1" {
			return ipcErrorf(ipc.IpcErrorInvalid, "invalid protocol version: %v", value)
		}

	default:
		return ipcErrorf(ipc.IpcErrorInvalid, "invalid UAPI peer key: %v", key)
	}

	return nil
}

func (device *Device) IpcGet() (string, error) {
	buf := new(strings.Builder)
	if err := device.IpcGetOperation(buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (device *Device) IpcSet(uapiConf string) error {
	return device.IpcSetOperation(strings.NewReader(uapiConf))
}

func (device *Device) IpcHandle(socket net.Conn) {
	defer socket.Close()

	buffered := func(s io.ReadWriter) *bufio.ReadWriter {
		reader := bufio.NewReader(s)
		writer := bufio.NewWriter(s)
		return bufio.NewReadWriter(reader, writer)
	}(socket)

	for {
		op, err := buffered.ReadString('\n')
		if err != nil {
			return
		}

		// handle operation
		switch op {
		case "set=1\n":
			err = device.IpcSetOperation(buffered.Reader)
		case "get=1\n":
			var nextByte byte
			nextByte, err = buffered.ReadByte()
			if err != nil {
				return
			}
			if nextByte != '\n' {
				err = ipcErrorf(ipc.IpcErrorInvalid, "trailing character in UAPI get: %q", nextByte)
				break
			}
			err = device.IpcGetOperation(buffered.Writer)
		default:
			device.log.Errorf("invalid UAPI operation: %v", op)
			return
		}

		// write status
		var status *IPCError
		if err != nil && !errors.As(err, &status) {
			// shouldn't happen
			status = ipcErrorf(ipc.IpcErrorUnknown, "other UAPI error: %w", err)
		}
		if status != nil {
			device.log.Errorf("%v", status)
			fmt.Fprintf(buffered, "errno=%d\n\n", status.ErrorCode())
		} else {
			fmt.Fprintf(buffered, "errno=0\n\n")
		}
		buffered.Flush()
	}
}
