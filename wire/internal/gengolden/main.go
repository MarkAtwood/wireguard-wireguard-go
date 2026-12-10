// Command gengolden marshals the deployed handshake layout, frozen by
// declaration in this file, with encoding/binary, and compares the result
// against the golden file the wire package's tests use as their oracle.
//
// The layout lives here rather than being captured from the device package so
// that the oracle cannot be derived from the code it judges. device's message
// types are aliases for the wire package's, whose fields are slices sized from
// the cipher suite: encoding/binary cannot marshal those, and if it could, a
// capture from device would be the wire codec checking itself. Declaring the
// fixed-size arrays here instead pins the layout to what deployed peers speak,
// so it holds still when a size constant elsewhere moves.
//
// It lives in its own main package on purpose. The wire package's tests must
// not import device, because device will import wire, and a test binary
// containing that pair would be an import cycle. A separate command can import
// device freely, since nothing imports the command.
//
// By default it VERIFIES and fails on any difference. Pass -write to rewrite
// the golden file.
//
// Rewriting moves the oracle, so it is a deliberate act and not a remedy for a
// failing test. If the bytes changed without the wire format deliberately
// changing, the thing to find out is why the codec's output moved, not to
// record the new output. The message sizes are additionally asserted in the
// tests against the values the protocol actually uses, so drift has to defeat
// both.
//
// Verify with, which is what go:generate runs:
//
//	go generate ./wire/...
//
// Rewrite with, deliberately and only once the reason the format moved is
// understood, because rewriting moves the oracle:
//
//	go run ./wire/internal/gengolden -write
//
// Either invocation works from any directory: the golden file is located from
// this command's own source path, not from the current one.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.zx2c4.com/wireguard/device"
)

// The lengths below are the deployed build's, written as literals because they
// are frozen by what is on the wire. Importing the constants they came from
// would let a change there move the oracle silently, which is the one thing
// this command exists to catch. They were, in device/noise-protocol.go:
//
//	publicKeyLen  = NoisePublicKeySize            = 65
//	tagLen        = wolfSSL.AES_BLOCK_SIZE        = 16 (AEAD tag)
//	timestampLen  = tai64n.TimestampSize          = 12
//	macLen        = wolfSSL.WC_SHA256_DIGEST_SIZE = 32
const (
	publicKeyLen = 65
	tagLen       = 16
	timestampLen = 12
	macLen       = 32

	// cookieNonceLen is the deployed COOKIE aead's nonce, which is not the
	// handshake aead's: AES-256-GCM reports 16 here, and the two differ in
	// stock WireGuard, which uses XChaCha20-Poly1305 at 24 for the reply and
	// ChaCha20-Poly1305 at 12 for the handshake.
	cookieNonceLen = 16
	// cookiePlainLen is the sealed cookie's plaintext length, which
	// wire.Layout takes from CookieSize(). It is the same number as macLen in
	// the deployed build and is written separately because it is the cookie's
	// own quantity, not the mac's.
	cookiePlainLen = 32
)

// messageInitiation and messageResponse are the deployed layouts, field for
// field and in order. Only sizes and order reach the wire, so these are the
// whole of what is being frozen.
type messageInitiation struct {
	Type      uint32
	Sender    uint32
	Ephemeral [publicKeyLen]byte
	Static    [publicKeyLen + tagLen]byte
	Timestamp [timestampLen + tagLen]byte
	MAC1      [macLen]byte
	MAC2      [macLen]byte
}

type messageResponse struct {
	Type      uint32
	Sender    uint32
	Receiver  uint32
	Ephemeral [publicKeyLen]byte
	Empty     [tagLen]byte
	MAC1      [macLen]byte
	MAC2      [macLen]byte
}

// messageCookieReply is the deployed cookie reply, field for field.
//
// Unlike the two handshake messages, device has no frozen size constant for
// this one to be checked against: 72 was device's MessageCookieReplySize,
// which every suite had to share until the reply was framed from the suite
// instead. frozenCookieReplySize states it here, and wire_test.go asserts the
// same 72 against the layout, so the two still have to agree.
type messageCookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    [cookieNonceLen]byte
	Cookie   [cookiePlainLen + tagLen]byte
}

const frozenCookieReplySize = 72

// goldenPath locates the golden file from this command's own source, not from
// the current directory.
//
// It was the bare relative path "testdata/golden_wire.json", which holds for
// go:generate and for the wire package's own test, both of which run with CWD
// == wire/. It does not hold for the obvious hand invocation from the repo
// root: verify mode could not find the file there, and -write would have
// created a SECOND oracle at the repo root while the real one under
// wire/testdata stayed untouched, leaving a stray committed-looking oracle in
// the wrong place and a test that still failed.
//
// runtime.Caller reports the path recorded at build time, so a -trimpath build
// or a binary carried away from its source does not have it. Those are
// reported rather than quietly falling back to a relative path, since the
// fallback is how the oracle ends up somewhere else again.
func goldenPath() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("the build does not record this command's source path")
	}
	if !filepath.IsAbs(file) {
		return "", fmt.Errorf("this command's source path is %q rather than absolute, so the wire package directory cannot be located (a -trimpath build?)", file)
	}
	wireDir := filepath.Join(filepath.Dir(file), "..", "..")
	if _, err := os.Stat(wireDir); err != nil {
		return "", fmt.Errorf("no wire package directory at %s, so this binary is not beside its source: %w", wireDir, err)
	}
	return filepath.Join(wireDir, "testdata", "golden_wire.json"), nil
}

// golden is the on-disk shape. Sizes are recorded beside the bytes so a
// reviewer reading a diff sees a layout change without counting hex digits.
type golden struct {
	Note        string  `json:"note"`
	Initiation  message `json:"initiation"`
	Response    message `json:"response"`
	CookieReply message `json:"cookie_reply"`
}

type message struct {
	Size int    `json:"size"`
	Hex  string `json:"hex"`
}

// fill writes an ascending pattern so every field's offset and length is
// visible in the recorded bytes.
func fill(b []byte, start byte) {
	for i := range b {
		b[i] = start + byte(i)
	}
}

func capture() (golden, error) {
	var init messageInitiation
	init.Type = device.MessageInitiationType
	init.Sender = 0x11223344
	fill(init.Ephemeral[:], 0x40)
	fill(init.Static[:], 0x80)
	fill(init.Timestamp[:], 0xC0)
	fill(init.MAC1[:], 0x10)
	fill(init.MAC2[:], 0x20)

	var reply messageCookieReply
	reply.Type = device.MessageCookieReplyType
	reply.Receiver = 0xddccbbaa
	fill(reply.Nonce[:], 0x30)
	fill(reply.Cookie[:], 0x60)

	var resp messageResponse
	resp.Type = device.MessageResponseType
	resp.Sender = 0x55667788
	resp.Receiver = 0x99aabbcc
	fill(resp.Ephemeral[:], 0x40)
	fill(resp.Empty[:], 0x70)
	fill(resp.MAC1[:], 0x10)
	fill(resp.MAC2[:], 0x20)

	var g golden
	g.Note = "The deployed handshake layout, frozen as fixed-size arrays in " +
		"wire/internal/gengolden and marshalled there with encoding/binary. " +
		"This is the format deployed peers speak; the wire package must " +
		"reproduce it byte for byte."

	// The device constants are deliberately still the expected sizes: they are
	// staying in device, and if they ever move away from the frozen layout
	// that disagreement is exactly what should fail here.
	for _, m := range []struct {
		v    any
		out  *message
		want int
	}{
		{init, &g.Initiation, device.FrozenInitiationSize},
		{resp, &g.Response, device.FrozenResponseSize},
		{reply, &g.CookieReply, frozenCookieReplySize},
	} {
		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.LittleEndian, m.v); err != nil {
			return g, fmt.Errorf("marshalling %T: %w", m.v, err)
		}
		if buf.Len() != m.want {
			return g, fmt.Errorf("marshalled %T to %d bytes, the package constant says %d",
				m.v, buf.Len(), m.want)
		}
		m.out.Size = buf.Len()
		m.out.Hex = hex.EncodeToString(buf.Bytes())
	}
	return g, nil
}

func main() {
	write := flag.Bool("write", false, "rewrite the golden file instead of verifying it")
	flag.Parse()

	path, err := goldenPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gengolden: locating the golden file: %v\n", err)
		os.Exit(1)
	}

	got, err := capture()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gengolden: marshalling the frozen wire format: %v\n", err)
		os.Exit(1)
	}

	encoded, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "gengolden: encoding: %v\n", err)
		os.Exit(1)
	}
	encoded = append(encoded, '\n')

	if *write {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "gengolden: creating %s: %v\n", filepath.Dir(path), err)
			os.Exit(1)
		}
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "gengolden: writing %s: %v\n", path, err)
			os.Exit(1)
		}
		fmt.Printf("gengolden: wrote %s (initiation %d, response %d, cookie reply %d bytes)\n",
			path, got.Initiation.Size, got.Response.Size, got.CookieReply.Size)
		return
	}

	onDisk, err := os.ReadFile(path)
	if err != nil {
		// Deliberately not "run -write to create it": the file is committed,
		// so it is missing because it was removed, and -write would record
		// what THIS build produces rather than what deployed peers speak.
		fmt.Fprintf(os.Stderr,
			"gengolden: reading %s: %v\n"+
				"The oracle is missing from the tree. Restore it from git.\n"+
				"Establish why it is gone before running -write: rewriting moves the oracle.\n",
			path, err)
		os.Exit(1)
	}
	// Compare the recorded messages, not the serialized file: the note is prose
	// about the oracle, so editing it must not read as the wire format moving.
	var recorded golden
	if err := json.Unmarshal(onDisk, &recorded); err != nil {
		fmt.Fprintf(os.Stderr, "gengolden: parsing %s: %v\n", path, err)
		os.Exit(1)
	}
	if recorded.Initiation != got.Initiation || recorded.Response != got.Response ||
		recorded.CookieReply != got.CookieReply {
		fmt.Fprintf(os.Stderr,
			"gengolden: %s does not match the frozen deployed layout.\n"+
				"The wire format moved. Establish why before running -write: rewriting moves the oracle.\n",
			path)
		os.Exit(1)
	}
	fmt.Printf("gengolden: %s matches the frozen deployed layout (initiation %d, response %d, cookie reply %d bytes)\n",
		path, got.Initiation.Size, got.Response.Size, got.CookieReply.Size)
}
