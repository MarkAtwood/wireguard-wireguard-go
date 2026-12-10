package wire

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/suite"
	"golang.zx2c4.com/wireguard/suitestd"
)

func init() { suitestd.Register() }

// deployedLayout is what the current build uses: P-256 public keys, a 16 byte
// GCM tag, and full SHA-256 MACs.
var deployedLayout = Layout{PublicKeySize: 65, AEADOverhead: 16, MACSize: 32, CookieNonceSize: 16}

// goldenFile holds the deployed handshake layout, marshalled with
// encoding/binary from fixed-size structs frozen inside
// wire/internal/gengolden. It is the oracle for wire compatibility: this
// package must reproduce those bytes exactly, or the change breaks every
// deployed peer.
//
// It used to be captured from the device package's own message structs. Those
// fields are now slices sized from the cipher suite, which encoding/binary
// cannot marshal, and capturing them through this package would have made the
// codec its own oracle. So the layout is declared in the generator instead,
// which is also the stronger arrangement: it is frozen by deployment, and
// freezing it by declaration stops it following a refactor.
//
// The tests cannot produce it here, because device imports wire and the test
// binary would be an import cycle. Hence a committed file written by a
// separate command.
//
// 'cd wire && go run ./internal/gengolden' re-verifies the file without
// touching it, comparing the message sizes and bytes rather than the file's
// text, so an edit to the note above is not reported as the wire format
// moving. Only -write rewrites it.
const goldenFile = "testdata/golden_wire.json"

type goldenMessage struct {
	Size int    `json:"size"`
	Hex  string `json:"hex"`
}

type goldenData struct {
	Initiation  goldenMessage `json:"initiation"`
	Response    goldenMessage `json:"response"`
	CookieReply goldenMessage `json:"cookie_reply"`
}

func loadGolden(t *testing.T) goldenData {
	t.Helper()
	raw, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatalf("reading %s: %v (create it deliberately with: cd wire && go run ./internal/gengolden -write)", goldenFile, err)
	}
	var g goldenData
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("parsing %s: %v", goldenFile, err)
	}
	if g.Initiation.Hex == "" || g.Response.Hex == "" || g.CookieReply.Hex == "" {
		t.Fatalf("%s is missing message bytes", goldenFile)
	}
	return g
}

func pattern(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding golden bytes: %v", err)
	}
	return b
}

// goldenInitiationMessage rebuilds the message the golden bytes were made from.
func goldenInitiationMessage() *Initiation {
	l := deployedLayout
	return &Initiation{
		Type:      1,
		Sender:    0x11223344,
		Ephemeral: pattern(l.PublicKeySize, 0x40),
		Static:    pattern(l.staticSize(), 0x80),
		Timestamp: pattern(l.timestampSize(), 0xC0),
		MAC1:      pattern(l.MACSize, 0x10),
		MAC2:      pattern(l.MACSize, 0x20),
	}
}

func goldenResponseMessage() *Response {
	l := deployedLayout
	return &Response{
		Type:      2,
		Sender:    0x55667788,
		Receiver:  0x99aabbcc,
		Ephemeral: pattern(l.PublicKeySize, 0x40),
		Empty:     pattern(l.emptySize(), 0x70),
		MAC1:      pattern(l.MACSize, 0x10),
		MAC2:      pattern(l.MACSize, 0x20),
	}
}

// goldenCookieReplyMessage rebuilds the reply the golden bytes were made from.
//
// What the golden entry establishes: that this package's append codec and
// gengolden's reflective marshal over separately declared fixed-size arrays
// agree on the reply's field ORDER and field SIZES, and that the Python
// assembly the bytes were checked against on the way in agrees too. A
// transposition of nonce and cookie in both AppendCookieReply and
// ParseCookieReply -- which the round-trip test cannot see, because the
// information never leaves the pair -- changes these bytes.
//
// What it does NOT establish: that 72 bytes with a 16 byte nonce is what
// deployed peers speak. That number is this repo's own: it was device's
// MessageCookieReplySize. Only an interop capture against the kernel or the
// Rust implementation would settle it, and this is not one.
func goldenCookieReplyMessage() *CookieReply {
	l := deployedLayout
	return &CookieReply{
		Type:     3,
		Receiver: 0xddccbbaa,
		Nonce:    pattern(l.CookieNonceSize, 0x30),
		Cookie:   pattern(l.CookieSize()+l.AEADOverhead, 0x60),
	}
}

func TestEncodingMatchesTheRunningImplementation(t *testing.T) {
	t.Run("initiation", func(t *testing.T) {
		got, err := deployedLayout.AppendInitiation(nil, goldenInitiationMessage())
		if err != nil {
			t.Fatalf("AppendInitiation: %v", err)
		}
		want := unhex(t, loadGolden(t).Initiation.Hex)
		if len(want) != 246 {
			t.Fatalf("golden initiation is %d bytes, the implementation emits 246", len(want))
		}
		if !bytes.Equal(got, want) {
			t.Errorf("encoding diverges from the deployed wire format\n got %x\nwant %x", got, want)
		}
	})

	t.Run("response", func(t *testing.T) {
		got, err := deployedLayout.AppendResponse(nil, goldenResponseMessage())
		if err != nil {
			t.Fatalf("AppendResponse: %v", err)
		}
		want := unhex(t, loadGolden(t).Response.Hex)
		if len(want) != 157 {
			t.Fatalf("golden response is %d bytes, the implementation emits 157", len(want))
		}
		if !bytes.Equal(got, want) {
			t.Errorf("encoding diverges from the deployed wire format\n got %x\nwant %x", got, want)
		}
	})

	t.Run("cookie reply", func(t *testing.T) {
		got, err := deployedLayout.AppendCookieReply(nil, goldenCookieReplyMessage())
		if err != nil {
			t.Fatalf("AppendCookieReply: %v", err)
		}
		want := unhex(t, loadGolden(t).CookieReply.Hex)
		if len(want) != 72 {
			t.Fatalf("golden cookie reply is %d bytes, the implementation emits 72", len(want))
		}
		if !bytes.Equal(got, want) {
			t.Errorf("encoding diverges from the deployed wire format\n got %x\nwant %x", got, want)
		}
	})
}

func TestSizesMatchTheDeployedConstants(t *testing.T) {
	if got := deployedLayout.InitiationSize(); got != 246 {
		t.Errorf("InitiationSize = %d, FrozenInitiationSize is 246", got)
	}
	if got := deployedLayout.ResponseSize(); got != 157 {
		t.Errorf("ResponseSize = %d, FrozenResponseSize is 157", got)
	}
	/* 72 was MessageCookieReplySize, a constant every suite had to share until
	 * the reply was framed from one. The deployed suite still has to produce
	 * exactly it, or a cookie reply stops being recognised in the field. */
	if got := deployedLayout.CookieReplySize(); got != 72 {
		t.Errorf("CookieReplySize = %d, MessageCookieReplySize was 72", got)
	}
}

func TestParseRecoversTheGoldenMessage(t *testing.T) {
	t.Run("initiation", func(t *testing.T) {
		m, err := deployedLayout.ParseInitiation(unhex(t, loadGolden(t).Initiation.Hex))
		if err != nil {
			t.Fatalf("ParseInitiation: %v", err)
		}
		want := goldenInitiationMessage()
		if m.Type != want.Type || m.Sender != want.Sender {
			t.Errorf("header = %d/%#x, want %d/%#x", m.Type, m.Sender, want.Type, want.Sender)
		}
		for _, f := range []struct {
			name      string
			got, want []byte
		}{
			{"ephemeral", m.Ephemeral, want.Ephemeral},
			{"static", m.Static, want.Static},
			{"timestamp", m.Timestamp, want.Timestamp},
			{"mac1", m.MAC1, want.MAC1},
			{"mac2", m.MAC2, want.MAC2},
		} {
			if !bytes.Equal(f.got, f.want) {
				t.Errorf("%s = %x, want %x", f.name, f.got, f.want)
			}
		}
	})

	t.Run("response", func(t *testing.T) {
		m, err := deployedLayout.ParseResponse(unhex(t, loadGolden(t).Response.Hex))
		if err != nil {
			t.Fatalf("ParseResponse: %v", err)
		}
		want := goldenResponseMessage()
		if m.Type != want.Type || m.Sender != want.Sender || m.Receiver != want.Receiver {
			t.Errorf("header = %d/%#x/%#x, want %d/%#x/%#x",
				m.Type, m.Sender, m.Receiver, want.Type, want.Sender, want.Receiver)
		}
		// mac1 and mac2 included, as in the initiation subtest. They are the
		// pair a transposition in ParseResponse's field order would swap
		// without changing the total length, and nothing else covers the
		// parse side: TestMACOffsetsLocateTheMACs indexes the raw golden
		// bytes without parsing, and the golden comparison covers encoding.
		for _, f := range []struct {
			name      string
			got, want []byte
		}{
			{"ephemeral", m.Ephemeral, want.Ephemeral},
			{"empty", m.Empty, want.Empty},
			{"mac1", m.MAC1, want.MAC1},
			{"mac2", m.MAC2, want.MAC2},
		} {
			if !bytes.Equal(f.got, f.want) {
				t.Errorf("%s = %x, want %x", f.name, f.got, f.want)
			}
		}
	})

	t.Run("cookie reply", func(t *testing.T) {
		m, err := deployedLayout.ParseCookieReply(unhex(t, loadGolden(t).CookieReply.Hex))
		if err != nil {
			t.Fatalf("ParseCookieReply: %v", err)
		}
		want := goldenCookieReplyMessage()
		if m.Type != want.Type || m.Receiver != want.Receiver {
			t.Errorf("header = %d/%#x, want %d/%#x", m.Type, m.Receiver, want.Type, want.Receiver)
		}
		// Both fields, against the golden rather than against what was just
		// encoded: this is the direction a transposed parser moves.
		for _, f := range []struct {
			name      string
			got, want []byte
		}{
			{"nonce", m.Nonce, want.Nonce},
			{"cookie", m.Cookie, want.Cookie},
		} {
			if !bytes.Equal(f.got, f.want) {
				t.Errorf("%s = %x, want %x", f.name, f.got, f.want)
			}
		}
	})
}

// TestMACOffsetsLocateTheMACs matters because the cookie code computes mac1
// over the prefix that precedes it, using these offsets against the raw packet.
func TestMACOffsetsLocateTheMACs(t *testing.T) {
	raw := unhex(t, loadGolden(t).Initiation.Hex)
	l := deployedLayout

	if got := raw[l.InitiationMAC1Offset() : l.InitiationMAC1Offset()+l.MACSize]; !bytes.Equal(got, pattern(l.MACSize, 0x10)) {
		t.Errorf("mac1 at offset %d = %x", l.InitiationMAC1Offset(), got)
	}
	if got := raw[l.InitiationMAC2Offset() : l.InitiationMAC2Offset()+l.MACSize]; !bytes.Equal(got, pattern(l.MACSize, 0x20)) {
		t.Errorf("mac2 at offset %d = %x", l.InitiationMAC2Offset(), got)
	}

	rawResp := unhex(t, loadGolden(t).Response.Hex)
	if got := rawResp[l.ResponseMAC1Offset() : l.ResponseMAC1Offset()+l.MACSize]; !bytes.Equal(got, pattern(l.MACSize, 0x10)) {
		t.Errorf("response mac1 at offset %d = %x", l.ResponseMAC1Offset(), got)
	}
	if got := rawResp[l.ResponseMAC2Offset() : l.ResponseMAC2Offset()+l.MACSize]; !bytes.Equal(got, pattern(l.MACSize, 0x20)) {
		t.Errorf("response mac2 at offset %d = %x", l.ResponseMAC2Offset(), got)
	}
}

// TestLayoutsDifferBySuite is the property the whole change exists for: two
// suites produce different message lengths, so a single compile-time constant
// cannot serve both.
func TestLayoutsDifferBySuite(t *testing.T) {
	const (
		fipsName  = ":P-256:HKDF-SHA-256:AEAD_AES_256_GCM"
		stockName = ":X25519:HKDF-BLAKE2S-256:AEAD_CHACHA20_POLY1305"
		id        = "WolfGuard v1 info@wolfssl.com"
	)

	r := suite.NewRegistry()
	fips, err := r.Accept([]byte(fipsName), []byte(id))
	if err != nil {
		t.Fatalf("Accept fips: %v", err)
	}
	stock, err := r.Accept([]byte(stockName), []byte(id))
	if err != nil {
		t.Fatalf("Accept stock: %v", err)
	}

	fl, err := LayoutFor(fips)
	if err != nil {
		t.Fatalf("LayoutFor fips: %v", err)
	}
	sl, err := LayoutFor(stock)
	if err != nil {
		t.Fatalf("LayoutFor stock: %v", err)
	}

	if fl != deployedLayout {
		t.Errorf("fips layout = %+v, want the deployed %+v", fl, deployedLayout)
	}
	if fl.InitiationSize() == sl.InitiationSize() {
		t.Errorf("both suites give initiation size %d; the layouts must differ", fl.InitiationSize())
	}
	if sl.PublicKeySize != 32 {
		t.Errorf("stock public key size = %d, want 32", sl.PublicKeySize)
	}
	t.Logf("fips initiation %d bytes, stock initiation %d bytes", fl.InitiationSize(), sl.InitiationSize())
}

// TestCrossLayoutParseIsRejected is the discrimination guarantee: a message
// built under one layout must not parse under another, which is what stops a
// mis-sliced field being treated as valid.
func TestCrossLayoutParseIsRejected(t *testing.T) {
	stockLayout := Layout{PublicKeySize: 32, AEADOverhead: 16, MACSize: 32, CookieNonceSize: 12}

	raw := unhex(t, loadGolden(t).Initiation.Hex)
	if _, err := stockLayout.ParseInitiation(raw); !errors.Is(err, ErrSize) {
		t.Errorf("parsing a 246 byte initiation under a %d byte layout gave %v, want %v",
			stockLayout.InitiationSize(), err, ErrSize)
	}
}

func TestParseRejectsWrongLength(t *testing.T) {
	raw := unhex(t, loadGolden(t).Initiation.Hex)
	tests := []struct {
		name string
		in   []byte
	}{
		{name: "empty", in: nil},
		{name: "one byte short", in: raw[:len(raw)-1]},
		{name: "one byte long", in: append(append([]byte{}, raw...), 0)},
		{name: "header only", in: raw[:8]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := deployedLayout.ParseInitiation(tt.in); !errors.Is(err, ErrSize) {
				t.Errorf("ParseInitiation(%d bytes) error = %v, want %v", len(tt.in), err, ErrSize)
			}
			if _, err := deployedLayout.ParseResponse(tt.in); !errors.Is(err, ErrSize) {
				t.Errorf("ParseResponse(%d bytes) error = %v, want %v", len(tt.in), err, ErrSize)
			}
		})
	}
}

func TestAppendRejectsWrongFieldLength(t *testing.T) {
	t.Run("initiation", func(t *testing.T) {
		m := goldenInitiationMessage()
		m.Ephemeral = m.Ephemeral[:len(m.Ephemeral)-1]
		if _, err := deployedLayout.AppendInitiation(nil, m); !errors.Is(err, ErrFieldLength) {
			t.Errorf("error = %v, want %v", err, ErrFieldLength)
		}
	})
	t.Run("response", func(t *testing.T) {
		m := goldenResponseMessage()
		m.MAC2 = nil
		if _, err := deployedLayout.AppendResponse(nil, m); !errors.Is(err, ErrFieldLength) {
			t.Errorf("error = %v, want %v", err, ErrFieldLength)
		}
	})
}

// TestParseCopiesInput guards against a parsed message aliasing the packet
// buffer, which the receive path reuses immediately.
func TestParseCopiesInput(t *testing.T) {
	raw := unhex(t, loadGolden(t).Initiation.Hex)
	m, err := deployedLayout.ParseInitiation(raw)
	if err != nil {
		t.Fatalf("ParseInitiation: %v", err)
	}
	before := append([]byte{}, m.Ephemeral...)

	for i := range raw {
		raw[i] = 0xFF
	}
	if !bytes.Equal(m.Ephemeral, before) {
		t.Error("parsed message aliases the caller's buffer")
	}
}

// TestParsedFieldsCannotBleedIntoEachOther checks the capped subslices: writing
// past the end of one field must not reach the next.
func TestParsedFieldsCannotBleedIntoEachOther(t *testing.T) {
	m, err := deployedLayout.ParseInitiation(unhex(t, loadGolden(t).Initiation.Hex))
	if err != nil {
		t.Fatalf("ParseInitiation: %v", err)
	}
	if got, want := cap(m.Ephemeral), deployedLayout.PublicKeySize; got != want {
		t.Errorf("ephemeral cap = %d, want %d so an append cannot overwrite the static field", got, want)
	}
	if got, want := cap(m.MAC1), deployedLayout.MACSize; got != want {
		t.Errorf("mac1 cap = %d, want %d", got, want)
	}
}

func TestLayoutForRejectsUnusable(t *testing.T) {
	if _, err := LayoutFor(nil); !errors.Is(err, ErrLayout) {
		t.Errorf("LayoutFor(nil) error = %v, want %v", err, ErrLayout)
	}
}

// zeroKEX reports nonsense sizes, standing in for a misconfigured backend.
type zeroKEX struct{}

func (zeroKEX) PublicKeySize() int                                { return 0 }
func (zeroKEX) PrivateKeySize() int                               { return 0 }
func (zeroKEX) GenerateKey() (priv, pub []byte, err error)        { return nil, nil, nil }
func (zeroKEX) PublicKey(priv []byte) ([]byte, error)             { return nil, nil }
func (zeroKEX) SharedSecret(priv, peerPub []byte) ([]byte, error) { return nil, nil }

// TestLayoutForRejectsBrokenSuite covers the two failure paths a misconfigured
// suite reaches: an AEAD that will not construct, and sizes that cannot
// describe a message.
func TestLayoutForRejectsBrokenSuite(t *testing.T) {
	sentinel := errors.New("aead refuses to construct")

	t.Run("aead will not construct", func(t *testing.T) {
		s := &suite.Suite{
			NewHash:       sha256.New,
			NewMAC:        func([]byte) (hash.Hash, error) { return sha256.New(), nil },
			MACSize:       sha256.Size,
			NewAEAD:       func([]byte) (cipher.AEAD, error) { return nil, sentinel },
			NewCookieAEAD: func([]byte) (cipher.AEAD, error) { return nil, sentinel },
			AEADKeySize:   32,
			KEX:           zeroKEX{},
		}
		if _, err := LayoutFor(s); !errors.Is(err, sentinel) {
			t.Errorf("LayoutFor error = %v, want %v", err, sentinel)
		}
	})

	t.Run("zero sizes", func(t *testing.T) {
		resolved, err := suite.Resolve("P-256", "HKDF-SHA-256", "AEAD_AES_256_GCM")
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		working, err := resolved.NewAEAD(make([]byte, resolved.AEADKeySize))
		if err != nil {
			t.Fatalf("constructing a working aead: %v", err)
		}

		// Every function field supplied, so the nil gate is passed and the
		// size guard is what rejects these. A suite missing a primitive is
		// rejected with ErrLayout too, so errors.Is(err, ErrLayout) on its
		// own cannot tell the two branches apart and does not establish that
		// the guard ran: the message naming the sizes is what distinguishes
		// them, and each case below asserts the nil gate was NOT the reason.
		complete := func() *suite.Suite {
			return &suite.Suite{
				NewHash:       resolved.NewHash,
				NewHMAC:       resolved.NewHMAC,
				NewMAC:        resolved.NewMAC,
				MACSize:       resolved.MACSize,
				NewAEAD:       resolved.NewAEAD,
				NewCookieAEAD: resolved.NewCookieAEAD,
				AEADKeySize:   resolved.AEADKeySize,
				KEX:           resolved.KEX,
			}
		}
		if _, err := LayoutFor(complete()); err != nil {
			t.Fatalf("the unbroken suite must produce a layout, else these cases prove nothing: %v", err)
		}

		// One case per quantity the guard reads. MACSize comes from the suite
		// field; the other three are read off constructed instances.
		for _, tt := range []struct {
			name  string
			spoil func(*suite.Suite)
			want  string
		}{
			{"public key", func(s *suite.Suite) { s.KEX = zeroKEX{} }, "public key 0"},
			{"aead overhead", func(s *suite.Suite) {
				s.NewAEAD = func([]byte) (cipher.AEAD, error) {
					return sizedAEAD{working, 0, working.NonceSize()}, nil
				}
			}, "overhead 0"},
			{"mac", func(s *suite.Suite) { s.MACSize = 0 }, "mac 0"},
			{"cookie nonce", func(s *suite.Suite) {
				s.NewCookieAEAD = func([]byte) (cipher.AEAD, error) {
					return sizedAEAD{working, working.Overhead(), 0}, nil
				}
			}, "nonce 0"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				s := complete()
				tt.spoil(s)
				_, err := LayoutFor(s)
				if !errors.Is(err, ErrLayout) {
					t.Fatalf("LayoutFor error = %v, want %v", err, ErrLayout)
				}
				if strings.Contains(err.Error(), "missing a primitive") {
					t.Fatalf("the nil gate rejected the suite, so the size guard never ran: %v", err)
				}
				if !strings.Contains(err.Error(), tt.want) {
					t.Errorf("LayoutFor error = %q, want it to name %q", err, tt.want)
				}
			})
		}
	})
}

// sizedAEAD reports an overhead or a nonce size other than the AEAD it wraps,
// standing in for a backend that misreports one of the quantities LayoutFor
// reads off a constructed instance. Embedding leaves Seal and Open, which
// LayoutFor never calls, honest.
type sizedAEAD struct {
	cipher.AEAD
	overhead  int
	nonceSize int
}

func (a sizedAEAD) Overhead() int  { return a.overhead }
func (a sizedAEAD) NonceSize() int { return a.nonceSize }

// TestCookieReplyFramingFollowsTheAEAD is the fact that decides how a cookie
// reply has to be routed on receipt.
//
// Its length follows the AEAD's nonce and tag, not the suite's hash, because
// the cookie inside it is truncated to a fixed length. So two suites that
// differ only in hash frame replies of the same size, which is exactly the
// pair a migration serves. A reply's length therefore cannot select its suite
// the way an initiation's does, and the receive path uses the index the reply
// carries instead.
func TestCookieReplyFramingFollowsTheAEAD(t *testing.T) {
	const id = "WolfGuard v1 info@wolfssl.com"
	r := suite.NewRegistry()

	layoutOf := func(name string) Layout {
		t.Helper()
		s, err := r.Accept([]byte(name), []byte(id))
		if err != nil {
			t.Fatalf("Accept %q: %v", name, err)
		}
		l, err := LayoutFor(s)
		if err != nil {
			t.Fatalf("LayoutFor %q: %v", name, err)
		}
		return l
	}

	gcm256 := layoutOf(":P-256:HKDF-SHA-256:AEAD_AES_256_GCM")
	gcm384 := layoutOf(":P-256:HKDF-SHA-384:AEAD_AES_256_GCM")
	stock := layoutOf(":X25519:HKDF-BLAKE2S-256:AEAD_CHACHA20_POLY1305")

	if gcm256.InitiationSize() == gcm384.InitiationSize() {
		t.Fatal("the two AES suites frame identical initiations, so this proves nothing about the hash")
	}

	// The expected lengths are the OTHER implementations' numbers, not this
	// package's formula restated. 72 is what the kernel static_asserts and
	// what Rust's COOKIE_REPLY_SZ is. 88 is what the kernel frames for
	// SHA-384. 64 is stock WireGuard's, measured on the wire between the
	// in-tree kernel module and upstream wireguard-go.
	for _, tt := range []struct {
		what string
		got  int
		want int
	}{
		{"legacy primitives, deployed and agreed by all three", gcm256.CookieReplySize(), 72},
		{"SHA-384, as the kernel frames it", gcm384.CookieReplySize(), 88},
		{"stock WireGuard", stock.CookieReplySize(), 64},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: cookie reply = %d bytes, want %d", tt.what, tt.got, tt.want)
		}
	}

	// Changing only the hash now moves the reply, because the cookie is a MAC
	// output rather than a fixed 32 bytes. The previous version of this test
	// asserted the opposite, which is what let a SHA-384 reply be framed 16
	// bytes shorter than the kernel frames it.
	if a, b := gcm256.CookieReplySize(), gcm384.CookieReplySize(); a == b {
		t.Errorf("both AES suites frame a %d byte reply; the cookie follows the mac, so a longer hash must lengthen it", a)
	}
	t.Logf("replies: legacy %d, sha384 %d, stock %d",
		gcm256.CookieReplySize(), gcm384.CookieReplySize(), stock.CookieReplySize())
}

// TestCookieReplyRoundTrip covers the codec, and the index read that has to
// work before the suite is known.
func TestCookieReplyRoundTrip(t *testing.T) {
	l := deployedLayout
	m := &CookieReply{
		Type:     3,
		Receiver: 0xDEADBEEF,
		Nonce:    bytes.Repeat([]byte{0xA1}, l.CookieNonceSize),
		Cookie:   bytes.Repeat([]byte{0xB2}, l.CookieSize()+l.AEADOverhead),
	}

	packet, err := l.AppendCookieReply(nil, m)
	if err != nil {
		t.Fatalf("AppendCookieReply: %v", err)
	}
	if len(packet) != l.CookieReplySize() {
		t.Fatalf("encoded %d bytes, CookieReplySize says %d", len(packet), l.CookieReplySize())
	}

	/* The index has to come out of the bytes alone, since a receiver reads it
	 * to find the peer whose suite says how the rest is framed. */
	if got, ok := CookieReplyReceiver(packet); !ok || got != m.Receiver {
		t.Errorf("CookieReplyReceiver = %d, %v; want %d, true", got, ok, m.Receiver)
	}
	if _, ok := CookieReplyReceiver(packet[:7]); ok {
		t.Error("an index was read out of 7 bytes")
	}

	back, err := l.ParseCookieReply(packet)
	if err != nil {
		t.Fatalf("ParseCookieReply: %v", err)
	}
	if back.Type != m.Type || back.Receiver != m.Receiver ||
		!bytes.Equal(back.Nonce, m.Nonce) || !bytes.Equal(back.Cookie, m.Cookie) {
		t.Errorf("the round trip changed the message\n got %+v\nwant %+v", back, m)
	}

	/* A reply framed under a shorter nonce must be rejected rather than
	 * mis-sliced, which is the same guarantee the handshake messages have. */
	shortNonce := Layout{PublicKeySize: 65, AEADOverhead: 16, MACSize: 32, CookieNonceSize: 12}
	if _, err := shortNonce.ParseCookieReply(packet); !errors.Is(err, ErrSize) {
		t.Errorf("a 72 byte reply parsed under a 12 byte nonce layout: %v", err)
	}
	if _, err := l.AppendCookieReply(nil, &CookieReply{Nonce: m.Nonce[:4], Cookie: m.Cookie}); !errors.Is(err, ErrFieldLength) {
		t.Errorf("encoding accepted a nonce of the wrong length: %v", err)
	}
}

// TestSplitNameTail covers the package's hostile-input boundary.
//
// SplitNameTail reads a length byte off the end of a raw datagram and reslices
// the packet on it. device/receive.go reaches it for every inbound handshake
// datagram before CheckMAC1 and before the rate limiter, so every quantity it
// reads is chosen by an unauthenticated sender. It had no test anywhere in the
// tree: deadcode -test reported it unreachable from any test binary, and every
// device test feeds it packets built by AppendNameTail, so only the
// well-formed path was ever driven.
//
// The packets below are written out by hand, byte by byte, with the length
// byte counted by hand too. Round-tripping AppendNameTail into SplitNameTail
// would make the encoder the decoder's oracle and would only ever produce
// well-formed input, which is the gap this closes.
func TestSplitNameTail(t *testing.T) {
	// body, then the name, then the name's length. 4 + 6 + 1 = 11 bytes.
	wellFormed := []byte{0xDE, 0xAD, 0xBE, 0xEF, ':', 'a', ':', 'b', ':', 'c', 6}

	t.Run("a well-formed tail", func(t *testing.T) {
		body, name, err := SplitNameTail(wellFormed)
		if err != nil {
			t.Fatalf("SplitNameTail: %v", err)
		}
		if want := []byte{0xDE, 0xAD, 0xBE, 0xEF}; !bytes.Equal(body, want) {
			t.Errorf("body = %x, want %x", body, want)
		}
		if want := []byte(":a:b:c"); !bytes.Equal(name, want) {
			t.Errorf("name = %q, want %q", name, want)
		}
	})

	t.Run("the name is copied, not aliased", func(t *testing.T) {
		// The packet buffer is recycled for the next datagram while the name
		// is still needed to seed the handshake.
		packet := append([]byte(nil), wellFormed...)
		_, name, err := SplitNameTail(packet)
		if err != nil {
			t.Fatalf("SplitNameTail: %v", err)
		}
		for i := range packet {
			packet[i] = 0xFF
		}
		if want := []byte(":a:b:c"); !bytes.Equal(name, want) {
			t.Errorf("name = %q after the packet was overwritten, want %q", name, want)
		}
	})

	t.Run("body cannot bleed into the name", func(t *testing.T) {
		// The same property TestParsedFieldsCannotBleedIntoEachOther asserts
		// for the parsed fields. device/receive.go passes body downstream as
		// elem.packet, and an append to it must not reach the name bytes the
		// chaining key was derived from.
		body, _, err := SplitNameTail(wellFormed)
		if err != nil {
			t.Fatalf("SplitNameTail: %v", err)
		}
		if got, want := cap(body), len(body); got != want {
			t.Errorf("body cap = %d, want %d so an append cannot overwrite the name", got, want)
		}
	})

	t.Run("the shortest accepted packet", func(t *testing.T) {
		// len(b) == n+2 exactly: a one byte body, a one byte name. The
		// boundary the length check is written against.
		body, name, err := SplitNameTail([]byte{0x7F, 'X', 1})
		if err != nil {
			t.Fatalf("SplitNameTail at len == n+2: %v", err)
		}
		if want := []byte{0x7F}; !bytes.Equal(body, want) {
			t.Errorf("body = %x, want %x", body, want)
		}
		if want := []byte("X"); !bytes.Equal(name, want) {
			t.Errorf("name = %q, want %q", name, want)
		}
	})

	// A 120 byte packet whose last byte claims 97, one over the cap. Long
	// enough that len(b) >= n+2 holds, so the over-the-cap clause is the only
	// one that can reject it.
	overCap := make([]byte, 120)
	overCap[len(overCap)-1] = MaxNameSize + 1

	// 300 bytes with a 0xff length byte: 255 is over the cap but well within
	// the packet, so again only the cap clause applies.
	maxByte := make([]byte, 300)
	maxByte[len(maxByte)-1] = 0xff

	for _, tt := range []struct {
		name string
		in   []byte
	}{
		{"empty packet", []byte{}},
		{"nil packet", nil},
		// n == 0: no name, but the length byte says a name is present.
		{"a zero length byte", []byte{0xDE, 0xAD, 0x00}},
		{"a packet that is only a zero length byte", []byte{0x00}},
		{"one over the name cap", overCap},
		{"the largest length byte", maxByte},
		// len(b) < n+2: the name claimed does not fit beside a body.
		{"a name longer than the packet", []byte{':', 'a', ':', 'b', ':', 'c', 32}},
		// len(b) == n+1: one byte short of the boundary above, so there is
		// room for the name and the length byte but none for a body.
		{"no room for a body", []byte{'X', 1}},
		{"a length byte and nothing else", []byte{4}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body, name, err := SplitNameTail(tt.in)
			if !errors.Is(err, ErrSize) {
				t.Fatalf("SplitNameTail(%x) error = %v, want %v", tt.in, err, ErrSize)
			}
			if body != nil || name != nil {
				t.Errorf("SplitNameTail(%x) returned body %x and name %x alongside an error",
					tt.in, body, name)
			}
		})
	}
}

// TestGoldenVerifierRuns runs the golden-file verifier as part of the suite.
//
// Without this the second implementation is consulted only when a human
// remembers: go:generate is not run by go test, there is no CI step and no
// Makefile target, so the golden file sat in the tree unchecked between
// deliberate regenerations.
//
// That matters because of what the two implementations each cover. gengolden
// marshals reflectively over fixed-size structs whose lengths are deliberately
// not imported from device, while the code under test is the hand-written
// append codec, so they are genuinely independent. But the size assertions
// elsewhere in this file pin only the TOTAL lengths: a field reordering that
// preserves them would be caught by the golden bytes and by nothing else.
// Running the verifier is what makes "drift has to defeat both" true as
// written rather than aspirational.
func TestGoldenVerifierRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("the verifier compiles and runs a command")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("no go toolchain on PATH: %v", err)
	}

	// Verify mode: no -write, so this cannot move the oracle even if it fails.
	cmd := exec.Command("go", "run", "./internal/gengolden")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the golden verifier failed, so the codec and the independent encoder disagree:\n%s", out)
	}
}
