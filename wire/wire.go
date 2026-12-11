// Package wire encodes and decodes the handshake messages when their field
// sizes are a property of the suite in force rather than of the build.
//
// The existing code marshals these messages with encoding/binary over structs
// of fixed-size arrays. That cannot express a suite-dependent layout: binary
// reflects over fixed-size data, so it has no way to say that the ephemeral is
// 32 bytes under one suite and 65 under another, nor to size the field from a
// value read earlier in the same message. Hence explicit encoding here.
//
// The encoding is otherwise unchanged. For the layout the current build uses,
// the bytes this package produces are identical to what encoding/binary
// produces today, which the tests assert against golden bytes captured from the
// running implementation. Nothing about the protocol moves; only the question of
// where the sizes come from.
//
// Three quantities vary by suite:
//
//   - PublicKeySize, from the key exchange, which sets the ephemeral field and
//     the plaintext half of the encrypted static field.
//   - AEADOverhead, the authentication tag length, which extends every
//     encrypted field.
//   - MACSize, the length of mac1 and mac2.
//
// MACSize is not derivable from the handshake name, and implementations
// genuinely disagree on it: this build uses the hash's full output, 32 bytes of
// SHA-256, while stock WireGuard truncates to 16. LayoutFor takes the full hash
// output, which reproduces the deployed wolfGuard layout exactly. That
// divergence is one of the reasons interoperating with stock WireGuard is not
// free, and it is recorded here rather than hidden.
//
// See DESIGN-2026-runtime-multisuite.md in the WOLFGUARD-AGILITY project.
package wire

// The directive below runs the VERIFIER, not the writer.
//
// gengolden's own documentation says rewriting moves the oracle and is a
// deliberate act rather than a remedy for a failing test, and the directive
// used to be wired to -write, which is the undeliberate thing. A developer
// whose codec change failed the golden comparison had only to run
// "go generate ./wire/..." -- the command the test's own failure message
// named -- to overwrite the oracle and turn the test green, shipping a wire
// format break with a passing suite.
//
// Rewriting is now explicit: run "go run ./internal/gengolden -write" by
// hand, having established why the format moved.
//go:generate go run ./internal/gengolden

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.zx2c4.com/wireguard/suite"

	"golang.zx2c4.com/wireguard/handshakename"
)

// Errors reported when a message does not match the layout. A peer sending one
// is malformed or using a suite this device did not expect, and the handshake
// is dropped.
var (
	ErrSize        = errors.New("wire: message length does not match the layout")
	ErrFieldLength = errors.New("wire: field length does not match the layout")
	ErrLayout      = errors.New("wire: layout is not usable")
)

// Layout is the set of suite-dependent field sizes for one suite.
type Layout struct {
	// PublicKeySize is the length of a public key as a field: the static
	// identity key sealed in an initiation, and, for a pure Diffie-Hellman
	// suite, the ephemeral as well. A hybrid suite's ephemeral is larger and
	// differs between the two messages; see the two KEM sizes below and
	// initiationEphemeralSize / responseEphemeralSize.
	PublicKeySize int
	// EphemeralKEMEncapSize and EphemeralKEMCiphertextSize are the wire lengths
	// the hybrid ephemeral KEM adds to the P-256 point in each direction: the
	// initiation carries the KEM encapsulation key, the response the KEM
	// ciphertext. Both are zero for a pure Diffie-Hellman suite, which makes
	// the ephemeral field the plain PublicKeySize in both directions.
	// See DESIGN-2026-pq-hybrid-mlkem.md.
	EphemeralKEMEncapSize      int
	EphemeralKEMCiphertextSize int
	AEADOverhead               int
	MACSize                    int
	// CookieNonceSize is the nonce length of the suite's COOKIE AEAD, which is
	// not always the handshake AEAD's.
	//
	// The cookie reply is the only message carrying a nonce on the wire: the
	// handshake's AEAD invocations use an all-zero nonce, since every
	// handshake key is used once, and the transport phase derives its nonce
	// from the counter. So this field was named for the handshake AEAD while
	// only ever describing the cookie's, which is harmless until a suite
	// whose two differ. Stock WireGuard is one: ChaCha20-Poly1305 at 12 bytes
	// for the handshake, XChaCha20-Poly1305 at 24 for the cookie reply.
	CookieNonceSize int
}

// LayoutFor derives the layout from a resolved suite.
//
// The AEAD's overhead is read from a constructed instance rather than assumed,
// since it is the authority on its own tag length. This runs once per suite, at
// configuration time, not per packet.
func LayoutFor(s *suite.Suite) (Layout, error) {
	if s == nil {
		return Layout{}, fmt.Errorf("nil suite: %w", ErrLayout)
	}
	// Checked before any is called. A Suite from Resolve always has these, but
	// a hand-built one need not, and this returning an error rather than
	// panicking is what a caller handing over a partly filled Suite is
	// entitled to.
	//
	// Not every function field. NewMAC and NewHMAC are absent because
	// LayoutFor reads the suite's MACSize rather than calling them, and the
	// size guard below is what rejects a MACSize that cannot frame a message.
	// NewHash is here although LayoutFor does not call it, since a Suite
	// lacking it cannot run a handshake under the layout this returns.
	if s.KEX == nil || s.NewHash == nil || s.NewAEAD == nil || s.NewCookieAEAD == nil {
		return Layout{}, fmt.Errorf("suite is missing a primitive: %w", ErrLayout)
	}

	aead, err := s.NewAEAD(make([]byte, s.AEADKeySize))
	if err != nil {
		return Layout{}, fmt.Errorf("constructing the suite's aead to read its overhead: %w", err)
	}
	// Constructed separately because it is a separate primitive in at least
	// one suite, and because the reply's nonce field is sized from it.
	cookieAEAD, err := s.NewCookieAEAD(make([]byte, s.AEADKeySize))
	if err != nil {
		return Layout{}, fmt.Errorf("constructing the suite's cookie aead to read its nonce: %w", err)
	}

	// A hybrid suite's ephemeral exchange adds a KEM. Its encapsulation key
	// rides in the initiation and its ciphertext in the response, so the two
	// messages' ephemeral fields differ in length for the first time. A pure
	// Diffie-Hellman suite has no Ephemeral KEM and both sizes stay zero.
	var encapSize, ciphertextSize int
	if s.Ephemeral != nil {
		encapSize = s.Ephemeral.EncapsulationKeySize()
		ciphertextSize = s.Ephemeral.CiphertextSize()
		if encapSize <= 0 || ciphertextSize <= 0 {
			return Layout{}, fmt.Errorf("hybrid kem reports encap %d, ciphertext %d: %w",
				encapSize, ciphertextSize, ErrLayout)
		}
	}

	l := Layout{
		PublicKeySize:              s.KEX.PublicKeySize(),
		EphemeralKEMEncapSize:      encapSize,
		EphemeralKEMCiphertextSize: ciphertextSize,
		AEADOverhead:               aead.Overhead(),
		// From the suite, not from the hash. The two differ in stock
		// WireGuard, and taking it from the hash is what frames a 180 byte
		// initiation where stock frames 148.
		MACSize:         s.MACSize,
		CookieNonceSize: cookieAEAD.NonceSize(),
	}
	if l.PublicKeySize <= 0 || l.AEADOverhead <= 0 || l.MACSize <= 0 || l.CookieNonceSize <= 0 {
		return Layout{}, fmt.Errorf("public key %d, overhead %d, mac %d, nonce %d: %w",
			l.PublicKeySize, l.AEADOverhead, l.MACSize, l.CookieNonceSize, ErrLayout)
	}
	// CookieReplySize uses AEADOverhead for the sealed cookie's tag, so the
	// two AEADs having one tag length is an assumption rather than a fact
	// about either. It holds for every suite here and for stock WireGuard,
	// all of which have 16 byte tags. Checked rather than relied on, because
	// a suite that broke it would frame a reply the far end mis-slices.
	if o := cookieAEAD.Overhead(); o != l.AEADOverhead {
		return Layout{}, fmt.Errorf("the cookie aead's tag is %d bytes and the handshake aead's is %d: %w",
			o, l.AEADOverhead, ErrLayout)
	}
	return l, nil
}

// Field sizes derived from the layout.
func (l Layout) staticSize() int    { return l.PublicKeySize + l.AEADOverhead }
func (l Layout) timestampSize() int { return timestampPlaintextSize + l.AEADOverhead }
func (l Layout) emptySize() int     { return l.AEADOverhead }

// initiationEphemeralSize and responseEphemeralSize are the ephemeral field's
// length in each message. They are the plain public key for a pure
// Diffie-Hellman suite (the two KEM sizes are zero) and the point plus the
// KEM's encapsulation key or ciphertext for a hybrid, which is the first case
// where the two directions differ.
func (l Layout) initiationEphemeralSize() int { return l.PublicKeySize + l.EphemeralKEMEncapSize }
func (l Layout) responseEphemeralSize() int   { return l.PublicKeySize + l.EphemeralKEMCiphertextSize }

// timestampPlaintextSize is the tai64n timestamp length. It does not vary by
// suite, so it stays a constant here rather than becoming a layout field.
const timestampPlaintextSize = 12

// CookieSize is the length of a cookie, which is the suite's MAC length.
//
// There is no separate quantity here, and the comment this replaces had it
// backwards. It called the cookie "a parameter of the protocol and not a
// property of the suite's hash", on the grounds that the token is opaque: the
// responder computes it, the initiator echoes it back, and neither
// interprets it.
//
// The cookie IS a MAC output. The responder computes it as a keyed hash of the
// source address under its own rotating secret, using the suite's MAC
// primitive at the suite's MAC width, which is what stock WireGuard's
// blake2s_init_key(.., 16, secret, 32) and our own truncated HMAC both do. Its
// second role, as the key mac2 is computed under, constrains nothing: HMAC and
// keyed BLAKE2s both take arbitrary key lengths. So one quantity does all the
// work and a second could only disagree with it.
//
// The rule predicts rather than fits. Stock WireGuard is 16 and 16, the
// deployed wolfGuard suite is 32 and 32, neither chosen by us, and applying it
// to stock yields a 64 byte cookie reply, which is upstream's number arrived
// at without being told. A fixed 32 would make a stock reply 80 and could not
// interoperate at all.
func (l Layout) CookieSize() int { return l.MACSize }

// InitiationSize is the encoded length of a handshake initiation.
func (l Layout) InitiationSize() int {
	return 4 + 4 + l.initiationEphemeralSize() + l.staticSize() + l.timestampSize() + 2*l.MACSize
}

// ResponseSize is the encoded length of a handshake response.
func (l Layout) ResponseSize() int {
	return 4 + 4 + 4 + l.responseEphemeralSize() + l.emptySize() + 2*l.MACSize
}

// CookieReplySize is the encoded length of a cookie reply.
//
// Unlike an initiation or a response, this length does not identify the suite:
// two suites whose AEADs agree on nonce and tag length frame a reply of the
// same size, as the two suites a migration serves do. It does not need to. A
// reply names the index its recipient chose, so the recipient finds the peer,
// and through the peer the suite, without reading anything suite-dependent
// first. See CookieReplyReceiver.
func (l Layout) CookieReplySize() int {
	return 4 + 4 + l.CookieNonceSize + l.CookieSize() + l.AEADOverhead
}

// InitiationMAC1Offset is where mac1 begins in an initiation, which is also the
// length of the prefix mac1 is computed over.
func (l Layout) InitiationMAC1Offset() int {
	return l.InitiationSize() - 2*l.MACSize
}

// InitiationMAC2Offset is where mac2 begins in an initiation.
func (l Layout) InitiationMAC2Offset() int {
	return l.InitiationSize() - l.MACSize
}

// ResponseMAC1Offset is where mac1 begins in a response.
func (l Layout) ResponseMAC1Offset() int {
	return l.ResponseSize() - 2*l.MACSize
}

// ResponseMAC2Offset is where mac2 begins in a response.
func (l Layout) ResponseMAC2Offset() int {
	return l.ResponseSize() - l.MACSize
}

// Initiation is a handshake initiation message.
//
// Every byte slice is exactly the length the layout prescribes. A parsed
// Initiation owns its bytes, so the caller may reuse the packet buffer at once.
type Initiation struct {
	Type      uint32
	Sender    uint32
	Ephemeral []byte
	Static    []byte
	Timestamp []byte
	MAC1      []byte
	MAC2      []byte
}

// Response is a handshake response message.
type Response struct {
	Type      uint32
	Sender    uint32
	Receiver  uint32
	Ephemeral []byte
	Empty     []byte
	MAC1      []byte
	MAC2      []byte
}

// field is one slice to encode, named for the error message.
type field struct {
	name string
	b    []byte
	want int
}

func appendFields(dst []byte, fields []field) ([]byte, error) {
	for _, f := range fields {
		if len(f.b) != f.want {
			return nil, fmt.Errorf("%s is %d bytes, layout wants %d: %w", f.name, len(f.b), f.want, ErrFieldLength)
		}
		dst = append(dst, f.b...)
	}
	return dst, nil
}

// cut takes the next n bytes of owned, returning them and the offset past
// them. The three-index slice caps the result at its own length, so a field
// cannot later be grown into its neighbour by an append.
//
// It is the decode counterpart of appendFields, and it has no error to return:
// every Parse function has already checked the message's total length against
// the layout, so the offsets the layout prescribes are in bounds by then.
func cut(owned []byte, off, n int) ([]byte, int) {
	return owned[off : off+n : off+n], off + n
}

// AppendInitiation encodes m onto dst and returns the extended slice.
func (l Layout) AppendInitiation(dst []byte, m *Initiation) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Type)
	dst = binary.LittleEndian.AppendUint32(dst, m.Sender)
	return appendFields(dst, []field{
		{"ephemeral", m.Ephemeral, l.initiationEphemeralSize()},
		{"static", m.Static, l.staticSize()},
		{"timestamp", m.Timestamp, l.timestampSize()},
		{"mac1", m.MAC1, l.MACSize},
		{"mac2", m.MAC2, l.MACSize},
	})
}

// ParseInitiation decodes an initiation of exactly InitiationSize bytes.
//
// The length check is exact, matching the equality check the current receive
// path applies against its single compile-time constant. A peer whose message
// is a different length is using a different layout, so it is rejected here
// rather than mis-sliced.
func (l Layout) ParseInitiation(b []byte) (*Initiation, error) {
	if want := l.InitiationSize(); len(b) != want {
		return nil, fmt.Errorf("initiation is %d bytes, layout wants %d: %w", len(b), want, ErrSize)
	}

	owned := make([]byte, len(b))
	copy(owned, b)

	m := &Initiation{
		Type:   binary.LittleEndian.Uint32(owned[0:4]),
		Sender: binary.LittleEndian.Uint32(owned[4:8]),
	}
	off := 8
	m.Ephemeral, off = cut(owned, off, l.initiationEphemeralSize())
	m.Static, off = cut(owned, off, l.staticSize())
	m.Timestamp, off = cut(owned, off, l.timestampSize())
	m.MAC1, off = cut(owned, off, l.MACSize)
	m.MAC2, _ = cut(owned, off, l.MACSize)
	return m, nil
}

// MaxNameSize caps a handshake name carried on the wire.
//
// The name is read before anything in the packet is authenticated, so a hard
// cap is the first clause of a deliberately hostile grammar; handshakename
// holds the rest. It is that package's limit rather than a second opinion about
// it: two caps would mean a name the grammar accepts and the codec refuses.
const MaxNameSize = handshakename.MaxLen

// AppendNameTail appends name to dst, then name's length as the final byte.
//
// The length byte is last rather than at a fixed offset from the start because
// a reader has not yet resolved the suite and so does not know where the framed
// message ends. The final byte needs no such knowledge. A length at a fixed
// offset would be circular: the offset is itself a property of the suite the
// name is there to identify.
func AppendNameTail(dst, name []byte) ([]byte, error) {
	if len(name) == 0 || len(name) > MaxNameSize {
		return nil, fmt.Errorf("handshake name is %d bytes, want 1..%d: %w",
			len(name), MaxNameSize, ErrSize)
	}
	dst = append(dst, name...)
	return append(dst, byte(len(name))), nil
}

// SplitNameTail separates a packet into the message its suite framed and the
// handshake name appended after it.
//
// The name is copied out. The packet buffer is recycled for the next datagram
// while the name is still needed to resolve and seed the handshake, so a slice
// into that buffer would be read after it had been overwritten. This mirrors
// the same rule in handshakename.
func SplitNameTail(b []byte) (body, name []byte, err error) {
	if len(b) == 0 {
		return nil, nil, fmt.Errorf("empty packet: %w", ErrSize)
	}
	n := int(b[len(b)-1])
	if n == 0 || n > MaxNameSize || len(b) < n+2 {
		return nil, nil, fmt.Errorf("name tail claims %d bytes of a %d byte packet: %w",
			n, len(b), ErrSize)
	}
	end := len(b) - 1 - n
	name = make([]byte, n)
	copy(name, b[end:len(b)-1])
	// Capped at its own length, as every parsed field is. body's cap would
	// otherwise run over the name bytes and the length byte:
	// device/receive.go assigns it to elem.packet and passes it downstream, so
	// an append to that would overwrite the name the peer's chaining key was
	// derived from. Nothing appends to it today, which is what makes the cap
	// the cheap half of the fix.
	return b[:end:end], name, nil
}

// AppendResponse encodes m onto dst and returns the extended slice.
func (l Layout) AppendResponse(dst []byte, m *Response) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Type)
	dst = binary.LittleEndian.AppendUint32(dst, m.Sender)
	dst = binary.LittleEndian.AppendUint32(dst, m.Receiver)
	return appendFields(dst, []field{
		{"ephemeral", m.Ephemeral, l.responseEphemeralSize()},
		{"empty", m.Empty, l.emptySize()},
		{"mac1", m.MAC1, l.MACSize},
		{"mac2", m.MAC2, l.MACSize},
	})
}

// ParseResponse decodes a response of exactly ResponseSize bytes.
func (l Layout) ParseResponse(b []byte) (*Response, error) {
	if want := l.ResponseSize(); len(b) != want {
		return nil, fmt.Errorf("response is %d bytes, layout wants %d: %w", len(b), want, ErrSize)
	}

	owned := make([]byte, len(b))
	copy(owned, b)

	m := &Response{
		Type:     binary.LittleEndian.Uint32(owned[0:4]),
		Sender:   binary.LittleEndian.Uint32(owned[4:8]),
		Receiver: binary.LittleEndian.Uint32(owned[8:12]),
	}
	off := 12
	m.Ephemeral, off = cut(owned, off, l.responseEphemeralSize())
	m.Empty, off = cut(owned, off, l.emptySize())
	m.MAC1, off = cut(owned, off, l.MACSize)
	m.MAC2, _ = cut(owned, off, l.MACSize)
	return m, nil
}

// CookieReply is a cookie reply message.
//
// Nonce and Cookie are slices for the same reason the handshake messages'
// fields are: their lengths come from the suite. Under AES-256-GCM they are 16
// and 48 bytes, and under ChaCha20-Poly1305, whose nonce is 12 and which has no
// 16-byte variant, 12 and 48.
type CookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    []byte
	Cookie   []byte
}

// CookieReplyReceiver reads the receiver index out of an encoded cookie reply.
//
// Type and Receiver sit at the same offsets under every suite, which is what
// lets a receiver identify the peer before it knows how the rest of the message
// is framed. The index is unauthenticated and is used only to find a candidate
// peer. What authenticates the reply is decrypting it under that peer's suite,
// with the mac1 the peer last sent as additional data.
func CookieReplyReceiver(b []byte) (uint32, bool) {
	if len(b) < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[4:8]), true
}

// AppendCookieReply encodes m onto dst and returns the extended slice.
func (l Layout) AppendCookieReply(dst []byte, m *CookieReply) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, m.Type)
	dst = binary.LittleEndian.AppendUint32(dst, m.Receiver)
	return appendFields(dst, []field{
		{"nonce", m.Nonce, l.CookieNonceSize},
		{"cookie", m.Cookie, l.CookieSize() + l.AEADOverhead},
	})
}

// ParseCookieReply decodes a cookie reply of exactly CookieReplySize bytes.
//
// The length check is exact, as the handshake messages' are. A reply of
// another length was framed under another suite, and the peer this one names
// is not using that suite.
func (l Layout) ParseCookieReply(b []byte) (*CookieReply, error) {
	if want := l.CookieReplySize(); len(b) != want {
		return nil, fmt.Errorf("cookie reply is %d bytes, layout wants %d: %w", len(b), want, ErrSize)
	}

	owned := make([]byte, len(b))
	copy(owned, b)

	m := &CookieReply{
		Type:     binary.LittleEndian.Uint32(owned[0:4]),
		Receiver: binary.LittleEndian.Uint32(owned[4:8]),
	}
	off := 8
	m.Nonce, off = cut(owned, off, l.CookieNonceSize)
	m.Cookie, _ = cut(owned, off, l.CookieSize()+l.AEADOverhead)
	return m, nil
}
