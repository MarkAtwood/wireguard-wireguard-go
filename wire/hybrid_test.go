package wire

import (
	"bytes"
	"errors"
	"testing"
)

// hybridLayout is the P-256+ML-KEM-512 layout: a 65-byte P-256 point plus the
// KEM's 800-byte encapsulation key in the initiation and its 768-byte
// ciphertext in the response. It is the first layout whose initiation and
// response ephemeral fields differ in length. The numbers are from
// DESIGN-2026-pq-hybrid-mlkem.md.
var hybridLayout = Layout{
	PublicKeySize:              65,
	EphemeralKEMEncapSize:      800,
	EphemeralKEMCiphertextSize: 768,
	AEADOverhead:               16,
	MACSize:                    32,
	CookieNonceSize:            16,
}

func TestHybridSizesAndAsymmetry(t *testing.T) {
	if got := hybridLayout.InitiationSize(); got != 1046 {
		t.Errorf("initiation size = %d, want 1046", got)
	}
	if got := hybridLayout.ResponseSize(); got != 925 {
		t.Errorf("response size = %d, want 925", got)
	}
	// The whole point of this layout: the ephemeral field is a different
	// length in the two messages. A layout that framed them equal (as every
	// pure-DH suite does, and as the old single PublicKeySize forced) would
	// mis-slice one direction.
	if hybridLayout.initiationEphemeralSize() == hybridLayout.responseEphemeralSize() {
		t.Fatal("initiation and response ephemeral fields are equal; the KEM asymmetry is lost")
	}
	if got := hybridLayout.initiationEphemeralSize(); got != 865 {
		t.Errorf("initiation ephemeral = %d, want 865 (65 point + 800 encap key)", got)
	}
	if got := hybridLayout.responseEphemeralSize(); got != 833 {
		t.Errorf("response ephemeral = %d, want 833 (65 point + 768 ciphertext)", got)
	}
	// MAC offsets follow from the totals; a wrong ephemeral size would move
	// them off the real fields.
	if got := hybridLayout.InitiationMAC1Offset(); got != 982 {
		t.Errorf("initiation mac1 offset = %d, want 982", got)
	}
	if got := hybridLayout.InitiationMAC2Offset(); got != 1014 {
		t.Errorf("initiation mac2 offset = %d, want 1014", got)
	}
	if got := hybridLayout.ResponseMAC1Offset(); got != 861 {
		t.Errorf("response mac1 offset = %d, want 861", got)
	}
	if got := hybridLayout.ResponseMAC2Offset(); got != 893 {
		t.Errorf("response mac2 offset = %d, want 893", got)
	}
}

func TestHybridInitiationRoundTrips(t *testing.T) {
	// Distinct byte patterns per field so a mis-slice shows as a wrong value,
	// not a coincidental match.
	m := &Initiation{
		Type:      1,
		Sender:    0x11223344,
		Ephemeral: bytes.Repeat([]byte{0xE1}, hybridLayout.initiationEphemeralSize()),
		Static:    bytes.Repeat([]byte{0x57}, hybridLayout.staticSize()),
		Timestamp: bytes.Repeat([]byte{0x7A}, hybridLayout.timestampSize()),
		MAC1:      bytes.Repeat([]byte{0x01}, hybridLayout.MACSize),
		MAC2:      bytes.Repeat([]byte{0x02}, hybridLayout.MACSize),
	}
	packet, err := hybridLayout.AppendInitiation(nil, m)
	if err != nil {
		t.Fatalf("AppendInitiation: %v", err)
	}
	if len(packet) != 1046 {
		t.Fatalf("encoded initiation is %d bytes, want 1046", len(packet))
	}

	got, err := hybridLayout.ParseInitiation(packet)
	if err != nil {
		t.Fatalf("ParseInitiation: %v", err)
	}
	if got.Sender != m.Sender {
		t.Errorf("sender = %#x, want %#x", got.Sender, m.Sender)
	}
	if !bytes.Equal(got.Ephemeral, m.Ephemeral) || len(got.Ephemeral) != 865 {
		t.Errorf("ephemeral round trip wrong: len %d", len(got.Ephemeral))
	}
	if !bytes.Equal(got.Static, m.Static) {
		t.Error("static field did not round trip")
	}
	if !bytes.Equal(got.Timestamp, m.Timestamp) {
		t.Error("timestamp field did not round trip")
	}
	if !bytes.Equal(got.MAC1, m.MAC1) || !bytes.Equal(got.MAC2, m.MAC2) {
		t.Error("mac fields did not round trip")
	}
}

func TestHybridResponseRoundTrips(t *testing.T) {
	m := &Response{
		Type:      2,
		Sender:    0x55667788,
		Receiver:  0x99AABBCC,
		Ephemeral: bytes.Repeat([]byte{0xE2}, hybridLayout.responseEphemeralSize()),
		Empty:     bytes.Repeat([]byte{0x00}, hybridLayout.emptySize()),
		MAC1:      bytes.Repeat([]byte{0x03}, hybridLayout.MACSize),
		MAC2:      bytes.Repeat([]byte{0x04}, hybridLayout.MACSize),
	}
	packet, err := hybridLayout.AppendResponse(nil, m)
	if err != nil {
		t.Fatalf("AppendResponse: %v", err)
	}
	if len(packet) != 925 {
		t.Fatalf("encoded response is %d bytes, want 925", len(packet))
	}

	got, err := hybridLayout.ParseResponse(packet)
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if !bytes.Equal(got.Ephemeral, m.Ephemeral) || len(got.Ephemeral) != 833 {
		t.Errorf("ephemeral round trip wrong: len %d", len(got.Ephemeral))
	}
	if got.Receiver != m.Receiver || got.Sender != m.Sender {
		t.Error("index fields did not round trip")
	}
}

// TestHybridRejectsAPlainEphemeral guards the mis-slice this layout exists to
// prevent: a 65-byte ephemeral (what a pure-DH suite would send) in a hybrid
// frame is the wrong length and must be refused, not accepted and padded.
func TestHybridRejectsAPlainEphemeral(t *testing.T) {
	m := &Initiation{
		Type:      1,
		Ephemeral: bytes.Repeat([]byte{0xE1}, 65), // a plain P-256 point, too short here
		Static:    bytes.Repeat([]byte{0x57}, hybridLayout.staticSize()),
		Timestamp: bytes.Repeat([]byte{0x7A}, hybridLayout.timestampSize()),
		MAC1:      bytes.Repeat([]byte{0x01}, hybridLayout.MACSize),
		MAC2:      bytes.Repeat([]byte{0x02}, hybridLayout.MACSize),
	}
	if _, err := hybridLayout.AppendInitiation(nil, m); !errors.Is(err, ErrFieldLength) {
		t.Errorf("AppendInitiation(plain ephemeral) = %v, want ErrFieldLength", err)
	}

	// And a response-length ephemeral (833) is wrong in an initiation (865).
	full := hybridLayout.InitiationSize() - (865 - 833)
	if _, err := hybridLayout.ParseInitiation(make([]byte, full)); !errors.Is(err, ErrSize) {
		t.Errorf("ParseInitiation(response-sized) = %v, want ErrSize", err)
	}
}
