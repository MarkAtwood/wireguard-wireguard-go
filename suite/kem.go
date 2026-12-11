package suite

import "strings"

// KEM is a key-encapsulation mechanism, which is how a post-quantum primitive
// such as ML-KEM joins a suite. It is asymmetric where KEX is symmetric, and
// that difference is the whole reason it is a separate interface.
//
// A Diffie-Hellman KEX gives both ends a shared secret from their own private
// key and the other's public key, computable by either. A KEM does not: one
// end publishes an encapsulation key, the other encapsulates to it to produce
// a ciphertext and a shared secret, and only the holder of the matching
// decapsulation key can recover that secret from the ciphertext. The
// encapsulation key and the ciphertext differ in size and role, so a KEM
// cannot be driven through SharedSecret.
//
// A KEM is used only in the ephemeral exchange of a hybrid suite (see the
// Ephemeral field of Suite and DESIGN-2026-pq-hybrid-mlkem.md). It never
// carries identity: the authenticated static operations stay a classical KEX,
// because standing in a KEM for them would change authentication, not just its
// sizes.
type KEM interface {
	// EncapsulationKeySize is the wire length of the public key an initiator
	// sends. CiphertextSize is the wire length of what a responder sends back.
	// They are not equal.
	EncapsulationKeySize() int
	CiphertextSize() int
	// SharedSecretSize is the length of the secret both ends derive.
	SharedSecretSize() int

	// GenerateKey makes an ephemeral keypair. The encapsulation key ek is sent
	// on the wire; the decapsulation key dk is kept for Decapsulate and never
	// transmitted. Both are key material and the caller wipes dk after use.
	GenerateKey() (dk, ek []byte, err error)

	// Encapsulate produces a ciphertext and shared secret for a peer's
	// encapsulation key. The ciphertext goes on the wire; the shared secret is
	// mixed into the chain and then wiped.
	Encapsulate(ek []byte) (ciphertext, ss []byte, err error)

	// Decapsulate recovers the shared secret from a ciphertext and the
	// decapsulation key kept from GenerateKey.
	Decapsulate(dk, ciphertext []byte) (ss []byte, err error)
}

// kemByName is the KEM dispatch table, the KEM analogue of kexByName. It is
// guarded by the same tablesMu and populated the same way: a backend registers
// its implementations at init, and a name with no entry is not in the binary.
var kemByName = map[string]KEM{}

// RegisterKEM installs a KEM implementation under a canonical public name,
// replacing any previous one, exactly as RegisterKEX does for a KEX. A FIPS
// build registers ML-KEM-512 here; a build that registers none cannot resolve
// a hybrid suite that needs one.
func RegisterKEM(name string, k KEM) {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	kemByName[name] = k
}

// hybridKEX is the marker byte between the classical and post-quantum halves of
// a hybrid key-exchange name, for example the '+' in "P-256+ML-KEM-512". It is
// the one the handshake-name grammar already permits and reserves for hybrids.
const hybridKEX = "+"

// splitKEX separates a key-exchange name into its classical and post-quantum
// halves. A plain name has no post-quantum half and pq is empty. A hybrid names
// both: "P-256+ML-KEM-512" splits into "P-256" and "ML-KEM-512".
//
// Only one '+' is meaningful: a hybrid is one classical KEX and one KEM, so a
// name with more than one is rejected by returning ok false, which Resolve
// turns into ErrUnknownKEX. The classical half does the authenticated static
// operations; the post-quantum half is a KEM used only for ephemeral secrecy.
func splitKEX(name string) (classical, pq string, ok bool) {
	switch strings.Count(name, hybridKEX) {
	case 0:
		return name, "", true
	case 1:
		i := strings.Index(name, hybridKEX)
		classical, pq = name[:i], name[i+1:]
		if classical == "" || pq == "" {
			return "", "", false
		}
		return classical, pq, true
	default:
		return "", "", false
	}
}
