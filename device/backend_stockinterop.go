//go:build stockinterop

package device

import (
	"golang.zx2c4.com/wireguard/suitewolf"
	"golang.zx2c4.com/wireguard/suitewolfstock"
)

// registerSuiteBackends installs the cryptography this build carries.
//
// This is the stock-interop build: wolfCrypt's approved primitives, plus the
// three stock WireGuard needs that are not approved. It is NOT a FIPS build
// and must not be shipped as one, because the point of the default build is
// that those three are absent from the binary rather than merely unused.
//
// Both halves come from wolfCrypt. Mark chose that on 2026-11-30 over using
// Go's standard library, which already has all three and would have needed no
// new code: one cryptographic library across every artifact we ship is worth
// more than the convenience.
//
// The library this links must actually have them, or every call returns
// NOT_COMPILED_IN at runtime. Configure wolfSSL with
// --enable-all-nonfips-crypto, or with the five options it implies. A
// non-FIPS --enable-all is enough.
//
// A device still serves only what its accept set names, and the key exchange
// is still identity, so this build does not let one device serve both a P-256
// FIPS peer and a stock X25519 peer. It lets the SAME SOURCE build an X25519
// device. See "Speaking stock WireGuard" in
// DESIGN-2026-runtime-multisuite.md.
func registerSuiteBackends() {
	suitewolf.Register()
	suitewolfstock.Register()
}
