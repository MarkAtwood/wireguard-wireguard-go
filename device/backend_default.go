//go:build !stockinterop

package device

import "golang.zx2c4.com/wireguard/suitewolf"

// registerSuiteBackends installs the cryptography this build carries.
//
// This is the default build and it is unchanged: wolfCrypt's FIPS-approved
// primitives and nothing else. X25519, BLAKE2s and ChaCha20-Poly1305 are not
// merely unused here, they are not in the binary, because the package that
// implements them is not imported. That is the property wolfGuard's FIPS claim
// rests on, and it is stronger than any runtime refusal could be.
//
// A build that must reach stock WireGuard is built with -tags stockinterop.
// See backend_stockinterop.go, and "Speaking stock WireGuard" in
// DESIGN-2026-runtime-multisuite.md.
func registerSuiteBackends() {
	suitewolf.Register()
}
