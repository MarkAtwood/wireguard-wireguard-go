module golang.zx2c4.com/wireguard

go 1.20

require (
	golang.org/x/crypto v0.13.0
	golang.org/x/net v0.15.0
	golang.org/x/sys v0.12.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	gvisor.dev/gvisor v0.0.0-20230927004350-cbd86285d259
)

require (
	github.com/google/btree v1.0.1 // indirect
	github.com/wolfssl/go-wolfssl v0.0.0
	golang.org/x/time v0.0.0-20220210224613-90d013bbcef8 // indirect
)

// go-wolfssl is vendored in third_party/go-wolfssl, not pulled as a module.
// wolfGuard-go needs ML-KEM bindings (kyber.go) and a few fixes -- the SHA-384
// HMAC id, building against a current wolfSSL, and a zero-length
// ChaCha20-Poly1305 update that advances the AEAD state so keepalives
// authenticate -- that are not yet in wolfSSL/go-wolfssl master. Vendoring
// keeps the tree self-contained: no submodule, no dependency on any personal
// fork. Folding these bindings back into wolfSSL/go-wolfssl master is tracked
// as WOLFGUARD-AGILITY-gll1; once released there, this replace can point at the
// published module instead.
replace github.com/wolfssl/go-wolfssl => ./third_party/go-wolfssl
