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

// go-wolfssl is pinned as the third_party/go-wolfssl submodule, at commit
// 219c965 of branch pinned-for-wolfguard on github.com/MarkAtwood/wolfssl-go-wolfssl.
// That branch is master plus a commit fixing kyber.go to include wc_mlkem.h,
// a commit building against a current wolfSSL, and a commit letting a
// zero-length ChaCha20-Poly1305 update advance the AEAD state, without which
// no empty payload can be authenticated and so no keepalive can be sent.
// Reconciling the fork with upstream is tracked separately; see the bead.
//
// The submodule, not this comment, is the record of which revision that is:
// the gitlink pins the exact commit and .gitmodules pins the URL, so
// `git clone --recurse-submodules` reproduces the build on any machine. The
// replace still names a directory because go cannot replace a module with a
// fork whose own go.mod declares the upstream path; the directory is now
// inside the tree rather than one developer's home.
replace github.com/wolfssl/go-wolfssl => ./third_party/go-wolfssl
