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

// go-wolfssl is pinned to branch pinned-for-wolfguard @ 219c965 in a dedicated
// worktree, not to ~/GIT/go-wolfssl, so builds do not drift with that clone.
// That branch is master plus a commit fixing kyber.go to include wc_mlkem.h,
// a commit building against a current wolfSSL, and a commit letting a
// zero-length ChaCha20-Poly1305 update advance the AEAD state, without which
// no empty payload can be authenticated and so no keepalive can be sent.
// Reconciling the fork with upstream is tracked separately; see the bead.
//
// The replace points at a path rather than a revision, so this comment is the
// only record of which revision that is. It was already a revision stale when
// the stock suite landed, which is how it came to be checked.
replace github.com/wolfssl/go-wolfssl => /home/langwei/WORKTREES/go-wolfssl/pinned-for-wolfguard
