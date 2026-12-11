# wolfGuard-Go: crypto-agile [WireGuard](https://www.wireguard.com/) in Go

A userspace WireGuard daemon with a selectable cryptographic suite. Stock
WireGuard hardcodes Curve25519 + BLAKE2s + ChaCha20-Poly1305. wolfGuard-Go also
runs FIPS-approved suites on NIST P-256, HKDF-SHA-256/384 and AES-256-GCM. The
suite travels by name in the handshake, so peers agree on it with no prior
negotiation. Cryptography comes from [wolfSSL](https://www.wolfssl.com/)
(`libwolfssl`), not Go's standard library.

## Usage

```
$ wolfguard-go wg0            # create wg0, fork into the background
$ wolfguard-go -f wg0         # run in the foreground instead
$ ip link del wg0             # remove the interface
```

On systems that cannot remove an interface directly, delete the control socket
instead: `rm -f /var/run/wireguard/wg0.sock`.

Keys, peers, endpoints, allowed IPs and preshared keys are configured with
[`wg(8)`](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8) and `ip(8)`,
exactly as with stock WireGuard:

```
$ wg set wg0 private-key ./private-key listen-port 51820 \
      peer <PUBLIC-KEY> allowed-ips 10.0.0.2/32 endpoint 198.51.100.2:51820
$ ip address add 10.0.0.1/24 dev wg0
$ ip link set up dev wg0
```

Set `LOG_LEVEL=debug` (or `error`, `silent`) for logging. With no suite
configured, the device runs the deployed FIPS suite and interoperates like any
WireGuard peer that speaks it.

## Suites

A suite names a key exchange, a key-derivation hash, and an AEAD. Two suites
are frozen: they carry no name on the wire and every device accepts them.

| Suite | Key exchange | Hash | AEAD |
|---|---|---|---|
| `Noise_IKpsk2_SECP256R1_AesGcm_SHA256` | P-256 | SHA-256 | AES-256-GCM |
| `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | Curve25519 | BLAKE2s | ChaCha20-Poly1305 |

The first is wolfGuard's deployed FIPS suite and the default. The second is
stock WireGuard's suite and is absent from a default build (see *Building*).

Any other suite is a dynamic name: a leading colon and three primitives.

```
:P-256:HKDF-SHA-384:AEAD_AES_256_GCM
```

The default build offers these primitives:

| Field | Values |
|---|---|
| Key exchange | `P-256`, `P-256+ML-KEM-512` |
| Hash | `HKDF-SHA-256`, `HKDF-SHA-384` |
| AEAD | `AEAD_AES_256_GCM` |

`P-256+ML-KEM-512` is the post-quantum key exchange; see *Post-quantum*. A
`stockinterop` build adds `X25519`, `HKDF-BLAKE2S-256` and
`AEAD_CHACHA20_POLY1305`.

A device's static key is on one curve, so one interface serves one curve: run
separate interfaces for P-256 and Curve25519. A suite must be accepted before a
device initiates with it or pins a peer to it.

## Selecting a suite

Four keys on the control socket at `/var/run/wireguard/<interface>.sock`
configure suites. `wg(8)` does not set them.

| Key | Scope | Effect |
|---|---|---|
| `accept_suite=<name>` | device | serve this suite |
| `unaccept_suite=<name>` | device | stop serving it |
| `local_suite=<name>` | device | the suite this device initiates with |
| `suite=<name>` | peer | pin one peer to an accepted suite |

```
$ printf 'set=1\naccept_suite=:P-256:HKDF-SHA-384:AEAD_AES_256_GCM\nlocal_suite=:P-256:HKDF-SHA-384:AEAD_AES_256_GCM\n\n' \
      | nc -U -q1 /var/run/wireguard/wg0.sock
errno=0
```

## Interoperability

- A default (FIPS) build interoperates with any wolfGuard peer, userspace or
  kernel, on a shared P-256 suite. It does not interoperate with stock
  WireGuard.
- A `stockinterop` build also interoperates with stock WireGuard on
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`.

## Post-quantum

wolfGuard-Go is post-quantum confidential today: set a preshared key.

```
$ wg set wg0 peer <PUBLIC-KEY> preshared-key ./psk
```

A network adversary can record your encrypted traffic now and keep it, waiting
for a quantum computer able to break the public-key mathematics that WireGuard
uses to agree a session key. This is called harvest-now, decrypt-later: the
Diffie-Hellman exchange at the start of each handshake (Curve25519 or P-256) is
the part a quantum computer eventually defeats, and when it does, everything the
adversary stored becomes readable.

A preshared key closes that window. It is a 32-byte secret you share with a peer
out of band, and wolfGuard mixes it into every handshake. Quantum computers do
not meaningfully weaken a secret that size, so an adversary who has recovered
every Diffie-Hellman value is still missing an input the session key cannot be
derived without. The key is never sent on the wire, and if the two ends disagree
the handshake is refused rather than proceeding unprotected. This works on any
suite, with no change to the wire format.

This is confidentiality, not authentication: a quantum adversary could still
impersonate a peer, but cannot read traffic it recorded.

To avoid distributing and rotating preshared keys by hand, run a WireGuard
preshared-key orchestrator that performs its own post-quantum key exchange and
sets and rolls the key for you. The protection above is unchanged; the
orchestrator only removes the manual key management.

For post-quantum protection without a preshared key, use the hybrid suite
`:P-256+ML-KEM-512:HKDF-SHA-256:AEAD_AES_256_GCM`. It adds an ML-KEM-512 key
encapsulation to the ephemeral exchange, so a session is confidential if either
P-256 or ML-KEM holds. P-256 still does authentication, so this is post-quantum
confidentiality, not authentication, the same guarantee the preshared key gives.
Select it with `accept_suite` and `local_suite` as above; it is a FIPS-approved
build (ML-KEM is FIPS 203). In this release it is implemented in wolfGuard-Go
and interoperates between wolfGuard-Go peers.

## Building

Requires a recent [Go](https://go.dev/) toolchain, a C compiler, and an
installed wolfSSL (`libwolfssl` with headers). The crypto backend is a
submodule, so clone with `--recurse-submodules`:

```
$ git clone --recurse-submodules <repository-url> wolfguard-go
$ cd wolfguard-go
$ make                              # produces ./wolfguard-go
$ make install                      # installs to $(DESTDIR)$(PREFIX)/bin
```

Already cloned without submodules? Run `git submodule update --init
--recursive` once.

| Build | Command | Suites | FIPS | wolfSSL |
|---|---|---|---|---|
| Default | `make` | P-256 (SHA-256/384, AES-256-GCM) | approved primitives only | standard, or FIPS-validated for a FIPS deployment |
| Stock interop | `go build -tags stockinterop` | adds the stock Curve25519 suite | no | `--enable-all-nonfips-crypto` |

The `stockinterop` build is not a FIPS build and must not be shipped as one.
The default build does not contain the non-approved primitives at all.

## Platforms

Userspace; runs anywhere Go and wolfSSL do. The per-OS notes concern the TUN
device, not the cryptography.

- **Linux.** Runs. The in-kernel WireGuard module is faster where available;
  this is the portable userspace option.
- **macOS.** Uses the utun driver; no sticky sockets, no fwmark. Use an
  interface name of `utun[0-9]+`, or `utun` to let the kernel choose (written
  to `WG_TUN_NAME_FILE` if set).
- **Windows.** Runs, but prefer the [Windows
  app](https://git.zx2c4.com/wireguard-windows/about/), which uses this as a
  module.
- **FreeBSD.** Runs; no sticky sockets. Fwmark maps to `SO_USER_COOKIE`.
- **OpenBSD.** Runs; no sticky sockets. Fwmark maps to `SO_RTABLE`. Use a
  `tun[0-9]+` name, or `tun` to let the program choose (written to
  `WG_TUN_NAME_FILE` if set).

## License

A fork of [wireguard-go](https://git.zx2c4.com/wireguard-go/); the original
license applies.

    Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.

    Permission is hereby granted, free of charge, to any person obtaining a copy of
    this software and associated documentation files (the "Software"), to deal in
    the Software without restriction, including without limitation the rights to
    use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
    of the Software, and to permit persons to whom the Software is furnished to do
    so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.
