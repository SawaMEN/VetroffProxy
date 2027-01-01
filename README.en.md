# VetroffProxy

[Русский](README.md)

TCP and UDP over HTTPS. The client exposes SOCKS5; the server forwards traffic.
VetroffProxy is an embeddable protocol core, not a standalone VPN client.
The Go SDK is the primary interface; the `vetroff` CLI is a process adapter.
The host owns TUN, routing, DNS, UI and VPN permissions. The diagnostic APK 0.15 is a local test fixture in `experiments/necko-bootstrap/`, not a VPN client or a shipped SDK component. The separate obsolete 0.5 diagnostic APK build is removed. Android libraries and experimental Necko adapters remain.

## Quick start

Use matching client and server builds. The original v0.1.0 archives from before
the namespace cleanup are incompatible with main; check the source commit in the release notes.

For application embedding, use the Go SDK directly; no CLI or TUN helper is needed.
New [Releases](https://github.com/SawaMEN/VetroffProxy/releases) publish only the full Linux `vetroff_VERSION_linux_ARCH.tar.gz` archive with NSS/Necko. Separate `_go.tar.gz` packages are no longer published.

For Linux/amd64, use the Mozilla build from `main` with Go 1.27.5+, CGO and the [NSS and Neqo build dependencies](docs/DEVELOPMENT.md).

```sh
python3 scripts/build_neqo.py
. rust/neqo-bridge/target/vetroff-build/env.sh
go build -tags nss,neqo,mozilla -o vetroff ./cmd/vetroff
./vetroff version --json
```

Check for `build_flavor` set to `mozilla`, with only `nss` in `tls_backends` and only `neqo` in `quic_backends`. Untagged builds retain Go TLS and quic-go for compatibility. Continue with [server and client setup](docs/START.md) (Russian).

## Features

- [TCP and QUIC congestion control](docs/CONGESTION.md) for each sender, including three BBR profiles, Brutal with optional loss compensation and Vegas over QUIC. Run `./vetroff congestion --lang en` for availability and recommendations.
- HTTP/2, HTTP/3, WebSocket and XHTTP. The Go client supports optional pre-request H2 fallback for H3.
- [VAT](docs/VAT.md) keeps a TCP session on a shared Bond Hub when switching between HTTP/3 and HTTP/2. One server listening on the same TCP and UDP port is sufficient.
- UDP, multiple nodes, Bonding and SOCKS5 cascades. See [combined modes and upgrade order (Russian)](docs/COMBINATIONS.md).
- The Mozilla client and server use NSS for TCP and Neqo for HTTP/3.
- [Android ARM64](docs/ANDROID_MOZILLA.md) combines the SDK, TUN, NSS and Neqo in one experimental AAR.
- [VPN links and QR codes](docs/REALITY.md#одна-ссылка-и-qr-для-vpn) can carry client REALITY settings and the Firefox preset in v2. Existing v1 links remain readable.
- The [Firefox 162.0.1 preset](docs/FEATURES.md#профиль-firefox-16201) is available with `--browser-profile firefox-162` for HTTP/2, XHTTP and HTTP/3 with PKI or REALITY.
- [Mozilla NSS + REALITY](docs/REALITY.md) is available in a separate experimental build for H2, XHTTP and HTTP/3. REALITY QUIC v1 requires VetroffProxy on both ends.

[Documentation](docs/README.md) · [Options](docs/FEATURES.md) · [Go SDK](docs/INTEGRATION.md)

The host application owns TUN and routing. The protocol and SDK are experimental;
a Firefox fingerprint or censorship resistance is not guaranteed.

[MIT](LICENSE)
