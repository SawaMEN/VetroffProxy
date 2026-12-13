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
Starting with v0.1.4, [Releases](https://github.com/SawaMEN/VetroffProxy/releases)
includes a compact `vetroff_VERSION_linux_ARCH_go.tar.gz` archive. It uses Go TLS/quic-go with CGO disabled. The full archive without the `_go`
suffix is only needed for the optional NSS/Necko backend.

```sh
go build -o vetroff ./cmd/vetroff
./vetroff version
```

Continue with [server and client setup](docs/START.md) (Russian).

## Features

- HTTP/2, HTTP/3, WebSocket and XHTTP. The Go client supports optional pre-request H2 fallback for H3.
- UDP, multiple nodes, Bonding and SOCKS5 cascades.
- Go TLS/quic-go; NSS and Necko in the corresponding Linux builds.

[Documentation](docs/README.md) · [Options](docs/FEATURES.md) · [Go SDK](docs/INTEGRATION.md)

The host application owns TUN and routing. The protocol and SDK are experimental;
a Firefox fingerprint or censorship resistance is not guaranteed.

[MIT](LICENSE)
