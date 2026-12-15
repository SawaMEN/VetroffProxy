# Stable dependency upgrade baseline — 2026-12-15

Prefer the latest stable and supported upstream releases, pinned by version and
verified checksums. Upgrade native/runtime dependencies in compatible sets.

| Component | Existing | Stable target |
| --- | --- | --- |
| Go | 1.26.12 | 1.27.5 |
| quic-go | 0.64.0 | 0.66.0 |
| coder/websocket | 1.8.15 | 1.8.16 |
| golang.org/x/net | 0.64.0 | 0.65.0 |
| golang.org/x/sys | 0.50.0 | 0.51.0 |
| golang.org/x/crypto | 0.60.0 | 0.61.0 |
| golang.org/x/text | 0.44.0 | 0.45.0 |
| CIRCL | 1.6.5 | 1.6.5 |
| QPACK | 0.6.0 | 0.6.0 |

This branch updates the Go module baseline and the main core, release,
security and native integration workflow toolchain pins. Go module versions
and checksums still require synchronization. Resolve and verify module checksums with official Go tooling.
Review standard-library crypto/mldsa before replacing CIRCL. Review Neqo,
NSS, Gecko, Rust, Android NDK and build actions independently, preserving
compatible revisions and lockfiles. Do not merge before native and core CI.

REALITY remains unimplemented; a toolchain upgrade alone is not interoperability.

Sources: https://go.dev/dl/ and https://pkg.go.dev/ .

## Native and build components

| Component | Existing | Stable target / status |
| --- | --- | --- |
| Rust (Neqo bridge) | 1.99.1 | 1.100.1 — updated |
| actions/checkout (primary test) | v4 | v7.0.1 — updated |
| actions/setup-go (primary test) | v5 | v7.1.0 — updated |
| actions/upload-artifact | v4 in release | v7.0.2 — pending |
| actions/download-artifact | v4 in release | v8.0.2 — pending |
| NSS | pinned per build | 3.135 — review compatibility |
| Neqo | pinned source revisions | v0.37.0 — review compatibility |

Dependabot configuration covers the root and two consumer Go modules and
GitHub Actions. It requests reviewed PRs, not automatic production merges.
Version updates for Rust dependencies and the Mozilla/Android native stack
remain separate compatibility work; keep their source revisions and lockfiles
consistent. Review every CI job, including cross-platform artifacts.

Additional upstream sources:
- https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/
- https://github.com/actions/checkout/releases/tag/v7.0.1
- https://github.com/actions/setup-go/releases/tag/v7.1.0
- https://github.com/actions/upload-artifact/releases/tag/v7.0.2
- https://github.com/actions/download-artifact/releases/tag/v8.0.2
- https://source.firefox.dev/docs/security/nss/releases/nss_3_135.html
- https://github.com/mozilla/neqo/releases/tag/v0.37.0

The dependency-refresh workflow resolves exact target versions using Go's public
checksum database and exports a reviewable patch for the root and consumer
modules. It uses read-only repository permissions and never commits or merges
changes automatically. Core and consumer tests run against the resolved graph.
Core release, security and selected native workflows now use the updated GitHub
checkout, setup-go and artifact actions where applicable. Remaining workflows
and artifact interoperability still need review.

Go 1.27 HTTP/2 can detach connection dials from the initiating request's
cancellation. WSS/XHTTP now explicitly retain the setup cancellation signal
until the carrier is established, while established multiplexed connections
retain their independent lifetime. Existing setup-timeout regression tests
remain unchanged. The new cancellation unit tests and full CI must pass before
this branch is merged.

The quic-go v0.66.0 qlog API separates ParametersRestored from ParametersSet
and exposes optional HTTP/3 SETTINGS as int64 values with -1 meaning absent.
The existing loopback diagnostic consumers are updated for this API. The wire
capture's existing boolean JSON fields remain boolean; absent settings remain
omitted. No new capture features or changes to the protocol's wire format.

The independent HTTP/3 reverse-half-close fixture explicitly flushes the 200
response before writing or finishing the hijacked stream, as required by
quic-go v0.66.0. Tests for absent and explicit false/true HTTP/3 settings
use the upstream -1 sentinel. Existing half-close acceptance criteria remain.
