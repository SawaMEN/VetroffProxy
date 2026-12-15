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

This initial change updates the Go module baseline and primary test workflow.
Other workflow toolchain pins, module versions and checksums still require
synchronization. Resolve and verify module checksums with official Go tooling.
Review standard-library crypto/mldsa before replacing CIRCL. Review Neqo,
NSS, Gecko, Rust, Android NDK and build actions independently, preserving
compatible revisions and lockfiles. Do not merge before native and core CI.

REALITY remains unimplemented; a toolchain upgrade alone is not interoperability.

Sources: https://go.dev/dl/ and https://pkg.go.dev/ .
