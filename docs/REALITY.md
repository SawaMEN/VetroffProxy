# REALITY transport proposal (not implemented)

This is a separate planned security mode, not a renaming of Auto TLS.
Existing standard TLS, local certificates, and connection profiles remain
unchanged. No UI, panel, or external application changes are in scope.

## Current implementation

The internal/realityidentity package generates X25519 key pairs and random
identifiers using the Go standard library. It is not wired into the runtime.
Do not advertise REALITY in supported capabilities until interoperability
tests pass. No configuration is silently accepted as ordinary TLS.

## Integration constraints

- The upstream XTLS/REALITY library provides the server-side handshake.
  Its client counterpart is implemented in Xray-core. Evaluate a separately
  maintained adapter and pin reviewed versions before incorporating dependencies.
- The upstream source is MPL-2.0; preserve applicable file-level licensing,
  notices and source availability. VetroffProxy's existing MIT files remain
  separate. No upstream source has been copied in this initial stage.
- The standard net/http ServeTLS path uses crypto/tls connections; an alternative
  connection type needs a deliberate transport adapter and ALPN handling.
- Initial compatibility testing should use an operator-controlled test endpoint,
  loopback or isolated fixtures. Do not treat QUIC/H3, NSS or Necko support as
  implied by a successful TCP handshake.
- Authenticate the server before proxy credentials or application data are sent.
  No unauthenticated downgrade or acceptance of unverified certificates.
- Private keys stay on the server. Public keys and connection metadata are
  provisioned over an authenticated channel.

## Acceptance gates

1. Review the dependency versions and licensing.
2. Implement and test the server and client handshake adapters.
3. Validate versioned configuration with incompatible combinations rejected.
4. Verify TCP carrier interoperability and fail-closed authentication tests.
5. Verify cancellation, deadlines, resource limits and regression tests.
6. Document supported carriers and publish CI evidence before enabling the mode.

Upstream references:
- https://github.com/XTLS/REALITY
- https://github.com/XTLS/Xray-core/tree/main/transport/internet/reality
