# REALITY transport proposal (not implemented)

This is a separate planned security mode, not a renaming of Auto TLS.
Existing standard TLS, local certificates, and connection profiles remain
unchanged. No UI, panel, or external application changes are in scope.

## Current implementation

The internal/realityidentity package generates X25519 key pairs and random
identifiers, ML-DSA-65 seed/verification keys, and standalone ML-KEM-768
seed/encapsulation keys. ML-DSA-65 uses CIRCL v1.6.5 (BSD-3-Clause);
X25519 and ML-KEM-768 use the Go standard library. It is not wired into the runtime.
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

## Key material API

- GenerateKeyPair / PublicKey: X25519, raw 32-byte keys in unpadded base64url.
- GenerateShortID: random 8-byte ID, 16 lowercase hex characters.
- GenerateMLDSA65 / MLDSA65VerifyKey: 32-byte private seed and 1952-byte
  verification key in unpadded base64url.
- GenerateMLKEM768 / MLKEM768EncapsulationKey: 64-byte private seed and
  1184-byte encapsulation key in unpadded base64url. This is a standalone
  FIPS 203 primitive; it is not a static REALITY configuration key.

The hybrid TLS group X25519MLKEM768 uses per-session key shares. Do not
persist these as an extra static REALITY credential. No hybrid handshake is
implemented by these helpers. Never log private seeds, keys or client secrets.

## Identity configuration boundary

ServerIdentity and ClientIdentity are separate, validated key-material types.
GenerateIdentity creates a server key and one random ID, optionally with an
ML-DSA-65 signature seed. ServerIdentity.Client derives public settings for
an authorized ID without exporting the private key or private signature seed.
Only full-length lowercase hexadecimal IDs are accepted; duplicate IDs and
low-order X25519 public keys are rejected. These are internal data structures,
not an enabled server configuration or a supported connection URI.

The current upstream REALITY main branch requires Go 1.27; the VetroffProxy
module declares Go 1.26.12. Do not silently bump the core toolchain or add an
unreviewed upstream dependency. The handshake integration remains pending.
