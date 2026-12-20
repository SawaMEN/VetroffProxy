# Android ARM64-v8a distribution

On each new published VetroffProxy release, `.github/workflows/android-arm64.yml`
builds a standalone Android ARMv8 64-bit AAR via gomobile and attaches:

- `vetroff_VERSION_android_arm64-v8a.aar`
- `vetroff_VERSION_android_arm64-v8a-sources.jar`
- `SHA256SUMS-android-arm64-v8a`

CI additionally uploads the AAR as a workflow artifact for main and relevant
pull requests. Prior Linux-only releases are **not** retroactively modified.
The standard AAR uses the Go transport backend. For NSS, Neqo, REALITY and the
combined SDK/TUN bindings, see [Android Mozilla](ANDROID_MOZILLA.md).

## Kotlin

Add the verified AAR to your app's Android dependencies. It contains one
`jni/arm64-v8a/libgojni.so` binary and generated Java/Kotlin-compatible
bindings (minimum Android API 24). Use the generated `com.vetroff.androidsdk`
package:

```kotlin
val session = Androidsdk.newSession(vetroffShareLink)
try {
    val port = session.startSOCKS()
    // Connect a SOCKS-aware client to 127.0.0.1:port.
} finally {
    session.stop()
}
```

The share link contains secrets. Do not log it. The SOCKS5 listener is limited
to localhost and does not require authentication, so the host should treat
it as private to the process/device. The Android host is responsible for
TUN capture, DNS/routing and excluding the **outer VetroffProxy sockets**
from its own VPN tunnel. The host configures VpnService. Use `newProtectedSession(link, protector)` to
pass Android's `protect(fd)` result to the SDK for every carrier socket.

Other bindings: `statusJSON()` (aggregate local stats), `lastError()`
(fixed diagnostic label), `notifyNetworkChange()`, `stop()`.
For actual Java names inspect `classes.jar` in the AAR.

### Optional H2 fallback for a Go H3 link

With the v0.1.4 SDK, a host can explicitly enable H2 on the same origin when
the QUIC handshake times out or UDP is unreachable. The link must select
`h3-connect` or `h3-post`. Use a server with both transports on the same port.

```kotlin
val session = Androidsdk.newCompatibleSessionWithH2Fallback(
    vetroffShareLink, 1, 1, "vetroff-draft-0", 64, 2000
)
```

The last two arguments set the session limit and QUIC handshake timeout in
milliseconds (100–10000, or 0 for 2000). Call `notifyNetworkChange()` after
a confirmed network change to clear the 30-second cooldown. Existing streams
stay on their original carrier. No request is retried on H2 after dispatch.
Previous constructors keep their original defaults.

### Module compatibility (schema 1)

Before creating a session, a host can call `moduleInfoJSON()` to inspect the
loaded module contract, SDK schema, supported wire versions and runtime metadata.
`checkCompatibility(1, 1, "vetroff-draft-0")` rejects mismatched expectations.
`newCompatibleSession(link, 1, 1, "vetroff-draft-0")` combines that check with
session construction. Existing `newSession(link)` callers remain supported.
For a host with a resource budget, `newCompatibleSessionWithLimit(link, 1, 1,
"vetroff-draft-0", 32)` sets the combined connection/pending limit. The new
constructor accepts 1–4096; older constructors retain their defaults. This
is not a byte-rate limit or a guarantee of maximum process RSS.
These checks do not establish remote compatibility; strict peer negotiation
is governed by the connection profile. Verify the release artifact before
loading native code. A closed session is not reusable; construct a new one.
Concurrent stop calls wait for backend cleanup and the SOCKS worker to exit.
The internal backend interface currently has only the Go implementation.
This AAR is not a dynamically installable plugin by itself.

**VetrOFF Client already embeds VetroffProxy inside its sing-box Go kernel.**
Do not also load this standalone AAR into that client: it would duplicate Go
runtimes and networking layers. The AAR is for independent Android apps.
For VetrOFF Client, publish a rebuilt *hiddify-core.aar* with the SDK integrated.

CI pins Go from `go.mod`, Android NDK and gomobile revision. It checks the
ARM64 ELF architecture, Java API, computes SHA-256 and attests the release AAR.
Real Android VPN connection tests still require a device/emulator.

## External Java API compilation gate

The Android AAR workflow also compiles
`android/consumer-smoke/ModuleApiSmoke.java` against the generated
`classes.jar` and the Android platform API. The fixture exercises the legacy
constructor, versioned constructor, bounded constructor, status and lifecycle
method signatures. Missing or incompatible bindings fail compilation before
the AAR can be published. This is a compile-only check, not an Android device
test or validation of VPN connectivity.

## Lifecycle snapshot

`session.lifecycleJSON()` returns an atomic local state, SOCKS port (zero
when unavailable), and a fixed diagnostic label. States are idle, running,
stopping, stopped and failed. Running describes the local listener only,
not remote reachability. An unexpected listener exit closes its socket and
sets a diagnostic even if the backend returned nil. A successful restart
clears the previous diagnostic. Existing status and stop methods remain.

The adaptive factory also provides `statusJSON()`, a local diagnostic
snapshot of the last selected carrier, both candidate scores and sample
counts, freshness and the network generation. It contains no profile data.
An idle factory has not necessarily established any connection.
