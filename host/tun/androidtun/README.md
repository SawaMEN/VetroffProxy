# Android native TUN AAR (experimental)

The separate androidtun package shares the Linux gVisor forwarding stack
and calls the VetroffProxy SDK directly without SOCKS or root.

## Host contract

Obtain VPN consent via VpnService.prepare and run a properly declared
foreground VpnService. Configure addresses, MTU, routes and DNS. With `StartProtected`, supply a callback returning `VpnService.protect(fd)`
and arrange bootstrap DNS outside the VPN. See [the combined NSS/Neqo
AAR](../../../docs/ANDROID_MOZILLA.md) for a Kotlin example.

When using legacy `Start`, before establishing the interface, exclude the VPN application's own package with
Builder.addDisallowedApplication. Do not mix the allowed-app and
disallowed-app APIs. This avoids recapturing the SDK's transport sockets,
but also excludes all other traffic of that application. It is not
compatible with tunneling the host application's own traffic.

The native session duplicates the descriptor, sets it nonblocking and owns
only the duplicate. Keep the original ParcelFileDescriptor open; stop
the session before closing it. Never call detachFd here. Start and stop
on a worker thread. Call NotifyNetworkChange for underlying network
changes. Close both resources on revoke, shutdown and startup error.
Always-on/lockdown behavior is the host's responsibility, not Linux nftables.

Illustrative Kotlin inside a VpnService after permission and foreground
service requirements are satisfied (verify generated signatures with javap):

```kotlin
import com.vetroff.androidtun.Androidtun

val tun = Builder()
    .setSession("VetrOFF")
    .setMtu(1500)
    .setBlocking(false)
    .addAddress("198.18.0.1", 30)
    .addAddress("fd00:1822::1", 64)
    .addRoute("0.0.0.0", 0)
    .addRoute("::", 0)
    .addDnsServer("9.9.9.9")
    .addDnsServer("2620:fe::fe")
    .addDisallowedApplication(packageName)
    .establish() ?: error("VPN establishment failed")

try {
    val session = Androidtun.start(
        connectionLink, tun.fd, 1500, "9.9.9.9", "2620:fe::fe", false
    )
    // Store both session and tun until shutdown.
    // On shutdown: session.stop(), then tun.close() in finally.
} catch (e: Exception) {
    tun.close()
    throw e
}
```

Successful Start or Running is local readiness only. DNS and UDP require
compatible server support. Bond profiles are TCP-only. Do not log share
links. Traffic, network switching and leak tests on Android remain required.

The Android TUN workflow builds a separate ARM64 AAR. Do not load it beside
another Go networking AAR in the same process, including VetrOFF Client's
hiddify-core AAR. This is a library, not an APK or a replacement for the
existing SOCKS-only Android SDK.

The additive Session.state() API reports running, stopping, stopped or
failed. Running becomes false as soon as cancellation is requested, rather
than after cleanup finishes. Always call stop and await it before replacing
the session. An unsolicited worker exit is a failure even if its final
error is nil. A startup timeout cancels and joins cleanup for up to five
additional seconds; a cleanup timeout requires discarding the owning host
process, not starting another stack with ambiguous descriptor ownership.

## External Java API contract

The native TUN AAR workflow now compiles a separate Java consumer against
the actual generated classes.jar and runs the Linux unit tests with the race
detector. Both the original constructor and experimental Necko entry point
are checked. The public no-argument Java Session constructor is an artifact
of gomobile; it does not initialize a tunnel. Such an object now reports
uninitialized, returns false from running(), and allows safe no-op stop().
Use the static start methods for real sessions. The compile-only consumer
does not establish Android routing or native remote connectivity.

## Experimental Java resource owner

The Android TUN artifact now includes a separate vetroff-tun-host.jar.
After successful startup, transfer the Session and original
ParcelFileDescriptor to com.vetroff.androidhost.TunSessionOwner, together
with two bounded callbacks that confirm listener and runtime shutdown.
Call stop() on a worker; it serializes cleanup and attempts all four
steps even after failure. The fixed cleanupState() values are owned,
closing, closed and cleanup-failed. A cleanup failure is terminal for
the affected host process. Callbacks must implement their own main-thread
dispatch and confirmation; this library does not own GeckoResult or
VpnService, nor does it automate startup or enforce Android routing.
The Java workflow tests resource ordering, each individual failure and
concurrent stop, and compiles the helper against the generated AAR.

## Experimental startup coordinator

SessionController in vetroff-tun-host.jar accepts four bounded Stage adapters
(runtime, listener, original descriptor, TUN session). Its worker start()
registers each stage before invoking it, and stop() cancels and joins
startup before releasing attempted stages in reverse order. requestStop()
is nonblocking; a running session must still be stopped on a worker.
Stage.stop must safely release partial initialization and confirm completion.
Failures are terminal, and no stage may reenter the controller. Platform
adapters remain the application's responsibility. Do not separately adopt
the same resources in TunSessionOwner. The controller does not establish
VPN consent, routing or native connectivity by itself.

## Android resource adapters

AndroidSessionController connects the generic stages to an actual
ParcelFileDescriptor and generated native Session. Pass the application
runtime/listener stages, a descriptor factory that transfers ownership,
and a native starter using the borrowed fd. start and stop reject the
Android main thread before invoking any stages; requestStop is nonblocking.
A missing or non-running native session never qualifies startup. A native
start exception without a returned handle is conservatively considered
unconfirmed cleanup, requiring process disposal. The descriptor factory
must release partial acquisitions itself when it throws. The controller
drops its stage references after terminal cleanup. The application still
owns VPN permission and routing, and supplies its Gecko lifecycle adapters.
The workflow compiles an external consumer against both packaged libraries;
pure JVM tests exercise resource release and ambiguous acquisition.

## Read-only canonical profile inspection

Androidtun.inspectNeckoProfile(link) reuses the canonical profile decoder
and returns a JSON report (schema 1) with transport, server count, explicit
identity requirements and fixed compatibility blocker labels. No link,
endpoint, username, password, SNI or pin value is returned. Malformed
profiles return a sanitized error. The current Android bridge remains
unqualified for TLS 1.3-only policy and VPN traffic; vpn_ready is always
false. A valid link is not permission to drop unsupported options. Do not
convert the report into a manual listener configuration. The new method
requires an updated native TUN AAR; older diagnostic APKs cannot call it.

## Transient schema-2 profile conversion

Androidtun.decodeNeckoProfile(link) returns a sensitive native object,
not a redacted report. It preserves supported endpoint, credentials,
transport and identity settings. Do not log or persist the object or
its values. Unsupported non-default options are rejected. The Java
integration adapter uses the identity-aware constructor and must never
fall back to schema 1. This API requires a new native TUN AAR.

## UDP size diagnostics

The TUN relay applies the same per-destination limit as the SDK's
`MaxUDPPayload` after any DNS address rewrite. A datagram above that
limit is discarded individually. The next valid datagram can still use
the same association. `TrafficJSON` exposes the number of these drops in
`udp_oversize_drops.ipv4` and `udp_oversize_drops.ipv6`, grouped by the
original TUN address family. Byte totals exclude discarded packets.
These counters describe the encapsulation limit. They cannot measure the
path MTU of a remote network.
