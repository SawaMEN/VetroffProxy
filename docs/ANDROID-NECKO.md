# Android Necko source-build experiment

**Current scope:** the standalone diagnostic APK and its application-specific
lifecycle/report tests have been retired from main after the preliminary
integration milestone. The historical device instructions below describe
older revisions, not a current build target. The last APK source is
[`bab4eed`](https://github.com/SawaMEN/VetroffProxy/tree/bab4eed8654e453501ed8a46f0815c89b74a32ed/android/necko-smoke-app).
The Android SDK, native AAR, Necko host/integration adapters, module provenance
checks and route-plan tests remain. Public IPv6, actual QUIC over Necko and
production leak qualification remain deferred/unverified.

Status: experimental Android ARM64 GeckoView source compilation and archive validation passed. The Android SDK currently uses Go, and the
Linux xpcshell runtime cannot be treated as an Android library. GeckoView is
Mozilla's Android embedding library, not an existing raw Vetroff transport.

## Native build

Use a separate checkout at the revision in
[gecko.lock.json](../experiments/firefox-necko/gecko.lock.json).
Follow Mozilla's [GeckoView engineering guide](https://firefox-source-docs.mozilla.org/mobile/android/geckoview/contributor/for-gecko-engineers.html)
to bootstrap Android build dependencies (choose GeckoView/Firefox for Android).
Do not use artifact builds, which would omit local native source changes.

From this repository:

    python3 scripts/build_necko_android.py --source /path/gecko --out /path/android-build --prepare-only
    python3 scripts/build_necko_android.py --source /path/gecko --out /path/android-build --jobs 4

The separate builder prepares pinned patches, configures the Android ARM64
project, and attempts a source build and GeckoView AAR packaging. Its manifest
distinguishes preparation, compilation, packaging and archive checks.
AArch64 ELF checks alone cannot prove Android/Bionic compatibility or device
functionality. The archive has passed the structural checks, not Android device validation.

## Continuous integration

The dedicated Android Necko source experiment workflow runs when its builder
or pinned patches change. It first runs offline tests and verifies the actual
locked source checkout, then bootstraps Mozilla's native Android toolchain and
attempts compilation and packaging. Preparation evidence is uploaded before
compilation. Any produced AAR is experimental and not a VetroffProxy runtime.
No release is published by this workflow. The first run may expose toolchain,
runner disk, patch portability or Gradle packaging issues.

## Recorded native build result

The [Android source experiment, run 47220843771](https://github.com/SawaMEN/VetroffProxy/actions/runs/47220843771)
completed successfully for commit
`2a3460d8e581a4e137eb1451d5d8bf47eb6da403`. The source preparation, native
bootstrap, compilation, archive inspection and artifact upload steps passed.
The workflow produced
[android-necko-geckoview-unqualified](https://github.com/SawaMEN/VetroffProxy/actions/runs/47220843771/artifacts/15788921150)
(97,651,344 bytes as a GitHub artifact ZIP) and build provenance. The artifacts
are temporary CI outputs, not released SDKs. No device or VPN runtime test
was performed by that workflow.

## SDK lifecycle boundary

The standalone SDK now owns a backend interface for SOCKS serving, status,
network-change notification and shutdown. Concurrent stop calls join the same
cleanup operation. This interface is tested with a controlled fake backend;
there is not yet a GeckoView or JNI implementation of that interface.

## Remaining integration gates

1. Confirm the pinned patches compile for Android and record compiler/SDK/NDK
   versions, resulting archive hashes and native dependencies.
2. Design a minimal Android host/runtime adapter with explicit lifecycle,
   thread ownership, error propagation and authenticated local communication.
3. Integrate Android VPN socket ownership with the host and verify no routing
   loops or unintended traffic outside the configured VPN policy.
4. Test raw TCP and UDP semantics, cancellation, half-close, backpressure and
   shutdown on ARM64 devices, including Wi-Fi/mobile network changes.
5. Measure CPU, RSS, app size and battery consumption, then verify SDK and
   protocol compatibility before offering an Android Necko release.

Never enable the Android backend in production metadata until the runtime
and on-device integration are implemented and qualified.

## Experimental Android runtime owner

The source under `android/necko-host` binds to the pinned GeckoView Java
runtime API. It claims the process once, initializes Gecko on the Android
main thread, distinguishes startup from the pinned GeckoThread RUNNING
state, and observes shutdown. It explicitly reports VPN transport
unavailable. The separate host API workflow compiles against the AAR from
the successful run, while it remains available. It does not run the
adapter on Android. GeckoThread is an internal API pinned to the locked
revision; this is not a stable upstream ABI.

Use a dedicated host process rather than tying Gecko to an Activity or
restarting it after shutdown. Do not initialize this experimental host
under an active VPN until the socket ownership and routing gates are
implemented. A native tunnel JNI adapter, integration and device checks
remain outstanding.

## Native HTTP/JNI loopback diagnostic

The host API compile gate passed in run
[47299650737](https://github.com/SawaMEN/VetroffProxy/actions/runs/47299650737).
A subsequent host increment adds `newLoopbackSmoke()`. Once the runtime
reports runtime-ready, create the diagnostic on the main thread and call
`run()` once on a non-Looper worker. It opens a temporary loopback HTTP
fixture, requests a unique path through GeckoWebExecutor's native JNI
fetch, checks the HTTP 204 response and observed request, and closes
the socket and response. No user link, credentials or external endpoint
is used. A fixed failure label is returned on errors.

This diagnostic requires a test host with Android INTERNET permission and
a test-only cleartext loopback policy where necessary. Do not broaden
production network security settings to run it. Do not run under an
active VPN. The Java compile gate produces an experimental host JAR,
not an APK or a complete dependency distribution. A real device must
still execute the diagnostic; a compile result is not native execution.
Raw CONNECT streams and UDP remain unimplemented on Android.

## Binary echo and cancellation fixture

The loopback diagnostic now sends a fixed-size 4096-byte random binary
POST using a direct ByteBuffer and checks every echoed byte, including
response EOF. The fixture accepts only the unique path and exact length,
rejects transfer encoding, duplicate lengths and mismatched payloads,
bounds request headers and read deadlines, and closes accepted sockets
on shutdown. The host workflow separately runs three plain JVM fixture
tests (echo, rejected request, interrupted request cleanup). GeckoResult
cancellation is best effort; native fetch cancellation and response read
deadlines still require device verification. This is finite HTTP exchange,
not simultaneous streaming CONNECT or a VPN data plane.

## Runtime lifecycle deadlines

The main-thread lifecycle policy is independent of Gecko for JVM tests.
Polling the runtime state detects startup timeout after 30 seconds and
shutdown timeout after 10 seconds, as well as native terminal states.
Timeout is a diagnostic failure, not proof that the native thread has
stopped. The process remains claimed; no restart or replacement runtime
is allowed. Shutdown is requested at most once by the host. Five JVM
cases cover normal startup/shutdown, timeouts, unexpected shutdown and
terminal startup. The earlier binary fixture and host compilation passed
in [run 47302910569](https://github.com/SawaMEN/VetroffProxy/actions/runs/47302910569).

## Standalone ARM64 device smoke application

`android/necko-smoke-app` is an isolated debug-only Android application
using the pinned GeckoView AAR and the Java host sources. The build uses
the locked Mozilla source catalog versions, Gradle 9.8.1 with the source
lock's distribution hash, Android 37.2 compile SDK and minimum API 26.
A CI job assembles the APK and checks native library architecture.
The package is separate from the VPN application; no VpnService is declared.

Install the resulting debug APK on an ARM64 Android device. Disable any
active VPN. Tap Start Gecko, wait for runtime-ready, tap Run local binary
echo, and record the displayed result. Stop Gecko afterwards. To test
again after shutdown, force-stop and reopen the application. No connection
link or account is required. The cleartext exception is restricted to
127.0.0.1 in this test application. No device execution is implied by
APK assembly; the exact temporary AAR must still be available.

## User-reported ARM64 execution evidence

The user installed the diagnostic APK from CI run
[47306813076](https://github.com/SawaMEN/VetroffProxy/actions/runs/47306813076),
commit `2ae660461a1e5f7c80a64631d57e9e35963beb5c`, and supplied a screenshot
showing `Runtime: runtime-ready`, `Binary echo: loopback-ok` and
`VPN transport: unavailable`. This is a successful manual runtime and
4096-byte local echo observation, not an independently automated device
test. Shutdown, HTTPS trust, raw CONNECT/UDP, network changes and VPN
routing have not been confirmed by the screenshot.

The next diagnostic reads a 16 MiB finite HTTP response from a local
fixture through native Gecko with a reusable 16 KiB application buffer,
checks each byte, and reports elapsed time. The fixture has a separate
JVM test; native memory bounds and sustained performance are not established
by the application buffer size. The pinned GeckoInputStream scalar read
implementation is unsuitable for a one-byte EOF check, so both diagnostics
use bulk reads. The new APK also accounts for system bar insets.

## Shared native runtime boundary

The existing Linux Necko transport is now split into a process-scoped
`startNativeRuntime(cfg, report, processTag)` function and its original
xpcshell bootstrap. The standalone entry continues to load its private
profile/configuration and owns the xpcshell event loop. The shared function
returns explicit stop/isStopped operations and closes its listener, timers,
sessions and proxy filter on shutdown. It remains a single-owner process
runtime with global Gecko preferences; it must not be loaded into a browser
process. The existing TCP/UDP implementation and wire format are retained.

`scripts/export_necko_module.py` generates an ES module that does not
execute the standalone entry on import. The Android host CI compiles and
checks the module and exercises its non-autostart behavior. This is a
portable build input, not an installed GeckoView module: the privileged
Android dispatch/packaging, validated configuration transfer, socket
ownership, and device transport tests are still required.

## Android source module packaging experiment

The Android native builder accepts `--include-runtime-module`. This
validates the original locked Gecko build manifest, generates the shared
module from the repository's client source, adds it to EXTRA_JS_MODULES
and records both hashes. It supports repeating the prepare phase with
identical content and rejects unexpected local changes. Native compilation
must expose an exact matching module in dist/bin/modules. The experimental
source workflow now builds this variant into a separately named artifact.
There is no autostart, public dispatch API, or VPN transport qualification;
the older diagnostic AAR is intentionally still used by the APK workflow.

At 96c4498 six of seven checks passed; the diagnostic APK build failed
during Maven Central dependency resolution (HTTP 429). The APK workflow
now caches Gradle dependencies and retries only selected temporary HTTP
errors, keeping compile failures terminal.

## Read-only Android module handshake

The module-enabled native build registers a parent-process-only lazy
GeckoView event handler for `Vetroff:ModuleInfo`. On request it imports
the packaged module and returns schema 1, module name VetroffRuntime,
and VPN availability false. No profile, script, network command or
transport start is accepted. The Java host exposes `queryModuleInfo()`
on the main thread; a caller must apply a bounded worker timeout.
The previous diagnostic AAR has no such event.

The builder verifies the exact module digest inside assets/omni.ja in
addition to the source and build-output checks. The module-enabled build
at 1347ac5 failed during Mozilla's Gradle JNI export; the available log
does not establish the underlying Gradle cause. The other seven checks
passed, including the recovered diagnostic APK build. The next source
build preserves stack traces and daemon logs. This handshake is not yet
verified by execution on an Android device.

## Diagnostic APK 0.3: module handshake

The smoke application has a read-only Check embedded module action.
It checks the response schema, exact module name and explicit false
VPN availability on a worker with a five-second result timeout.
The legacy build disables the action; a module-enabled build is selected
by the diagnostic workflow's optional successful native build run ID.
Before assembly, it verifies the source lock, AAR SHA-256, module digest
inside omni.ja and provenance flags. The module APK is a separate CI
artifact and is not qualified for VPN traffic. A manual successful
`module-ok / schema 1` is required on a device.

## First successful module-enabled native build

Native build [47344971361](https://github.com/SawaMEN/VetroffProxy/actions/runs/47344971361) completed successfully, including packaged module verification. Its temporary AAR is now the default input to the diagnostic APK workflow. The manual input can select another successful module-enabled run, or explicitly select `legacy` for the older AAR. The build remains diagnostic-only, with provenance and digest validation; device execution and VPN transport qualification are still outstanding. Refresh the pinned run before its temporary artifact expires.

## Manual Android 0.3 result

The user installed the module-enabled diagnostic APK from run
[47365167865](https://github.com/SawaMEN/VetroffProxy/actions/runs/47365167865)
(commit `bd5cbeb7221477a4ad2307c06c607bac46e0b12e`). The screenshot shows
`runtime-ready`, `loopback-ok`, `stream-ok / 16 MiB / 132 ms`,
`module-ok / schema 1` and `VPN transport: unavailable`.
This confirms the local tests and module handshake on a real device.
The measured local rate is approximately 121.2 MiB/s (1.02 Gbit/s);
it is not a WAN or VPN throughput benchmark. Shutdown is not confirmed.

## Experimental native listener control

The next module version adds explicit start/stop events over the
existing Java/Gecko dispatch bridge. It reuses the native transport and
authenticated loopback listener. The initial API accepts one DNS or
IPv4 host, port, bounded ASCII credentials, H2/H3 CONNECT and a limit
of 1–128 connections; it does not accept trust overrides or arbitrary
scripts. The Java host requires a private :vetroff_necko process,
API 28 or newer, ACCESS_NETWORK_STATE and an observed non-VPN active
network. This network check is a preliminary safeguard, not proof of
socket ownership. The Java caller owns the secret IPC token and must
verify the bounded query result; listener-ready does not prove a
remote connection. If startup fails or times out, discard the dedicated
process. Stop is explicit and restart requires a new process.

The control requires a fresh native module build and remains disabled
in the VPN capability flag. The existing diagnostic app does not yet
call the transport start API. Node tests use a fake native owner; actual
TCP/UDP and Android VPN routing still need device tests.

## Diagnostic TCP probe (0.4)

The diagnostic activity is hosted in the private :vetroff_necko process
and declares ACCESS_NETWORK_STATE. A manually enabled transport build
accepts one server configuration and HTTPS test DNS name, starts the
authenticated loopback listener, then performs one SOCKS CONNECT and a
hostname-verified TLS handshake with the target through that socket.
The Java TLS handshake validates the inner destination, not the outer
Necko connection's fingerprint. The socket has bounded read and overall
timeouts, fixed error categories, and no direct fallback. The app
does not store the configuration, blocks screenshots of credential
entry and shuts down the dedicated runtime after the one-shot test.
The build option checks the exact generated module digest before
enabling the action. Older diagnostic artifacts leave it disabled.

No remote test has been performed yet; UDP and VPN routing remain
unqualified. The earlier module-enabled 0.3 device result is unchanged.

## TCP diagnostic failure and cleanup coverage

Add deterministic local JVM cases for rejected SOCKS method, rejected
credentials, remote CONNECT failure, malformed reply and a socket that
closes before the inner TLS handshake. These cases are not native Necko
interoperability evidence. The UI now explicitly requests listener stop,
checks its bounded reply, and allows the user to capture the fixed
result before manually stopping Gecko. On ambiguous cleanup it stops
the runtime instead. Other network diagnostics remain disabled after
a transport claim because Gecko preferences were changed for the helper.
Only the credential dialog is screenshot-protected; credential fields
are cleared on dismiss and excluded from autofill.

## UDP diagnostic and TUN backend boundary

The server diagnostic optionally exchanges one 32-byte random payload
with an operator-owned UDP echo fixture (IPv4 address and port). It uses
the existing authenticated UDP v1 IPC, validates the response packet and
payload exactly, and never opens a direct UDP socket. No default external
destination is supplied. Local JVM tests cover success, no response,
remote rejection, altered payload and oversized response. These are
fixture tests, not Android Necko remote UDP results.

The TUN packet engine now accepts an explicit transport backend and
datagram stream interface. Existing Go client entry points keep their
signatures and behavior through an adapter. This is only the integration
boundary; an Android Necko backend, socket ownership, VpnService lifecycle
and real routing tests remain required.

## Experimental Android TUN backend

The transport-neutral TUN engine now has a Necko backend using the
private authenticated loopback listener. It accepts numeric IPv4/IPv6
destinations, preserves TCP half-close, and uses the existing bounded
UDP v2 frame codec. It owns a bounded number of local sockets, closes
them on shutdown, and fails closed on frame errors or cancellation.
The new gomobile entry `StartExperimentalNecko` authenticates the
listener and owns a duplicate TUN descriptor; the Android host must
establish VpnService with its own UID excluded, manage the separate
native Gecko process, and stop both on network changes. No production
VPN capability is enabled. The adapter has TCP, UDP and cancellation
loopback fixtures; Android device routing and leak tests are still
mandatory.

## Diagnostic build dependency and Android host contract

The TCP/UDP diagnostic workflow now selects native run 47375394628.
It waits for that exact run for at most 60 minutes and fails closed if
the source build fails or the generated module digest differs. The
transport-enabled APK has a distinct artifact name; an older AAR is
never substituted silently. Manual dispatch still supports the legacy
diagnostic by explicitly setting transport_probe=false.

For an experimental VpnService host, the intended ownership order is:
start the dedicated Gecko process and authenticate the listener before
establishing the VPN; obtain Android VPN authorization and configure the
TUN descriptor with a matching MTU, DNS policy, and exclusion of the
VPN application's own UID; call StartExperimentalNecko on a worker
with the same listener connection limit; stop and join the TUN session,
close the original descriptor, then stop the listener and Gecko.
A network change terminates the external TUN session rather than
replaying traffic. The host must also stop the runtime and reconstruct
both sides. UID exclusion is not per-socket protection and must be
validated on device; the host's own traffic is outside the VPN. No
production VpnService or leak-prevention guarantee is provided.

## TUN IPC shutdown and cancellation regression tests

Serialize backend setup admission with shutdown and join admitted setup calls
after closing their sockets. A concurrent Close waits for the same cleanup.
Report caller cancellation and backend closure rather than treating a canceled
IPC read as a peer rejection. The regression fixtures stall a local CONNECT
reply, then exercise concurrent shutdown and caller cancellation, including
capacity release. These are local Go tests, not device VPN qualification.

## TUN session lifecycle diagnostics and startup cleanup

The shared Android TUN wrapper now distinguishes running, stopping,
stopped and failed. Unexpected worker termination is a failure even on
a nil return. Startup timeout requests cancellation and waits for bounded
cleanup before returning; a stuck cleanup reports a process-disposal
requirement. Tests cover normal and stuck startup cleanup, unsolicited
termination and shutdown visibility. The API remains experimental and
does not establish Android routing correctness or device VPN readiness.

## TUN connection error contract

Linux and Windows CI exposed a typed-nil net.Conn returned by the
experimental IPC backend on canceled setup. Normalize every failed
connection to a genuinely nil interface. Regression tests cover capacity,
closed backend and peer CONNECT rejection; the existing cancellation tests
continue to exercise actual socket cleanup. No test is skipped.

## Android TUN Java consumer contract

The six checks at 7bda347 passed, including Linux, macOS and Windows
native host tests and the Android ARM64 TUN AAR. Add external Java
compilation against the generated AAR and Linux race testing to the
packaging gate. The generated public empty Session constructor is
now safe and explicitly uninitialized; only a successful static start
can create an active session. Android device routing remains unqualified.

## Preserve native lifecycle failure and join late callbacks

The Java runtime owner retains a failure across subsequent successful
resource cleanup. Duplicate native shutdown callbacks are idempotent and a
shutdown timeout cannot authorize a second native shutdown. Polling a
failed runtime requests cleanup once when a runtime handle is still owned;
this is not an independent watchdog and does not guarantee native exit.
The JVM regression suite exercises duplicate and late callbacks, cleanup
after startup failure, and repeated shutdown rejection. All six checks at
94c1956 passed before this increment. Android runtime execution and VPN
routing still require device verification.

## Autonomous transition monitoring

The six checks at 5416619 passed. The main-thread Java runtime owner now
schedules bounded lifecycle observations independently of Activity polling.
During startup and shutdown, a single Handler callback observes native
state every 250 ms, with the existing 30-second startup and 10-second
shutdown deadlines. Failure cleanup is requested once. Stable ready,
stopped and failed states do not keep a periodic callback running.
The policy tests cover transition monitoring and failure cleanup.
This is not a separate-thread watchdog: a blocked Android main looper
can delay callbacks, and native process termination is not guaranteed.
Device execution of the revised host and VPN routing remain unqualified.

## Shared session resource cleanup helper

All six checks at d58e528 passed. Package an experimental Java helper
beside the native TUN AAR. It adopts an already-started native TUN session,
its original descriptor, and bounded host-provided listener/runtime
cleanup callbacks. Shutdown joins concurrent callers and retains a fixed
terminal failure state while attempting every independent cleanup action.
Pure JVM tests cover order, each of four failure points and concurrent
stop. The helper is not an implemented VpnService or automatic startup
coordinator; native shutdown confirmation and device routing still require
the Android host and on-device testing.

## Experimental one-shot startup coordinator

All six checks at fb14e08 passed. Add a Java coordinator for host-supplied
bounded resource stages. Partial acquisition is registered before startup;
cancellation joins the current stage and reverses cleanup without retries.
Interrupted cleanup restores interrupt status after attempting remaining
actions. JVM cases cover all four startup failure positions, cleanup failure,
normal lifecycle, cancellation before and during startup, and interruption.
The coordinator does not implement the actual platform adapters or qualify
device VPN routing.

## Android descriptor and native session adapters

All six checks at f84584c passed. Add AndroidSessionController, with
worker-thread enforcement, ownership of the original ParcelFileDescriptor
and the generated native Session, and local running-state validation.
A failed native start without a returned handle is conservatively marked
as unconfirmed cleanup. Release independently owned resources in reverse
order; discard stage references after terminal cleanup. Add four JVM
resource ownership cases and compile an external consumer of the actual
AAR and host JAR. Gecko runtime/listener stages, permission and routing
are still supplied by the app. No device VPN readiness is asserted.

## Worker-side Gecko runtime adapter

All six checks at ce18503 passed. NeckoRuntimeWorker bridges blocking worker
stages to main-thread Gecko ownership with bounded dispatch (up to 5 seconds
per call), a 35-second startup deadline and a 15-second shutdown deadline.
Queued operations are canceled on timeout or interruption; already-running
operations are not forcibly interrupted. Shutdown confirmation is tracked
independently of the retained failure label. If native exit is unconfirmed,
the caller must discard the dedicated process rather than reuse it.
Five JVM dispatch cases and a native-confirmation lifecycle case are added.
The worker adapter can supply runtime start/stop callbacks to a host
coordinator. It does not own listener setup, VPN permission, or routing.
Device execution and integration remain required.

## Worker-side listener lifecycle adapter

All six checks at 50045fe passed. Add NeckoListenerWorker as a one-shot
worker adapter over the existing main-thread listener API. Validate the
native schema, state, port, and explicit false VPN capability flag before
reporting local readiness. Use a 20-second start and 10-second stop
deadline, with a five-second maximum dispatch wait within either deadline.
Clear local port access immediately on stop or failure. Only an exact
schema-1 stopped reply confirms listener shutdown. Ambiguity is terminal
and requires the host to stop the dedicated runtime; no automatic retry
or fallback is added. Nine pure JVM lifecycle cases cover malformed
replies, failed start cleanup and idempotent shutdown. These tests do
not execute Gecko or qualify VPN traffic on a device.

## Experimental composition API and packaged integration check

The three predecessor PRs were merged into main at 55bccd3 after their
source-revision checks passed. ExperimentalNeckoSession composes the actual
runtime worker, listener worker and TUN resource controller. Its startup
and cleanup are the existing one-shot worker operations; the application
supplies the already authorized descriptor factory and owns routing.
The connection budget is shared rather than configured twice. No production
VPN availability is enabled. A separate compile-only workflow checks the
same-revision Java sources and an external consumer against selected
successful native AARs, verifies the embedded Gecko module and artifact
checksums, and packages an experimental integration JAR. Use this JAR
instead of the two separate Java host JARs to avoid duplicate classes;
native AARs remain separate. The pinned temporary build artifacts must be
refreshed before expiry. This is not a real-device integration test.

## Local integrated lifecycle APK

The packaged integration API compiled successfully at 3edcff1. An optional
0.5 integration diagnostic build uses a separate application ID and launcher
in the dedicated Gecko process. It passes a local AF_UNIX datagram socket
pair through the same resource coordinator and native TUN descriptor API,
then stops all four stages. No VpnService, VPN routes, packets, or remote
connection test are involved. A successful local-lifecycle-ok result is
limited to local initialization and confirmed cleanup on the device.
The APK retains both required ARM64 native libraries, verifies the TUN
artifact checksums and reuses the native Gecko module validation. The
workflow builds the integration diagnostic on PRs and retains the older
diagnostic variants for manual dispatch. The device needs Android 28+
and a non-VPN active network for the listener. One run per process;
force-stop before another run. Native socketpair compatibility remains
unconfirmed until this diagnostic actually runs on a device.

## Crash investigation on device

The user reported the 0.5 integration APK closing unexpectedly. No logcat
or exit reason was provided, so the cause remains unconfirmed. Version 0.6
records fixed stage checkpoints synchronously before and after each native
operation, retains the report across process exit, and shows historical
Android exit reason/status when available on API 30+. A copy action
exports only these labels; configuration, credentials and native exception
messages are never persisted. Observer failure must not block cleanup.
A completed start is not proof of VPN routing. The diagnostic remains
local and still runs in the dedicated Gecko process.

## Separate diagnostic supervisor after observed normal process exit

The device report from integration 0.6 reached runtime:started,
listener:started, descriptor:started and tun:started, returned running,
and confirmed TUN, descriptor and listener cleanup. The final checkpoint
was runtime:stopping, followed by Android REASON_EXIT_SELF (1), status 0.
This supports a normal process exit during runtime shutdown, not a native
crash or failed startup. It does not confirm the runtime shutdown delegate
or remote traffic. Version 0.7 moves the launcher/report display into the
application process and keeps the existing test activity private in the
:vetroff_necko process. A single worker publishes a bounded diagnostic
record through a synchronized file write and same-directory rename;
readers never modify the temporary file. The supervisor matches PID,
process name, timestamp, complete stage sequence and normal exit status
before displaying local-start-and-clean-exit-ok. It explicitly distinguishes
this from a delegate-confirmed shutdown. No VPN routing or retry behavior
is added. Device verification of the new supervisor remains required.

## Recorded device integration result and initial VpnService boundary

The user confirmed integration 0.7 on their Android device: all four
startup stages and TUN/descriptor/listener cleanup completed, followed by
REASON_EXIT_SELF status 0. The independent supervisor displayed
local-start-and-clean-exit-ok. Runtime delegate was not observed.
All seven CI checks at 6aebb69 passed. This is local lifecycle evidence,
not remote TCP/UDP or VPN qualification.

Add ExperimentalVpnDescriptorFactory for an already authorized foreground
VpnService. The factory uses a one-shot worker acquisition, validates both
address families and MTU, sets IPv4/IPv6 default routes and explicit DNS,
and rejects unavailable consent, cancellation and detectable always-on or
lockdown mode (API 29+). The application UID is excluded as required by the
current experimental process arrangement; this is broader than per-socket
protection. The host must handle onRevoke, network changes and cleanup,
including any revocation race after the descriptor is transferred.
No manifest service or live VPN activation is added. Ten pure JVM route
plan cases and a compile-only external API consumer are included. Before
activating this adapter, support the original profile TLS trust settings
(including independent SNI and certificate pin), verify remote readiness,
then test DNS, IPv4/IPv6 routing and leakage on a device.

## Canonical profile inspection before native identity integration

The shared Go parser is now exposed as a read-only native TUN API for
Android profile validation. It rejects malformed, duplicate and unknown
fields using the existing canonical decoder and reports fixed unsupported
policy labels, without returning connection secrets or endpoint identity
values. Schema 1 does not transfer independent SNI or SPKI pin settings
and has not qualified TLS 1.3-only policy. Profiles requiring either setting
must not be converted into manual diagnostic fields. The existing native
Gecko registerVetroffPolicy boundary is available in shared runtime code,
but requires a versioned Android bridge, native artifact rebuild and
positive/negative trust tests before profile activation. This increment
only adds inspection; it does not change the module digest or activate VPN.

## Experimental transport request schema 2

The Android Java and embedded JS bridge now accept an explicit schema-2
identity request with canonical serverName, SPKI pin and mandatory TLS 1.3.
The shared runtime registers the identity with the existing native
certificate database and configures TLS 1.3-only preferences, disables
early data and cross-host coalescing for this request. The schema-2 response
must explicitly acknowledge configuration; a schema-1 response cannot
satisfy it. The original manual diagnostic stays schema 1 and cleanup
acknowledgements remain schema 1. Configuration acknowledgment is not
proof that a remote certificate or negotiated TLS version was verified.
No link-to-runtime conversion or actual VPN activation is added here.
A newly built matching Gecko module is mandatory. The old pinned artifact
must not be accepted by the exact-digest packaging gate. Native Android
positive/negative trust and real traffic tests remain outstanding.

## Strict profile-to-listener import

The native TUN API now converts a canonical link into a transient
NeckoProfile object, only for the supported one-origin H2/H3 CONNECT
subset. Independent SNI and SPKI are retained, and all imported profiles
use the mandatory schema-2 TLS policy. Explicit alternative backends,
cluster/negotiation/traffic policy, custom timeouts, unsupported endpoint
or credential syntax are rejected. The separate schema-1 inspection
report remains a conservative compatibility report. Integration 0.8
accepts a pasted link; an invalid link cannot fall back to manual fields.
Input fields are cleared after submission. This is still only the
local lifecycle diagnostic and does not send remote traffic or add routes.

PR packaging resolves exact-head successful native inputs and waits
within a bounded job timeout, then checks the existing artifact digests.
Manual dispatch requires explicit run IDs. No mismatched or older native
module may satisfy the new contract. Native producer workflows now also
trigger on consumer changes so that exact-head input selection is defined.

## Integration 0.8 device failure and 0.9 host correction

The reported schema-2 run reached runtime:started but failed listener
startup and stop acknowledgement, then exited normally (reason 1/status 0).
Import reached the new Java configuration. No descriptor or TUN was
started. The native CommonSocketControl registration requires the existing
VETROFF_FIREVETROFF_ROOT process marker in addition to parent/main-thread
and prior-socket restrictions. The Android host did not set it. Integration
0.9 sets it only for the explicit schema-2 request after checking the
dedicated process and non-VPN network. No native registration guard or
certificate verification is removed. Prior sockets and other native
failures remain possible; the actual device cause has not been confirmed.
The new worker verifies the module schema and emits fixed phase labels,
not exception text, URLs, credentials or identity values. The supervisor
ignores those labels when checking the original complete-stage sequence.

The diagnostic reuses successful native module build 47553833180 and
retains source-lock and exact generated-module digest verification. A fresh
native build is required if those inputs change. The input selector prints
bounded polling progress instead of remaining silent. The native source
workflow may still run because the full PR contains native module changes;
APK packaging does not depend on that redundant build.

## Integration 0.9 device result and 0.10 HTTPS gate

The device report for 0.9 confirmed schema 2, runtime/listener/descriptor/TUN
startup, reverse cleanup through listener stop and normal process exit.
The Gecko shutdown delegate was not observed. It does not prove remote TLS,
pin enforcement on a live connection or Android VPN routing.

Integration 0.10 optionally runs the authenticated loopback SOCKS probe
after listener initialization and before acquiring a descriptor. The
imported schema-2 profile is mandatory for this mode. The probe opens only
the loopback listener, requests CONNECT to the user-selected DNS hostname
(default example.com:443), verifies the inner TLS hostname and chain, and
sends a bounded HEAD request with no credentials, redirects or response
body. Only a valid final HTTP status line is success. Remote refusal, TLS
failure and malformed HTTP responses have separate fixed report labels.
A failed probe stops startup and releases the listener/runtime; it cannot
fall back to direct connectivity. Local-only mode remains selectable.
The supervisor requires a successful probe label as well as local
cleanup before reporting remote-https-and-local-clean-exit-ok.
A positive probe demonstrates application data through the configured
Necko connection, not independent proof of outer TLS version or negative
SPKI/SNI tests. No system VPN routes are installed.

## Integration 0.10 device result and 0.11 experimental VPN

The 0.10 device report confirmed remote-probe:tcp-https-ok and normal
local cleanup. This is a positive remote HTTPS data test with the
imported profile, not an independent negative pin test.

Integration 0.11 adds an explicitly selected system-VPN experiment
(Android 10+, disabled by default). It requests VpnService consent,
passes the config only in memory to the dedicated same-process
foreground service, and verifies HTTPS before establishing the
dual-stack descriptor. MTU 1500, numeric Cloudflare DNS endpoints
1.1.1.1 and 2606:4700:4700::1111 and UDP are enabled for the experiment.
The foreground notification provides Disconnect. The worker monitors
local engine liveness and the initial non-VPN network, stops on change,
revocation, explicit disconnect or a five-minute limit, and releases
resources in reverse order. No automatic reconnect or persistent
credential storage. The existing diagnostic mode remains available.

The VPN excludes the entire host app UID; no kill switch, always-on,
lockdown or leak-prevention guarantee. UDP and DNS are not yet qualified.
Android may restore ordinary connectivity on disconnect.
Device verification is still required. Gecko may exit the worker
before its shutdown delegate is observed.

## Follow-up VPN lifecycle hardening

The follow-up branch is based on 0.11 without replacing its pending
device-test APK. Extract a pure JVM run guard that makes cancellation
sticky, prevents running publication after cancellation, and keeps the
first stop reason. Check permission/always-on/lockdown state alongside
network, engine liveness and deadline during the running interval.
Keep diagnostic fsync off the cancellation monitor. The separate report
classifier requires the actual VPN mode, successful preflight, complete
local resource lifecycle and normal process exit; it never claims
system TCP/UDP/DNS transfer. JVM tests cover racing cancellation and
malformed/incomplete reports. Android execution remains unqualified.

## Integration 0.11 device result and 0.12 traffic observations

The reported 0.11 device run established the real system VPN and
stopped with normal process exit. The tester confirmed browser sites
opened while connected. 0.12 incorporates the tested lifecycle policy,
a 1–60 minute user-selected session limit (default 5), and per-session
atomic counters for relayed TCP/UDP payload by destination address
family. Port-53 traffic is an overlapping subset of the four totals,
not DNS parsing, proof of resolution or leak detection. TX means
accepted by the relay; RX means written toward the local stack.
Preflight HTTPS does not contribute to these TUN counters. The live
snapshot and pre-teardown report contain only aggregate numbers.
Counters do not include IP or transport overhead or prove individual
datagram delivery. No new direct network probes or fallback.
The excluded host UID cannot be used to prove routed application
traffic. Use another application for device tests; verify IPv4, IPv6,
UDP and DNS separately. No production leak guarantee.

## Integration 0.12 device observation and 0.13 address-family experiment

The device reported TCP4 TX 503904/RX 33124369, UDP4 TX 68/RX 170,
UDP6 TX 256/RX 0, TCP6 zero, and port-53 TX 324/RX 170.
Telegram worked; the tester reported sites/YouTube unavailable.
The observed UDP byte totals equal the DNS subset; no independent
application UDP success is established. The missing IPv6 reply is
a hypothesis, not proof of the cause of the site failures.

0.13 provides an explicit IPv4-only diagnostic VPN mode by default.
It installs only IPv4 address, route and DNS, and never invokes
allowFamily/allowBypass for IPv6; included app IPv6 is blocked by
Android rather than deliberately bypassed. The previous dual-stack
behavior is selectable. The native DNS remap configuration matches
the route mode. UDP remains enabled. No change to imported TLS identity,
transport or authentication. The existing editable HTTPS test hostname
can be set to www.youtube.com for a separate preflight test.
The report distinguishes collected relay counters from DNS correctness
or leakage qualification. Compare both modes on the device; server-side
destination reachability remains an independent possible cause.

## Integration 0.13 device report and 0.14 UDP/443 diagnostics

The IPv4-only device report recorded TCP4 TX 524813/RX 4707417, UDP4
TX 358/RX 715, exactly matching the port-53 subset, and zero IPv6.
The tester reported intermittent YouTube playback and a browser
ERR_QUIC_PROTOCOL_ERROR; 2ip.io appeared to work. Local VPN lifecycle and
remote HTTPS preflight succeeded. This does not identify a root cause:
existing TX counters increment only after successful local IPC send.
0.14 adds aggregate UDP/443 forwarder attempts, admission/endpoint
rejections, stream-open failures, send failures, receive terminations and
relayed payload. These are not QUIC parsing or proof of remote delivery.
No destination addresses or payload are recorded, and routing and TLS
policy remain unchanged. Compare browser behavior with QUIC enabled and
disabled, if the browser exposes that setting, before drawing conclusions.

## Integration 0.14 device result

The tester reported normal application/site operation in IPv4-only mode.
The report confirmed remote HTTPS preflight and clean local VPN lifecycle
through normal worker process exit (reason 1, status 0). The runtime
shutdown delegate was not observed.

TCP4 TX 603909/RX 8459484; UDP4 TX 427/RX 836, equal to the port-53
subset; IPv6 counters were zero. UDP/443 forwarder attempts 86, rejected 0,
open_failed 78, send_failed 0, receive_ended 0, TX/RX 0. No application
UDP/443 relay payload was recorded. The other eight attempts are not
confirmed successful (some may have been in progress or canceled).
A TCP browser fallback is plausible but not demonstrated by the counters.
The result establishes positive user-reported functionality in this mode,
not general UDP, QUIC, DNS integrity, dual-stack or leak qualification.

The formatting-only follow-up 0095e76e passed 14 of 15 workflow runs;
the separate fresh Gecko source experiment failed. The tested 0.14 APK
was built successfully from 45b6b1cd. Preserve this working diagnostic
baseline and keep further native UDP investigations separate from claims
of production readiness.

## Fresh native build diagnostics

Run 47580532509 failed during JNI generation (mach android export).
Optional PyYAML installation warnings were nonfatal in this run. The
source workflow now isolates Gradle's user home, caches dependency and
wrapper downloads by locked Gecko revision, and archives daemon logs and
basic resource diagnostics on failure. The source lock, module digest,
archive validation and runtime remain unchanged. Successful recompilation
is still required; this is not a UDP fix.

## Integration 0.15 UDP opening diagnostics

Retain the tested 0.14 transport and add fixed aggregate opening result
categories: opened, local backend capacity, timeout, explicit Necko IPC
rejection, IPC EOF/closure and other. Cancellation during session teardown
is not counted as an opening failure. Live and final snapshots are not
transactional across concurrent flows. No credentials, addresses, payloads
or exception strings are collected. These categories narrow the location
of failure but do not establish its remote cause or UDP delivery.

## Integration 0.15 device report

IPv4-only; TCP4 TX 347446/RX 3732281, UDP4 TX 18262/RX 545,
DNS53 TX 102/RX 419, IPv6 zero. UDP/443 TX 18160/RX 126;
160 attempts, 15 opened, 139 capacity failures, 6 other failures, no
admission rejection, timeout, explicit IPC rejection, send failure or
receive termination recorded. User reports normal operation and clean
worker exit (reason 1/status 0); shutdown delegate not observed.
The diagnostic connection limit was 16, shared across TCP and UDP.
0.16 increases only the diagnostic budget to 64 and records it in the
report. This does not prove QUIC, DNS integrity, absence of leaks or
long-term stability. Compare under similar device workload.

## Integration 0.16 device report

IPv4-only, configured connection limit 64. Remote HTTPS preflight succeeded.
TCP4 TX 672275/RX 2103566, UDP4 TX 51069/RX 686, DNS53 TX 829/RX 644;
IPv6 counters zero. UDP/443 attempts 28, opened 28, capacity, timeout,
rejection, IPC closure and other failures all zero; TX 50240/RX 42.
No send failures or receive terminations recorded. Normal user-requested
stop and worker exit (reason 1/status 0); shutdown delegate not observed.
This supports a bounded 64-connection diagnostic budget for the observed
workload, compared with 139 capacity failures in the 16-slot 0.15 test.
Workload sizes differ; this is not a controlled throughput benchmark or
proof that capacity exhaustion cannot recur. Bidirectional UDP payload
counters alone do not qualify QUIC, DNS integrity, leaks or dual stack.
All eight CI workflows for 9d493e07 succeeded. Preserve the tested runtime;
next collect sustained and repeat-session IPv4 evidence, controlled UDP
request/reply evidence, then separately test dual-stack and leak behavior.

## Integration 0.16 repeat device report (video playback)

The tester reports several minutes of smooth YouTube playback in IPv4-only
mode with limit 64. Remote HTTPS preflight succeeded. TCP4 TX 455837/RX
19533971, UDP4 TX 140/RX 250, DNS53 TX 61/RX 250, IPv6 zero. UDP/443
attempts/opened 26/26, all categorized opening failures zero, no send
failures or receive terminations recorded; TX 79/RX 0. User-requested stop
and normal worker exit (reason 1/status 0); shutdown delegate not observed.
Across both 0.16 reports, 54/54 UDP/443 opens succeeded and TCP4 RX totaled
21637537 bytes. This establishes repeat short-session IPv4 functionality
and positive video-playback evidence, not a long-duration soak, measured
throughput, confirmed QUIC delivery, DNS integrity or leak qualification.
Keep the current diagnostic binary and 64-slot budget; no additional
video test is necessary for this preliminary checkpoint.

## Integration 0.16 dual-stack device comparison

The tester reports that pages do not load in dual-stack mode. TCP4 TX
18184/RX 124661; TCP6 zero; UDP4 TX 29882/RX 722; UDP6 TX 210/RX 0;
DNS53 TX 332/RX 428. UDP/443 opened 4/4 with no reported opening errors,
TX 29760/RX 294. Local lifecycle and normal worker exit were successful.
IPv6 DNS and IPv6 routing were changed together in 0.16; these counters
cannot distinguish DNS failure from IPv6 reachability or transport issues.
0.17 offers a three-mode diagnostic comparison: IPv4-only (default),
dual-stack with IPv4 DNS, and dual-stack with both DNS families. No direct
fallback, route bypass or protocol wire changes. IPv6 remains unqualified.

## Follow-up device feedback and automated UDP qualification

The tester subsequently reported that everything works. The exact build,
DNS mode and per-family counters were not supplied, so record the positive
functional feedback without marking IPv6 or IPv6 DNS qualified. Add a
local IPC regression exercising 24 sequential UDP associations, capacity
rejection while occupied, repeated close and full slot release, and exact
1200-byte IPv4 and IPv6 datagram echo. This checks local backend framing
and ownership, not actual Gecko, remote routing or QUIC delivery.

## IPv6 qualification scope decision

The owner reports that no IPv6-capable server is available for device
qualification and requests proceeding on the assumption that IPv6 works.
Accept this as a development planning assumption, not a passed device test.
Keep IPv4-only as the diagnostic default and preserve explicit dual-stack
support. Add a local H2 UDP stream regression with a real IPv6 loopback
socket and eight 1200-byte request/reply exchanges. Private destinations
are enabled only in the isolated test fixture. This covers the Go server
and client path, not Necko on a public IPv6 network. Public IPv6 validation
is deferred; no production guarantee or leak qualification is implied.

## Native input selector cleanup

The retired APK's `legacy` native input selection is no longer accepted by
`scripts/select_necko_android_input.sh`. The integrated JAR uses a verified
module-enabled AAR and the TUN AAR; numeric run IDs and exact-head auto
selection remain unchanged. Historical legacy APK instructions above are
archival. Existing SDK compatibility methods remain supported.

## Compact Android GeckoView experiment

The known module-enabled baseline CI archive (run 47553833180, artifact
15949774167) is 97668702 bytes as a GitHub artifact ZIP. This is not the
exact AAR size. The pinned Mozilla source defines the optimize option in
`build/moz.configure/toolchain.configure` and WebRTC configuration in
`toolkit/moz.configure`. The optional `--profile compact` adds `-Os` and
`--disable-webrtc`. Baseline mozconfig is unchanged. The protocol uses
Necko HTTP/TLS, not WebRTC peer connections; whether GeckoView compiles
and initializes without WebRTC still needs verification. No manual
library/resource deletion, patch or TLS configuration change. Compact
builds use separately named artifacts and provenance, and the current
integration verifier rejects compact provenance. Main pushes touching the
Android builder trigger compact experiments; manual runs can select either
profile. Record exact AAR and the 20 largest compressed entries in
provenance. Do not promote compact until compilation, API and runtime
compatibility and performance have been evaluated.
