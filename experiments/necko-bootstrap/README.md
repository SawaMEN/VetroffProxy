# Experimental native Necko entry

This private C ABI is a lifecycle orchestration prototype, not a Gecko
implementation, Android library, or a runnable proxy. No production host
calls it. The fixture backend is synthetic and performs no networking.

The caller supplies a prepared owner-thread context and real backend
callbacks. Initialization, module activation, event-loop run, module
deactivation and runtime shutdown all execute on the same thread.
The process is claimed exactly once. Failure during initialization or
deactivation is terminal; no unsafe retry or native unload is attempted.
The host must arrange stop dispatch and process retirement independently.

At Mozilla revision 0f76fed7aea1f77db85afbf5a895754d8ad971d7,
xpcom/build/nsXPCOM.h exposes NS_InitXPCOM with directory-provider
and JS-context options. XPCOMInit.cpp creates a parent UI message loop,
thread manager and runtime resources; NS_InitMinimalXPCOM is not a
network-ready runtime. XPCShellImpl.cpp uses full NS_InitXPCOM with
directory provider and releases nsCOMPtrs before NS_ShutdownXPCOM.
widget/android/nsAppShell.cpp initializes Java/JNI bindings, AndroidBridge
and UI-thread support. These are dependencies to establish in a real
backend, not features implemented by this prototype.

Next: validate an actual pinned Gecko embedding target with directory
provider, omnijar, JNI/main-thread initialization and owned module
activation. Do not use the xpcshell test-app path as a production loader.
No additional build flags or changes to Baseline/Compact.

## Real XPCOM adapter (compile experiment)

xpcom_adapter.cpp uses the actual Gecko APIs, not replacement headers.
The caller must supply prepared native context, directory provider,
module callbacks and stop dispatch. The separate Android source compile
workflow stages these files into xpcom/build of a clean pinned checkout.
It checks the two native objects, but does not execute this entry, expose
JNI, qualify live networking or produce a standalone AAR. Existing
GeckoView initialization is untouched.

## JNI owner-thread preflight

`jni_preflight.h` validates the host-supplied live JavaVM, the intended
owner thread and the current thread's JNIEnv before any future Gecko
initialization. It rejects detached threads, foreign environments and
pending exceptions without attaching threads or clearing exceptions.
The real JVM fixture runs on desktop JDK 21 in contract CI; Android ART,
Gecko-specific JNI setup and the actual native entry wiring are not
validated by it. The adapter and existing build profiles are unchanged.

## Extracted runtime resource preflight

`runtime_paths.h` checks explicit absolute paths to existing binary and
profile directories and a readable nonempty regular runtime archive.
It canonicalizes symlinks, rejects shared binary/profile directories,
and only replaces the output on success. It does not create resources,
set environment variables, verify archive format or integrity, or support
APK-internal archive paths. The host must keep resources stable through
initialization; this is not protection against concurrent file replacement.
The C++17 fixture exercises successful normalization and error cases
under UBSan. No real directory provider or Gecko entry wiring is added.

## Combined host preflight and lifecycle

`host_entry.h` combines the JNI and extracted-resource checks with the
one-shot native C ABI. It preserves independent diagnostics for invalid
backend, JNI, resources and entry failures. Preflight rejection does not
claim the process. A successful preflight passes canonical resource paths
to the supplied initialization callback; the callback table and paths
remain local to the synchronous entry. The fixture uses a real desktop JVM
and synthetic lifecycle callbacks in separate success and failure processes.
It is not a Gecko-specific JNI implementation, a real directory provider,
an Android runtime or a production transport. The private XPCOM compile
experiment is intentionally unchanged.

## Private extracted-directory provider

`directory_provider.cpp` implements nsIDirectoryServiceProvider using
the pinned Gecko interfaces, with independent cloned GRE, binary,
profile and local-profile directories. It serves only GreD, GreBinD,
ProfD, ProfLD, ProfDS and ProfLDS; unknown properties return failure
to allow the directory service to try its other providers. Inputs
must be existing directories; profile directories may not equal
either resource directory. The caller must enforce canonical paths,
profile locking and stable resources.

Source references at the locked revision: xpcom/io/nsIDirectoryService.idl,
xpcom/io/nsIFile.idl, xpcom/io/nsAppDirectoryServiceDefs.h,
xpcom/io/nsDirectoryServiceDefs.h, xpcom/build/nsXULAppAPI.h,
xpcom/build/XPCOMInit.cpp and toolkit/xre/nsXREDirProvider.cpp.
Android's normal GRE resource resolution uses the APK, not this extracted
directory mapping. This provider does not implement APK/omnijar loading,
profile notifications, preference lists or XRE initialization.
It is not staged in the running ARM64 compile experiment and has not
yet been compiled or executed with Gecko. Integrate and compile it
only after reviewing that experiment's result; no production caller.

## Explicit Omnijar initialization

`omnijar_preflight.cpp` uses the real mozilla::Omnijar API at the pinned
revision (xpcom/build/Omnijar.h and Omnijar.cpp). Both GRE and APP must
be explicit existing file paths, avoiding directory-service autodetection
before NS_InitXPCOM. Unified archives may use the same file for both.
The helper clones the files and checks whether the expected archives were
registered. A failed FallibleInit still sets Gecko's initialized flag,
so a failure after that call requires retirement of the isolated process,
not retry or manual cleanup. On a successful XPCOM lifecycle, normal
Gecko shutdown owns Omnijar cleanup.

This helper is not yet staged or compiled against Gecko. It must be
called only within the claimed initialization path on a prepared owner
thread, not before the process claim. It does not configure Android APK
discovery, establish JNI/XRE globals, verify trusted archive provenance,
or initialize the event loop. The running ARM64 gate is unchanged.

## Owner-thread event loop and stop dispatch

`stop_loop.h` provides a one-shot event pump with synchronized stop
requests. Early stop needs no dispatch; running stop requires a
successful asynchronous wake. Failed wake can be retried. Once Run
returns (or Close abandons an idle loop), no later request dispatches.
The host owns the loop and all request callers until they have retired.
`gecko_loop.h` adapts it to NS_ProcessNextEvent and fallible main-thread
dispatch, using an empty runnable with no captured lifetime dependencies.
This is not a substitute for Android's UI/Looper integration.
The native fixture exercises 50 cross-thread stop cycles and early stop,
abandonment, failed wake and pump failure. CI uses a timeout and UBSan.
The Gecko adapter is not yet staged in the running ARM64 compile gate
and must be validated against real Gecko before integration.

## Combined extracted Gecko entry

`extracted_entry.cpp` connects the existing JNI and resource path
checks, cloned directory provider, explicit unified Omnijar initialization,
real XPCOM adapter and Gecko stop loop. Only the XPCOM adapter claims the
process; the generic RunHost helper is not nested inside it. Module
deactivation is called only if module activation was entered, and must
tolerate partial activation. The stop loop closes on return, including
initialization failure. Preflight failures leave the loop untouched.

This prototype accepts an already prepared JNI/XRE host, one extracted
GRE/APP archive, and host-supplied activation/deactivation callbacks.
It does not implement the Android loader, profile locking, Android
Looper integration or a concrete networking module. The owner must
retire the isolated process after a claimed attempt. No production
caller exists. The new translation unit and dependencies still need
to be staged and compiled together with real Gecko; the current ARM64
compile gate is intentionally unchanged.

## Java process-session controller

The private Java ProcessSession owns one worker and one start attempt.
It reports ACTIVE for a scheduled/running worker, not a ready network
runtime. It supports nonblocking stop requests, retry after a failed
wake, bounded diagnostic waits, and terminal exit/failure reporting.
Its backend must handle stop before native entry and after return.
The backend stop callback must not block or wait for the worker;
it runs under the session monitor. Desktop JDK fixtures exercise
50 start/stop cycles, duplicate requests and terminal failures.

This is not yet an Android Service, Binder interface, JNI bridge or
native library loader. A future host should use a non-exported
dedicated private process (android:process=":vetroff_necko"),
validate resource provenance and own the profile lock, establish
the real Gecko JNI/XRE and owner-thread state, and retire the
process on termination. Do not equate System.loadLibrary with
Gecko initialization or unload libxul after a failed start.

## Android bound-service scaffold

NeckoProcessService is an abstract Android Service for a host-owned
concrete subclass. It accepts Messenger commands only from the same
UID. Commands START=1, STOP=2, STATUS=3 carry schema 1 in arg1 and a
request ID in arg2. REPLY=4 returns schema in arg1, result code in arg2,
and a primitive bundle with request_id, state, optional exit_code and
failed. ACTIVE does not mean network ready. No arbitrary extras or
paths are accepted. A process-local claim prevents service recreation
from starting another session; commands after destruction are rejected.

The concrete service must be declared non-exported with
android:process=":vetroff_necko" in the consuming app manifest.
It must provide a lightweight backend factory, implement JNI/XRE
preparation and process retirement, and handle client-side binding
and process death. The base class is not registered in any manifest.
Destruction requests nonblocking stop; it does not guarantee exit or
kill the process. The host must enforce a terminal retirement policy.

Contract CI compiles this Java scaffold against Android API 35 and
runs the existing Java session fixture on JDK 21. Java 8 compatibility
is retained while only obsolete-target option warnings are suppressed.
This is compilation, not a Binder/device instrumentation test.

## Android Messenger client

NeckoProcessClient binds explicitly to the application's concrete
NeckoProcessService subclass. The client and callbacks are confined to
the Android main thread; at most one command is outstanding. Replies
must match the sender UID, schema and request ID. Binding and command
timeouts, dead bindings and remote send failures close the client.
There is no automatic reconnect or command replay after an ambiguous
failure. A terminal disconnect does not prove that native shutdown
completed. The host remains responsible for process retirement.
A concrete manifest service, native backend and Android Binder
instrumentation tests are still required. CI checks compilation
against Android SDK 35 only.

## Java-to-native process bridge

NativeProcessBackend implements ProcessSession.Backend through two private
JNI calls. The host must explicitly load its native library and register
one process-lifetime callback table using RegisterProcessBridge. The
bridge checks the JVM environment, allows one run on the calling Java
worker, accepts early/concurrent stop and rejects repeated runs.
Stop callbacks must be nonblocking and must not reenter the bridge.
The bridge does not load Gecko, establish XRE globals, create a Looper,
or register a real extracted-entry backend.

Contract CI builds a desktop shared library with a synthetic blocking
backend, loads it from Java, runs early-stop and session-stop scenarios
in separate JVMs under -Xcheck:jni and UBSan, and verifies that a second
native run is rejected. This tests the real JNI boundary, not Android
ART or Gecko networking. A real Android native adapter and concrete
manifest service remain necessary.

## Extracted backend registration

The Android native extracted_backend adapter registers the existing
RunExtractedGecko entry with the Java process bridge. StopHandoff creates
the event loop on the actual owner thread, remembers early stop requests,
and serializes stop dispatch with loop destruction. The host supplies
the module callbacks and a platform preparation callback that establishes
actual Gecko JNI/XRE globals, Android Looper and profile ownership.
No implementation of that callback is supplied; this is not a standalone
Android loader. Early stop is remembered for the event loop, not a way
to interrupt platform initialization. Failed preparation is terminal.

The standalone stop handoff fixture tests early stop and 50 concurrent
owner/stop cycles with retry on wake failure. The extracted backend
translation unit has not yet been staged or compiled against real Gecko.
The running combined ARM64 gate is intentionally unchanged.

## Android private workspace preparation

AndroidHostPreparation verifies the exact :vetroff_necko process on
Android API 28+, creates dedicated app-private profile and cache
directories and holds a ProfileLease on a persistent workspace lock
file. Duplicate leases are rejected across cooperating processes and
within the same JVM before opening another channel. The host must keep
the lease until the isolated runtime terminates; never unlink the
lock file or share the workspace with ordinary GeckoView profiles.
This is a host-owned coordination lock, not Mozilla's nsProfileLock.
The workspace is assumed to be app-private and stable.

The desktop test exercises same-JVM rejection, cross-JVM contention
after duplicate attempts, and acquisition after release. Android SDK
compilation verifies the preparation class. Actual process-name
verification and filesystem behavior on ART still need a device test.

Pinned GeckoThread.java prepares its Looper, message queue, ThreadUtils
owner and idle handler before GeckoLoader.nativeRun; GeckoLoader.java
sets application environment, and APKOpen.cpp establishes the Gecko
thread JNI environment before XRE_main. This workspace helper does not
replace those steps, register a real platform callback, load libraries,
or claim successful Android XRE initialization.

## Runtime artifact integrity

The combined ARM64 compile gate at ac322e3 (run 47746185915) succeeded:
all five staged native objects passed architecture and source-evidence
verification. This does not qualify Android runtime execution.

RuntimeArtifactVerifier checks a single direct child of an app-private
immutable resource directory against a trusted build-manifest SHA-256.
For native libraries it also checks the ELF64 little-endian AArch64
ET_DYN header. It rejects missing/empty artifacts, path aliases and
mismatched digests. It is not a full ELF parser, archive parser,
signature verifier or protection from concurrent file replacement.
The host must supply trusted digests and keep verified artifacts stable.
No automatic System.load or XRE initialization is performed.
The Java fixture verifies positive and negative cases; Android SDK
compilation is included in contract CI.

## Verified library loading

VerifiedRuntimeLoader validates the complete ordered, trusted library
manifest and resource archive before calling System.load on any file.
It rejects duplicate library names, permits correcting a preflight
failure, and consumes the instance's load attempt before the first
native load. A partial native load is terminal: the isolated process
must retire, not retry with a new loader instance. The host must keep
the verified files immutable and supply the correct dependency order.
This does not replace Mozilla's APK/mozglue loader or set Gecko's JNI
globals; Android linker namespace compatibility is not yet demonstrated.

The pinned widget/android/jni/Utils.cpp SetGeckoThreadEnv establishes
TLS, JVM, and a class loader obtained through GeckoThread. The parent
nsAppShell constructor additionally needs AndroidBridge and several
Java native registrations. A successful System.load does not establish
these prerequisites. No synthetic Java class or false runtime-ready
state is substituted. The fixture injects a load action and checks
preflight, ordering and terminal failure; it does not load real Gecko.

## Official GeckoView lifecycle reference

The reference/OfficialGeckoBackend.java source (under the package directory)
uses GeckoRuntime.create on the Android UI thread with a dedicated
profile, GeckoRuntime.shutdown and Delegate.onShutdown. It owns a
workspace lease and waits for the terminal callback on the worker.
Early stop is handled without creating the runtime when possible.
An ambiguous startup/shutdown failure requires process retirement;
the lease is retained. It does not initialize XPCOM a second time,
assert network readiness, or invoke the extracted backend.

This is a control experiment retaining GeckoView, not the standalone
Necko target. The separate necko-official-reference workflow checks
the integration kit SHA256SUMS and compiles against the real candidate
AAR API and Android SDK 35. The default candidate is the successful
Compact kit from run 47666961657; it expires on 2026-12-13, after which
a fresh successful kit must be supplied using workflow_dispatch.
No device execution or native runtime initialization is demonstrated.

## Device lifecycle control experiment

The official reference compile at 5f77b49 passed against the real Compact
AAR API (run 47770271287). The repeat extracted ARM64 compile at e3cf0a8
also passed (run 47746987545).

OfficialGeckoService connects the official reference backend to the
private Binder service and supplies profile_ready and gecko_running
diagnostics from the pinned GeckoThread API. The reference manifest
declares a non-exported service in :vetroff_necko and the diagnostic
instrumentation. Merge it only into a dedicated diagnostic app with
the verified GeckoView AAR and the corresponding Android dependencies.
It is not a standalone APK or a production manifest.

On an ARM64 Android device (API 28+), install that diagnostic app,
force-stop it to obtain a fresh process, and execute:

    adb shell am instrument -w <applicationId>/org.vetroff.necko.bootstrap.GeckoLifecycleInstrumentation

The test requires NEW, then actual PROFILE_READY and RUNNING, then a
successful STOP and clean TERMINATED with exit code zero. It reports
startup and shutdown durations. It bounds binding, command, startup
and shutdown waits. A disconnect or timeout is a failure, not proof of
shutdown. If necessary, retire the diagnostic app using force-stop.
No network request is performed. A device run is still required;
the official reference CI verifies compilation and manifest only.

## Diagnostic APK build

The reference diagnostic compiles against the verified Compact AAR
(run 47774472733). The separate diagnostic-app Gradle project uses
the pinned Mozilla toolchain and Android dependency versions, the
private service manifest, and only the lifecycle diagnostic sources.
The necko-diagnostic-apk workflow verifies the downloaded integration
kit, assembles a debug-signed ARM64 APK, checks its signature and
packaged native/resource entries, and publishes the APK and SHA256SUMS.
The default integration kit expires on 2026-12-13; dispatch the workflow
with a fresh successful kit after expiration.

After a successful APK build, install on an ARM64 Android API 28+
test device and execute:

    adb install -r necko-lifecycle-arm64.apk
    adb shell am force-stop org.vetroff.necko.diagnostic
    adb shell am instrument -w org.vetroff.necko.diagnostic/org.vetroff.necko.bootstrap.GeckoLifecycleInstrumentation

The diagnostic uses official GeckoView, not the standalone extracted
runtime. It has no launcher activity, does not initiate network
traffic, and is not a production VPN app. Actual startup and shutdown
must be validated on the device. Packaging and dependencies have
not yet been verified by the first APK build.

## Diagnostic APK 0.2: local launcher

The first diagnostic APK build passed (run 47775544563, artifact
16040330952), including APK signature and ARM64 library/resource
checks. Version 0.2 adds a launcher Activity with a one-tap lifecycle
test and a copyable local report. It uses the existing Binder client
and actual PROFILE_READY/RUNNING diagnostics, then requests shutdown
and requires a clean terminal result. It never starts proxy traffic.
Startup and shutdown are bounded; backgrounding the test aborts it.
For a fresh attempt, force-stop the diagnostic app before reopening.
No network-readiness assertion is made.

The original ADB instrumentation remains available. The debug signing
key may change between CI runs, so uninstall the previous diagnostic
APK if Android rejects the update signature. This removes its test
profile. The 0.2 build and physical-device execution are not yet
qualified by the initial successful 0.1 build.

## Diagnostic APK 0.3: window insets

The 0.2 APK was successfully packaged (run 47884132612), but a device
report showed only the copy button and the initial report; the start
button was not accessible. Version 0.3 uses a no-action-bar Activity
theme, a fully scrollable layout and explicit system-bar/display-cutout
insets on API 30+, with fitsSystemWindows on older supported versions.
The initial report includes the diagnostic and Android versions.
This fixes the suspected layout cause; visual confirmation and actual
Gecko lifecycle validation still require a device run.

## Physical Android 16 control result and full shutdown comparison

Diagnostic 0.3 reached PROFILE_READY and RUNNING in 412 ms. Diagnostic
0.4 reached them in 203 ms, acknowledged STOP, and then lost Binder.
Android recorded the matching service PID with REASON_EXIT_SELF (1)
and status 0. This verifies startup and zero-status process exit, not
completion of every XPCOM shutdown phase or networking functionality.

At the pinned Gecko revision, StaticPrefList.yaml defaults
toolkit.shutdown.fastShutdownStage to 1 in ordinary release builds.
xpcom/base/AppShutdown.cpp maps 1 to CCPostLastCycleCollection and
can call DoImmediateExit, which uses _exit on Android. This is
consistent with the report, though the exact shutdown path on the
device was not traced.

Version 0.5 writes user.js in the leased, app-private diagnostic
profile to request fastShutdownStage=0. It is a full-shutdown control
experiment, not a production preference change. PASS still requires
the runtime delegate and clean TERMINATED reply. The actual effective
preference and full shutdown behavior remain to be verified on device.
No standalone Necko or networking qualification is implied.

## Physical Android 16 full-shutdown control result

Diagnostic 0.5 (APK workflow 47916145580, artifact 16103241271)
was tested on a physical Android 16 / API 36 ARM64 device. The
reported service PID was 20532. PROFILE_READY and RUNNING were
observed after 407 ms, STOP was acknowledged, and TERMINATED with
exit code 0 was observed after 415 ms of shutdown. The diagnostic
reported PASS. Unlike 0.4, the connection remained available for
the terminal reply. This validates the official GeckoView reference
lifecycle with the diagnostic profile requesting fastShutdownStage=0.
It does not independently verify every internal shutdown phase,
effective preference readback, repeatability across devices, or
standalone extracted XPCOM / Necko operation. No network test ran.

## Extended combined ARM64 compile gate

The staged compile experiment now includes the JNI process bridge and
extracted backend adapter as two additional translation units. Their
relative header layout is preserved. Seven AArch64 relocatable objects
and all staged source digests are required; the verifier rejects missing
bridge objects and modified handoff headers. This is a compilation gate,
not an executable standalone runtime or a platform initialization proof.
The real JNI/XRE platform preparation callback remains unimplemented.
The Android 16 GeckoView control result remains the reference baseline.

## Seven-object ARM64 compile result

Run 47975847693 at 18583da completed successfully after correcting
case-insensitive moz.build source ordering. The verifier's eight
fixture tests passed; the real pinned Gecko build and verification of
all seven native object files and staged digests succeeded. Native
build wall time was about 72m35s. Artifact 16133889024 contains compile
evidence only, not an APK or a standalone runtime. This validates
compilation of the JNI bridge and extracted backend alongside the
existing five units. Actual platform initialization, dynamic JNI
symbol resolution, standalone execution and integration remain open.
The 0.5 lifecycle APK remains the completed reference control.

## Android JNI link visibility gate

All 13 workflows at f6e9172 passed, including repeated Neqo tests.
The prior ticket failure did not reproduce; its root cause is open.
The pinned toolkit/library/libxul.symbols only exposes the bootstrap
and selected Android symbols. The extracted compile experiment now
explicitly adds just the two NativeProcessBackend JNI functions under
ANDROID, records the changed export manifest digest, and checks the
actual linked ARM64 libxul dynamic symbol table for both defined global
functions with default visibility. The existing seven-object evidence
remains mandatory. This is diagnostic build configuration only, not a
change to the production runtime. Export presence is necessary but not
sufficient for Java native binding, backend registration, platform
initialization or successful device execution. These remain open.

## Isolated ART JNI probe

At d2202c3, all six workflows passed. Run 48117851020 verified both
defined JNI exports in the linked ARM64 libxul and all seven objects.
The compile gate now packages its own AAR, verifies exports again in
that archive, and passes the exact candidate by digest to a separate
APK job. The resulting Necko JNI Probe 0.1 uses a different application
ID (org.vetroff.necko.jniprobe), with no INTERNET permission, and runs
the load and calls in a non-exported dedicated service. It does not
invoke GeckoRuntime.create, initialize XRE, register an actual backend,
or exercise networking. System.loadLibrary("mozglue") followed by
System.loadLibrary("xul") is the explicit loader hypothesis under test.
A successful probe requires two nativeRun results of -1000 (unavailable)
and nativeStop false, with a successful terminal service reply. This
demonstrates ART lookup and the unregistered bridge's fail-closed
behavior only. The existing Gecko Diagnostic 0.5 is unchanged and can
coexist. If loading fails, use the displayed stage code and
adb logcat -s NeckoJniProbe. Native initialization is not interruptible;
retire the isolated process with force-stop before retrying.

## JNI probe build failure follow-up

Run 48136119377 failed during the upstream Gradle JNI-wrapper/SDK
binding generation invoked by mach android export, before compiling
the new native code or assembling the probe APK. Configuration and
verifier checks passed. The visible log contains the exit status and
configuration-cache message, but not a specific dependency or Java
compiler error. The same pinned native sources passed previously.
The next run enables Gradle info output, disables the configuration
cache for this experiment, and captures matching failure details from
Gradle daemon logs. This is diagnostic isolation, not a confirmed
root-cause fix. All native and packaged symbol checks remain required.

## Physical Android 16 ART JNI probe result

Necko JNI Probe 0.1, workflow 48138394967, APK artifact 16210938989,
passed on Android 16 (API 36). The reported isolated service PID was
18911, elapsed probe time 210 ms, terminal exit code 0. Both native
libraries loaded successfully. The unregistered bridge returned
nativeRun=-1000, nativeStop=false, repeat nativeRun=-1000, as required.
This confirms actual ART native symbol resolution and fail-closed
unregistered bridge behavior on the tested device. It does not
establish Gecko thread JNI globals, register an extracted backend,
initialize XRE/XPCOM, or qualify networking. No network test ran.
The successful 0.5 lifecycle reference remains a separate control.

## Registered native bridge control (JNI Probe 0.2)

The 0.1 unregistered bridge test passed on physical Android 16.
The next diagnostic adds a bounded condition-variable fixture inside
experimental libxul. It validates JNI ownership, registration exactly
once, rejection of a concurrent run, cross-thread STOP, clean return,
and rejection of a subsequent run and registration. The Java
controller waits for actual entry before requesting STOP. Eight native
objects and four JNI exports must pass all existing link and archive
checks. The fixture is diagnostic-only; it does not register the actual
extracted XPCOM backend or initialize Gecko globals. Version 0.2
requires a fresh process and physical-device verification.

## Unified offline diagnostic suite 0.3

One launcher runs host lease/verifier fixtures, registered JNI lifecycle,
and official GeckoView lifecycle in three separate non-exported processes.
The report accumulates sub-checks, process IDs, elapsed times, group
results and Android exit evidence when available. It continues after a
failed group, never claims a missing terminal reply as PASS, and prints
explicit SKIP for not-yet-implemented standalone XRE/Necko and network
integration. The file verifier checks a known local fixture (not the
installed runtime's complete digest). The official control runs without
INTERNET permission in this suite; the previous 0.5 control had a
separate manifest. No GeckoRuntime is created in the JNI process.
The existing package ID is retained for the probe upgrade. Android
physical verification of the full suite is still required.

## Physical Android 16 unified suite 0.3 result

Workflow 48247843376, APK artifact 16266089455, commit 7132ab7.
On physical Android 16 (API 36), ABI arm64-v8a, the user reported:
- Host preparation: PID 24252, exit 0, 211 ms. Private process,
  exclusive profile lease/release, duplicate acquisition rejection,
  SHA-256 fixture verification, incorrect digest/non-ELF/path rejection passed.
- Registered JNI fixture: PID 24271, exit 0, 212 ms. mozglue/libxul
  loading, unavailable unregistered bridge, one-time registration,
  concurrent run rejection, cross-thread STOP, clean return and
  post-termination run rejection passed.
- Official GeckoView control: PID 24291, PROFILE_READY + RUNNING
  at 410 ms, STOP acknowledged, shutdown 214 ms, exit 0, total 626 ms.
- Group totals: PASS=3, FAIL=0, SKIP=3. The skips remain standalone
  XRE/XPCOM initialization, standalone Necko, and VetroffProxy/network
  integration. No network request was performed.

This qualifies the offline diagnostic controls on the tested device,
not standalone Necko or a production proxy runtime. Continue with
actual platform initialization rather than repeating the completed
fixture tests. Preserve the unified diagnostic app for later checks.

## Diagnostic suite 0.4: real XRE/XPCOM shell path

The fourth offline block starts Mozilla GeckoThread in xpcshell mode
in its own private process, without GeckoRuntime.create. The pinned
XRE_XPCShellMain initializes command-line state, resources and XPCOM.
A fixed script gets the real nsIIOService and constructs an HTTPS URI
without opening a channel or performing a request. The experimental
stage patches exactly two pinned upstream locations to print the actual
NS_ShutdownXPCOM status and XRE_XPCShellMain return code into the shell
output; source digests include both modifications. PASS requires both
script markers, zero shutdown status, zero XRE return code and a
terminated GeckoThread with EXITED state. No synthetic XRE success is
accepted. The process uses a private lease and a bounded wait; ambiguous
startup/termination retains the lease until process retirement. No forced
shutdown or external command/script input. The first three blocks remain
in the same APK. The custom extracted backend, standalone network runtime
and VetroffProxy integration remain explicitly SKIP. This is a genuine
upstream standalone XPCOM path, not qualification of the custom adapter.

## Physical Android 16 unified suite 0.4 result

Workflow 48304224302, artifact 16297655336, commit 7b0efc8.
On Android 16 API 36 arm64-v8a, host preparation (PID 5425, 215 ms),
registered JNI control (PID 5445, 215 ms), official GeckoView
(PID 5471, 624 ms; ready 413 ms, shutdown 209 ms), and upstream
XRE/XPCOM shell (PID 5604, 412 ms) all passed with exit 0.
The new shell block returned all four required markers:
VETROFF_IO_SERVICE=PASS, VETROFF_URI=PASS,
VETROFF_XPCOM_SHUTDOWN=0x00000000, VETROFF_XPCSHELL_EXIT=0.
Totals PASS=4 FAIL=0 SKIP=3. This confirms upstream XRE/XPCOM
initialization and local Necko IO service/URI creation without
GeckoRuntime on the tested device, not custom extracted adapter
qualification or actual networking.

Future diagnostic UI should default to newly introduced checks only,
with a separate optional full regression run. Previously confirmed
checks need not be repeated manually unless affected by changes.
The next unresolved work is connecting the actual extracted adapter,
standalone runtime and integration; do not treat the shell control
as production qualification.

## Unified diagnostic suite 0.5: extracted adapter execution

Keep one full suite button (user explicitly chose no separate modes).
A fifth private process runs the actual extracted backend through
RegisterExtractedBackend and RunProcessBridge on Mozilla's prepared
GeckoThread. A pinned Android-only XPCShellMain hook branches before
its ordinary XPCOM initialization; the adapter owns initialization
and shutdown, never runs atop an existing XPCOM instance. The fixed
local probe validates the real JNI environment, explicit Omnijar
and directory preparation via the extracted entry, Necko IO/URI,
a dispatched event, STOP, deactivation, ABI success and terminal
bridge rejection. Both the actual ABI result and upstream XRE return
code must be zero. No network request or externally supplied script.
A crash or timeout is a failed block, not a PASS. Nine objects and
four JNI exports remain subject to the build gates. This is a new
experimental execution path requiring device validation; it still
uses the Mozilla shell's platform setup and is not production runtime
qualification. Standalone networking and integration remain SKIP.

## Physical 0.5 result and 0.6 crash isolation

Workflow 48405779163 second attempt succeeded, artifact 16386093153.
Physical Android 16 reported host 224 ms, JNI 215 ms, GeckoView 619 ms,
upstream XRE 420 ms, all PASS. The extracted block PID 6249 terminated
in 187 ms: service_disconnected, Android reason=2 status=11 (SIGSEGV).
Totals PASS=4 FAIL=1 SKIP=2. No native backtrace or last completed stage
was present, so the exact crash root cause is not established.
The custom provider omitted two properties present in the working
upstream shell: XRE_EXECUTABLE_FILE and NS_APP_PREF_DEFAULTS_50_DIR.
Preferences.cpp explicitly requests the latter. Supply both using the
actual XRE binary and GRE/defaults/pref. This corrects the observed
contract discrepancy, not a proven SIGSEGV fix. Add optional synchronous
native progress callbacks through the real backend and adapter, flushed
at each stage. The suite reads the current PID's output file after
Binder death, with process/time correlation, canonical path and size
checks. Keep one full suite; no separate modes. Physical verification
of the fix is still required; no networking changes.

## Physical 0.6 and preflight isolation (0.7)

Workflow 48596493402 succeeded, artifact 16440446451. On Android 16
arm64-v8a, host 227 ms, JNI 215 ms, GeckoView 622 ms and upstream XRE
411 ms all passed. Extracted PID 24448 failed after 129 ms with
Android reason=2 status=11. Recovered log: EXTRACTED_XRE_HOOK,
EXTRACTED_REGISTER_BEGIN, VETROFF_EXTRACTED_REGISTER=PASS,
EXTRACTED_PREFLIGHT_BEGIN. The crash occurred before completion of
JNI/path preflight, before resource provider or NS_InitXPCOM. The
previous provider changes therefore remain untested on device.
Replace std::filesystem canonical/status and std::ifstream operations
with POSIX realpath/stat/open/fstat/read during preflight, retaining
path objects for the public contract and atomic output assignment.
Check directory identity by device/inode, reject special/empty files,
check the opened file identity, preserve canonical path resolution.
Add separate JNI and individual filesystem operation markers in both
preflight passes, and exercise the new path code in existing host
fixtures with a FIFO rejection and trace-order test. The suspected
C++ filesystem/stream startup incompatibility is not a proven cause;
physical validation is required. One full offline suite remains.

## Physical Android 16 suite 0.7: extracted adapter PASS

Workflow 48654420218, artifact 16466391466, commit 3561e80.
On Android 16 API 36 arm64-v8a the user reported:
- Host preparation PID 18264, 207 ms, exit 0.
- JNI fixture PID 18291, 298 ms, exit 0.
- Official GeckoView PID 18311, 620 ms, ready 409 ms, shutdown 209 ms.
- Upstream XRE/XPCOM PID 18380, 412 ms, exit 0.
- Extracted adapter PID 18433, 423 ms, exit 0.
Both JNI/path preflights completed, resource files, directory provider
and Omnijar initialized, NS_InitXPCOM succeeded, IO service and local
URI creation passed, the actual event pump dispatched its event,
STOP and deactivation passed, NS_ShutdownXPCOM succeeded, ABI result
and XRE shell exit were both zero. All ten required extracted markers
were present. Totals PASS=5 FAIL=0 SKIP=2.
The POSIX preflight replacement resolved the previously observed
SIGSEGV on this device. The individual faulting instruction in 0.6
was not independently established by a backtrace.
The custom adapter is now device-tested for the offline lifecycle
on the prepared Mozilla GeckoThread. This does not qualify a network
transport, independent production runtime, or VetroffProxy integration.
Keep the single complete diagnostic suite. No repeat of 0.7 is required.

## Diagnostic suite 0.8: actual loopback HTTP channel

Keep all five device-tested regression groups and add a sixth private
process. The extracted adapter now optionally opens a native Necko
HTTP channel to an ephemeral IPv4 loopback server inside the app.
The Java server validates the fixed request path and sends a fixed
body; native callbacks must observe HTTP 200, the exact body, the
terminal NS_OK result, and successful adapter shutdown. The same
one-shot owner-thread event loop handles the request. Bounded header
and body sizes, timeouts, no redirects and no cache reuse. No external
URL input or network target, no change to proxy protocol or TLS behavior.
Android INTERNET permission is now required for loopback sockets and
is app-wide; captive-portal/connectivity checks are disabled in the
private test preferences, but this is not an OS-level egress sandbox.
The intended request is loopback-only. Do not equate this local HTTP
fixture with external TLS/HTTP2/HTTP3 or production integration.
The new code requires build and physical-device verification.

## Physical Android 16 suite 0.8: loopback HTTP PASS

Workflow 48737820469 second attempt, artifact 16529426059, commit e9fae45.
User-reported Android 16 API 36 arm64-v8a results:
- Host preparation PID 29604, 212 ms, exit 0.
- JNI fixture PID 29624, 219 ms, exit 0.
- Official GeckoView PID 29647, 1024 ms, ready 405 ms,
  shutdown 617 ms, exit 0.
- Upstream XRE/XPCOM PID 29728, 419 ms, exit 0.
- Extracted adapter PID 29777, 232 ms, exit 0.
- Native loopback HTTP PID 29827, 852 ms, exit 0.

The sixth block opened a Necko channel to 127.0.0.1:44215,
received HTTP 200, returned NS_OK (0x00000000) and received all
25 expected bytes. The local fixture independently confirmed the
response was sent. All extracted lifecycle markers were present,
including successful event loop, STOP, deactivation, NS_ShutdownXPCOM,
ABI result 0 and XRE exit 0. Totals PASS=6 FAIL=0 SKIP=1.
This verifies actual local HTTP on the extracted runtime on the
tested device. It does not establish external connectivity, TLS,
HTTP/2, HTTP/3, cancellation under failure or production integration.
Keep the full suite. No repeat of 0.8 is required.

## Diagnostic suite 0.9: repeated channel lifecycle

The existing Android host (android/necko-host) currently uses
GeckoRuntimeEngine and EventDispatcher module events. The extracted
XRE adapter cannot be substituted for that engine without an explicit
module activation and lifecycle boundary. Before changing the host,
validate that a single extracted XPCOM runtime can process multiple
independent requests and survive an ordinary HTTP application error.
Suite 0.9 retains the six previous groups and adds a seventh private
process. It opens three fixed loopback channels sequentially with
unique paths and bodies, expects HTTP 200, 404, 200 respectively and
checks each completed callback and exact body. A new channel is opened
only after the previous terminal callback has returned, on the same
owner event loop; STOP and XPCOM shutdown occur after the final result.
The server independently verifies all three request paths. Desktop
contract tests exercise the local fixture, including wrong-path rejection.
No external endpoints, proxy configuration, TLS or production host
changes. Compile and device tests are pending. This is a prerequisite
for integration, not the integration itself.

## Physical Android 16 suite 0.9: repeated local HTTP PASS

Workflow 48855656905, artifact 16568197003, commit 44fcaf2.
User-reported Android 16 API 36 arm64-v8a results:
- Host preparation PID 32263, 211 ms, exit 0.
- JNI fixture PID 32283, 231 ms, exit 0.
- Official GeckoView PID 32305, 1028 ms, exit 0.
- Upstream XRE/XPCOM PID 32395, 213 ms, exit 0.
- Extracted adapter PID 32451, 216 ms, exit 0.
- Native local HTTP PID 32499, 627 ms, exit 0.
- Repeated local HTTP PID 32557, 631 ms, exit 0.

The seventh block observed HTTP 200, 404, 200 in order, with NS_OK
and the expected 27-byte body for each request. The fixture independently
confirmed 3/3 responses. All three completion markers and the final
batch marker were present. The same runtime completed the event loop,
STOP, deactivation and NS_ShutdownXPCOM with ABI and shell exit 0.
Totals PASS=7 FAIL=0 SKIP=1; summed block durations 3157 ms.
This verifies sequential requests and handling of an ordinary HTTP
404 response on the tested device, not network failure recovery,
concurrent requests, external connectivity or production integration.
No repeat of this diagnostic suite is required.

## Diagnostic suite 0.10: bounded parallel local failure regression

Retain all seven previous diagnostic groups. Add a private eighth
process with four fixed loopback HTTP channels opened in one event-loop
turn. The server waits for four distinct paths before replying to prove
concurrency. Expected results: one complete response, one incomplete
Content-Length response, one explicit cancellation after receiving data,
and one application-enforced deadline (4 s) cancelling a stalled response.
Each channel has an independent timer and terminal callback. No new
external endpoints, relay, protocol settings or production integration.
All opened channels must deliver terminal callbacks before STOP and
shutdown; a missing callback fails the existing host deadline rather
than attempting unsafe native shutdown. Server independently reports
four completed handlers. Compile and physical tests are pending.

## Physical Android 16 suite 0.10: parallel local failure regression PASS

Workflow 48895260894, artifact 16586977936, commit a117c98.
User-reported Android 16 API 36 arm64-v8a results:
- Host preparation PID 10061, 212 ms, exit 0.
- JNI fixture PID 10083, 209 ms, exit 0.
- Official GeckoView PID 10109, 1036 ms, exit 0.
- Upstream XRE/XPCOM PID 10204, 214 ms, exit 0.
- Extracted adapter PID 10256, 222 ms, exit 0.
- Native local HTTP PID 10307, 628 ms, exit 0.
- Repeated local HTTP PID 10370, 462 ms, exit 0.
- Parallel local failure regression PID 10437, 4340 ms, exit 0.

All four parallel channels opened. Slot 0 completed with NS_OK
(0x00000000), 11 bytes; slot 1 detected a truncated response
(0x804b004c), 4 bytes; slot 2 confirmed explicit cancellation
(0x804b0002), 4 bytes; slot 3 confirmed the application deadline
(0x804b000e), 4 bytes. The local fixture independently confirmed
4/4 completed handlers without failure. Event loop, STOP,
deactivation and NS_ShutdownXPCOM succeeded, with ABI and shell exit
both zero. Totals PASS=8 FAIL=0 SKIP=1; summed block durations 7323 ms.
This verifies the bounded local concurrent HTTP and failure scenarios
on the tested device, not sustained load, absence of memory leaks,
external TLS/HTTP2/HTTP3 or production integration.
No repeat of this diagnostic suite is required.

## Android host lifecycle boundary (diagnostic suite 0.11)

The host module now contains IsolatedRuntimeLifecycle, reusing the
existing RuntimeLifecycle policy for correlated isolated-process
replies. ACTIVE does not mean ready, STOP is one-shot, unexpected
termination and disconnect fail closed. Only a confirmed clean exit
can confirm shutdown. The same host source is compiled into the full
suite, not duplicated. The ninth private process exercises the actual
Binder START, native event-loop readiness, host STOP forwarded by the
service worker through the existing JNI bridge, and verified terminal
XPCOM/XRE exit. The hold mode performs no network requests and exposes
no new external endpoint. Readiness is an explicit marker from the
native owner event loop, not GeckoThread.State.RUNNING. Existing eight
regression blocks remain. The diagnostic host uses the policy; the
existing production-facing GeckoRuntimeEngine and transport wiring
remain unchanged. This is a lifecycle integration checkpoint, not a
production replacement for GeckoRuntime or a qualified VPN backend.
Build and device confirmation are pending.

## Physical Android 16 suite 0.11: host STOP failure

Workflow 48951307247, artifact 16611851761, commit 0fdd7f0.
On the tested Android 16 API 36 arm64-v8a device, all eight local
regression blocks passed. The ninth block (PID 20221) reached native
owner-loop readiness in 209 ms and accepted Binder STOP, then returned
TERMINATED with failed=true and no exit code at 422 ms. No native STOP
forwarding marker or final shutdown evidence was reported. Totals
PASS=8 FAIL=1 SKIP=1. The exception type was not preserved in the reply.
The failure occurred after readiness, before confirmed JNI STOP, not
in the existing HTTP regression blocks.

## Diagnostic suite 0.12: targeted offline JNI lookup correction

The prior JNI fixture explicitly loads mozglue and xul with
System.loadLibrary, whereas the XRE probe relies on Gecko's native
loader. ART lookup of the private Java native method may therefore
fail despite the native symbol existing; this is a hypothesis, not a
confirmed exception type. In the offline hold probe only, explicitly
load the same libraries before GeckoThread launch, then require the
unregistered native STOP call to return false. A successful preflight
only proves Java lookup, not that the eventual XRE backend shares the
same registration. Do not retry failed native STOP or fake shutdown.
Capture exact exception class/message and the available native report
on STOP failure, retain the profile lease on ambiguous exits, and
include the service exception class in correlated Binder diagnostics.
All nine blocks retained. No native source, transport, TLS or network
configuration changes. Build and physical validation pending.

## Physical Android 16 suite 0.12: host-controlled offline lifecycle PASS

Workflow 48966710242, artifact 16617794537, source commit 038bb4f.
User-reported Android 16 API 36 arm64-v8a device results:
- Host preparation PID 31432, 210 ms, exit 0.
- JNI fixture PID 31463, 231 ms, exit 0.
- Official GeckoView PID 31484, 834 ms, exit 0.
- Upstream XRE/XPCOM PID 31567, 417 ms, exit 0.
- Extracted adapter PID 31619, 229 ms, exit 0.
- Native local HTTP PID 31668, 634 ms, exit 0.
- Repeated local HTTP PID 31725, 633 ms, exit 0.
- Parallel local failure regression PID 31786, 4273 ms, exit 0.
- Offline host lifecycle PID 31897, 435 ms, exit 0.

The ninth block confirmed ART JNI lookup before launch with the bridge
unregistered, host readiness in 210 ms, Binder STOP forwarding via JNI,
owner loop completion, HOLD_DRAIN, deactivation, NS_ShutdownXPCOM,
and ABI/XRE shell exit zero. Host-observed shutdown took 223 ms.
Totals PASS=9 FAIL=0 SKIP=1; summed block durations 7896 ms.
The 0.11 STOP failure did not recur after explicit ART library loading;
the exact exception in 0.11 remains unknown. This qualifies the offline
host-control diagnostic on the tested device, not production transport
integration, external connectivity, or long-running stability.

## Diagnostic suite 0.13: offline lifecycle reuse and resource observations

Keep the nine verified regression groups. The tenth starts a separate
private process only after group nine confirms a clean exit. It acquires
the same workspace lease and uses the same profile directory, checks a
distinct PID and requires stable readiness for at least 15 seconds with
at least 30 correlated observations before forwarding STOP. A lost
readiness state, changed PID, failed startup or ambiguous exit fails the
check. Both lifecycle groups log successful lease acquisition/release.
The tenth logs PSS, file descriptor and thread counts at readiness,
before STOP and after GeckoThread exit, when accessible. These samples
are observations, not proof of no leaks. The former process need not
have died; it must have completed its native runtime and released the
lease. No process killing, in-process restart, network changes or
production transport integration. The tenth block is offline; the
existing network regression blocks still use fixed local HTTP only.
Build and device confirmation pending.

## Physical Android 16 suite 0.13: offline lifecycle reuse PASS

Workflow 49013089152, artifact 16638960544, source commit 7319ec2.
User-reported Android 16 API 36 arm64-v8a device results:
- Host preparation PID 7673, 213 ms, exit 0.
- JNI fixture PID 7702, 225 ms, exit 0.
- Official GeckoView PID 7724, 828 ms, exit 0.
- Upstream XRE/XPCOM PID 7818, 419 ms, exit 0.
- Extracted adapter PID 7877, 220 ms, exit 0.
- Native local HTTP PID 7934, 625 ms, exit 0.
- Repeated local HTTP PID 7996, 631 ms, exit 0.
- Parallel local failure regression PID 8071, 4271 ms, exit 0.
- Offline host lifecycle PID 8162, 440 ms, exit 0.
- Offline profile reuse PID 8211, 15598 ms, exit 0.

The tenth block acquired the shared workspace lease in a distinct PID
following clean completion of the ninth block. Readiness remained
stable for 15156 ms with 31 observations. The owner loop completed
through Binder/JNI STOP; ABI and shell exit were zero, and the workspace
lease was released. Host-observed shutdown took 230 ms.

Resource samples (PSS KiB / file descriptors / threads):
- READY: 71762 / 130 / 33.
- BEFORE_STOP: 71511 / 130 / 32.
- AFTER_EXIT: 46164 / 103 / 20.

Totals PASS=10 FAIL=0 SKIP=1; summed block durations 23470 ms.
These observations support short offline lifecycle stability and
resource release in the tested process. They do not prove absence of
long-term leaks, process death, external network qualification or
production transport integration. No repetition of this suite is needed.

## Diagnostic suite 0.14: offline process-loss and lock recovery fixture

Retain all ten prior groups. Two new groups test a disposable Java
fixture in non-exported private processes, not the actual Gecko runtime
or VPN. The first acquires a separate fixture workspace lease. The
host verifies cross-process exclusion, then sends STOP. The fixture
intentionally exits its own process with status 73 without normal
cleanup or a terminal reply. The host must observe Binder loss, FAILED
lifecycle state, no clean shutdown confirmation, and Android exit
history matching the fixture PID, process name, session time,
REASON_EXIT_SELF and status 73. The second group runs only after this
evidence and verifies a distinct PID can reacquire and release the
same fixture lease. It never deletes lock files or touches a runtime
profile. Android below API 30 skips these two groups. A failed or
ambiguous observation is not converted into successful shutdown.
These are controlled process-loss and OS-lock recovery tests, not
native crash recovery, production transport integration or external
connectivity. No native changes. Build and device confirmation pending.

## Physical Android 16 suite 0.14: offline process-loss fixture PASS

Workflow 49027585305, artifact 16642403993, source commit 6ac9664.
User-reported Android 16 API 36 arm64-v8a device results:
- Host preparation PID 1103, 211 ms, exit 0.
- JNI fixture PID 1129, 228 ms, exit 0.
- Official GeckoView PID 1167, 1026 ms, exit 0.
- Upstream XRE/XPCOM PID 1434, 417 ms, exit 0.
- Extracted adapter PID 1514, 224 ms, exit 0.
- Native local HTTP PID 1581, 631 ms, exit 0.
- Repeated local HTTP PID 1691, 664 ms, exit 0.
- Parallel local failure regression PID 1760, 4332 ms, exit 0.
- Offline host lifecycle PID 1918, 640 ms, exit 0.
- Offline profile reuse PID 2160, 15779 ms, exit 0.
- Offline process-loss fixture PID 2434, 227 ms, reason 1, status 73.
- Offline fixture lock recovery PID 2481, 212 ms, exit 0.

The tenth group remained ready for 15138 ms with 31 observations;
shutdown took 226 ms. Resource samples (PSS KiB / descriptors / threads):
READY 72731 / 130 / 34; BEFORE_STOP 72238 / 130 / 33;
AFTER_EXIT 46443 / 104 / 21.
The eleventh group confirmed cross-process lease exclusion, then
intentional self-exit and Binder loss, FAILED state and absence of
clean shutdown confirmation. The twelfth group reacquired and
released the disposable workspace lock in a distinct PID.
Totals PASS=12 FAIL=0 SKIP=1; summed block durations 24591 ms.
The process-loss fixture does not load Gecko or touch its runtime
profile. These results validate offline diagnostic behavior on the
reported device, not native crash recovery or production networking.

## Suite 0.15: offline lifecycle deadline audit

The isolated diagnostic controller used to process TERMINATED before
checking elapsed stop time; a late clean exit could therefore be
accepted without observing the timeout. The updated controller checks
the shared lifecycle deadlines before interpreting every reply or stop
request. A separate main-thread watchdog samples the monotonic clock
while an isolated diagnostic is running, even if a Binder reply is
pending. Expiry is inclusive (start 30 s, stop 10 s); a delayed reply
cannot revive a failed observation session or establish clean shutdown
within its budget. A timeout does not prove process death or release of
resources. On disconnect, the existing independent exit-evidence path
remains unchanged. The controller exposes a diagnostic failure reason,
rejects clock regression, and makes readiness loss terminal.

The JVM contract now includes 17 scenarios (seven existing and ten new),
including boundary timing, silent startup/stop, late terminal replies,
readiness loss, and stable idle operation. All 12 device blocks remain;
no new native code, external network behavior or production transport
changes. Rebuild and device regression confirmation pending.

## CI input availability audit (0.15)

Run 49082575221 failed at download-artifact, not Java compilation.
Pinned run 47553833180 no longer lists the required
android-necko-geckoview-module-unqualified AAR; its provenance and
source-preparation artifacts remain. The native input selector now
requires each named artifact to exist exactly once, be non-expired and
nonempty before emitting a resolved run ID. It fails explicitly for
missing artifacts, without accepting alternate binaries or changing
provenance checks. This is a fail-closed diagnostic improvement, not
restoration of the missing input. The integrated API job remains
blocked until a valid required input is available. The separate offline
suite build 49082575220 does not depend on that pinned artifact.

## Physical Android 16 suite 0.15: offline deadline controller regression PASS

Workflow 49082575220, artifact 16667038102, source commit 15bb1f5.
User-reported Android 16 API 36 arm64-v8a device results:
- Host preparation PID 11835, 208 ms, exit 0.
- JNI fixture PID 11869, 222 ms, exit 0.
- Official GeckoView PID 11899, 623 ms, exit 0.
- Upstream XRE/XPCOM PID 12026, 213 ms, exit 0.
- Extracted adapter PID 12094, 417 ms, exit 0.
- Native local HTTP PID 12237, 428 ms, exit 0.
- Repeated local HTTP PID 12453, 450 ms, exit 0.
- Parallel local failure regression PID 12526, 4347 ms, exit 0.
- Offline host lifecycle PID 12753, 430 ms, exit 0.
- Offline profile reuse PID 12815, 15514 ms, exit 0.
- Offline process-loss fixture PID 12901, 239 ms, reason 1, status 73.
- Offline fixture lock recovery PID 12924, 214 ms, exit 0.

The tenth group remained ready for 15093 ms with 31 observations;
shutdown took 214 ms. Resource samples (PSS KiB / descriptors / threads):
READY 71322 / 130 / 33; BEFORE_STOP 71114 / 130 / 32;
AFTER_EXIT 45677 / 103 / 20.
All twelve device blocks passed without observed regression after the
controller deadline change. Totals PASS=12 FAIL=0 SKIP=1. The dedicated
17-scenario JVM contract covers deadline boundaries; this device run
confirms ordinary regression behavior, not forced deadline expiry.
The offline process-loss fixture does not test native crash recovery.
The missing pinned integration AAR remains a separate CI blocker;
production transport and external networking remain unqualified.

## Frozen local diagnostic baseline: 0.15

The local diagnostic milestone is complete on the reported Android 16
(API 36), arm64-v8a device: 12 passed, 0 failed, 1 explicitly skipped.
Keep the verified version as the regression baseline rather than adding
more equivalent device probes. This is a diagnostic qualification, not
a production runtime release.

Reproduction record:
- Source: `15bb1f544bd4009987994ccb5df858bbb7fac585`.
- Build workflow: `49082575220`; compile job `150980692135` and
  APK job `151014577014` both succeeded.
- Source contract workflow: `49082575217`; all four jobs succeeded.
  The isolated lifecycle contract includes 17 JVM scenarios.
- Package: `org.vetroff.necko.jniprobe`, versionCode 15,
  versionName `0.15-diagnostic-suite`. CI checked the APK signature,
  candidate checksums, package identity and recorded APK provenance.
- Diagnostic APK archive artifact `16667038102`:
  SHA-256 `7ef5bd786d0746880557f478052743bdeb98be03a428874e7715be47120a5264`.
- Candidate archive artifact `16667074098`:
  SHA-256 `02233899584906661ca2b34776fb9c01bfe6852e12edbb56222253d091de2885`.
- Compile evidence archive artifact `16667492443`:
  SHA-256 `ec54772effa5109b2e367a702f65fb2997416c66e355f8184ec64dd5a6c545de`.

The three digests above refer to GitHub artifact ZIP archives, not
individual APK/AAR files. Their metadata reports expiration on
2026-12-20 UTC. Preserve the verified diagnostic archive and its
internal SHA256SUMS locally before that date. Download availability
is not guaranteed by a successful workflow status alone.

Qualification limits: fixed local HTTP fixtures, one reported device,
short readiness observation, normal native shutdown, and controlled
Java fixture process loss. Forced native crashes, long-term resource
behavior, production integration and external networking are not
qualified by these results. The integrated API workflow still lacks
its required pinned input AAR; no alternate archive is substituted.
No code or network behavior is changed by this baseline record.

## Retired standalone diagnostic packaging

The old Android lifecycle APK 0.5 Gradle project and its separate
`necko-diagnostic-apk.yml` workflow are removed. The verified 0.15
local diagnostic suite remains the sole installable bootstrap fixture.
The shared official reference backend, service, reference activity,
instrumentation and source-contract tests are retained because the
reference compile workflow still checks them. Historical entries above
are records, not active build instructions. No protocol implementation,
SDK API, release packaging, or network behavior is modified.
Generated local diagnostic Gradle output, copied AAR files and APK
staging directories are ignored. This is source/build housekeeping,
not a measured reduction in the compiled SDK or diagnostic APK size.

This directory is an isolated native/Android diagnostic fixture, not a runtime component of the Go protocol SDK. Its nested data-only Go module keeps the diagnostic app sources out of the SDK module archive while preserving them in the Git repository for CI and local testing.
