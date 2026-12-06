# Post-optimization development plan

The protocol is a library/runtime, not a standalone VPN application.
The eight-work-package optimization milestone remains separate. Do not
replace the qualified baseline or publish an unqualified native artifact.
The following seven work packages start after its release gate, with
source feasibility work permitted while the existing compact build runs.

| Work package | Priority | Acceptance criterion |
| --- | --- | --- |
| 1. Minimal Necko embedding | High | Build a native network-only candidate, verify actual size and runtime equivalence |
| 2. TCP/UDP copy path | Medium | Reproducible CPU, allocation and throughput comparison; no regressions |
| 3. Native thread and event-loop ownership | Medium | Measured idle/active thread and memory counts, deterministic teardown |
| 4. Public compatibility API retirement | Low | Consumer migration and versioned deprecation; no unannounced API breaks |
| 5. Repository architecture | Low | Clear protocol, optional hosts, test fixtures and research boundaries |
| 6. LTO/PGO build experiments | Medium | Same-source comparative size, throughput and resource metrics |
| 7. Historical research storage | Low | Preserve evidence and reproducibility; exclude history from release bundles |

Status: 0/7 accepted, 7 remain. Package 1 source feasibility inventory
started; no network-only binary or runtime compatibility result yet.

## Minimal Necko embedding: feasibility inventory

Pinned Mozilla revision: 0f76fed7aea1f77db85afbf5a895754d8ad971d7.
Source review at Vetroff revision 5da7f9d5b9bf455545601c764c5662f2c9cd8293.

* Mozilla netwerk/build/moz.build and xpcom/build/moz.build declare
  FINAL_LIBRARY = "xul". toolkit/library/moz.build combines that static
  target into xul-real. A standalone netwerk library is not supplied by
  this build graph. xpcshell is also a dependent Gecko executable, not an
  isolated Necko library.
* experiments/firefox-necko/client.js uses XPCOM (server sockets, async
  input/output, pipes, HTTP channel/internal/upload APIs, proxy service,
  certificate database), SpiderMonkey/privileged JS, ChromeUtils,
  NetUtil.sys.mjs, Timer.sys.mjs, and Services (prefs, io, obs, tm, env,
  dirsvc, appinfo). Removing rendering functionality does not remove
  these dependencies.
* The Android host NeckoRuntimeHost.java starts GeckoRuntime and
  observes GeckoThread; EventDispatcher/GeckoBundle/GeckoResult carry
  ModuleInfo and TransportStart/Stop. stage_necko_android_module.py
  registers VetroffRuntime.sys.mjs in GeckoViewStartup and verifies its
  bytes in omni.ja. This coupling must be replaced or retained in an
  explicitly supported minimal embedder, not broken by ZIP pruning.
* On Linux, scripts/build_necko.py currently builds browser/xpcshell
  and stages libxul, NSS and runtime resources. It is not evidence that
  Necko already builds independently on Android.

### Staged engineering gates for package 1

1. Measure the baseline and compact AARs with their exact provenance
   (same source lock, module digest and ABI); inventory native link and
   resource dependencies. Source inventory above is complete for the
   identified entry points; compiled dependency inventory remains open.
2. Create an experimental minimal Gecko application/embedding target at
   the pinned source revision. Establish the linker closure of XPCOM,
   JS runtime, event loop, HTTP, DNS, sockets, NSS/NSPR and Neqo before
   removing optional browser subsystems. Record the exact source changes
   and build options; keep the baseline target unchanged.
3. Isolate lifecycle and configuration control from GeckoView-specific
   event dispatch. Preserve process isolation, main-thread requirements,
   one-shot start/stop, bounded timeouts, authenticated IPC and strict
   identity/PKI verification. Preserve Android host-owned VPN routing.
4. Compile and test a standalone Android ARM64 candidate. Compare
   exact AAR and ELF sizes and run local TCP/UDP, H2/H3, cancellation,
   half-close, capacity, identity, teardown and consumer compatibility
   gates. Test remote device behavior separately; external IPv6 remains
   deferred under the existing owner decision.
5. Promote only after measurable benefit and compatibility evidence.
   If a separate target is impractical, retain compact GeckoView and
   keep source-build experiments isolated. No target size promise.

At the source review, the compact experiment 47617721942 was still
compiling. The previous known GeckoView artifact ZIP is 97,668,702
bytes, not an exact AAR measurement. The completed core-change revision
fb21e17 passed 13/13 CI workflows, and documentation-only 5da7f9d
passed 3/3. These do not qualify a new minimal native runtime.


### Upstream Lite mode: intermediate experiment

At the pinned revision, mobile/android/moz.configure declares
--enable-geckoview-lite; mobile/android/geckoview/build.gradle changes the
Glean capability and artifact ID in Lite mode. This is an upstream
supported option, not a standalone Necko target. The same Gradle source
also conditionally excludes HLS Java code and Media3 dependencies.
Do not enable additional options in the currently running compact build.
First evaluate compact, then try Lite separately (one variable at a time)
with native and consumer gates. No measured Lite savings yet.

The pinned toolkit/xre/nsAppRunner.cpp rejects ordinary headless mode on
unsupported platforms including Android; it cannot be used as evidence
that a minimal Android application already exists.

Use scripts/compare_necko_android.py to compare a baseline and compact
AAR with their original provenance JSON files. It verifies source lock,
profile, archive hash, embedded module and ARM64 layout before measuring
exact sizes and native DT_NEEDED libraries using readelf (binutils).
It never loads or executes a native library. Both archives must have the
same source revision, lock and embedded module digest. The report is
analysis-only, not a native qualification or release authorization.

Example:

```sh
python3 scripts/compare_necko_android.py \
  --baseline-aar baseline.aar --baseline-provenance baseline.json \
  --compact-aar compact.aar --compact-provenance compact.json \
  --out comparison.json
```

The existing native build workflow remains unchanged so the compact run
can continue without cancellation.

### Isolated Lite build profile

The native builder now accepts `lite`, defined as the existing compact
configuration plus only `--enable-geckoview-lite`. Baseline and compact
mozconfig text are unchanged. The source experiment uses per-profile
concurrency groups, so the existing compact run under the former group
is not superseded by this change. Main pushes affecting the source-builder
paths now test Lite; PRs still use baseline, and manual dispatch can select
any of the three. Lite uses distinct artifact and provenance names and is
not consumed by the baseline integration gate, which rejects non-baseline
provenance. No HLS, rendering or network feature flags are changed in this
step. The experimental build must compile and pass archive verification;
measure it against Compact before evaluating any further size options.

### Embedding-independent runtime worker

Extract the one-shot worker lifecycle into RuntimeWorkerControl, a plain
Java owner interface with injected bounded dispatch, monotonic clock and
sleep. The Android NeckoRuntimeWorker keeps its existing public API and
adapts NeckoRuntimeHost, Handler and SystemClock. Preserve the 5s dispatch,
35s startup, 15s shutdown and 100ms polling limits; no retry on ambiguous
stop. Add six deterministic JVM scenarios covering normal lifecycle, stop
before start, failed initialization, startup timeout, shutdown timeout and
interruption. The integrated API workflow compiles and runs the fixture.
This separates worker lifecycle policy only; listener control, GeckoView
host initialization and the native runtime still require separate work.

### Embedding-independent listener worker

At cb850fc all six workflows passed, including the runtime worker JVM
fixture and integrated consumer compile. Extract listener control into
ListenerWorkerControl with generic configuration, bounded asynchronous
reply interface and immutable start/stop replies. GeckoBundle and
GeckoResult remain confined to the Android adapter; native identity-bridge
checks remain strict. Preserve dispatch/start/stop deadlines, diagnostics,
thread ownership, one-shot lifecycle, schema 2 acknowledgement and no
retry after ambiguous shutdown. Seven pure JVM scenarios exercise the
new boundary. No native build profile, wire protocol or public constructor
changes. GeckoRuntime startup and the native Gecko embedding remain
coupled; this is not a standalone native library.

### Native engine initialization boundary

At dbd3d1f all six workflows passed, including the listener worker JVM
fixture and integrated consumer compile. Extract owner-thread lifecycle
policy into RuntimeHostControl with an engine interface, scheduler and
monotonic clock. GeckoRuntimeEngine is the current implementation; the
public NeckoRuntimeHost keeps its process-wide claim, Android checks,
identity marker, event dispatch and compatibility diagnostics. Preserve
native shutdown acknowledgement and failure cleanup, main-thread
ownership, 250ms transition-only polling, 30s/10s lifecycle deadlines
and no retry after ambiguous shutdown. Six JVM scenarios cover normal
startup/stop, partial startup failure, startup timeout, unexpected exit,
shutdown timeout and shutdown failure. This provides a replaceable engine
boundary but still ships GeckoView and libxul; no standalone native
backend or measured size gain is claimed.

### Compact packaging failure and retry

Compact run 47617721942 failed in `:geckoview:compileDebugAndroidTestKotlin`:
VideoCaptureTest.kt imports org.webrtc classes omitted by --disable-webrtc.
Pinned Mozilla mobile/android/gradle.configure unconditionally includes
geckoview:assemble<variant>AndroidTest in archive-geckoview. The native
builder now applies a narrowly scoped, verified transformation of that
task list for compact/lite only. It preserves library assembly and Maven
publication, leaves example task definitions untouched, and records the
modified build file digest and omitted instrumentation archive in
provenance. Baseline is unchanged. This omits the upstream browser
instrumentation APK from experimental library packaging; it is not a
successful browser test run or a native qualification. Vetroff tests
remain enabled. Main builder pushes retry Compact in its separate group;
the existing Lite run is not cancelled. No AAR size or runtime result
was produced by the failed run. New native loader work is deferred until
the packaging blocker is addressed. At db7c86f all six CI workflows passed.

### Compact/Lite comparison gate

Extend the existing archive comparator to accept baseline/compact,
baseline/lite and compact/lite pairs. The latter requires matching
recorded experimental packaging adjustments (same path and SHA-256,
instrumentation archive omitted) as well as the existing source-lock,
module and archive integrity checks. Report common-library DT_NEEDED
additions/removals as well as archive sizes. The original CLI and Python
baseline/compact entry remain supported. Profile identity and source
provenance checks are not a proof of runtime equivalence or fully
identical build environments. For the compact/lite comparison, also
check the archived mozconfig files differ only by the Lite option.

```sh
python3 scripts/compare_necko_android.py \
  --reference-profile compact --candidate-profile lite \
  --reference-aar compact.aar --reference-provenance compact.json \
  --candidate-aar lite.aar --candidate-provenance lite.json \
  --out compact-lite.json
```

At this checkpoint both native builds were still running. No native
loader change is made before the packaging result. This comparison
change does not touch the native build trigger paths or running jobs.

### Automated archive measurement

The separate Android Necko size comparison workflow triggers after a
successful main-branch source experiment, or by manual dispatch with
explicit run IDs. It resolves only successful source-experiment runs
from this repository's main branch, downloads named baseline/candidate
artifacts, verifies archive provenance via the comparator, and publishes
exact AAR bytes, savings and ELF dependency inventory. No native library
is loaded or executed. The baseline default is run 47553833180; its AAR
artifact expires 2026-12-12 19:54 UTC, so a newer matching baseline may
be needed. Reports and provenance are retained for 30 days, not the
native AAR itself. Existing Compact/Lite jobs are not modified or
cancelled. A successful size report is not runtime qualification.

### Measured baseline archive inventory

Download the exact baseline AAR and provenance artifacts from run
47553833180 (IDs 15949774167 and 15950126721). Inspect the archive offline:
verify the AAR SHA-256, archived mozconfig SHA-256, embedded module digest,
unique archive entries, eleven ELF64 little-endian AArch64 shared objects,
and matching native library names. Record actual readelf DT_NEEDED
entries without loading native code in [baseline inventory](NECKO-BASELINE-SIZE.json).

| Component | Exact bytes | Compressed bytes in AAR |
| --- | ---: | ---: |
| Whole AAR | 97,925,371 | n/a |
| libxul.so | 210,142,256 | 76,491,505 |
| omni.ja | 13,196,110 | 12,883,639 |
| classes.jar | 1,841,061 | 1,661,662 |
| All archive file entries | 240,722,171 | 97,920,673 |

The outer Actions ZIP is 97,668,702 bytes and must not be confused with
the AAR itself. libxul accounts for approximately 78.1% of the AAR,
and libxul plus omni.ja approximately 91.3%. Prioritize source-level
libxul composition and resource dependency analysis, not Java-only
cleanup. libxul directly links libgkcodecs, liblgpllibs, libnss3 and
libmozglue as well as Android graphics/media/system libraries. DT_NEEDED
is a direct ELF dependency inventory, not the complete closure of
runtime-loaded components or proof that other libraries can be removed.
No APK or installed storage measurement is implied. Baseline inventory
is preserved even after CI artifact expiration. Candidate comparison and
runtime qualification remain open.

### Lite retry and candidate host API compile gate

The original Lite run 47620508066 failed at the same WebRTC-dependent
VideoCaptureTest.kt instrumentation compilation as the original Compact
run. It predates the library-only packaging adjustment in 04d8d10.
Trigger a new Lite build from the current source with that adjustment;
main source-builder pushes select Lite, in a different concurrency group
from the already-running corrected Compact run 47627292201. Do not retry
the old revision. The size comparison workflow now also compiles all
Android Necko host Java sources against the verified candidate classes.jar
and Android platform API using Java 8 source compatibility. Preserve the
size report even when the API compile fails, and leave the workflow failed
in that case. This gate checks Java API compatibility only, not Android
runtime, JNI linkage, transport interoperability or external IPv6.
The last baseline inventory checkpoint 34f0c78 passed all three regular
CI workflows; its size workflow was skipped because the old Lite failed.

### Nested Gecko resource inventory

Offline inspection of the baseline omni.ja found 2,328 ZIP entries.
Largest top-level groups by inner compressed file bytes: chrome (1,468
files, 7,611,599 bytes), modules (429, 2,961,367), hyphenation (46,
1,160,795), moz-src (172, 594,370). PDF.js, translation resources and
hyphenation dictionaries are present, but reachability and safe
removal have not been established. Inner ZIP sizes are not additive
AAR savings estimates. The comparator now reports these groups,
largest entries and per-group deltas, with bounded nested archive
inspection and no resource extraction or modification. Add tests for
inventory, limits and group deltas. Both corrected native builds were
still compiling at inspection, and all three regular CI workflows at
00e7560 passed. No source-builder changes or additional builds.

### Native ELF section measurements

Reopened the exact baseline AAR locally and ran GNU readelf -SW on libxul.so.
The 210,142,256-byte ELF contains 31 section headers, with no .debug_* or
.symtab section. Largest measured file-backed sections:

| Section | Bytes | Share of ELF |
| --- | ---: | ---: |
| .text | 140,149,184 | 66.69% |
| .rodata | 32,520,955 | 15.48% |
| .eh_frame | 24,318,532 | 11.57% |
| .eh_frame_hdr | 4,180,084 | 1.99% |
| .data.rel.ro | 7,242,656 | 3.45% |

Unwind tables are not disposable debug information; removing them could
break unwinding and exception handling. Keep them intact. Prioritize
source-level code reduction and measured compiler optimization, not another
strip pass. At the pinned revision toolkit/library/moz.build links JS,
gkcodecs and lgpllibs into the XUL build graph; toolkit/moz.configure
supports webspeech/accessibility flags and PDF.js minification, not a
verified standalone network-only profile. The Android package manifest
includes PDF.js unconditionally. These are investigation candidates, not
approved removals. The comparator now collects file-backed ELF sections
and deltas (NOBITS counts zero file bytes), retaining the existing
readelf dependency analysis. Add fixture coverage and delta tests.
All five CI workflows at 7513cd9 passed. Compact and Lite still compile;
no source-builder changes or additional builds in this checkpoint.

### Compact archive measured: first size milestone

Corrected Compact run 47627292201 succeeded. Downloaded AAR artifact
15980169897 and provenance 15981246451, and independently checked AAR
and mozconfig SHA-256, CRCs, unique entries, embedded module bytes,
all eleven ELF AArch64 headers and matching source/module digests with
the exact baseline. Measured AAR 85,260,583 versus 97,925,371 bytes:
12,664,788 bytes saved (12.933%). libxul 183,795,408 versus
210,142,256 bytes; .text 114,055,500 versus 140,149,184 bytes.
Compact libxul no longer lists libGLESv2.so in DT_NEEDED, but retains
all eleven packaged native libraries and other graphics/media links.
This is the combined -Os and disabled-WebRTC profile with the packaging
adjustment, not an isolated single-option experiment or a speed result.
See [compact measurement](NECKO-COMPACT-SIZE.json).

The automatic size workflow run 47634357021 failed before download:
the historical baseline was built on an integration PR branch rather
than main. Permit only that exact historical baseline run and head SHA
as an exception; all other source runs must be successful and on main.
Changing the size workflow on main replays the known Compact candidate
47627292201, without recompiling Gecko. This replay is bounded by the
artifact retention period. The runtime and Java compatibility gates
remain open; Lite is still compiling. No release promotion.

### Compact Java API verified; full consumer compile gate

All four workflows at 683f266 passed, including size comparison run
47635172320 (artifact 15981009325) and compilation of the Android Necko
host against the Compact classes.jar. Extend that isolated analysis
workflow with a successful main-branch TUN API input (default run
47624768034), SHA256SUMS verification, current exported module digest
check, full integration JAR compilation and external consumer fixture
compilation. The TUN input is an explicit compatible historical build,
not asserted to be built from the current revision. Record the input run
IDs and compile-only result separately. Do not publish the temporary
candidate integration JAR or modify the baseline integration workflow.
This does not test native JNI execution or live traffic. The Lite native
build remains in progress; no native compilation is restarted.

### Explicit test-only consumer integration kit

All four workflows at 49dfc5b passed. Size comparison run 47637562350
also passed TUN artifact integrity, current module digest, complete
integration Java compilation and external consumer compilation; report
artifact 15982363785. Compact is compile-compatible with the selected
TUN API, not runtime-qualified. Lite remains in native compilation.

Assemble a separate, opt-in CI test kit only after the candidate passes
all compile checks. Include candidate AAR, verified TUN AAR, matching
integration JAR, original candidate provenance/mozconfig, comparison
and compile reports, a manifest of exact inputs and SHA-256 checksums.
The manifest explicitly sets runtime_qualified and release_eligible to
false. Keep the existing baseline integration and production release
paths unchanged. The kit is a seven-day experimental workflow artifact,
not a stable release or APK. It does not include transitive Maven/Gradle
dependencies or establish APK assembly, JNI loading or live traffic.
Use a separate test variant of a consumer app; device qualification
remains a separate owner test. No native build profiles changed.

### Compact versus Lite: choose Compact for device evaluation

Both corrected native builds and both complete integration test kits passed.
Lite source run 47631035488; comparison/kit run 47639410496, report
15982619319, kit 15983895069. Compact comparison/kit run 47639206685,
report 15983541559, kit 15983650982. All five workflows at 8ed50d7
succeeded. Read the downloaded CI reports and verify the archived
mozconfig hashes: the only configuration difference is
--enable-geckoview-lite; source lock, embedded module and packaging
adjustment match, and both reports contain identical baseline analysis.

| Metric | Baseline | Compact | Lite |
| --- | ---: | ---: | ---: |
| AAR bytes | 97,925,371 | 85,260,583 | 85,260,587 |
| libxul bytes | 210,142,256 | 183,795,408 | 183,795,408 |
| classes.jar bytes | 1,841,061 | 1,448,080 | 1,448,080 |

All 11 native entry sizes, section inventories and DT_NEEDED lists
match between Compact and Lite, but binary identity is not established.
Lite is 4 bytes larger and offers no measured AAR advantage. Select
Compact (fewer build flags) for separate device/consumer testing; keep
Baseline unchanged and retain Lite as experimental evidence. Neither
candidate is runtime-qualified. No new native build is needed.

Add a standalone unpacked-kit verifier and three regression tests.
It checks the fixed file set, rejects symlinks, verifies checksums,
manifest file sizes, experiment-only status and cross-report identity.
Run it before CI publishes future kits. It detects corruption or
inconsistent metadata, not malicious replacement of all files and
checksums. Run with Python 3.11+:

```sh
python3 scripts/verify_necko_test_kit.py /path/to/unpacked-kit
```

### Native bootstrap source contract

All six workflows at 04ed8cc passed, including independent test-kit
verification (47666961657). Compact remains the selected experimental
candidate, not a production replacement. Source feasibility work can
continue without the outstanding device qualification.

Review the exact locked Mozilla revision. GeckoRuntime.init constructs
InitInfo, calls GeckoThread.init/launch, and permits xpcshell only in the
Mozilla test app. GeckoThread prepares its Looper/message queue and
ThreadUtils owner context; loads mozglue, sets up Gecko environment,
loads SQLite/NSS/XUL, and enters GeckoLoader.nativeRun. APKOpen.cpp
GetBootstrap loads libxul, initializes the JNI thread environment,
requires two parent-process crash helper descriptor entries, and calls
XRE_main with BootstrapConfig. On exit GeckoThread sets EXITED and
emits Gecko:Exited. Bootstrap.cpp enforces a one-shot XRE_GetBootstrap.
XPCOM/Necko still link to xul; xpcshell is a dependent executable.
Do not substitute dlopen for runtime initialization, bypass the test-app
restriction, unload XUL after ambiguous stop or remove JNI/event-loop
ownership. No standalone binary has been produced.

Add scripts/audit_necko_bootstrap.py: verify the source checkout revision,
read committed pinned sources, check ten ordered dependency anchor sets,
and record hashes and line numbers. Run offline with

```sh
python3 scripts/audit_necko_bootstrap.py --source /path/to/gecko --out /tmp/bootstrap.json
```

Four fixture tests cover evidence, missing/reordered anchors and wrong
revision. This is a source contract, not a complete linker closure or
runtime test. Next experimental target must provide explicit JNI and
owner-thread initialization, profile/resource discovery, event-loop
ownership, transport-module activation and bounded terminal shutdown.
Keep this target separate from current GeckoView integration; no new
native compilation or consumer release change in this checkpoint.

### Bootstrap source contract verified against the locked revision

At 7f63784, four of five workflows passed. Tests run 47678680046
reported 275 Python tests, one failure and one skip: the reordered-anchor
fixture chose the single-anchor xpcom-link group via a negative index.
Select the named one-shot-bootstrap group and assert it contains more
than one anchor before reversing it. No change to the checker itself.

Independently fetch all eight source files at the locked Mozilla revision
and evaluate the ten ordered anchor sets: all ten match, covering 41
anchors. Record source locations in the table below. This verifies the
lexical contract against real source, not a complete runtime dependency
closure. The automated source-contract workflow checks out the pinned
revision using sparse checkout and publishes the actual audit JSON.
No native compiler or modified Mozilla build is needed for this gate.

| Contract | Lines in pinned source |
| --- | --- |
| runtime-init | 553, 565, 573, 578 |
| runtime-shutdown | 715, 720, 726 |
| native-libraries | 306, 307, 308, 309 |
| native-thread | 424, 425, 426, 483, 488, 496, 514, 519, 523 |
| jni-loader | 107, 222, 233, 380, 389, 419 |
| xul-bootstrap | 187, 195, 218, 371, 390, 399, 425, 445 |
| one-shot-bootstrap | 119, 120, 121 |
| xpcom-link | 83 |
| necko-link | 19 |
| xpcshell-link | 5 |

A native entry point is not implemented yet; establish its initialization
and shutdown contract before introducing an alternative engine. Existing
Compact and Baseline paths are unchanged.

### Experimental native entry ABI (fixture backend only)

All six workflows at ea68ea0 passed, including the real pinned-source
contract audit 47679483284. Review nsXPCOM.h, XPCOMInit.cpp,
XPCShellImpl.cpp and Android nsAppShell.cpp: full NS_InitXPCOM takes a
directory provider and initializes UI loop, threads, resources and JS;
NS_InitMinimalXPCOM is not a verified network runtime. Android shell
startup still depends on JNI, AndroidBridge and UI-thread bindings.

Add isolated experiments/necko-bootstrap C/C++ entry contract v1.
A backend must supply initialize, activate, run_loop, deactivate and
shutdown. The native entry claims the process once, runs steps on the
caller owner thread, prevents reentry/concurrent initialization, and
never retries an ambiguous initialization or failed deactivation.
Cleanup is required after partial activation; deactivation failure
prevents unsafe runtime shutdown. This is a private lifecycle fixture,
not a real XPCOM adapter, stop dispatcher or standalone library.
The contract workflow compiles a C ABI consumer and C++17 fixture with
UBSan and runs nine scenarios in separate processes. Native Mozilla
linking, Android ARM64 compilation and device tests remain open.
No production code or existing native build profiles changed.

### Real XPCOM adapter, isolated compile gate

All six workflows at 3a7c3fe passed, including nine native C/C++ fixture
scenarios in 47681038993. Add a private Gecko-side adapter that calls
full NS_InitXPCOM with a supplied binary directory and directory provider,
checks NS_IsMainThread and the Necko IO service, invokes the provided
module/loop callbacks, and calls NS_ShutdownXPCOM after deactivation.
Local XPCOM references are scoped before shutdown. The host still needs
real JNI/process preparation, directory provider, module activation,
stop dispatch and process retirement; no existing Java host calls this.

Stage only in a clean, locked Mozilla checkout using a separate build
manifest addition and source directory. Use the existing compact compiler
configuration but do not package or publish a GeckoView AAR. Dedicated
necko-xpcom-compile.yml compiles the full Gecko target to verify against
real generated headers and checks that both adapter objects are AArch64
relocatable ELF files. Save compile evidence only. Four verifier fixture
tests cover object evidence, missing objects, wrong architecture and
changed configuration. The actual ARM64 result is pending. This is not a
standalone engine, not a runtime test, and no existing profile is changed.
