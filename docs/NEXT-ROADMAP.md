# Next development cycle

Seven workstreams. Existing features and historical evidence are not counted as
new implementation. A workstream is complete only after its acceptance tests pass.

| # | Workstream | Acceptance |
|---|---|---|
| 1 | Modular SDK | Explicit module contract, independently packaged Android module, host integration and installation/update/removal tests |
| 2 | Protocol compatibility | Pinned old/new peer matrix, explicit wire capability validation, no downgrade on authentication or negotiation failure |
| 3 | Android Necko | Reproducible ARM64 Android native build, verified package, VPN socket ownership, on-device connection and lifecycle tests |
| 4 | Adaptive transport | Explicit compatible candidate set; new sessions only; bounded metrics; no replay or weakening of trust; loss/latency tests |
| 5 | Traffic behavior evaluation | Reproducible controlled network measurements, overhead and latency comparisons, no unsupported equivalence claims |
| 6 | TCP and UDP | Throughput, queue bounds, half-close, loss, association lifecycle and backpressure regression tests |
| 7 | CPU and memory | Paired allocation, CPU, RSS and mobile energy measurements; no regressions in correctness |

## First increment: Android module compatibility

The standalone Android binding exports ModuleInfoJSON, CheckCompatibility and
NewCompatibleSession. Module schema 1 is separate from SDK schema 1 and
vetroff-draft-0. The host must authenticate the release artifact before loading
the native library; metadata only checks local compatibility after loading.
Old NewSession remains available. No server wire format has changed.

The Android AAR still uses the Go backend. No Android Necko support is claimed.
AARs are build-time dependencies; independent runtime installation requires a
host architecture and Android packaging/loading design, tested on devices.
Do not load two incompatible Go or NSS runtimes in one host process.

## Required verification

Run the existing Go race tests, Android AAR workflow, external SDK integration,
and old/new wire tests before promoting an increment to main. Native Android
support requires real device/emulator testing, not only ELF inspection.

## Second increment: bounded data-path and module packaging checks

- Strict negotiation uses bounded token searches instead of temporary maps;
  exact draft-0 and capability validation are unchanged.
- Single-node SOCKS UDP download and server upload reuse one owned frame
  scratch buffer per synchronous reader. Queues and public ownership APIs
  continue to receive independent allocations.
- Android AAR validation checks the exact generated module/session class paths,
  duplicate archive entries and truncated ELF headers.
- Benchmarks compare owned/reused UDP frames and record negotiation allocations.
  No speedup is asserted without measured results.

All changes require CI verification. No new transport, wire version or
Android native Mozilla backend is claimed by this increment.

## Third increment: exact UDP allocation and host resource budget

UDP encoding calculates the bounded packet size before allocating, uses a
single owned output buffer, and preserves address normalization and frame bytes.
Tests cover exact maximum size, one-byte overflow, IPv4-mapped addresses and
independent payload ownership. A microbenchmark measures allocations.

The Android module adds an optional connection-budget constructor. It
preserves the profile and old constructors, and rejects out-of-range budgets.
A session snapshot test verifies the limit actually reaches the core.

No native Android Mozilla build, adaptive transport implementation or
new wire version is provided by this increment.

## Fourth increment: Android Gecko source-build preparation

The experimental Android builder reuses the pinned source and patch checks
but generates a separate ARM64 mobile mozconfig. Archive validation checks
native libraries and ABI; provenance does not mark the proxy qualified.
See [Android Necko](ANDROID-NECKO.md). The native source build and Android
runtime adapter are still outstanding.

## Fifth increment: Android backend lifecycle boundary

The standalone SDK separates backend ownership from the session wrapper.
Concurrent stop calls wait for the same cleanup and SOCKS worker completion.
A controlled backend fixture verifies shutdown ordering. This is a preparatory
interface, not a native Android Necko adapter or runtime qualification.

## Sixth increment: Android source-build CI

A dedicated CI workflow performs source-lock tests, real source preparation,
native Android bootstrap and experimental compilation. Build provenance is
retained separately from the candidate AAR. The target triple matches the
locked Mozilla Android ARM64 configuration. Native compilation and on-device
qualification remain unconfirmed until actual results are available.

## Seventh increment: cross-platform test socket reservation

Windows operational CI reported UDP access-denied errors after TCP ephemeral
port selection in three H2/H3 fixtures. Reserve the UDP and TCP loopback pair
before starting either server, retrying a bounded number of TCP conflicts.
Both descriptors remain owned by the fixture. The three affected tests still
exercise actual H3 and certificate/lifecycle behavior; no security or network
assertions are skipped. This is a test infrastructure change, not a production
transport performance improvement. The Android Necko build is a separate CI
job and its native qualification remains outstanding.

## Opt-in adaptive session creation

`Androidsdk.newAdaptiveSessions(link, "h3-connect")` creates a bounded
host-side selector for a strict Go TLS H2 CONNECT profile. The alternate must
be the corresponding H2/H3 CONNECT or POST carrier. Call
`factory.newSession(link)` and stop it before requesting the next session.
The exact original link must be provided on each call; the selector retains
only its digest. It does not open probes, migrate live streams or replay data.

Completed sessions contribute TCP setup observations (at least three samples).
The selector expires quality after two minutes, uses a 20% preference margin,
and can sample the approved alternate on a subsequent session. Terminal TLS,
protocol, peer or unclassified errors block further factory use. Network
changes clear only quality history. The caller must report confirmed OS route
changes to both the factory and active session. This is not a per-stream
adaptive scheduler and does not support native Mozilla engines yet.

## Ninth increment: Android Gecko runtime ownership

Native source-build CI passed all 18 checks at commit 2a3460d.
The experimental Java host owns Gecko startup/shutdown and reports pinned
native runtime readiness without claiming VPN readiness. A separate CI
compile gate consumes the exact native experiment artifact. The native
tunnel entry points, device tests and socket routing remain outstanding.

## Tenth increment: native HTTP/JNI diagnostic

The Android Java host compile gate passed. A one-shot loopback diagnostic
uses GeckoWebExecutor's real JNI-backed fetch API, a bounded local fixture,
and fixed result codes. The host workflow packages the compiled Java
classes separately. This establishes a device-test entry point, not a
raw TCP/UDP carrier, and does not qualify Android Necko VPN functionality.

## Eleventh increment: bounded binary JNI diagnostic

The host JAR compile gate passed at 5443c00. Extend the native HTTP smoke
to a bounded binary POST and verified echo, with separate JVM fixture
tests, socket cleanup and fixed diagnostics. Native execution and real
duplex TCP/UDP are still outstanding.

## Twelfth increment: bounded runtime lifecycle

All three checks at 23c84e8 passed. Extract the Android runtime lifecycle
policy for independent JVM tests and report startup/shutdown timeout
failures. The timeouts are observed on polling and do not imply native
termination. No transport availability is declared.

## Thirteenth increment: device smoke APK

The three checks at b98c0d6 passed. Add a standalone Android ARM64 diagnostic
app and APK assembly workflow against the pinned native GeckoView output.
The UI exposes runtime startup, local binary echo and shutdown, with VPN
transport explicitly unavailable. Device execution and raw stream integration
remain outstanding.

## Fourteenth increment: recorded device smoke and finite native stream

The four checks at 2ae6604 passed; the user screenshot confirms
runtime-ready and loopback-ok on a real Android device. Record the
limited evidence and add the 16 MiB local streaming receive diagnostic,
JVM fixture tests and system-bar inset handling. This is not a
bidirectional tunnel or a mobile-network qualification.

## Fifteenth increment: extract shared native runtime entry

All four checks at b7e7db7 passed. Refactor the existing native Necko
transport to expose a process-scoped start/stop boundary separately from
the xpcshell profile/bootstrap/event loop. Generate a non-autostarting
privileged ES module from the same implementation; test imports and
retain existing wire code. Do not select the module as an Android
transport until the Android privileged integration and device gates pass.

## Sixteenth increment: staged Android native module

The shared module is now staged into the locked GeckoView source build
under an explicit build flag, with idempotent source preparation and
digest verification of native build output. The new source workflow
artifact is isolated from the earlier device-tested AAR. Add JVM build
cache and bounded retries for the observed Maven HTTP 429 failure.
Android module dispatch, TCP/UDP device transport and VPN integration
remain outstanding.

## Seventeenth increment: native module read-only handshake

Stage a fixed GeckoView parent-process query handler with the shared
module and expose a Java query API. Test response schema and reject
unknown commands. Verify the module inside the packaged omni.ja,
and retain native build failure diagnostics. No transport start or
production VPN capability is enabled.

## Eighteenth increment: device module handshake test

Add the diagnostic APK action and explicit legacy/module build selection.
Validate native build provenance and exact artifact digests before
assembling the module APK. Keep the read-only result separate from
transport availability and retain the existing echo and stream tests.

## Nineteenth increment: native transport start/stop boundary

Record the successful module-enabled 0.3 device diagnostic (including
16 MiB in 132 ms). Add an experimental one-shot Java/Gecko transport
control with bounded configuration, authenticated local listener,
dedicated-process and non-VPN-network guards, and Node policy tests.
Require a new native module build and actual remote TCP/UDP device
validation. VPN capability remains false.

## Twentieth increment: one-shot remote TCP validation

Add a diagnostic UI and authenticated SOCKS CONNECT / target TLS
handshake with a total timeout and no direct fallback. Require a
matching transport-control native module when enabling the probe.
No production VPN integration or UDP device success is claimed.

## Twenty-first increment: TCP diagnostic cleanup and failure tests

Add five local SOCKS failure fixtures to the JVM CI gate and explicit
listener stop acknowledgement in the device UI. Preserve diagnostic
results without exposing credentials. Native source build 47375394628
was still running when this increment was prepared; the previous
diagnostic compiled, but the new transport has not been tested remotely.

## Twenty-second increment: UDP probe and transport-neutral TUN engine

Add optional UDP v1 echo testing and local failure fixtures. Separate
the TUN engine from its concrete Go client without changing existing
entry points. Remote device qualification, an actual Necko TUN adapter,
VPN socket ownership and Android routing remain outstanding.

## Twenty-third increment: experimental native TUN adapter

Connect the transport-neutral packet engine to authenticated Necko IPC,
preserving TCP half-close and UDP v2 framing. Add a bounded external
backend and a separate gomobile TUN entry point; retain the existing Go
backend and do not activate Necko by default. Local tests are not proof
of device routing, native interop, or leak prevention.

## Twenty-fourth increment: reduce adaptive node scheduler allocations

Replace per-selection temporary candidate slices and measurement map with
one traversal, bounded stack scratch space for the typical eight-node pool,
and a scan of the existing bounded monitor snapshot. Preserve cooldown,
tie ordering, sampling, hysteresis and authorization policy. Test zero
selector allocations for eight nodes, duplicate measurements and larger
candidate pools; add a benchmark. End-to-end CPU/RSS gains require paired
measurement, including the caller's snapshot allocation.

## Twenty-fifth increment: allocation-light quality snapshots

The adaptive scheduler now copies passive quality into caller-owned scratch
space and skips sorting and transfer-rate computation on the setup path.
Public node diagnostics retain their existing sorted, rate-bearing snapshot.
The usual eight-node profile also reuses candidate scratch storage rather
than allocating an endpoint list. Larger pools retain ordinary slice growth.
A regression test compares quality fields and verifies storage independence
and zero allocation with sufficient snapshot capacity. No claim is made
about total connection allocations or measured device battery usage.

## Twenty-sixth increment: experimental Android composition API

Compose existing one-shot Java ownership adapters in a separate integration
module and add a compile-only packaged API check against verified native
artifacts. Keep device routing and consent host-owned. Native transport
qualification, network-change handling at the app layer and device tests
remain outstanding; the integration module is experimental.

## Twenty-seventh increment: Android device lifecycle evidence and VPN descriptor

Integration 0.7 returned local-start-and-clean-exit-ok on the user's
smartphone. Add an explicitly experimental authorized VpnService descriptor
adapter with dual-stack route plan and one-shot acquisition. No live VPN
service is installed yet; profile trust, remote traffic, device routing and
network change handling remain outstanding.

## Twenty-eighth increment: fail-closed Android profile inspection

Reuse the canonical share-link decoder through a new gomobile inspection
method. Return a redacted compatibility report rather than silently
discarding unsupported trust or protocol settings. Native identity bridge,
new artifact, certificate tests and live Android VPN remain outstanding.

## Twenty-ninth increment: versioned Android identity request

Add a separate identity-aware request schema with canonical SNI and SPKI
inputs and mandatory TLS 1.3 policy. Retain the old manual diagnostic
schema, reject downgraded acknowledgements, and keep the VPN gate false.
Native module rebuild, canonical profile conversion and on-device trust
verification are required before enabling a VPN.

## Thirtieth increment: canonical profile conversion and integration input

Add strict transient conversion to the identity-aware listener and a
paste-only profile field in integration 0.8. Require matching successful
PR native build inputs. No actual TLS connection or VPN routing is
qualified by a successful local lifecycle test.

## Thirty-first increment: schema-2 device startup correction

Record the device's listener startup failure. Supply the existing native
dedicated-helper marker only in the authorized experimental process,
verify the module schema and record sanitized listener phase labels.
Reuse the verified schema-2 AAR with unchanged integrity checks. Device
confirmation is required; no real TLS/traffic or VPN success is claimed.

## Thirty-second increment: verified remote HTTPS before descriptor startup

Record the confirmed 0.9 device local lifecycle. Add a schema-2 HTTPS
probe using authenticated loopback SOCKS, verified target TLS and a
bounded HTTP status line. Keep the local-only test and fail closed before
descriptor acquisition on a failed remote probe. Reuse unchanged Gecko
AAR. Real device probe and negative outer identity tests are outstanding.

## Thirty-third increment: explicitly consented system VPN experiment

Record the confirmed 0.10 HTTPS probe on the device. Add a dedicated
process, foreground VpnService experiment with in-memory handoff,
remote HTTPS gate, dual-stack routes, explicit DNS, UDP enabled,
local native liveness and underlying-network monitoring, cancellation
and a five-minute limit. Keep local-only mode. No production VPN or
leak protection qualification. Verify actual TCP/UDP/DNS on device.

## Thirty-fourth increment (follow-up): VPN lifecycle policy tests

Prepare cancellation and revocation hardening on a separate follow-up
branch while 0.11 builds. Add deterministic pure-JVM checks without
native compilation. Preserve conservative device qualification and
distinguish local VPN lifecycle from actual routed traffic.

## Thirty-fifth increment: Android routed traffic observation

Record successful 0.11 system VPN lifecycle and reported browser
connectivity. Incorporate the tested follow-up lifecycle policy.
Add optional atomic payload counters for TCP/UDP by IP family and
port-53 subset, native snapshot API, live UI and pre-stop report.
Add bounded user-selected VPN duration. Device verification remains
required; the counters do not establish DNS integrity or leak freedom.

## Thirty-sixth increment: isolate IPv6/DNS failures

Record 0.12 device counters and partial application failure.
Add explicit IPv4-only versus dual-stack VPN route policy and consistent
DNS configuration. Default to IPv4-only for the next diagnostic; keep
dual-stack opt-in. Correct the misleading traffic summary and test
both address-family plans. Device comparison is outstanding.

## Thirty-seventh increment: accurate diagnostic traffic evidence

Require all five distinct nonnegative signed-64-bit relay counter pairs before
classifying a final snapshot as complete. Distinguish zero payload from nonzero
payload, partial or malformed counters and missing observations. Report a failed
final snapshot even if an earlier live snapshot was available. Local lifecycle
classification remains separate. These checks do not qualify DNS, IPv6 or leaks;
0.13 device comparison remains outstanding.

The regression fixture now uses actual line delimiters and checks that
complete and zero snapshots preserve local lifecycle classification. Publish
all five final counter lines in a single atomic report write rather than
five separate fsync/rename operations. Device routing remains unqualified.

## Thirty-eighth increment: UDP/443 diagnostic observations

Record the IPv4-only 0.13 device evidence: intermittent browser traffic,
QUIC error, all measured UDP matching the port-53 subset. Add aggregate
UDP/443 attempts, failures and relayed payload to the native diagnostic
snapshot and Android report; retain older report compatibility. No change
to the transport, routing or TLS policy. Device confirmation outstanding.

## Integration 0.14 device checkpoint

Record positive user-reported IPv4-only application connectivity and
clean lifecycle. UDP/443 stream-open failures remain (78 of 86 attempts),
with no relayed UDP/443 bytes; root cause and browser fallback are not
confirmed. Keep working APK behavior unchanged; further qualification
requires controlled UDP evidence, sustained device tests, dual-stack
checks, and review of the independent Gecko source build failure.

## Thirty-ninth increment: reproducible Android source-build diagnostics

The fresh Gecko build at 0095e76e failed in the Gradle JNI-wrapper export
step. Earlier optional PyYAML installation warnings did not stop bootstrap;
the actual Gradle failure cause remains unconfirmed. Use a workspace-local
Gradle home, cache only revision-keyed dependency downloads and wrapper
distributions, and retain daemon logs and build-environment diagnostics on
failure. Do not cache native object directories, bypass integrity checks,
or change the tested 0.14 runtime. A new source build must verify the result.

## Fortieth increment: classify UDP opening results

Expose fixed aggregate UDP/443 opening result categories in 0.15 and add
local fixture and report parser tests. Preserve 0.14 transport behavior;
no fallback, retry or admission change. Real-device comparison pending.

## Protocol-core cleanup checkpoint

Keep the Go protocol SDK independent of application and TUN layers. Remove
an orphaned `undefined` note and the formatter targeting a retired branch.
Validate UDP frame layout without constructing address strings solely for
validation. Explicitly strip Go Android libraries and report their sizes,
excluding the unrelated standalone smoke activity from integration APK
compilation. Preserve historical evidence, licenses, wire contract and
supported public interfaces. Actual size savings and performance require
build/benchmark evidence; Android diagnostics are not the deliverable.

## Integration 0.15 device checkpoint and 0.16 capacity comparison

The user reports normal IPv4-only operation and clean shutdown. UDP/443
attempts 160, opened 15, capacity 139, other 6, timeout/rejected/IPC closed 0;
TX 18160/RX 126. Capacity accounts for 139 of 145 failed opens. Both TCP
and UDP share the Necko backend budget, which was 16 in the diagnostic
activity. Test a bounded budget of 64 in 0.16 and report the configured
limit; leave protocol defaults, wire format, authentication and routes
unchanged. This is a controlled capacity experiment, not evidence that
QUIC works or that a slot leak exists. Continue directly on main and
retain diagnostics until qualification is complete.

## Integration 0.16 device checkpoint

The 64-slot diagnostic configuration recorded 28 successful UDP/443 opens
out of 28 attempts, no categorized opening failures and a clean local
worker exit. Keep the current diagnostic budget and do not alter protocol
behavior based on this single report. Compared workloads differ; the
small received UDP/443 payload (42 bytes) is not sufficient to qualify
QUIC. Remaining: controlled bidirectional UDP test and sustained/repeated
sessions, dual-stack and leak qualification. Retain the diagnostic APK
until those checks are complete; defer major cleanup.

## Integration 0.16 repeat IPv4 checkpoint

Second device session: user reports smooth video playback for a few minutes,
TCP4 RX 19533971 bytes, UDP/443 opened 26 of 26 with zero opening failures,
TX 79/RX 0, clean local exit. Both 0.16 sessions together recorded 54/54
successful UDP/443 openings. Accept preliminary repeat IPv4/TCP operation;
do not mark QUIC, long-duration stability, DNS or leaks qualified. Next
priority is separate dual-stack device comparison and controlled UDP
request/reply evidence. Keep APK as a temporary test fixture until
qualification, then review and remove diagnostic-only code.

## Integration 0.17: isolate IPv6 routing from DNS

Record the failed 0.16 dual-stack device test. Separate IPv6 route activation
from advertising/remapping IPv6 DNS, keeping the IPv4-only default and the
64-connection budget. Test the explicit dual-stack/IPv4 DNS mode before the
full dual-stack mode. Preserve the existing strict default constructor and
add regression coverage for explicit optional IPv6 DNS. No protocol change
or IPv6 qualification claim. Run policy tests on main.

## UDP ownership and framing regression

Record positive follow-up user feedback; the selected route/DNS mode is
unspecified. Extend existing local Necko IPC tests to cover repeated slot
reuse and IPv4/IPv6 payload integrity (24 associations, 48 datagrams).
Preserve runtime and wire behavior. Remaining device qualification still
requires the selected dual-stack mode and actual remote UDP replies.

## Scope decision: defer public IPv6 qualification

No compatible IPv6 server is available to the owner. Proceed with IPv6
implementation retained and public-server validation deferred rather than
blocking the current milestone. Do not mark the device test as passed.
Add a local H2 IPv6 UDP echo regression independent of external networking.
Continue with remaining automated core checks and final stability review,
then protocol-only cleanup. Preserve the IPv4 default and document the
unverified IPv6 deployment assumption in future release notes.

## Protocol-only cleanup: retire diagnostic application

The shortened integration milestone is closed by agreement; all 15 CI
workflows for bab4eed passed. Public IPv6 validation was deferred, and
production leak/long-duration/remote QUIC qualification is not claimed.
Remove the temporary Android application and its APK workflow and app-only
report/guard tests. Historical sources and results remain accessible in Git.
Keep Android SDK, native TUN AAR, Necko runtime and integration adapters,
route-plan tests and provenance verification. Run the integrated JAR build
on main using the existing verified module input and exact-revision TUN
build; the native input artifact must still be available. Do not remove
core or host adapter APIs in this cleanup.

## Legacy cleanup: unify internal relay entry points

All nine CI workflows for 9a8dad9 passed, including the integrated Android
JAR and both AARs. Remove redundant private relay wrappers and route the
portable and Linux stacks through the same optional-traffic implementation.
Keep exported host interfaces and counter schema unchanged. Remove the
retired legacy APK native-input selector mode; explicit verified run IDs
and exact-head auto selection remain supported. Public compatibility APIs,
transport modes and historical evidence are not removed merely because they
predate the current build. This is a scoped cleanup, not a whole-tree
unused-code proof or a measured performance/size improvement.

## UDP reply processing cleanup and allocation reduction

Parse each SDK reply once instead of decoding again after guard validation.
Cache numeric request addresses when adding a destination, preserving the
bounded 64-destination FIFO, strict numeric response origin, port matching,
IPv4-mapped normalization, hostname behavior and scoped-address rejection.
Reuse reader-owned scratch for each multinode UDP download worker; never
share it with an asynchronous queue or the application SDK. Add regression
coverage comparing the guard against the previous matching predicate,
malformed frames, duplicate requests and bounded eviction. No change to
wire format, public API, trust or capacity policy. Benchmark actual gains
before reporting performance or memory savings.

## TCP copy-path unification

Route the SOCKS TCP upload/download, Bond SDK upload/download, and managed
native TCP relay through the existing tested fastCopy helper instead of
separate io.Copy calls. The helper preserves WriterTo/ReaderFrom priority,
short-write and error behavior, and only pools 32 KiB scratch where neither
specialization is available. Buffers are wiped before reuse. Preserve
half-close, cancellation, flushing, padding and native transport ownership;
no API, routing, wire-format or transport-selection changes. Existing TCP,
Bond, managed and fastCopy regression suites cover these paths. Allocation
and throughput gains must be measured, not inferred from code alone.

## Android size measurement and dependency audit

The root runtime graph declares four direct Go dependencies and three
indirect dependencies; the native TUN module separately adds platform
and gVisor dependencies. Keep module boundaries and existing tidy checks.
Verified historical artifact ZIP sizes (ecfcbaab): SDK 6976921 bytes,
TUN 8847282 bytes; 21b6f77: SDK 3716401 bytes, TUN 4736843 bytes.
TUN native ELF: 18082208 -> 12817008 bytes. Latest exact AAR sizes from
CI logs at 21b6f77: SDK 3725512, TUN 4745140; SDK ELF 9689424 bytes.
Archive ZIP and native ELF are distinct metrics. Stripping was enabled
in the earlier cleanup; no claim that the latest UDP changes caused
these savings. Reuse a single ABI/binding verifier for both AARs and
publish JSON size manifests with every build. Retain archive CRC checks,
consumer compilation and release checksums. No dependency or public
API is removed without evidence that it is unnecessary.

## Native size experiment: compact GeckoView

Retain the tested baseline and introduce a separate compact configuration
using the pinned Mozilla-supported -Os and disable-webrtc options. Record
build profile and archive component sizes; isolate experimental artifacts
and reject compact provenance in the existing integration build. This is
an experimental candidate, not an accepted size reduction or device-tested
runtime. Review actual compile results before further native pruning.

## Server UDP hot-path cleanup

Use a comparable host/port tuple for UDP stream destination lookup instead
of formatting an address string for every datagram. Keep the 16-flow limit,
least-recently-used eviction and exact hostname spelling. Numeric UDP
resolution takes a direct branch with the existing address filter; hostname
resolution and DNS pinning remain unchanged. A local H2 round-trip test
checks that 12 repeated datagrams retain one server UDP socket. Compact
GeckoView offline builder tests passed; the native build remains separate.
No measured performance or size claim yet.

## Demand-sized TCP record decoder buffers

The framed TCP reader previously reserved 16639 bytes even for a tiny
record. Allocate at least 512 bytes, grow geometrically only as needed,
and cap at the existing maximum payload plus padding size. Retain the
complete-record validation, partial read ownership, error behavior and
release after initial-v1 framing. A stream that only needs 512 bytes now
retains 16127 fewer bytes of requested decoder capacity; allocator/RSS
and throughput differences require measurement. Add small/large transition,
raw-phase release, adaptive truncation and allocation benchmark tests.
No change to the encoder, TLS, transport or wire format. Compact Necko
native build is still independent of this change.

## Connection ownership and close cleanup

A native managed UDP bridge uses a single duplex channel as both writer and
reader. Wrap its Close with shared once ownership so cancellation and
normal teardown cannot close the underlying channel repeatedly. Test
explicit-first, cancellation-first and concurrent close order. Explicit
SDK UDP Close now waits for the reader, then drains unread bounded queue
entries so a retained closed handle does not keep application payloads.
Extend the existing 100-datagram queue test with eight concurrent Close
calls and post-close receive validation. Do not change remote EOF behavior,
framing, routing, retries, or queue limits. CI/race validation remains
required; this is not proof of leak-free operation across all transports.

## Repeated association resource regression

Correct the import-order gofmt failure reported by Tests run 47618389570
for c46b711; that job stopped before its race suite. Add an authenticated
local H2/H3 regression with four batches of eight concurrent associations
per carrier (64 total), 1200-byte round trips, concurrent repeated Close,
reader completion, queue release and server admission count returning to
zero after each batch. Use a bounded test deadline and join the echo
fixture. This is a local resource-lifecycle regression, not a public
network throughput benchmark or proof of production leak freedom.

## Optimization acceptance checkpoint

At 1efd628, UDP/H3 workflow 47618542072 passed both Go and NSS matrix
jobs: TestStage4 repeated five times under race detection per job,
including the new 64-association churn test (640 associations across
both jobs). External UDP SDK ownership checks also passed. The general
Tests workflow 47618542073 stopped at gofmt because of one extra blank
line; correct that line without altering test or runtime logic.
TCP fast-path workflow 47617242047 passed its eight jobs, including
loopback profiling, fuzzing and NSS callback checks. The general Tests
workflow 47617468508 previously passed dependency hygiene, race, fuzz,
consumer and vulnerability checks. These are revision-specific results,
not confirmation that all checks for the current HEAD have passed.

For this optimization milestone, close the scoped diagnostic removal,
TCP/UDP hot-path implementation and bounded memory/resource changes,
and dependency audit work packages; final whole-revision qualification
remains a separate gate. No justified runtime dependency removal was
identified. Keep broad legacy/unused-code review, native size experiment,
and final test/release work open. Do not equate implementation closure
with a measured overall speedup, production leak freedom or external IPv6
qualification. Freeze unrelated changes while the current general CI and
compact native experiment are evaluated. Do not promote compact artifacts
or publish a release before the applicable gates are satisfied.

## Scoped legacy padding cleanup

Inspect all 33 non-test Go files directly in internal/tunnel at 7627d03.
The old paddingRequested parser and two convenience adaptive writer
constructors have no production references; server and setup use the
strict paddingModeRequested parser and the shared shaped constructor.
Remove the obsolete parser and test the actual negotiation implementation
(including both valid modes and duplicate case aliases). Move convenience
constructors into test-only code, using the production constructor. Keep
initial-v1 and adaptive-v1 compatibility. This is a package-scoped source
audit, not a whole-repository dead-code proof. CI remains the build and
regression gate.

## XHTTP legacy wrapper cleanup

Review all eight Go files in internal/xhttp at 553fbf1. The private
parsePath and sendRequest wrappers are only called by tests; production
uses the explicit-prefix parsePathAt and sendRequestAt implementations.
Remove both wrappers and update their test callers to exercise the actual
implementation with the default Path. No public API or runtime behavior
change; custom paths remain supported. Other reviewed packages include
udpproto, authheader, safejson, h2profile, nodeperf and tlsidentity; no
removal is claimed there. Whole-tree unused-code analysis remains open.

## Native TLS and QUIC adapter cleanup

Review the eight production Go files each in Bond and Neqo, and four in
NSS at 4ee8539. Preserve native build-tag implementations and unavailable
backend stubs. The NSS wrap and wrapConfig helpers are only reached by
three native test calls; call wrapConfigWithProfile directly with the
same TLS root configuration. Neqo newEngine and transport initialization
now share checkABI; remove newEngineCheck, whose boolean result was never
used. Preserve the exact pinned ABI/runtime guard, OS thread locking,
error propagation, TLS validation and the production session cache path.
No FFI ABI, public API or carrier change. Bond functions reviewed were
retained where used. NSS and Neqo native CI gates remain required; source
inspection does not establish a successful native build.

## Scoped legacy and unused-code audit completion

At fb21e17, inspect the remaining 30 production Go files in internal
packages, 25 Go files in the SDK/process and platform TUN adapters, and
23 Java production files in the Android host/integration adapters.
Together with the earlier package audits, this covers all 96 non-test
Go files in internal and the selected host entry points. Screen private
free functions and Java private methods for unreferenced identifiers;
no additional obvious removal candidate was found in the last pass.
This is a lexical/source review, not exhaustive whole-program reachability
analysis (methods, reflection, FFI and build variants require separate
validation). Preserve public compatibility APIs, explicit transport modes,
platform-specific implementations and externally consumed bindings.
Close the scoped legacy and unused-code cleanup work packages; do not
claim every unused symbol in the repository has been eliminated.

At fb21e17, ten of thirteen workflows completed successfully, including
Tests (47619362996), TCP fast path, TCP stability, UDP/H3, native TUN host,
both Android AARs, security, external integration and core bundles.
NSS, Neqo and XHTTP/Bond were still running at inspection. The compact
Android GeckoView experiment (47617721942) reached native compilation;
its resulting size and runtime compatibility are unknown. The remaining
milestones are native size evaluation and final qualification/release.
Keep the verified baseline, do not cut required features just to reduce
size, and avoid unrelated code changes while the gates run.

## Additional development after optimization

All 13 workflows at fb21e17 and all three at 5da7f9d completed successfully.
Compact native compilation remains in progress. Record the seven optional
work packages separately in [post-optimization plan](POST-OPTIMIZATION.md).
The first source feasibility inventory is recorded there; no new native
runtime or size reduction has been demonstrated. Keep the two open gates
of the current optimization milestone separate from the new work.

## Baseline Android size measured

Exact source artifact inspection established a 97,925,371-byte baseline
AAR; the 97,668,702-byte outer ZIP was a different measurement. See
[post-optimization plan](POST-OPTIMIZATION.md) and
[baseline native inventory](NECKO-BASELINE-SIZE.json). libxul accounts
for about 78.1% of the AAR. No candidate size or runtime improvement
is claimed.

## Compact/Lite evaluation

Both candidates compiled and passed Java host, TUN integration and
external consumer compilation. Compact 85,260,583 bytes, Lite
85,260,587 bytes (both 12.933% smaller than Baseline). Select Compact
for device evaluation; no stable promotion or runtime qualification.
See [post-optimization plan](POST-OPTIMIZATION.md). Seven of fifteen
combined work packages are accepted; final device/release gate and
seven optional work packages remain open.
