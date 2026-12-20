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

The separate [NSS REALITY build](REALITY.md) has its own interoperability tests.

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

## Mozilla candidate resolution (not deployed)

Neqo v0.37.0 resolves to commit 7a57baeddeb3841819e8d591e8efd0e5f2bce380.
Its upstream Cargo.lock uses nss-rs 0.16.4, commit
891693f4eec31c81d3024b73e892ab1c09b3a7b0, and its minimum Rust is 1.95.
The current Rust 1.100.1 is sufficient for that requirement. A read-only CI
workflow generates a candidate Cargo manifest and lock in a temporary directory,
checks upstream revisions and reports applicability of the existing patch.
It does not replace the runtime lock or certify a working native build.

Firefox 162 is the current stable release series; NSS 3.135 is associated
with Firefox 163 development. Do not equate the newest NSS source revision
with a verified compatible stable Firefox binary archive. Review the Firefox
release archive, signed checksum manifest, NSS header revision, runtime library
inventory and license digest as one set before replacing the native lock.

Sources:
- https://github.com/mozilla/neqo/releases/tag/v0.37.0
- https://github.com/mozilla/neqo/blob/v0.37.0/Cargo.lock
- https://bugzilla.mozilla.org/show_bug.cgi?id=2094831
- https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/162

Candidate resolution follow-up: the first executed Mozilla refresh failed
because the default nss-rs Git branch now contains version 0.17.0, which
cannot satisfy Neqo v0.37.0's 0.16.4 dependency range. Seed the temporary
bridge Cargo.lock from the verified upstream release, resolve only the new
root graph, and verify exact revisions with locked metadata. The existing
half-close patch did not apply to the new source; it requires separate review.
No production Mozilla lock or source patch is changed by this step.

The Neqo 0.37.0 candidate half-close patch is separate from the deployed
0.33.0 patch. It changes only classic CONNECT stream classification; the
existing Extended CONNECT path remains unchanged. The candidate workflow
checks the exact upstream revision, applies the patch to an isolated clean
checkout and records the patch and before/after source SHA-256 digests.
These checks establish patch applicability, not runtime interoperability.
Keep the deployed lock and original patch unchanged until native builds
and directional EOF tests succeed.

The candidate Cargo manifest and lock are retained under
rust/candidates/neqo-0.37.0/ from successful CI run 49469018826. They are
review artifacts, not active Cargo inputs. The existing native lock remains
unchanged until the candidate compiles and passes runtime tests. The candidate
build workflow checks the existing pinned NSS runtime first; a successful
build against NSS 3.130 does not qualify NSS 3.135 or any new Firefox runtime.

Android native integration follow-up: the previously hard-coded module run
47553833180 no longer has the required unexpired artifact. Default module
selection now uses the matching event and exact source revision; the source
producer runs the baseline profile for automatic push/PR builds and its
main-branch paths cover the integration consumer's inputs. Compact and lite
profiles remain available through explicit dispatch. The existing successful
run, artifact availability, module hash and AAR verification checks remain
mandatory. Checkout and artifact actions in these three workflows use the
same versions as the upgraded core workflows. No Android app source or
runtime version is changed by this CI correction.

CI 49469146545 verified the Neqo 0.37.0 patch and exact source digests.
CI 49469324676 failed because nss-rs 0.16.4 requires NSS >=3.134;
NSS 3.130 is insufficient. The scratch candidate now targets stable Firefox
162.0 with NSS 3.134, checks the official signed SHA256SUMS using Mozilla's
published primary and release signing subkey fingerprints, extracts the
license from the verified archive, and checks NSS_GetVersion before build.
The existing release lock is not changed. NSS 3.135 is a separate upgrade
candidate. The existing NSPR header pin remains pending compatibility tests.

NSS 3.134 release notes require NSPR 4.41 or newer. The existing NSPR 4.39
headers are not qualified for the candidate. Verify NSS_GetVersion and
PR_GetVersion from the signed archive itself before building; require an
exact match to the candidate header pin. NSPR 4.41 headers are generated
from upstream NSPR_4_41_RTM at 4bd7005e86c9f19f92aef21d1b6118771065f31c
in the scratch runner. The Firefox 162.0 source tag
(e1faf9f52600559fe0ac1366c4f05c58cf746cd7) reports NSPR 4.40, so the
archive may fail this gate. If it does, do not mix the Firefox binary with
unqualified headers: a separately reviewed NSS/NSPR runtime is required.
References:
- https://source.firefox.dev/docs/security/nss/releases/nss_3_134.html
- https://blog.mozilla.org/security/2026/08/10/updated-gpg-key-for-signing-firefox-and-thunderbird-releases/

CI 49470359032 confirmed that signed Firefox 162.0 actually carries NSS
3.134 and NSPR 4.40; that pair is rejected by the NSPR 4.41 qualification
requirement. CI 49470093273 additionally found an upstream Rust fetch API
change (request target now borrowed). The candidate compile workflow now
builds standalone NSS 3.135 (08b07f30e0c1263a68c4206a1d4a8480c77b6513)
and NSPR 4.41 from pinned upstream source tags, verifies pkg-config and
actual runtime versions, and compiles/tests the temporary Rust bridge with
the borrowed request target and previously verified Neqo patch. The
standalone build is a compile/test candidate, not an approved replacement
for the Firefox-based release runtime. Runtime packaging, license inventory,
ABI and integration gates remain required; active release pins are unchanged.

## Workflow dependency refresh

The 46 workflow files were reviewed for version-tagged first-party actions.
Standardize checkout v7.0.1, setup-go v7.1.0, upload-artifact v7.0.2,
download-artifact v8.0.2, cache v6.1.0, setup-java v6.3.0, setup-python
v7.1.0, setup-node v7.2.0 and github-script v9.0.0 wherever already used.
Preserve SHA-pinned actions, permissions, test commands, and artifact
verification. CI compatibility is still pending. Native toolchain candidates
remain independent. Android NDK r30 is the current LTS target; the active r27d
pin must be changed only after validating the exact SDK package and native
builds. No changes to application code or panel integration.

## Native compile and toolchain follow-up

Candidate CI 49471839412 succeeded: source-built NSS 3.135 and NSPR 4.41
reported their exact versions and the Neqo 0.37.0 Rust bridge compiled and
passed all four unit tests. The production lock and release packaging still
use their original Mozilla runtime. Full linked integration and packaging
checks remain mandatory before switching those pins.

Auxiliary CI still pinned Go 1.26.11 despite the upgraded Go 1.27.5 module
requirement. Align those workflows to 1.27.5 and replace Rust 1.99.1 with
1.100.1 where it was still used. Preserve older explicit FFI experiment
compiler pins pending separate qualification. The Android SDK and native TUN
workflows now select stable NDK r30 (30.0.16248370) and verify the installed
package revision. Android API 24 binding target and API 28 Java compile
platform are unchanged. Existing archive checks and consumer compile tests
remain mandatory; the new NDK has not yet been qualified by CI.

Source: https://groups.google.com/g/android-ndk-announce

Android workflow repair: the previous NDK edit accidentally duplicated the
YAML suffix during string substitution. Restore both workflow files from the
last valid revision and apply only the NDK version and revision check. The
candidate Mozilla CI now also updates the exact NSS version check in its
scratch Rust bridge (3.135, not a bypass), links the Go bridge to the built
static archive and runs selected existing loopback trust, cancellation and
HTTP/3 lifecycle tests. Firefox-158-specific profile pins remain unchanged.
Neither the standalone runtime nor the new Android NDK is release-qualified.

## Linked candidate and Android qualification

At commit 66d29cc2c6d9fa3be12a7cf451f62f41ab798e1b, CI completed 30 of 31
workflows successfully. Candidate run 49490239545 passed the exact NSS 3.135
and NSPR 4.41 runtime checks, four Rust bridge unit tests, and selected
ordinary TLS/HTTP3 Go integration regressions. Android ARM64 and native TUN
AAR builds passed with NDK r30. The module-enabled Android integration also
passed. These results do not qualify the standalone NSS runtime for release
packaging or update the Gecko source lock.

The remaining host-only workflow failed because it requested an old expired
artifact from run 47220843771. Reuse the same revision-aware source resolver
and module provenance checks as Android integration. Automatic PR runs select
an exact-head baseline; manual dispatch requires an explicit successful
module build run. Check the source lock, AAR SHA-256 and embedded module
digest before compiling the host adapter. Keep all existing tests.

Standalone candidate packaging gate: build the already-tested Go/Rust bridge
with a transitive bundled library RPATH, check ELF architecture, explicitly
allowlist native dependencies, include NSS/NSPR source licenses and available
crypto integrity sidecars, and verify resolved libraries before generating a
qualification archive and checksums. The standalone candidate manifest is
not the existing signed-Firefox release schema. Full Cargo license inventory,
release verification schema migration, packaged runtime tests and release
qualification remain required before replacing the active Mozilla runtime.
No release is published by this workflow.

CI 49599148480 passed the standalone dependency closure and generated a
qualification artifact (16907763503, 13,929,178 bytes). Next, export the locked
Rust dependency inventory using the existing license collector, include each
package's license files in the candidate archive, and verify the full archive
inventory and SHA-256 after fresh extraction. Run only the packaged executable's
version command with a sanitized library environment and compare the reported
NSS, Neqo and build commit to the expected values. This remains a qualification
artifact; it does not migrate the release schema or change active pins.

CI 49601329368 failed at the packaging filename heuristic for enum-map 2.7.3.
The existing Cargo collector already locates license files inside LICENSES
and honors Cargo's explicit license_file field. Record each selected license
basename and SHA-256 in the inventory and verify that exact inventory during
packaging and after extraction, rather than assuming every basename starts
with LICENSE/COPYING/NOTICE. Add regression tests for REUSE-style MIT.txt
and a nonstandard explicit Cargo license file. Keep missing license texts
and mismatching digests fatal. The candidate is not release-qualified yet.

CI 49606652684 verified the extracted qualification archive: 84 Rust packages,
241 hashed assets, NSS 3.135 and Neqo 0.37.0 reported by the packaged binary.
Add Go module licenses and project notices using the actual Mozilla build tags,
retain the exact staged Go/Cargo/native lock inputs and source patch in the
archive, and normalize archive metadata to the originating commit timestamp.
Build the candidate with the existing Mozilla flavor tag. The scratch source
has local changes, so its binary remains dirty and the archive remains marked
qualification-only. This is not a production release or a change to the
signed-Firefox release verifier; runtime migration still requires that work.

## Manual Mozilla build entry point

The existing Mozilla unified build workflow now defaults to the standalone
qualification candidate via a reusable, read-only workflow call. The
pinned-firefox option keeps the previous artifact contract and source pins.
Both that path and the existing Stage 11 publication workflow use Go 1.27.5
and Rust 1.100.1, matching the module and Rust toolchain locks. Publication
conditions, version-request gate, signed-Firefox release verifier and active
NSS/Neqo versions are unchanged. The new candidate remains explicitly
non-release, pending the latest full archive CI and a separately verified
release-format migration. No release request or tag is created here.

CI 49612342369 passed the complete source qualification archive check (257
assets, 84 Rust packages, Mozilla flavor). Fix the existing production
Mozilla offline verifier's obsolete Rust 1.99.1 literal by reading dependency
versions and revision from the trusted verifier checkout's native lock, never
from archive metadata. Also compare the embedded native provenance and
Firefox archive/source hashes, URL pins, exact library inventory and license
hash to trusted locks. Keep the existing Firefox release schema unchanged.
The candidate archive is still explicitly not a production release; no
publication or active native dependency migration is performed here.

Android binding tools: both ARM64 SDK and native TUN builds now pin
 golang.org/x/mobile at 8278c22f72ca5265d495839eebb0f0512978cd6e
 (upstream commit 2026-12-10), replacing the 2026-10-11 revision. The
 upstream module requires Go 1.26.0 and uses x/sys 0.51.0, compatible with
 the upgraded Go baseline. The existing go get -tool, matching gomobile
 and gobind installs, API 24 target and consumer compile tests remain.
 New AAR builds must pass before this revision is qualified.

The standalone candidate now has an explicit independent dependency lock
(scripts/standalone-native.lock.json), including NSS 3.135, NSPR 4.41,
Neqo 0.37.0, NSS-RS 0.16.4, Rust 1.100.1 and the verified source patch.
The staged native lock is copied from this record rather than inheriting
obsolete Firefox-runtime and NSPR 4.39 header inputs. Packaging and extraction
verification compare the complete embedded lock, exact retained Cargo files
and patch digest against the trusted source checkout. The production
Firefox lock remains separate; no automatic release publication is enabled.

## Reusable standalone build entry point

The qualification workflow now calls scripts/build_standalone_mozilla.sh
instead of embedding five shell build stages in YAML. On a clean Linux
amd64 checkout with Go 1.27.5, Rust 1.100.1 and the same native build
prerequisites installed, run:

```sh
bash scripts/build_standalone_mozilla.sh /tmp/vetroff-standalone-build
```

The output directory must not exist. The script records the checked-out
commit, checks toolchain versions, builds from a git archive in the output
directory, uses a private Cargo home and performs the existing patch,
source, library, Rust, Go and archive verification steps. It neither edits
the checkout nor publishes a release. The previous Firefox release builder
is unchanged. This refactor requires its own CI result before promotion.

CI 49618283172 passed the independent standalone lock checks. The new
qualification verifier defaults to offline validation and never invokes ldd
or the packaged executable unless the caller explicitly selects --smoke for
a locally built trusted artifact. The build entry point uses that explicit
option. Add bounds, case-fold duplicate and executable-mode checks plus
negative archive tests and shell syntax checking. Archive hashes are integrity
checks, not signatures. The release publication gate is unchanged.

CI 49620188412 passed the reusable build entry point, 11 build integrity
and 3 archive tests, four Rust tests, selected Go native regressions and
257-asset archive smoke check. Store the already tested project-side
Neqo API/version compatibility changes as a reviewed patch in
rust/candidates/neqo-0.37.0/bridge-compatibility.patch rather than changing
Rust and Go source text through inline Python. The candidate builder checks
patch applicability in its scratch source, packages the patch and validates
it against the trusted checkout. The embedded Go inputs are also compared
with the trusted checkout. At that point only NSS 3.130 was qualified for Firefox 158 preferences.

## Main-branch native qualification and Android provenance

The standalone build workflow now runs on relevant changes to main and pull
requests. The existing pinned Firefox production release workflow remains
independent. An ordinary Mozilla TCP/H2 client previously selected the
measured Firefox 158 preferences even with NSS 3.135, causing startup to
fail against the exact NSS 3.130 guard. NSS 3.135 keeps native defaults until an explicit profile is requested.

The current browser reference is Firefox 162.0.1 for Linux x86-64.
The archive digest in scripts/wire-capture.lock.json was checked against
Mozilla's signed SHA256SUMS. The browser reports NSS 3.134 and NSPR 4.40.
It runs separately from the VetroffProxy native libraries. The standalone
REALITY build retains NSS 3.135, NSPR 4.41 and Neqo 0.37.0. The independent
Firefox-based release build retains NSS 3.130 and Neqo 0.33.0.
The firefox-162 and firefox-158 profiles share measured socket preferences.
The TCP adapter still rejects other NSS versions. See [measurements](FEATURES.md#профиль-firefox-16201).

The trusted-local archive smoke test now checks the extracted NSS and NSPR
version functions (not the build host), the Neqo bridge revision, and executes
authenticated H2 and H3 echo transfers on loopback. The report requires
successful byte verification, native NSS/Neqo route evidence, and no H3-to-H2
fallback; it must accompany the qualification archive. This is not external
network or device validation. The extra smoke option is never for
untrusted downloaded archives.

Android's pinned Gecko source revision contains Neqo 0.33.0, NSS 3.132 Beta
and NSPR 4.40, rather than the standalone Linux versions. The separate
android-native-dependencies.json records the checked upstream source blob
identities; the source builder checks their versions and the same inventory
is mandatory in the AAR provenance and integration/size comparison. These
are source version checks, not Android device runtime claims. Do not copy
standalone NSS/NSPR libraries into GeckoView.

The size workflow no longer runs a default comparison on push with expired
historical IDs. It runs after a successful compact/lite build or manual
dispatch; matching baseline/TUN artifacts are selected from successful
main runs at exactly the candidate revision and must still be live. Explicit
IDs receive the same checks. If inputs have expired, rebuild the baseline
and TUN at that revision. Source and integration workflow path filters are
aligned for dependency/Gecko changes.

Promotion remains blocked on a new successful standalone CI result and
Android source/TUN/integration CI. A device-level Android Necko check must
still exercise real JNI loading, lifecycle, verified TLS and H2/H3 traffic;
neither archive verification nor Java compile implies runtime qualification.
The optional REALITY build and its limits are described in [REALITY.md](REALITY.md).
