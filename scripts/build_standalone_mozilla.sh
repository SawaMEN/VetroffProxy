#!/usr/bin/env bash
# Build the standalone qualification bundle from a clean checked-out revision.
# No release publication or changes to the caller's checkout.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
  echo "Usage: $0 NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi
GITHUB_WORKSPACE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$GITHUB_WORKSPACE"
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test -z "$(git status --porcelain --untracked-files=normal)"
GITHUB_SHA="$(git rev-parse HEAD)"
test "$(go env GOVERSION)" = go1.27.5
test "$(cd rust/neqo-bridge && rustc --version | cut -d' ' -f2)" = 1.100.1
for tool in git python3 cargo pkg-config gcc g++ readelf objcopy gyp ninja openssl; do
  command -v "$tool" >/dev/null
done
# Require a fresh output directory so no stale inputs or artifacts can be reused.
mkdir -- "$1"
RUNNER_TEMP="$(cd -- "$1" && pwd -P)"
export RUNNER_TEMP GITHUB_WORKSPACE GITHUB_SHA
unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH CARGO_TARGET_DIR PYTHONOPTIMIZE
export LC_ALL=C
printf '\n== %s ==\n' 'Stage candidate in temporary checkout'
set -euo pipefail
mkdir -p "$RUNNER_TEMP/candidate"
git archive HEAD | tar -x -C "$RUNNER_TEMP/candidate"
cd "$RUNNER_TEMP/candidate"
cp rust/candidates/neqo-0.37.0/Cargo.toml rust/candidates/neqo-0.37.0/Cargo.lock rust/neqo-bridge/
git init "$RUNNER_TEMP/upstream"
git -C "$RUNNER_TEMP/upstream" fetch --depth=1 https://github.com/mozilla/neqo refs/tags/v0.37.0
git -C "$RUNNER_TEMP/upstream" checkout --detach FETCH_HEAD
test "$(git -C "$RUNNER_TEMP/upstream" rev-parse HEAD)" = 7a57baeddeb3841819e8d591e8efd0e5f2bce380
python3 - <<'PY'
import hashlib, json, os, pathlib, subprocess
root = pathlib.Path.cwd()
src = pathlib.Path(os.environ["RUNNER_TEMP"]) / "upstream"
path = "neqo-http3/src/connection.rs"
patch = root / "rust/patches/neqo-0.37.0-classic-connect-half-close.patch"
target = src / path
digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
lock = json.loads((root / "scripts/standalone-native.lock.json").read_text())
for item in lock["source_patch"]["additional_sources"]:
    assert digest(src / item["source_path"]) == item["before_sha256"]
before = digest(target)
assert before == 'cd54ee71fd630bd217171a0135aeb0a7bb4fd794cf924a215065c4de7e6dc0a1'
assert digest(patch) == 'd7f350274c872fb7cbd51ad84e1dd9110a22a971e3f4a3f79d0b2f172c9b503e'
subprocess.run(["git", "-C", str(src), "apply", "--check", str(patch)], check=True)
subprocess.run(["git", "-C", str(src), "apply", str(patch)], check=True)
subprocess.run(["git", "-C", str(src), "diff", "--check"], check=True)
assert digest(target) == "041d9350adbdd8f14b4d43d9e7ff6db0126c307ad811bc7b0aa44cbd49abe7da"
lockpath = root / "scripts/neqo.lock.json"
for item in lock["source_patch"]["additional_sources"]:
    assert digest(src / item["source_path"]) == item["after_sha256"]
assert lock["runtime_kind"] == "standalone-source"
assert lock["neqo_commit"] == subprocess.check_output(
    ["git", "-C", str(src), "rev-parse", "HEAD"], text=True).strip()
assert lock["source_patch"]["sha256"] == digest(patch)
assert lock["source_patch"]["before_sha256"] == before
assert lock["source_patch"]["after_sha256"] == digest(target)
# Only the scratch checkout uses the standalone lock.
dest = root / lock["source_patch"]["path"]
dest.write_bytes(patch.read_bytes())
lockpath.write_text(json.dumps(lock, indent=2) + "\n")
PY
# Reviewed project-side API compatibility changes are tracked, not generated.
git apply --check rust/candidates/neqo-0.37.0/bridge-compatibility.patch
git apply rust/candidates/neqo-0.37.0/bridge-compatibility.patch

printf '\n== %s ==\n' 'Build matched upstream NSS and NSPR from pinned source'
set -euo pipefail
root="$RUNNER_TEMP/mozilla-source"
mkdir -p "$root"
for entry in "nss NSS_3_135_RTM 08b07f30e0c1263a68c4206a1d4a8480c77b6513" "nspr NSPR_4_41_RTM 4bd7005e86c9f19f92aef21d1b6118771065f31c"; do
  read -r name tag revision <<<"$entry"
  git init "$root/$name"
  git -C "$root/$name" fetch --depth=1 "https://github.com/mozilla/$name" "refs/tags/$tag"
  git -C "$root/$name" checkout --detach FETCH_HEAD
  test "$(git -C "$root/$name" rev-parse HEAD)" = "$revision"
  test -z "$(git -C "$root/$name" status --porcelain)"
done
cd "$root/nss"
./build.sh --opt --gcc --disable-tests -j 2
dist="$root/dist/Release"
# Go 1.27 validates linker search directories. Ninja .so.TOC files are
# incremental build metadata and cannot be passed to the Go linker.
stage_link_libraries() {
  local file
  mkdir -p "$RUNNER_TEMP/ninja-metadata"
  for file in "$dist"/lib/*.so.TOC; do
    if [[ -f "$file" ]]; then
      mv "$file" "$RUNNER_TEMP/ninja-metadata/"
    fi
  done
}
stage_link_libraries
test -f "$dist/lib/pkgconfig/nss.pc"
test -f "$dist/lib/pkgconfig/nspr.pc"
export PKG_CONFIG_LIBDIR="$dist/lib/pkgconfig"
export LD_LIBRARY_PATH="$dist/lib"
pkg-config --atleast-version=3.135 nss
pkg-config --atleast-version=4.41 nspr
python3 - <<'PY'
import ctypes, json, os, pathlib
base = pathlib.Path(os.environ["LD_LIBRARY_PATH"])
versions = {}
for lib, func, expected in (("libnspr4.so", "PR_GetVersion", "4.41"), ("libnss3.so", "NSS_GetVersion", "3.135")):
    f = getattr(ctypes.CDLL(str(base / lib)), func)
    f.restype = ctypes.c_char_p
    v = f().decode()
    assert v.split()[0] == expected, (lib, v)
    versions[lib] = v
out = pathlib.Path(os.environ["RUNNER_TEMP"]) / "mozilla-source-versions.json"
out.write_text(json.dumps(versions, indent=2) + "\n")
print(versions)
PY

printf '\n== %s ==\n' 'Compile and test Rust bridge with pinned source-built libraries'
set -euo pipefail
cd "$RUNNER_TEMP/candidate"
export PKG_CONFIG_LIBDIR="$RUNNER_TEMP/mozilla-source/dist/Release/lib/pkgconfig"
export LD_LIBRARY_PATH="$RUNNER_TEMP/mozilla-source/dist/Release/lib"
unset NSS_DIR NSS_NO_PKG_CONFIG PKG_CONFIG_PATH
export CARGO_HOME="$RUNNER_TEMP/bridge-private-cargo"
python3 - <<'PY'
import json, os, pathlib, sys
sys.path.insert(0, "scripts")
import build_neqo
root = pathlib.Path.cwd()
lock = json.loads(build_neqo.LOCK.read_text())
assert lock == json.loads((root / "scripts/standalone-native.lock.json").read_text())
assert lock["nss_version"] == "3.135" and lock["nspr_version"] == "4.41"
out = pathlib.Path(os.environ["RUNNER_TEMP"]) / "bridge-private"
out.mkdir()
build_neqo.prepare_patched_neqo(out, os.environ.copy(), lock)
PY
export CARGO_HOME="$RUNNER_TEMP/bridge-private/cargo-home"
cd rust/neqo-bridge
cargo build --locked --release
cargo test --locked --release
cd "$RUNNER_TEMP/candidate"
python3 - <<'PY'
import os, pathlib, sys
sys.path.insert(0, "scripts")
import build_neqo
out = pathlib.Path(os.environ["RUNNER_TEMP"]) / "candidate-rust-inventory"
out.mkdir()
build_neqo.export_licenses(out, os.environ.copy())
PY

printf '\n== %s ==\n' 'Check linked Go and Rust ABI and ordinary TLS HTTP3 regressions'
set -euo pipefail
cd "$RUNNER_TEMP/candidate"
export PKG_CONFIG_LIBDIR="$RUNNER_TEMP/mozilla-source/dist/Release/lib/pkgconfig"
export LD_LIBRARY_PATH="$RUNNER_TEMP/mozilla-source/dist/Release/lib"
export CGO_LDFLAGS="-L$LD_LIBRARY_PATH"
unset NSS_DIR NSS_NO_PKG_CONFIG PKG_CONFIG_PATH
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
import build_neqo
crate = build_neqo.CRATE
archive = crate / "target/cgo/libvetroff_neqo.a"
build_neqo.prepare_cgo_archive(crate / "target/release/libvetroff_neqo.a", archive)
digest = build_neqo.mozilla_runtime.digest(archive)
(build_neqo.ROOT / "internal/neqo/build_stamp.h").write_text('#define FT_NEQO_ARCHIVE_SHA256 "' + digest + '"\n')
PY
go test -race -tags nss,neqo ./internal/neqo -run '^(TestIndependentH3EchoReuseAndColdHandshake|TestTrustBeforeCredentials|TestConcurrentDuplexAndCancellation|TestPeerResetClosesIdleUpload|TestEarlyResponsePreservesBodyAfterUploadStopped|TestFinalH3ReadDeliversBytesBeforeEOF)$' -count=1 -timeout=120s
go test -race -tags nss,neqo ./internal/nsstls -run '^(TestHandshakeCancellation|TestConcurrentCloseUnblocksRead|TestALPNRequired|TestNSSVerifierHonorsTLSConfigTime|TestClientProfile.*)$' -count=1 -timeout=120s

go test -race -tags nss,neqo ./internal/transportengine -count=1 -timeout=120s

printf '\n== %s ==\n' 'Verify standalone native bundle dependency closure'
set -euo pipefail
cd "$RUNNER_TEMP/candidate"
export PKG_CONFIG_LIBDIR="$RUNNER_TEMP/mozilla-source/dist/Release/lib/pkgconfig"
export LD_LIBRARY_PATH="$RUNNER_TEMP/mozilla-source/dist/Release/lib"
export CGO_LDFLAGS="-L$LD_LIBRARY_PATH -Wl,--disable-new-dtags -Wl,-rpath,\$ORIGIN/lib"
unset NSS_DIR NSS_NO_PKG_CONFIG PKG_CONFIG_PATH
epoch=$(git -C "$GITHUB_WORKSPACE" show -s --format=%ct HEAD)
python3 scripts/check_core_boundaries.py --tags nss,neqo,mozilla
go test -race -tags nss,neqo,mozilla ./internal/buildinfo ./internal/transportengine ./internal/profile ./internal/bootstrap -count=1 -timeout=90s
go test -race -tags nss,neqo,mozilla . ./cmd/vetroff ./internal/neqo ./internal/bond ./internal/tunnel -run '^(TestPublicNeqoContextAndPin|TestServerCertificateReloadAndShutdownH2H3|TestMozillaServerNativeCarriers|TestNeqoServerIncompleteAdmission|TestNeqoServerPullIsolation|TestNeqoNativeServerLoopback|TestNeqoDiscoveredBond|TestBondHTTP3ResetPolicy|TestRequestRecoveryBoundsAndTerminalErrors|TestPeerResetClosesIdleUpload)$' -count=1 -timeout=120s
go build -mod=readonly -trimpath -buildvcs=false -tags nss,neqo,mozilla -ldflags "-X github.com/SawaMEN/VetroffProxy/internal/buildinfo.Commit=$GITHUB_SHA" -o "$RUNNER_TEMP/vetroff-candidate" ./cmd/vetroff
python3 scripts/package_mozilla_candidate.py --source "$RUNNER_TEMP/mozilla-source" --binary "$RUNNER_TEMP/vetroff-candidate" --out "$RUNNER_TEMP/mozilla-qualification" --rust-inventory "$RUNNER_TEMP/candidate-rust-inventory" --commit "$GITHUB_SHA" --epoch "$epoch"
python3 scripts/verify_mozilla_candidate.py --archive "$RUNNER_TEMP/mozilla-source-qualification.tar.gz" --checksum "$RUNNER_TEMP/mozilla-source-qualification.tar.gz.sha256" --commit "$GITHUB_SHA" --smoke --transport-report "$RUNNER_TEMP/mozilla-transport-smoke.json"

printf '\nQualification archive: %s\n' "$RUNNER_TEMP/mozilla-source-qualification.tar.gz"

# Preserve the stock qualification archive. Only the opt-in second bundle
# receives the socket-local REALITY ABI and the corresponding MPL source patch.
if [[ "${VETROFF_BUILD_REALITY:-0}" == 1 ]]; then
  printf '\n== %s ==\n' 'Qualify experimental Mozilla NSS REALITY'
  patch="$PWD/rust/patches/nss-3.135-reality.patch"
  git -C "$root/nss" diff --exit-code
  git -C "$root/nss" apply --check "$patch"
  git -C "$root/nss" apply "$patch"
  git -C "$root/nss" diff --check
  (cd "$root/nss" && ./build.sh --opt --gcc --disable-tests -j 2)
  stage_link_libraries
  export VETROFF_REQUIRE_REALITY=1
  report="$RUNNER_TEMP/mozilla-reality-tests.jsonl"
  go test -mod=readonly -json -race -tags nss,neqo,mozilla -count=1 -timeout=120s \
    -run 'Reality|TestMozillaServerNativeCarriers|TestHandshakeCancellation|TestALPNRequired|ClientProfile|BrowserProfile' \
    . ./cmd/vetroff ./internal/nsstls ./internal/reality ./internal/tunnel ./internal/neqo ./internal/transportengine | tee "$report"
  # Standard HTTP/3 still shares the patched NSS library in this bundle.
  go test -mod=readonly -json -race -tags nss,neqo,mozilla -count=25 -timeout=90s \
    -run '^TestPeerReset(ClosesIdleUpload|WhileReadIsInFlight)$' ./internal/neqo | tee -a "$report"
  (cd integration/reality && go test -mod=readonly -json -tags nss -count=1 -timeout=45s .) | tee -a "$report"
  python3 scripts/package_mozilla_candidate.py --reality --source "$root" --binary "$RUNNER_TEMP/vetroff-candidate" \
    --out "$RUNNER_TEMP/mozilla-reality" --rust-inventory "$RUNNER_TEMP/candidate-rust-inventory" \
    --commit "$GITHUB_SHA" --epoch "$epoch"
  archive="$RUNNER_TEMP/mozilla-reality-experimental.tar.gz"
  python3 scripts/verify_mozilla_candidate.py --archive "$archive" --checksum "$archive.sha256" --commit "$GITHUB_SHA" --smoke
  python3 scripts/smoke_mozilla_reality.py "$RUNNER_TEMP/mozilla-reality/vetroff"
fi
