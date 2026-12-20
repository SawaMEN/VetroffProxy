#!/usr/bin/env bash
# Build the SDK and the native TUN API into a single experimental AAR.
set -euo pipefail
umask 077
if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 NEW_BUILD_DIRECTORY [arm64|x86_64]" >&2
  exit 2
fi
arch=${2:-arm64}
case "$arch" in
  arm64)  goarch=arm64; nssarch=arm64; triple=aarch64-linux-android; abi=arm64-v8a ;;
  x86_64) goarch=amd64; nssarch=x64; triple=x86_64-linux-android; abi=x86_64 ;;
  *) echo "Unsupported Android architecture" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
test "$(uname -sm)" = "Linux x86_64"
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(go env GOVERSION)" = go1.27.5
test -f "$ANDROID_HOME/platforms/android-28/android.jar"
grep -q '^Pkg.Revision = 30\.0\.16248370$' "$ANDROID_NDK_HOME/source.properties"
export RUSTUP_TOOLCHAIN=1.100.1
rustup target list --installed | grep -Fx "$triple"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
for tool in git python3 gyp ninja pkg-config readelf javac javap unzip cargo rustc; do
  command -v "$tool" >/dev/null
done
unset LD_PRELOAD LD_LIBRARY_PATH NSS_DIR NSS_NO_PKG_CONFIG PKG_CONFIG_PATH CARGO_TARGET_DIR PYTHONOPTIMIZE
mkdir -- "$1"
work=$(cd "$1" && pwd -P)
out="$work/package"
src="$work/src"
mkdir "$src" "$out"
commit=$(git rev-parse HEAD)
git archive HEAD | tar -xf - -C "$src"
cd "$src"
cp rust/candidates/neqo-0.37.0/{Cargo.toml,Cargo.lock} rust/neqo-bridge/
git apply rust/candidates/neqo-0.37.0/bridge-compatibility.patch
python3 - "$work" <<'PY'
import json, os, pathlib, subprocess, sys
sys.path.insert(0, "scripts")
import build_neqo
work = pathlib.Path(sys.argv[1])
lock = json.loads(pathlib.Path("scripts/standalone-native.lock.json").read_text())
for name, ref in [("nss", "nss_headers_commit"), ("nspr", "nspr_commit")]:
    dest = work / name
    subprocess.run(["git", "init", "-q", dest], check=True)
    subprocess.run(["git", "fetch", "--depth=1", "https://github.com/mozilla/" + name, lock[ref]],
                   cwd=dest, check=True)
    subprocess.run(["git", "checkout", "--detach", lock[ref]], cwd=dest, check=True)
lock["source_patch"]["path"] = "rust/patches/neqo-0.37.0-classic-connect-half-close.patch"
build_neqo.prepare_patched_neqo(work, os.environ.copy(), lock)
PY
export CARGO_HOME="$work/cargo-home"
git -C "$work/nss" apply "$src/rust/patches/nss-3.135-reality.patch"
(cd "$work/nss" && ./build.sh --opt --disable-tests --target-os=android --android-api=24 -t "$nssarch" -j "${JOBS:-4}")
dist="$work/dist/Release"
mkdir "$work/metadata"
for file in "$dist"/lib/*.so.TOC; do
  if [[ -f "$file" ]]; then mv "$file" "$work/metadata/"; fi
done
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export PKG_CONFIG_LIBDIR="$dist/lib/pkgconfig" PKG_CONFIG_ALLOW_CROSS=1
pkg-config --atleast-version=3.135 nss
pkg-config --atleast-version=4.41 nspr
ndkcc="$bin/${triple}24-clang"
suffix=${triple//-/_}
export "CC_${suffix}=$ndkcc" "AR_${suffix}=$bin/llvm-ar"
export "CARGO_TARGET_${suffix^^}_LINKER=$ndkcc"
# Keep bindgen's compiler probe and libclang on the same Android headers.
# With two stdint.h wrappers, include_next can miss Bionic's typedefs.
export CLANG_PATH="$bin/clang"
export "CFLAGS_${suffix}=--target=${triple}24"
sysroot="$bin/../sysroot"
resource="$bin/../lib/clang/21"
export BINDGEN_EXTRA_CLANG_ARGS="--target=${triple}24 --sysroot=$sysroot -resource-dir=$resource -nostdinc -isystem $resource/include -isystem $sysroot/usr/include/$triple -isystem $sysroot/usr/include"
printf '#include <stdint.h>\n#include <pthread.h>\nuint32_t test_word;\n' | "$ndkcc" -fsyntax-only -x c -
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
(cd rust/neqo-bridge && cargo build --locked --target "$triple" --release)
target=rust/neqo-bridge/target
mkdir -p "$target/android"
lib="$target/android/libvetroff_neqo.a"
"$bin/llvm-objcopy" --remove-section=.llvmbc --remove-section=.llvmcmd \
  "$target/$triple/release/libvetroff_neqo.a" "$lib"
printf '#define FT_NEQO_ARCHIVE_SHA256 "%s"\n' "$(sha256sum "$lib" | cut -d' ' -f1)" >internal/neqo/build_stamp.h
export CGO_LDFLAGS="-L$dist/lib -Wl,-z,max-page-size=16384"
tags=nss,neqo,mozilla
flags="-s -w -X github.com/SawaMEN/VetroffProxy/internal/buildinfo.Commit=$commit -X github.com/SawaMEN/VetroffProxy/internal/buildinfo.Dirty=false"
(
  export CGO_ENABLED=1 GOOS=android GOARCH="$goarch" CC="$ndkcc"
  go test -mod=readonly -c -trimpath -tags "$tags" -ldflags "$flags" -o "$out/device.test" .
  go test -mod=readonly -c -trimpath -tags "$tags" -ldflags "$flags" -o "$out/sdk.test" ./android/sdk
)
(
  cd host/tun
  export GOBIN="$work/bin"
  export PATH="$GOBIN:$PATH"
  mobile=8278c22f72ca5265d495839eebb0f0512978cd6e
  go get -tool "golang.org/x/mobile/cmd/gobind@$mobile"
  go install "golang.org/x/mobile/cmd/gomobile@$mobile"
  go install "golang.org/x/mobile/cmd/gobind@$mobile"
  gomobile bind -target="android/$goarch" -androidapi 24 -javapkg com.vetroff \
    -tags="$tags" -trimpath -ldflags="$flags" -o "$work/unified.aar" \
    github.com/SawaMEN/VetroffProxy/android/sdk ./androidtun
)
unzip -p "$work/unified.aar" classes.jar > "$work/classes.jar"
javac -proc:none -cp "$work/classes.jar:$ANDROID_HOME/platforms/android-28/android.jar" \
  -d "$work/consumer" android/consumer-smoke/ModuleApiSmoke.java
python3 scripts/package_android_mozilla.py --source "$work/unified.aar" --nss "$dist/lib" \
  --ndk "$ANDROID_NDK_HOME" --abi "$abi" --output "$out/vetroff-mozilla-$arch.aar"
cp scripts/test_android_mozilla_device.sh docs/ANDROID_MOZILLA.md "$out/"
# Only the ARM64 bundle is distributed. The native emulator package is ephemeral.
if [[ "$arch" == arm64 ]]; then
  python3 scripts/android_mozilla_notices.py "$out" "$work" "$commit"
fi
(cd "$out" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
echo "Android $arch package ready in $out"
