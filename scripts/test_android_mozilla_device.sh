#!/usr/bin/env bash
# Run only loopback tests on an explicitly selected Android device.
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 || -z "$1" ]]; then
  echo "Usage: $0 ADB_SERIAL PACKAGE_DIRECTORY [arm64|x86_64]" >&2
  exit 2
fi
arch=${3:-arm64}
case "$arch" in
  arm64) native_abi=arm64-v8a ;;
  x86_64) native_abi=x86_64 ;;
  *) exit 2 ;;
esac
adb_target=(adb -s "$1")
cd "$2"
abi=$("${adb_target[@]}" shell getprop ro.product.cpu.abi | tr -d '\r')
api=$("${adb_target[@]}" shell getprop ro.build.version.sdk | tr -d '\r')
[[ "$abi" == "$native_abi" && "$api" =~ ^[0-9]+$ && "$api" -ge 24 ]]
tmp=$(mktemp -d)
remote=""
cleanup() {
  rm -rf -- "$tmp"
  if [[ "$remote" =~ ^/data/local/tmp/vetroff-[a-zA-Z0-9]+$ ]]; then
    "${adb_target[@]}" shell rm -rf "$remote"
  fi
}
trap cleanup EXIT
unzip -qj "vetroff-mozilla-$arch.aar" "jni/$native_abi/*.so" -d "$tmp"
remote=$("${adb_target[@]}" shell mktemp -d /data/local/tmp/vetroff-XXXXXXXX | tr -d '\r')
[[ "$remote" =~ ^/data/local/tmp/vetroff-[a-zA-Z0-9]+$ ]]
"${adb_target[@]}" push "$tmp"/*.so device.test sdk.test "$remote/"
"${adb_target[@]}" shell "cd $remote && chmod 700 device.test sdk.test && export LD_LIBRARY_PATH=$remote TMPDIR=$remote VETROFF_REQUIRE_REALITY=1 && ./sdk.test -test.run '^TestMobileV2$' -test.v && ./device.test -test.run '^(TestV2.*|TestProtectSocketRefusal|TestRealityNativeCarriers)$' -test.v -test.timeout=200s"
