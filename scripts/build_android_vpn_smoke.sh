#!/usr/bin/env bash
# Package the experimental, offline VpnService test with a throwaway signing key.
set -euo pipefail
umask 077
if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 PACKAGE_DIRECTORY [arm64|x86_64]" >&2
  exit 2
fi
arch=${2:-arm64}
case "$arch" in
  arm64) abi=arm64-v8a ;;
  x86_64) abi=x86_64 ;;
  *) exit 2 ;;
esac
package=$(cd "$1" && pwd -P)
src=$(cd "$(dirname "$0")/../android/vpn-smoke" && pwd -P)
bt="${ANDROID_BUILD_TOOLS:-$ANDROID_HOME/build-tools/37.0.0}"
platform="$ANDROID_HOME/platforms/android-28/android.jar"
apk="$package/vetroff-vpn-check-$arch.apk"
test ! -e "$apk"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
unzip -q "$package/vetroff-mozilla-$arch.aar" classes.jar "jni/$abi/*.so"
mv jni lib
mkdir classes
javac -source 8 -target 8 -proc:none -cp "classes.jar:$platform" -d classes "$src"/*.java
"$bt/d8" --min-api 24 --lib "$platform" --output . classes.jar classes/com/vetroff/vpnsmoke/*.class
"$bt/aapt2" link -I "$platform" --manifest "$src/AndroidManifest.xml" -o base.apk
zip -q base.apk classes.dex lib/"$abi"/*.so
"$bt/zipalign" -f -P 16 4 base.apk aligned.apk
export SIGN_PASS
SIGN_PASS=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
keytool -genkeypair -alias probe -keyalg RSA -keysize 3072 -validity 365 -keystore ephemeral.p12 \
  -storepass:env SIGN_PASS -keypass:env SIGN_PASS -dname "CN=Vetroff local Android test"
"$bt/apksigner" sign --ks ephemeral.p12 --ks-pass env:SIGN_PASS --v4-signing-enabled false --out signed.apk aligned.apk
"$bt/apksigner" verify --verbose signed.apk
"$bt/zipalign" -c -P 16 4 signed.apk
cp signed.apk "$apk"
(cd "$package" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
