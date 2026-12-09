#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROBE="$ROOT/tests/install-set-probe"
source "$ROOT/scripts/android-sdk-root.sh"
SDK="$(xenoid_android_sdk_root)"

latest_dir() {
  local base="$1"; shift
  local best=""
  [[ -d "$base" ]] || return 1
  while IFS= read -r entry; do
    local ok=1
    for need in "$@"; do
      [[ -e "$entry/$need" ]] || { ok=0; break; }
    done
    [[ "$ok" == 1 ]] && best="$entry"
  done < <(find "$base" -mindepth 1 -maxdepth 1 -type d | LC_ALL=C sort -V)
  [[ -n "$best" ]] || return 1
  printf '%s\n' "$best"
}

BUILD_TOOLS="$(latest_dir "$SDK/build-tools" aapt2 d8 zipalign apksigner)"
PLATFORM="$(latest_dir "$SDK/platforms" android.jar)"
ANDROID_JAR="$PLATFORM/android.jar"
NDK="$(xenoid_ndk_require "$SDK")"
PREBUILT="$(xenoid_ndk_prebuilt "$NDK")"
CC="$PREBUILT/bin/aarch64-linux-android33-clang"
[[ -x "$CC" ]] || CC="$PREBUILT/bin/aarch64-linux-android30-clang"

OUT="${1:-$ROOT/.xenoid/compat/fixtures/installset}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-installset-build.XXXXXX")"
chmod 0700 "$WORK"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

KEYSTORE="$WORK/ephemeral.keystore"
mkdir -p "$OUT" "$WORK/base-classes" "$WORK/base-dex" \
  "$WORK/feature-gen" "$WORK/feature-classes" "$WORK/feature-dex" \
  "$WORK/lib/arm64-v8a" "$WORK/set"
chmod 0700 "$OUT"

# Generate a fresh ephemeral test certificate for every build; never persist keystores.
keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android -keypass android \
  -alias probe -keyalg RSA -keysize 2048 -validity 30 \
  -dname "CN=Xenoid InstallSetProbe,O=Xenoid,C=US" >/dev/null 2>&1

sign_apk() {
  local raw="$1" out="$2"
  local aligned="${raw%.apk}.aligned.apk"
  "$BUILD_TOOLS/zipalign" -f -p 4 "$raw" "$aligned"
  "$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android \
    --key-pass pass:android --v1-signing-enabled true --v2-signing-enabled true \
    --v3-signing-enabled true --out "$out" "$aligned"
  "$BUILD_TOOLS/apksigner" verify --verbose --print-certs \
    --min-sdk-version 33 --max-sdk-version 33 "$out" >/dev/null
}

# 1. Build base.apk (ProbeActivity + manifest only; no feature DEX, feature resources, or native libs)
"$BUILD_TOOLS/aapt2" link -o "$WORK/base-raw.apk" -I "$ANDROID_JAR" \
  --manifest "$PROBE/base/AndroidManifest.xml"
javac -encoding UTF-8 -source 8 -target 8 -classpath "$ANDROID_JAR" \
  -d "$WORK/base-classes" "$PROBE/base/java/org/example/installsetprobe/ProbeActivity.java"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --output "$WORK/base-dex" \
  "$WORK/base-classes/org/example/installsetprobe/ProbeActivity.class"
python3 - "$WORK/base-raw.apk" "$WORK/base-dex/classes.dex" "$WORK/base-merged.apk" <<'PY'
import pathlib, sys, zipfile
src, dex, dst = map(pathlib.Path, sys.argv[1:4])
with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
    for info in zin.infolist():
        zout.writestr(info, zin.read(info.filename))
    zout.write(dex, "classes.dex")
PY
sign_apk "$WORK/base-merged.apk" "$WORK/set/base.apk"

# 2. Build feature.apk (real DEX code + compiled feature resource string "split execution ok")
"$BUILD_TOOLS/aapt2" compile --dir "$PROBE/feature/res" -o "$WORK/feature-res.zip"
"$BUILD_TOOLS/aapt2" link -o "$WORK/feature-raw.apk" \
  -I "$ANDROID_JAR" -I "$WORK/base-raw.apk" \
  --package-id 0x80 \
  --custom-package org.example.installsetprobe.feature \
  --java "$WORK/feature-gen" \
  --manifest "$PROBE/feature/AndroidManifest.xml" \
  "$WORK/feature-res.zip"
javac -encoding UTF-8 -source 8 -target 8 -classpath "$ANDROID_JAR" \
  -d "$WORK/feature-classes" \
  "$WORK/feature-gen/org/example/installsetprobe/feature/R.java" \
  "$PROBE/feature/java/org/example/installsetprobe/feature/FeatureProbe.java"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --output "$WORK/feature-dex" \
  $(find "$WORK/feature-classes" -name '*.class' | LC_ALL=C sort)
python3 - "$WORK/feature-raw.apk" "$WORK/feature-dex/classes.dex" "$WORK/feature-merged.apk" <<'PY'
import pathlib, sys, zipfile
src, dex, dst = map(pathlib.Path, sys.argv[1:4])
with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
    for info in zin.infolist():
        zout.writestr(info, zin.read(info.filename))
    zout.write(dex, "classes.dex")
PY
sign_apk "$WORK/feature-merged.apk" "$WORK/set/feature.apk"

# 3. Build config.arm64_v8a.apk (contains libsplitprobe.so ONLY)
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -fPIC \
  -ffile-prefix-map="$ROOT=." -Wl,--build-id=none \
  -shared "$PROBE/native/splitprobe.c" \
  -o "$WORK/lib/arm64-v8a/libsplitprobe.so"
"$BUILD_TOOLS/aapt2" link -o "$WORK/abi-raw.apk" -I "$ANDROID_JAR" \
  --manifest "$PROBE/split_abi/AndroidManifest.xml"
python3 - "$WORK/abi-raw.apk" "$WORK/lib/arm64-v8a/libsplitprobe.so" "$WORK/abi-merged.apk" <<'PY'
import pathlib, sys, zipfile
src, so, dst = map(pathlib.Path, sys.argv[1:4])
with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
    for info in zin.infolist():
        zout.writestr(info, zin.read(info.filename))
    zout.write(so, "lib/arm64-v8a/libsplitprobe.so", compress_type=zipfile.ZIP_STORED)
PY
sign_apk "$WORK/abi-merged.apk" "$WORK/set/config.arm64_v8a.apk"

# 4. Publish only the three signed APKs (no keystore or bundle files)
rm -f "$OUT/base.apk" "$OUT/feature.apk" "$OUT/config.arm64_v8a.apk" \
  "$OUT/split_config.arm64_v8a.apk" "$OUT/split_config.assets.apk" \
  "$OUT/install-set-probe.apks" "$OUT/probe.keystore"
cp "$WORK/set/base.apk" "$OUT/base.apk"
cp "$WORK/set/feature.apk" "$OUT/feature.apk"
cp "$WORK/set/config.arm64_v8a.apk" "$OUT/config.arm64_v8a.apk"
chmod 0600 "$OUT/base.apk" "$OUT/feature.apk" "$OUT/config.arm64_v8a.apk"

printf '%s\n' "$OUT"
