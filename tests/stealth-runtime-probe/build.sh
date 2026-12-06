#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROBE="$ROOT/tests/stealth-runtime-probe"
source "$ROOT/scripts/android-sdk-root.sh"
SDK="$(xenoid_android_sdk_root)"

latest_dir() {
  python3 - "$@" <<'PY'
import pathlib
import re
import sys
parent = pathlib.Path(sys.argv[1])
required = sys.argv[2:]
candidates = [
    value for value in parent.iterdir()
    if value.is_dir() and all((value / name).exists() for name in required)
] if parent.is_dir() else []
if not candidates:
    raise SystemExit(1)
def version_key(value):
    return tuple(int(part) for part in re.findall(r'\d+', value.name)), value.name
print(max(candidates, key=version_key))
PY
}

BUILD_TOOLS="$(latest_dir "$SDK/build-tools" aapt2 d8 zipalign apksigner)"
PLATFORM="$(latest_dir "$SDK/platforms" android.jar)"
ANDROID_JAR="$PLATFORM/android.jar"
[[ -f "$ANDROID_JAR" ]] || { echo "Android platform is unavailable" >&2; exit 1; }
for tool in aapt2 d8 zipalign apksigner; do
  [[ -x "$BUILD_TOOLS/$tool" ]] || { echo "Android build tool is unavailable: $tool" >&2; exit 1; }
done

OUT="$ROOT/dist/stealth-runtime-probe"
WORK="$OUT/work"
APK="$OUT/stealth-runtime-probe.apk"
KEYSTORE="$OUT/probe.keystore"
rm -rf "$WORK"
mkdir -p "$OUT" "$WORK/classes" "$WORK/dex" "$WORK/lib/arm64-v8a"

"$BUILD_TOOLS/aapt2" link -o "$WORK/base.apk" -I "$ANDROID_JAR" --manifest "$PROBE/AndroidManifest.xml"
find "$PROBE/java" -type f -name '*.java' -print | LC_ALL=C sort > "$WORK/sources.txt"
[[ -s "$WORK/sources.txt" ]] || { echo "Stealth probe Java sources are unavailable" >&2; exit 1; }
javac -encoding UTF-8 -source 8 -target 8 -classpath "$ANDROID_JAR" \
  -d "$WORK/classes" @"$WORK/sources.txt"
classes=()
while IFS= read -r class_file; do classes+=("$class_file"); done < <(
  find "$WORK/classes" -type f -name '*.class' -print | LC_ALL=C sort
)
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --output "$WORK/dex" "${classes[@]}"

NDK="$(xenoid_ndk_require "$SDK")" || { echo "Android NDK compiler is unavailable" >&2; exit 1; }
PREBUILT="$(xenoid_ndk_prebuilt "$NDK")" || { echo "Android NDK compiler is unavailable" >&2; exit 1; }
CXX="$PREBUILT/bin/aarch64-linux-android30-clang++"
[[ -x "$CXX" ]] || { echo "Android NDK compiler is unavailable" >&2; exit 1; }
"$CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC \
  -fvisibility=hidden -fno-rtti -fno-exceptions \
  -ffile-prefix-map="$ROOT=." -Wl,--build-id=none \
  -shared "$PROBE/native/stealth_probe.cpp" \
  -o "$WORK/lib/arm64-v8a/libstealth_runtime_probe.so" \
  -lEGL -lGLESv3 -lvulkan -landroid -llog -static-libstdc++

cp "$WORK/base.apk" "$WORK/unaligned.apk"
(
  cd "$WORK/dex"
  zip -q -X -u "$WORK/unaligned.apk" classes.dex
)
(
  cd "$WORK"
  zip -q -X -u "$WORK/unaligned.apk" lib/arm64-v8a/libstealth_runtime_probe.so
)
python3 - "$WORK/unaligned.apk" "$WORK/canonical.apk" <<'PY'
import pathlib, stat, sys, zipfile
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", allowZip64=True) as zout:
    for info in sorted(zin.infolist(), key=lambda i: i.filename.encode("utf-8")):
        if info.is_dir():
            continue
        data = zin.read(info.filename)
        out = zipfile.ZipInfo(info.filename, date_time=(1980, 1, 1, 0, 0, 0))
        out.create_system = 3
        out.external_attr = (stat.S_IFREG | 0o644) << 16
        # Android R+ (targetSdk >= 30) requires resources.arsc uncompressed.
        ctype = zipfile.ZIP_STORED if info.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
        out.compress_type = ctype
        zout.writestr(out, data, compress_type=ctype, compresslevel=9 if ctype == zipfile.ZIP_DEFLATED else None)
PY
"$BUILD_TOOLS/zipalign" -f -p 4 "$WORK/canonical.apk" "$WORK/aligned.apk"

if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair -noprompt -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias probe -keyalg RSA -keysize 2048 -startdate "2025/01/01 00:00:00" -validity 10000 \
    -dname "CN=Stealth Runtime Probe,O=Example,C=US" >/dev/null 2>&1
  chmod 0600 "$KEYSTORE"
fi
"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android \
  --key-pass pass:android --v1-signing-enabled true --v2-signing-enabled true \
  --v3-signing-enabled false --out "$APK" "$WORK/aligned.apk"
"$BUILD_TOOLS/apksigner" verify "$APK"
printf '%s\n' "$APK"
