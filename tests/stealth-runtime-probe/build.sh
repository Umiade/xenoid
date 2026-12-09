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

BUILD_TOOLS="$(latest_dir "$SDK/build-tools" aapt2 aidl d8 zipalign apksigner)"
PLATFORM="$(latest_dir "$SDK/platforms" android.jar)"
ANDROID_JAR="$PLATFORM/android.jar"
[[ -f "$ANDROID_JAR" ]] || { echo "Android platform is unavailable" >&2; exit 1; }
for tool in aapt2 aidl d8 zipalign apksigner; do
  [[ -x "$BUILD_TOOLS/$tool" ]] || { echo "Android build tool is unavailable: $tool" >&2; exit 1; }
done

OUT="$ROOT/dist/stealth-runtime-probe"
WORK="$OUT/work"
APK="$OUT/stealth-runtime-probe.apk"
HAL_HELPER="$OUT/xenoid-hal-privileged-probe"
KEYSTORE="$OUT/probe.keystore"
rm -rf "$WORK"
mkdir -p "$OUT" "$WORK/classes" "$WORK/dex" "$WORK/lib/arm64-v8a" "$WORK/aidl/src" "$WORK/aidl/include"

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
CXX="$PREBUILT/bin/aarch64-linux-android33-clang++"
[[ -x "$CXX" ]] || CXX="$PREBUILT/bin/aarch64-linux-android30-clang++"
[[ -x "$CXX" ]] || { echo "Android NDK compiler is unavailable" >&2; exit 1; }

"$CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC \
  -fvisibility=hidden -fno-rtti -fno-exceptions \
  -ffile-prefix-map="$ROOT=." -Wl,--build-id=none \
  -shared "$PROBE/native/stealth_probe.cpp" \
  -o "$WORK/lib/arm64-v8a/libstealth_runtime_probe.so" \
  -lEGL -lGLESv3 -lvulkan -landroid -llog -static-libstdc++

# Build native privileged HAL test helper (KeyMint HAT negative + control socket + Sensors HAL boundary)
KM_DEPS="$ROOT/native/xenoid-keymint/.deps"
if [[ ! -f "$KM_DEPS/interfaces/security/keymint/aidl/android/hardware/security/keymint/IKeyMintDevice.aidl" ]]; then
  "$ROOT/scripts/fetch-keymint-deps.sh" >&2
fi
SEC_AIDL="$KM_DEPS/interfaces/security"
SENS_HAL="$ROOT/native/xenoid-sensorshal"
AIDL_CACHE="$OUT/aidl-cache"
AIDL_DIGEST="$(python3 - "$SEC_AIDL" "$SENS_HAL/aidl" "$BUILD_TOOLS/aidl" "$CXX" <<'PY'
import hashlib, pathlib, sys
h = hashlib.sha256()
for p in sys.argv[1:]:
    path = pathlib.Path(p)
    if path.is_file():
        h.update(str(path.stat().st_size).encode())
        h.update(str(path.stat().st_mtime_ns).encode())
    else:
        for f in sorted(path.rglob("*.aidl")):
            h.update(f.relative_to(path).as_posix().encode())
            h.update(f.read_bytes())
print(h.hexdigest())
PY
)"
if [[ ! -f "$AIDL_CACHE/libprobe_aidl.a" || "$(cat "$AIDL_CACHE/digest" 2>/dev/null || true)" != "$AIDL_DIGEST" ]]; then
  rm -rf "$AIDL_CACHE"
  mkdir -p "$AIDL_CACHE/src" "$AIDL_CACHE/include" "$AIDL_CACHE/obj"
  for pkg in keymint secureclock sharedsecret; do
    "$BUILD_TOOLS/aidl" --lang=ndk --structured --stability=vintf --min_sdk_version=31 \
      -I "$SEC_AIDL/keymint/aidl" -I "$SEC_AIDL/secureclock/aidl" -I "$SEC_AIDL/sharedsecret/aidl" \
      -o "$AIDL_CACHE/src" -h "$AIDL_CACHE/include" \
      "$SEC_AIDL/$pkg/aidl/android/hardware/security/$pkg/"*.aidl
  done
  sens_aidls=()
  while IFS= read -r f; do sens_aidls+=("$f"); done < <(
    find "$SENS_HAL/aidl/android/hardware/sensors" -maxdepth 1 -name '*.aidl' | LC_ALL=C sort
  )
  sens_aidls+=("$SENS_HAL/aidl/android/hardware/common/NativeHandle.aidl")
  while IFS= read -r f; do sens_aidls+=("$f"); done < <(
    find "$SENS_HAL/aidl/android/hardware/common/fmq" -maxdepth 1 -name '*.aidl' | LC_ALL=C sort
  )
  "$BUILD_TOOLS/aidl" --lang=ndk --structured --stability=vintf --min_sdk_version=31 \
    -I "$SENS_HAL/aidl" -o "$AIDL_CACHE/src" -h "$AIDL_CACHE/include" "${sens_aidls[@]}"
  python3 "$ROOT/scripts/sanitize-aidl-output.py" "$AIDL_CACHE" >&2
  FN_NDK="$KM_DEPS/frameworks-native/libs/binder/ndk"
  while IFS= read -r f; do
    obj="$AIDL_CACHE/obj/$(printf '%s' "$f" | shasum -a 256 | awk '{print $1}').o"
    "$CXX" -std=c++20 -O2 -fPIC -D__ANDROID_UNAVAILABLE_SYMBOLS_ARE_WEAK__ \
      -ffile-prefix-map="$ROOT=." -I "$AIDL_CACHE/include" \
      -I "$FN_NDK/include_cpp" -I "$FN_NDK/include_ndk" -I "$FN_NDK/include_platform" \
      -c "$f" -o "$obj"
  done < <(find "$AIDL_CACHE/src" -name '*.cpp' | LC_ALL=C sort)
  "$PREBUILT/bin/llvm-ar" rcs "$AIDL_CACHE/libprobe_aidl.a" "$AIDL_CACHE/obj/"*.o
  printf '%s\n' "$AIDL_DIGEST" > "$AIDL_CACHE/digest"
fi
FN_NDK="$KM_DEPS/frameworks-native/libs/binder/ndk"
"$CXX" -std=c++20 -O2 -fPIE -pie \
  -D__ANDROID_UNAVAILABLE_SYMBOLS_ARE_WEAK__ \
  -ffile-prefix-map="$ROOT=." -Wl,--build-id=none \
  -I "$AIDL_CACHE/include" \
  -I "$FN_NDK/include_cpp" -I "$FN_NDK/include_ndk" -I "$FN_NDK/include_platform" \
  "$PROBE/native/hal_privileged_probe.cpp" "$AIDL_CACHE/libprobe_aidl.a" \
  -o "$HAL_HELPER" \
  -lbinder_ndk -llog -static-libstdc++ -Wl,-z,undefs
chmod 0755 "$HAL_HELPER"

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
