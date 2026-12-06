#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAL="$ROOT/native/xenoid-biometricshal"
OUT="$HAL/android.hardware.biometrics.fingerprint-service.raven"
[[ "${1:-arm64}" == arm64 ]] || { echo "fingerprint HAL requires arm64" >&2; exit 1; }
source "$ROOT/scripts/android-sdk-root.sh"
SDK="$(xenoid_android_sdk_root)"
AIDL_BIN="$SDK/build-tools/35.0.0/aidl"
[[ -x "$AIDL_BIN" ]] || { echo "Android build-tools 35 aidl not found" >&2; exit 127; }
NDK="$(xenoid_ndk_require "$SDK")" || exit 127
PRE="$(xenoid_ndk_prebuilt "$NDK")" \
  || { printf 'no compatible Android NDK prebuilt under %s\n' "$NDK" >&2; exit 127; }
SYSROOT="$PRE/sysroot"
if [[ ! -f "$SYSROOT/usr/include/android/binder_enums.h" ]]; then
  printf 'Android NDK %s does not provide android/binder_enums.h; use NDK %s\n' \
    "$NDK" "$(xenoid_ndk_version)" >&2
  exit 127
fi
CXX="$PRE/bin/aarch64-linux-android33-clang++"
[[ -x "$CXX" ]] || { echo "Android ARM64 API 33 compiler not found" >&2; exit 127; }

GEN="$HAL/gen"
rm -rf "$GEN"
mkdir -p "$GEN"
source "$ROOT/scripts/hal-build-lib.sh"
# Frozen aidl_api snapshots from AOSP hardware/interfaces, android-13.0.0_r1
# (ad2871f7d266307f583f900b022ea45dbafba54f). The Keymaster V3 import
# includes only the HardwareAuthToken parcelable and its transitive types.
fingerprint_aidl_package() {
  case "$1" in
    */android/hardware/biometrics/fingerprint/*)
      echo '--version 2 --hash c2f3b863b6dff925bc4451473ee6caa1aa304b8f' ;;
    */android/hardware/biometrics/common/*)
      echo '--version 2 --hash a6d4d8e7b26408ab30a3d87cf6b7ffd9e067e4d8' ;;
    */android/hardware/keymaster/*)
      echo '--version 3 --hash 38887f224e43273b344a5400e5441d6609bf8b2f' ;;
    *) printf 'unknown fingerprint AIDL package: %s\n' "$1" >&2; return 1 ;;
  esac
}
find "$HAL/aidl" -name '*.aidl' -print0 | LC_ALL=C sort -z \
  | xenoid_aidl_generate "$AIDL_BIN" "$GEN" fingerprint_aidl_package \
      --lang=ndk --structured --stability=vintf --min_sdk_version=33 -I"$HAL/aidl"
python3 "$ROOT/scripts/sanitize-aidl-output.py" "$GEN"

LIBBINDER="$("$ROOT/scripts/platform-libs.sh" libbinder_ndk.so)"
SRCS=("$HAL/fingerprint_service.cpp")
while IFS= read -r source; do SRCS+=("$source"); done < <(find "$GEN" -name '*.cpp' | LC_ALL=C sort)
# binder_stability.h is the Android 13 platform header from frameworks/native
# (583dd3a83a7a969dd765b41c494468145bd1b4d9); it is not in the public NDK.
CXXFLAGS=(
  -std=c++17 -O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2
  -fvisibility=hidden -fvisibility-inlines-hidden -fno-rtti
  "-ffile-prefix-map=$HAL=android/hardware/biometrics/fingerprint/default"
  "-fmacro-prefix-map=$HAL=android/hardware/biometrics/fingerprint/default"
  "-ffile-prefix-map=$SDK=android-sdk"
  "-fmacro-prefix-map=$SDK=android-sdk"
  -DBINDER_STABILITY_SUPPORT -ffunction-sections -fdata-sections
  --sysroot="$SYSROOT" -I"$GEN" -I"$HAL/include"
)
LDFLAGS=(
  -L"$SYSROOT/usr/lib/aarch64-linux-android/33" "$LIBBINDER" -llog -static-libstdc++
  -Wl,-z,defs,--gc-sections,--exclude-libs,ALL,-s,-z,relro,-z,now
)
xenoid_compile_link "$CXX" "$OUT" "${XENOID_BUILD_JOBS:-1}"
printf '%s\n' "$OUT"
