#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAL="$ROOT/native/xenoid-drmhal"
OUT="$HAL/android.hardware.drm-service.widevine"
[[ "${1:-arm64}" == arm64 ]] || { echo "DRM HAL requires arm64" >&2; exit 1; }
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
# Frozen aidl_api snapshots from AOSP hardware/interfaces, android-15.0.0_r1
# (488942f82bd1bc9ad1cb65a02c71421dc3a6a3d6); android.hardware.drm v1 is frozen
# and byte-identical across Android 13, 15, and 16. The common V2 import
# includes only the NativeHandle parcelable referenced by DestinationBuffer and
# SharedBuffer.
DRM_V1_HASH="$(tr -d ' \t\r\n' < "$HAL/aidl/.hash")"
[[ "$DRM_V1_HASH" == "7b4b0a0f36a7a6bb22d2016375e4a9d4a033592f" ]] || {
  printf 'unexpected android.hardware.drm v1 AIDL hash: %s\n' "$DRM_V1_HASH" >&2
  exit 1
}
drm_aidl_package() {
  case "$1" in
    */android/hardware/drm/*)
      printf -- '--version 1 --hash %s\n' "$DRM_V1_HASH" ;;
    */android/hardware/common/*)
      echo '--version 2 --hash c32ddfdeb69c6e4a8a45519e6f9a39c4b66fd99f' ;;
    *) printf 'unknown DRM AIDL package: %s\n' "$1" >&2; return 1 ;;
  esac
}
find "$HAL/aidl" -name '*.aidl' -print0 | LC_ALL=C sort -z \
  | xenoid_aidl_generate "$AIDL_BIN" "$GEN" drm_aidl_package \
      --lang=ndk --structured --stability=vintf --min_sdk_version=33 -I"$HAL/aidl"
python3 "$ROOT/scripts/sanitize-aidl-output.py" "$GEN"

LIBBINDER="$("$ROOT/scripts/platform-libs.sh" libbinder_ndk.so)"
SRCS=("$HAL/drm_service.cpp")
while IFS= read -r source; do SRCS+=("$source"); done < <(find "$GEN" -name '*.cpp' | LC_ALL=C sort)
# binder_stability.h is the Android 13 platform header from frameworks/native
# (583dd3a83a7a969dd765b41c494468145bd1b4d9); it is not in the public NDK.
CXXFLAGS=(
  -std=c++17 -O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2
  -fvisibility=hidden -fvisibility-inlines-hidden -fno-rtti
  "-ffile-prefix-map=$HAL=android/hardware/drm/widevine"
  "-fmacro-prefix-map=$HAL=android/hardware/drm/widevine"
  "-ffile-prefix-map=$SDK=android-sdk"
  "-fmacro-prefix-map=$SDK=android-sdk"
  -DBINDER_STABILITY_SUPPORT -ffunction-sections -fdata-sections
  --sysroot="$SYSROOT" -I"$GEN" -I"$HAL/include"
)
LDFLAGS=(
  -L"$SYSROOT/usr/lib/aarch64-linux-android/33" "$LIBBINDER" -llog -static-libstdc++
  -Wl,-z,max-page-size=16384,-z,defs,--gc-sections,--exclude-libs,ALL,-s,-z,relro,-z,now
)
xenoid_compile_link "$CXX" "$OUT" "${XENOID_BUILD_JOBS:-1}"
chmod 0755 "$OUT"

BIN_STRINGS="$(LC_ALL=C strings "$OUT")"
for marker in xenoid mock replay "/""Users/" "/""home/"; do
  if grep -Fi -- "$marker" <<<"$BIN_STRINGS" >/dev/null; then
    printf 'DRM HAL artifact contains prohibited marker: %s\n' "$marker" >&2
    exit 1
  fi
done

printf '%s\n' "$OUT"
