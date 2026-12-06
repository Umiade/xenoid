#!/usr/bin/env bash
# Build the frozen Android 13 GNSS V2 NDK service for arm64.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAL="$ROOT/native/xenoid-gnsshal"
ARCH="${1:-arm64}"
source "$ROOT/scripts/android-sdk-root.sh"
SDK="$(xenoid_android_sdk_root)"
AIDL_BIN="$SDK/build-tools/35.0.0/aidl"
[[ -x "$AIDL_BIN" ]] || { echo 'Android build-tools 35 aidl not found' >&2; exit 1; }
case "$ARCH" in
  arm64) TOOL=aarch64-linux-android33-clang++; TRIPLE=aarch64-linux-android ;;
  x86_64) TOOL=x86_64-linux-android33-clang++; TRIPLE=x86_64-linux-android ;;
  *) echo 'unsupported GNSS architecture' >&2; exit 1 ;;
esac
NDK="$(xenoid_ndk_require "$SDK")"
PRE="$(xenoid_ndk_prebuilt "$NDK")"
[[ -f "$PRE/sysroot/usr/include/android/binder_enums.h" ]] || {
  printf 'Android NDK %s lacks binder_enums.h; use pinned NDK %s\n' "$NDK" "$(xenoid_ndk_version)" >&2; exit 1;
}
CXX="$PRE/bin/$TOOL"
[[ -x "$CXX" ]] || { echo 'GNSS NDK compiler not found' >&2; exit 1; }
GEN="$HAL/gen"
rm -rf "$GEN"
mkdir -p "$GEN"
source "$ROOT/scripts/hal-build-lib.sh"
gnss_aidl_package() {
  case "$1" in
    */android/hardware/gnss/*) echo '--version 2 --hash fc957f1d3d261d065ff5e5415f2d21caa79c310f' ;;
    *) echo 'unknown GNSS AIDL package' >&2; return 1 ;;
  esac
}
find "$HAL/aidl" -name '*.aidl' -print0 | LC_ALL=C sort -z \
  | xenoid_aidl_generate "$AIDL_BIN" "$GEN" gnss_aidl_package \
      --lang=ndk --structured --stability=vintf --min_sdk_version=33 -I"$HAL/aidl"
python3 "$ROOT/scripts/sanitize-aidl-output.py" "$GEN"
LIBBINDER="$("$ROOT/scripts/platform-libs.sh" libbinder_ndk.so)"
SRCS=("$HAL/gnss_service.cpp" "$HAL/gnss_model.cpp")
while IFS= read -r source; do SRCS+=("$source"); done < <(find "$GEN" -name '*.cpp' | LC_ALL=C sort)
CXXFLAGS=(
  -std=c++17 -O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2
  -fvisibility=hidden -fvisibility-inlines-hidden -fno-rtti -ffunction-sections -fdata-sections
  "-ffile-prefix-map=$HAL=android/hardware/gnss/default" "-fmacro-prefix-map=$HAL=android/hardware/gnss/default"
  "-ffile-prefix-map=$SDK=android-sdk" "-fmacro-prefix-map=$SDK=android-sdk"
  --sysroot="$PRE/sysroot" -I"$GEN"
)
LDFLAGS=(
  -L"$PRE/sysroot/usr/lib/$TRIPLE/33" "$LIBBINDER" -llog -static-libstdc++
  -Wl,-z,defs,--gc-sections,--exclude-libs,ALL,-s,-z,relro,-z,now
)
OUTPUT="$HAL/android.hardware.gnss-service.raven"
xenoid_compile_link "$CXX" "$OUTPUT" "${XENOID_BUILD_JOBS:-1}"
chmod 0755 "$OUTPUT"
printf '%s\n' "$OUTPUT"
