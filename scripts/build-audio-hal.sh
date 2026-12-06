#!/usr/bin/env bash
# Build the Android 13 legacy primary audio HAL using only pinned NDK libraries.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HAL="$ROOT/native/xenoid-audiohal"
ARCH="${1:-arm64}"
API=29
if [[ "$ARCH" != arm64 ]]; then
  printf 'unsupported architecture %q (expected arm64)\n' "$ARCH" >&2
  exit 2
fi
if [[ $# -gt 2 ]]; then
  printf 'usage: %s [arm64 [output-path]]\n' "$0" >&2
  exit 2
fi
source "$ROOT/scripts/android-sdk-root.sh"
SDK="$(xenoid_android_sdk_root)"
NDK="$(xenoid_ndk_require "$SDK")"
PREBUILT="$(xenoid_ndk_prebuilt "$NDK")" || {
  printf 'no compatible Android NDK prebuilt under %s\n' "$NDK" >&2
  exit 1
}
CC="$PREBUILT/bin/aarch64-linux-android${API}-clang"
STRIP="$PREBUILT/bin/llvm-strip"
[[ -x "$CC" && -x "$STRIP" ]] || {
  printf 'Android NDK does not provide ARM64 clang and llvm-strip\n' >&2
  exit 1
}
OUTPUT="${2:-$HAL/audio.primary.raven.so}"
TEMP="$OUTPUT.tmp.$$"
trap 'rm -f "$TEMP"' EXIT
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
  -ffunction-sections -fdata-sections -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -ffile-prefix-map="$ROOT"=. -fdebug-prefix-map="$ROOT"=. \
  -shared -Wl,-soname,audio.primary.raven.so -Wl,--gc-sections \
  -Wl,--exclude-libs,ALL -Wl,-z,defs -Wl,-z,relro -Wl,-z,now \
  "$HAL/audio_hw.c" -lm -o "$TEMP"
"$STRIP" --strip-unneeded "$TEMP"
chmod 0755 "$TEMP"
mv -f "$TEMP" "$OUTPUT"
trap - EXIT
printf '%s\n' "$OUTPUT"
