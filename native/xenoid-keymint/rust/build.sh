#!/usr/bin/env bash
# Build libteesim_km.a for one Android ABI.
#
# The crate is a static library that resolves BoringSSL at runtime inside the
# KeyMint service process, so the build needs only BoringSSL's headers
# (openssl-sys bindgens the FFI from them) — no libcrypto.so of any ABI.
# Configure via environment:
#   NDK_HOME   Android NDK (default: pinned $XENOID_NDK_VERSION, else
#              27.2.12479018, under $ANDROID_HOME/ndk)
#   ABI        Android ABI (default: arm64-v8a)
#   API        platform level (default: 29)
#   BORINGSSL  BoringSSL headers dir (default: ../.deps/boringssl)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
source "$REPO_ROOT/scripts/android-sdk-root.sh"
ABI="${ABI:-arm64-v8a}"
API="${API:-29}"

case "$ABI" in
  arm64-v8a)   TRIPLE=aarch64-linux-android ;;
  armeabi-v7a) TRIPLE=armv7-linux-androideabi ;;
  x86_64)      TRIPLE=x86_64-linux-android ;;
  x86)         TRIPLE=i686-linux-android ;;
  *) echo "unknown ABI: $ABI" >&2; exit 1 ;;
esac
ENVPREFIX="$(echo "$TRIPLE" | tr '[:lower:]-' '[:upper:]_')"

if [ -z "${NDK_HOME:-}" ]; then
  NDK_HOME="$(xenoid_ndk_require "$(xenoid_android_sdk_root)")" || exit 1
fi
[ -d "$NDK_HOME" ] || { echo "NDK not found; set NDK_HOME" >&2; exit 1; }
# Set every NDK variable cargo-ndk consults to the one NDK we resolved, so it neither warns about a
# mismatch nor silently falls back to a different preinstalled NDK (CI runners preset ANDROID_NDK_ROOT).
export ANDROID_NDK_HOME="$NDK_HOME" ANDROID_NDK_ROOT="$NDK_HOME" ANDROID_NDK="$NDK_HOME"

BORINGSSL="${BORINGSSL:-$ROOT/.deps/boringssl}"
if [ ! -f "$BORINGSSL/include/openssl/base.h" ]; then
  echo "BoringSSL headers missing; run scripts/fetch-keymint-deps.sh" >&2
  exit 1
fi

if [ -z "${LIBCLANG_PATH:-}" ]; then
  for p in /usr/lib /usr/lib64 /usr/lib/llvm/lib /usr/lib/x86_64-linux-gnu; do
    [ -e "$p/libclang.so" ] && export LIBCLANG_PATH="$p" && break
  done
fi

# Point openssl-sys straight at the BoringSSL headers so it neither vendors OpenSSL
# nor probes the host. The static library records a link directive for libcrypto
# but never links it; the service binary leaves it to runtime.
export OPENSSL_NO_VENDOR=1
export "${ENVPREFIX}_OPENSSL_INCLUDE_DIR=$BORINGSSL/include"
export "${ENVPREFIX}_OPENSSL_LIB_DIR=$BORINGSSL"
export "${ENVPREFIX}_OPENSSL_STATIC=0"
export "${ENVPREFIX}_OPENSSL_LIBS=crypto"

export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export ZERO_AR_DATE="${ZERO_AR_DATE:-1}"
if [ -z "${RUSTFLAGS:-}" ]; then
  export RUSTFLAGS="--remap-path-prefix=$HOME=.home --remap-path-prefix=$ROOT=keymint"
fi

cd "$HERE"
# cargo-ndk >= 4 sets bindgen's NDK-sysroot clang args (BINDGEN_EXTRA_CLANG_ARGS_*) by default; older
# 3.x needs an explicit --bindgen to do the same. openssl-sys bindgens the BoringSSL FFI, so it must
# see those args either way — detect which cargo-ndk is installed and pass the flag only when it exists.
BINDGEN=()
if cargo ndk --help 2>/dev/null | grep -q -- '--bindgen'; then BINDGEN=(--bindgen); fi

# `build.sh clippy` type-checks the crate with clippy instead of building the .a,
# enforcing its cast lints (capi's conversion functions deny them). It runs under
# the same NDK/BoringSSL env as a build, so it checks the exact target the
# interceptor ships for. Any other/absent argument builds the static library.
CARGO_CMD="${1:-build}"
TARGET_RELEASE_DIR="$HERE/target/$TRIPLE/release"
TA_STATE_FILE="$TARGET_RELEASE_DIR/.xenoid-keymint-ta-state.json"
MANAGED_DEP_STATE="$ROOT/.deps/keymint/.xenoid-managed-state.json"

# The fetch owner hashes the upstream pin and every patch, verifies the managed
# state, and atomically stages a new generation only when those inputs change.
# Its lock stays held while we check the TA state stamp and run Cargo, so warm
# builds always recompile patched TA crates whenever the managed dep changes.
TA_RUNNER='
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

cargo_cmd, abi, api, triple = sys.argv[1:5]
managed_path = Path(sys.argv[5])
stamp_path = Path(sys.argv[6])
release_dir = Path(sys.argv[7])
bindgen_flags = sys.argv[8:]

managed = json.loads(managed_path.read_text(encoding="utf-8"))
expected = {
    "abi": abi,
    "api": api,
    "pin": managed["pin"],
    "patchSha256": managed["patchSha256"],
    "indexSha256": managed["indexSha256"],
    "worktreeSha256": managed.get("worktreeSha256", ""),
    "rustflagsSha256": hashlib.sha256(os.environ.get("RUSTFLAGS", "").encode("utf-8")).hexdigest(),
}
expected_bytes = (json.dumps(expected, sort_keys=True) + "\n").encode("utf-8")

if cargo_cmd == "build":
    stale = not stamp_path.is_file() or stamp_path.read_bytes() != expected_bytes
    if stale:
        if stamp_path.exists() or stamp_path.is_symlink():
            stamp_path.unlink()
        if release_dir.is_dir():
            subprocess.run(
                ["cargo", "clean", "--release", "--target", triple,
                 "-p", "teesim-km", "-p", "kmr-ta", "-p", "kmr-crypto-boring",
                 "-p", "kmr-common", "-p", "kmr-wire"],
                check=True,
            )
            subprocess.run(
                ["cargo", "clean", "--release", "-p", "kmr-derive"],
                check=True,
            )

res = subprocess.run(
    ["cargo", "ndk", "-t", abi, "--platform", api, *bindgen_flags,
     cargo_cmd, "--release", "-p", "teesim-km"],
)
if res.returncode != 0:
    raise SystemExit(res.returncode)

if cargo_cmd == "build":
    release_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ta-state.", dir=release_dir)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(expected_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, stamp_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
'
bash "$REPO_ROOT/scripts/fetch-keymint-deps.sh" --keymint-only -- \
  python3 -c "$TA_RUNNER" "$CARGO_CMD" "$ABI" "$API" "$TRIPLE" \
  "$MANAGED_DEP_STATE" "$TA_STATE_FILE" "$TARGET_RELEASE_DIR" "${BINDGEN[@]}"

if [ "$CARGO_CMD" = build ]; then
  echo "Output: $HERE/target/$TRIPLE/release/libteesim_km.a"
fi
