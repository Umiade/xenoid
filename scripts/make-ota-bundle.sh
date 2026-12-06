#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION=""
CHANNEL="${XENOID_OTA_CHANNEL:-stable}"
MIN_RUNTIME_SCHEMA="${XENOID_OTA_MIN_RUNTIME_SCHEMA:-1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --channel)
      [[ $# -ge 2 ]] || { echo "ota_channel_invalid" >&2; exit 64; }
      CHANNEL="$2"
      shift 2
      ;;
    --min-runtime-schema)
      [[ $# -ge 2 ]] || { echo "ota_runtime_schema_invalid" >&2; exit 64; }
      MIN_RUNTIME_SCHEMA="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    --*)
      echo "ota_argument_invalid" >&2
      exit 64
      ;;
    *)
      if [[ -z "$VERSION" ]]; then
        VERSION="$1"
        shift
      else
        echo "ota_argument_invalid" >&2
        exit 64
      fi
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  VERSION="$(PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" python3 -c 'import xenoid; print(xenoid.__version__)')"
fi
if [[ ${#VERSION} -gt 64 || ! "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "release_version_invalid" >&2
  exit 64
fi
if [[ ${#CHANNEL} -gt 32 || ! "$CHANNEL" =~ ^[a-z0-9][a-z0-9._-]*$ ]]; then
  echo "ota_channel_invalid" >&2
  exit 64
fi
if [[ ! "$MIN_RUNTIME_SCHEMA" =~ ^[1-9][0-9]*$ ]]; then
  echo "ota_runtime_schema_invalid" >&2
  exit 64
fi

ARTIFACT_ROOT="${XENOID_ARTIFACT_ROOT:-}"
if [[ -z "$ARTIFACT_ROOT" || ! -d "$ARTIFACT_ROOT" || -L "$ARTIFACT_ROOT" ]]; then
  echo "artifact_snapshot_invalid" >&2
  exit 1
fi

OTA_ROOT="${XENOID_OTA_OUTPUT_ROOT:-${XENOID_OTA_OUTPUT_DIR:-$ROOT/dist/ota}}"
mkdir -p "$OTA_ROOT"
STAGE="$(mktemp -d "$OTA_ROOT/.ota-stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
DIST="$STAGE/xenoid-$VERSION"
BUNDLE="$OTA_ROOT/xenoid-$VERSION.tar.gz"
mkdir -p "$DIST/payload"

DAEMON_APK="$ARTIFACT_ROOT/daemon/app/build/outputs/apk/debug/app-debug.apk"
ROOTD_BIN="$ARTIFACT_ROOT/native/xenoid-rootd/xenoid-rootd-arm64"
SHIM_ARM64="$ARTIFACT_ROOT/native/xenoid-shim/libxenoid_shim-arm64.so"
INPUT_HELPER="$ARTIFACT_ROOT/native/xenoid-input/xenoid-input"
HIDE_HELPER="$ARTIFACT_ROOT/native/xenoid-hide/xenoid-hide"
PROFILE_HELPER="$ARTIFACT_ROOT/native/xenoid-profile/xenoid-profile"
NETCTL_HELPER="$ARTIFACT_ROOT/native/xenoid-netctl/xenoid-netctl"

for artifact in \
  "$DAEMON_APK" "$ROOTD_BIN" "$SHIM_ARM64" "$INPUT_HELPER" \
  "$HIDE_HELPER" "$PROFILE_HELPER" "$NETCTL_HELPER"; do
  if [[ ! -f "$artifact" || -L "$artifact" ]]; then
    echo "artifact_snapshot_invalid" >&2
    exit 1
  fi
done

install -m 0644 "$DAEMON_APK" "$DIST/payload/xenoid-daemon.apk"
install -m 0755 "$ROOTD_BIN" "$DIST/payload/xenoid-rootd-arm64"
install -m 0644 "$SHIM_ARM64" "$DIST/payload/libxenoid_shim-arm64.so"
install -m 0755 "$INPUT_HELPER" "$DIST/payload/xenoid-input"
install -m 0755 "$HIDE_HELPER" "$DIST/payload/xenoid-hide-helper"
install -m 0755 "$PROFILE_HELPER" "$DIST/payload/xenoid-profile-helper"
install -m 0755 "$NETCTL_HELPER" "$DIST/payload/xenoid-netctl"

PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m xenoid.ota manifest \
  --staging-root "$DIST" \
  --version "$VERSION" \
  --channel "$CHANNEL" \
  --min-runtime-schema "$MIN_RUNTIME_SCHEMA" \
  --source-date-epoch "${SOURCE_DATE_EPOCH:-0}"

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" \
  python3 "$ROOT/scripts/canonical-tar.py" "$DIST" "$BUNDLE"
printf '%s\n' "$BUNDLE"
