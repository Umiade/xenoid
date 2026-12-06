#!/usr/bin/env bash
# Stage, publish, install, or maintenance-unload the shared kernel module.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; SRC="$ROOT/native/xenoid-kmod"
if [[ ! "${XENOID_SHARED_PROTECTION_CAPABILITY:-}" =~ ^[0-9a-f]{64}$ ]]; then exec python3 "$ROOT/scripts/with-shared-protection-lock.py" "$0" "$@"; fi
MODE=""; SSH_TARGET=""; SSH_PORT=""; INPUT_DIGEST=""; ARTIFACT_SHA=""; ROLLBACK_INPUT=""; ROLLBACK_SHA=""; TRANSACTION=""; ACTION=stage; MAINTENANCE=0; DRY=0
while [[ $# -gt 0 ]]; do case "$1" in
  --colima) MODE=colima; shift;; --local) MODE=local; shift;; --ssh) MODE=ssh; SSH_TARGET="${2:-}"; shift 2;; --ssh-port) SSH_PORT="${2:-}"; shift 2;;
  --input-digest) INPUT_DIGEST="${2:-}"; shift 2;; --artifact-sha256) ARTIFACT_SHA="${2:-}"; shift 2;; --rollback-input-digest) ROLLBACK_INPUT="${2:-}"; shift 2;; --rollback-artifact-sha256) ROLLBACK_SHA="${2:-}"; shift 2;; --transaction) TRANSACTION="${2:-}"; shift 2;;
  --build-only|--stage-only) ACTION=stage; shift;; --publish-staged) ACTION=publish; shift;; --install) ACTION=install; shift;; --unload) ACTION=unload; shift;; --maintenance) MAINTENANCE=1; shift;; --dry-run) DRY=1; shift;;
  *) echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2;; esac; done
[[ -n "$MODE" ]] || { [[ "$(uname -s)" == Darwin ]] && MODE=colima || MODE=local; }; [[ "$MODE" != ssh || -n "$SSH_TARGET" ]] || { echo '{"ok":false,"error":"shared_protection_engine_unavailable"}'; exit 2; }
if [[ "$ACTION" != unload ]]; then [[ "$INPUT_DIGEST" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_manager_required"}'; exit 2; }; fi
if [[ "$ACTION" =~ ^(stage|publish)$ ]]; then [[ "$TRANSACTION" =~ ^[0-9a-f]{32}$ ]] || { echo '{"ok":false,"error":"shared_protection_manager_required"}'; exit 2; }; fi
if [[ "$ACTION" =~ ^(publish|install)$ ]]; then [[ "$ARTIFACT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 2; }; fi
[[ -z "$ROLLBACK_INPUT" || "$ROLLBACK_INPUT" =~ ^[0-9a-f]{64}$ ]]; [[ -z "$ROLLBACK_SHA" || "$ROLLBACK_SHA" =~ ^[0-9a-f]{64}$ ]]
SSH=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new); [[ -z "$SSH_PORT" ]] || SSH+=(-p "$SSH_PORT"); [[ -z "$SSH_TARGET" ]] || SSH+=("$SSH_TARGET")
WATCHDOG='cap=$1; shift; parent=$PPID; target=$$; (trap "" TERM; while kill -0 "$parent" 2>/dev/null && sudo -n test -f "$cap" 2>/dev/null; do sleep 0.1; done; kill -TERM -- -"$target" 2>/dev/null || true; sleep 5; kill -KILL -- -"$target" 2>/dev/null || true) & watcher=$!; set +e; "$@"; rc=$?; set -e; kill -KILL "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; exit "$rc"'
host() { case "$MODE" in colima) colima ssh -- setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@";; ssh) local c; printf -v c '%q ' setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@"; "${SSH[@]}" "$c";; local) setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@";; esac; }; host_root() { host sudo -n "$@"; }
CAP="${XENOID_SHARED_PROTECTION_CAPABILITY:-}"; CAP_PATH="/run/xenoid/shared-protection-capabilities/$CAP"; [[ "$CAP" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_lock_lost"}'; exit 1; }
active_count() { host_root sh -c "command -v docker >/dev/null 2>&1 && docker ps -q --filter label=dev.xenoid.owner=xenoid | wc -l" | tr -d ' '; }
loaded_build_id() { host_root sh -c "od -An -tx1 /sys/module/xenoid_kmod/notes/.note.gnu.build-id 2>/dev/null | tr -d ' \n' | tail -c 40"; }
require_zero_active() { local n; n="$(active_count)" || { echo '{"ok":false,"error":"shared_protection_ownership_ambiguous"}'; exit 1; }; [[ "$n" == 0 ]] || { echo '{"ok":false,"error":"shared_protection_in_use"}'; exit 1; }; }
BASE=/var/lib/xenoid/shared-protection; STAGE_PARENT="$BASE/staging/kmod"; STAGE="$STAGE_PARENT/$TRANSACTION"; STAGED="$STAGE/xenoid_kmod.ko"; BUILD_PARENT="$BASE/build/kmod"; BUILD="$BUILD_PARENT/$INPUT_DIGEST"; BUILD_OUTPUT="$BUILD/xenoid_kmod.ko"; ARTIFACT_DIR="$BASE/artifacts/kmod/$INPUT_DIGEST"; ARTIFACT="$ARTIFACT_DIR/xenoid_kmod.ko"
safe_dir() { local p="$1" mode="$2" expected="${2#0}"; if host_root test -e "$p"; then host_root test -d "$p" && host_root test ! -L "$p" && [[ "$(host_root stat -c '%u:%g:%a' "$p")" == "0:0:$expected" ]]; else host_root install -d -o root -g root -m "$mode" "$p"; fi; }
host_root sh -c '
set -eu
cap=$1; shift
test -f "$cap" && test ! -L "$cap" && test "$(stat -c "%u:%g:%a:%h" "$cap")" = 0:0:600:1 || exit 2
safe_dir() {
  p=$1; mode=$2
  if [ -e "$p" ] || [ -L "$p" ]; then
    test -d "$p" && test ! -L "$p" && test "$(stat -c "%u:%g:%a" "$p")" = "0:0:$mode"
  else
    install -d -o root -g root -m "$mode" "$p"
  fi
}
safe_dir /var/lib/xenoid 755
for directory do safe_dir "$directory" 700; done
' xenoid-protection-prepare "$CAP_PATH" "$BASE" "$BASE/staging" "$STAGE_PARENT" "$BASE/build" "$BUILD_PARENT" || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
if [[ "$DRY" == 1 ]]; then printf '{"ok":true,"schema":"dev.xenoid.protection-build/v1","component":"kmod","action":"%s","dryRun":true}\n' "$ACTION"; exit 0; fi
if [[ "$ACTION" == unload ]]; then [[ "$MAINTENANCE" == 1 ]] || { echo '{"ok":false,"error":"shared_protection_maintenance_required"}'; exit 2; }; require_zero_active; host_root rmmod xenoid_kmod 2>/dev/null || true; host test ! -d /sys/module/xenoid_kmod || { echo '{"ok":false,"error":"shared_protection_unload_unverified"}'; exit 1; }; echo '{"ok":true,"schema":"dev.xenoid.protection-deploy/v1","component":"kmod","loaded":false}'; exit 0; fi
if [[ "$ACTION" == stage ]]; then
  host_root test ! -e "$STAGE" || { echo '{"ok":false,"error":"shared_protection_staging_conflict"}'; exit 1; }
  if host_root test -e "$BUILD"; then
    host_root test -d "$BUILD" && host_root test ! -L "$BUILD" && [[ "$(host_root stat -c '%u:%g:%a' "$BUILD")" == 0:0:700 ]] || { echo '{"ok":false,"error":"shared_protection_staging_conflict"}'; exit 1; }
    host_root rm -rf --one-file-system "$BUILD"
  fi
  host_root install -d -o root -g root -m 0700 "$STAGE" "$BUILD"
  tar -C "$SRC" -cf - Makefile xenoid_kmod.c xenoid_telemetry.h xenoid_dirent.h | host_root sh -c '
    set -eu
    umask 077
    tar -xf - --no-same-owner -C "$1" Makefile xenoid_kmod.c xenoid_telemetry.h xenoid_dirent.h
    chmod 0600 "$1/Makefile" "$1/xenoid_kmod.c" "$1/xenoid_telemetry.h" "$1/xenoid_dirent.h"
  ' xenoid-protection-sources "$BUILD"
  # A VM kernel upgrade leaves /lib/modules/$(uname -r)/build missing until the
  # matching headers package is installed; install it on apt-managed engine
  # hosts (colima VM, ssh targets) the same way ensure_binder installs
  # linux-modules-extra. Local Linux hosts keep managing their own headers.
  if [[ "$MODE" != local ]] && ! host_root test -d "/lib/modules/$(host uname -r)/build"; then
    host_root sh -c 'apt-get update -qq && apt-get install -y -qq "linux-headers-$(uname -r)"' >&2 || { echo '{"ok":false,"error":"shared_protection_kmod_headers_unavailable"}'; exit 1; }
    host_root test -d "/lib/modules/$(host uname -r)/build" || { echo '{"ok":false,"error":"shared_protection_kmod_headers_unavailable"}'; exit 1; }
  fi
  host_root sh -c "cd '$BUILD' && SOURCE_DATE_EPOCH=0 KBUILD_BUILD_TIMESTAMP='1970-01-01 00:00:00 +0000' KBUILD_BUILD_USER=xenoid KBUILD_BUILD_HOST=xenoid make KCFLAGS='-fdebug-prefix-map=$BUILD=. -ffile-prefix-map=$BUILD=. -fmacro-prefix-map=$BUILD=.'" >&2 || { echo '{"ok":false,"error":"shared_protection_kmod_build_failed"}'; exit 1; }
  host_root test -f "$BUILD_OUTPUT" && host_root test ! -L "$BUILD_OUTPUT" || { echo '{"ok":false,"error":"shared_protection_kmod_build_failed"}'; exit 1; }
  host_root install -o root -g root -m 0600 "$BUILD_OUTPUT" "$STAGED"
  host_root rm -rf --one-file-system "$BUILD"; host_root sync -f "$BUILD_PARENT"
  SHA="$(host_root sha256sum "$STAGED" | cut -d ' ' -f 1)"; BUILD_ID="$(host_root sh -c "readelf -n '$STAGED' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$SHA" =~ ^[0-9a-f]{64}$ && "$BUILD_ID" =~ ^[0-9a-f]{40}$ && "$(host_root stat -c '%u:%g:%a:%h' "$STAGED")" == 0:0:600:1 ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
  printf '{"ok":true,"schema":"dev.xenoid.protection-build/v1","component":"kmod","inputDigest":"%s","transaction":"%s","artifactSha256":"%s","buildId":"%s","staged":true}\n' "$INPUT_DIGEST" "$TRANSACTION" "$SHA" "$BUILD_ID"; exit 0
fi
if [[ "$ACTION" == publish ]]; then
  safe_dir "$BASE/artifacts" 0700; safe_dir "$BASE/artifacts/kmod" 0700; safe_dir "$ARTIFACT_DIR" 0700
  STAGED_BUILD_ID="$(host_root sh -c "readelf -n '$STAGED' | awk '/Build ID:/ {print \$3; exit}'")"; host_root test -f "$STAGED" && host_root test ! -L "$STAGED" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$STAGED")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$STAGED" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] && [[ "$STAGED_BUILD_ID" =~ ^[0-9a-f]{40}$ ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
  if host_root test -e "$ARTIFACT"; then host_root test -f "$ARTIFACT" && host_root test ! -L "$ARTIFACT" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$ARTIFACT")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$ARTIFACT" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_conflict"}'; exit 1; }; else TEMP="$ARTIFACT_DIR/.module-$TRANSACTION.tmp"; host_root test ! -e "$TEMP"; host_root install -o root -g root -m 0600 "$STAGED" "$TEMP"; [[ "$(host_root sha256sum "$TEMP" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] || { host_root rm -f "$TEMP"; echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }; host_root sync -f "$TEMP"; host_root mv -n "$TEMP" "$ARTIFACT" || true; host_root rm -f "$TEMP"; fi
  FINAL_BUILD_ID="$(host_root sh -c "readelf -n '$ARTIFACT' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$(host_root sha256sum "$ARTIFACT" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" && "$FINAL_BUILD_ID" == "$STAGED_BUILD_ID" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }; host_root rm -rf --one-file-system "$STAGE"; host_root sync -f "$ARTIFACT_DIR"; printf '{"ok":true,"schema":"dev.xenoid.protection-build/v1","component":"kmod","inputDigest":"%s","artifactSha256":"%s","buildId":"%s","published":true}\n' "$INPUT_DIGEST" "$ARTIFACT_SHA" "$FINAL_BUILD_ID"; exit 0
fi
require_zero_active; host_root test -f "$ARTIFACT" && host_root test ! -L "$ARTIFACT" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$ARTIFACT")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$ARTIFACT" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }; ARTIFACT_BUILD_ID="$(host_root sh -c "readelf -n '$ARTIFACT' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$ARTIFACT_BUILD_ID" =~ ^[0-9a-f]{40}$ ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
CURRENT="$(host_root sh -c 'cat /sys/module/xenoid_kmod/parameters/deployment_digest 2>/dev/null || true')"; CURRENT_ARTIFACT="$(host_root sh -c 'cat /sys/module/xenoid_kmod/parameters/artifact_digest 2>/dev/null || true')"; CURRENT_BUILD_ID="$(loaded_build_id || true)"; if [[ "$CURRENT" == "$INPUT_DIGEST" && "$CURRENT_ARTIFACT" == "$ARTIFACT_SHA" && "$CURRENT_BUILD_ID" == "$ARTIFACT_BUILD_ID" ]]; then printf '{"ok":true,"schema":"dev.xenoid.protection-deploy/v1","component":"kmod","deploymentDigest":"%s","artifactSha256":"%s","buildId":"%s","reused":true}\n' "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID"; exit 0; fi
ROLLBACK=""; ROLLBACK_BUILD_ID=""; if host test -d /sys/module/xenoid_kmod; then [[ "$ROLLBACK_INPUT" =~ ^[0-9a-f]{64}$ && "$ROLLBACK_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }; ROLLBACK="$BASE/artifacts/kmod/$ROLLBACK_INPUT/xenoid_kmod.ko"; host_root test -f "$ROLLBACK" && host_root test ! -L "$ROLLBACK" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$ROLLBACK")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$ROLLBACK" | cut -d ' ' -f 1)" == "$ROLLBACK_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }; ROLLBACK_BUILD_ID="$(host_root sh -c "readelf -n '$ROLLBACK' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$ROLLBACK_BUILD_ID" =~ ^[0-9a-f]{40}$ ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }; fi
SYM="$(host_root sh -c "awk '\$3 ~ /^vfs_statfs([.]|$)/ {print \$3; exit}' /proc/kallsyms")"; [[ -n "$SYM" ]] || SYM=vfs_statfs; host_root rmmod xenoid_kmod 2>/dev/null || true
if host_root insmod "$ARTIFACT" "statfs_symbol=$SYM" "deployment_digest=$INPUT_DIGEST" "artifact_digest=$ARTIFACT_SHA" && [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/deployment_digest)" == "$INPUT_DIGEST" ]] && [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/artifact_digest)" == "$ARTIFACT_SHA" ]] && [[ "$(loaded_build_id)" == "$ARTIFACT_BUILD_ID" ]] && host test -r /sys/fs/selinux/enforce && host test -r /sys/fs/selinux/policyvers; then printf '{"ok":true,"schema":"dev.xenoid.protection-deploy/v1","component":"kmod","deploymentDigest":"%s","artifactSha256":"%s","buildId":"%s","reused":false}\n' "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID"; exit 0; fi
host_root rmmod xenoid_kmod 2>/dev/null || true; if [[ -n "$ROLLBACK" ]] && host_root insmod "$ROLLBACK" "statfs_symbol=$SYM" "deployment_digest=$ROLLBACK_INPUT" "artifact_digest=$ROLLBACK_SHA" && [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/deployment_digest)" == "$ROLLBACK_INPUT" ]] && [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/artifact_digest)" == "$ROLLBACK_SHA" ]] && [[ "$(loaded_build_id)" == "$ROLLBACK_BUILD_ID" ]] && host test -r /sys/fs/selinux/enforce && host test -r /sys/fs/selinux/policyvers; then echo '{"ok":false,"error":"shared_protection_kmod_replacement_failed","rollbackVerified":true}'; else echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; fi; exit 1
