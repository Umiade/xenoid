#!/usr/bin/env bash
# Stage, prove, atomically activate, manage runtime scopes, inspect, or maintenance-unload eBPF (v2).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ ! "${XENOID_SHARED_PROTECTION_CAPABILITY:-}" =~ ^[0-9a-f]{64}$ ]]; then
  exec python3 "$ROOT/runtime/engine/with-shared-protection-lock.py" "$0" "$@"
fi
MODE=""
COLIMA_PROFILE=""
SSH_TARGET=""
SSH_PORT=""
INPUT_DIGEST=""
ARTIFACT_SHA=""
TRANSACTION=""
NETNS_INUM=""
CONTAINER_ID=""
ACTION=""
MAINTENANCE=0
PRESERVE_RECORD=0
DRY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --colima) MODE=colima; shift ;;
    --colima-profile) COLIMA_PROFILE="${2:-}"; shift 2 ;;
    --local) MODE=local; shift ;;
    --ssh) MODE=ssh; SSH_TARGET="${2:-}"; shift 2 ;;
    --ssh-port) SSH_PORT="${2:-}"; shift 2 ;;
    --input-digest) INPUT_DIGEST="${2:-}"; shift 2 ;;
    --artifact-sha256) ARTIFACT_SHA="${2:-}"; shift 2 ;;
    --transaction) TRANSACTION="${2:-}"; shift 2 ;;
    --netns-inum) NETNS_INUM="${2:-}"; shift 2 ;;
    --container-id) CONTAINER_ID="${2:-}"; shift 2 ;;
    --maintenance) MAINTENANCE=1; shift ;;
    --preserve-record) PRESERVE_RECORD=1; shift ;;
    --dry-run) DRY=1; shift ;;
    stage|prove|activate|discard|load|register-scope|unregister-scope|status|unload) ACTION="$1"; shift ;;
    *) echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2 ;;
  esac
done
[[ -n "$ACTION" ]] || ACTION=status
[[ -n "$MODE" ]] || { [[ "$(uname -s)" == Darwin ]] && MODE=colima || MODE=local; }
[[ "$MODE" != ssh || -n "$SSH_TARGET" ]] || { echo '{"ok":false,"error":"shared_protection_engine_unavailable"}'; exit 2; }
case "$ACTION" in
  stage|prove|activate|load)
    [[ "$INPUT_DIGEST" =~ ^[0-9a-f]{64}$ && "$ARTIFACT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_manager_required"}'; exit 2; }
    ;;
  register-scope)
    [[ "$NETNS_INUM" =~ ^[1-9][0-9]*$ && "$CONTAINER_ID" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2; }
    ;;
  unregister-scope)
    [[ "$CONTAINER_ID" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2; }
    ;;
  discard|unload)
    [[ -z "$INPUT_DIGEST" || "$INPUT_DIGEST" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2; }
    [[ -z "$ARTIFACT_SHA" || "$ARTIFACT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2; }
    ;;
esac
case "$ACTION" in
  stage|prove|activate|discard)
    [[ "$TRANSACTION" =~ ^[0-9a-f]{32}$ ]] || { echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2; }
    ;;
esac
SSH=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
[[ -z "$SSH_PORT" ]] || SSH+=(-p "$SSH_PORT")
[[ -z "$SSH_TARGET" ]] || SSH+=("$SSH_TARGET")
COLIMA=(colima)
[[ -z "$COLIMA_PROFILE" ]] || COLIMA+=(--profile "$COLIMA_PROFILE")
WATCHDOG='cap=$1; shift; parent=$PPID; target=$$; (trap "" TERM; while kill -0 "$parent" 2>/dev/null && sudo -n test -f "$cap" 2>/dev/null; do sleep 0.1; done; kill -TERM -- -"$target" 2>/dev/null || true; sleep 5; kill -KILL -- -"$target" 2>/dev/null || true) & watcher=$!; set +e; "$@"; rc=$?; set -e; kill -KILL "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; exit "$rc"'
host() {
  case "$MODE" in
    colima) "${COLIMA[@]}" ssh -- setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@" ;;
    ssh) local command; printf -v command '%q ' setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@"; "${SSH[@]}" "$command" ;;
    local) setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@" ;;
  esac
}
host_root() { host sudo -n "$@"; }
CAP="${XENOID_SHARED_PROTECTION_CAPABILITY:-}"
CAP_PATH="/run/xenoid/shared-protection-capabilities/$CAP"
[[ "$CAP" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_lock_lost"}'; exit 1; }
CURRENT_DIR=/var/lib/xenoid/shared-protection/current
CURRENT_LOADER="$CURRENT_DIR/xenoid-ebpf-loader"
ARTIFACT="$CURRENT_LOADER"
case "$ACTION" in
  stage|prove|discard|activate|load)
    if [[ -n "$INPUT_DIGEST" ]]; then
      ARTIFACT="/var/lib/xenoid/shared-protection/artifacts/ebpf/$INPUT_DIGEST/xenoid-ebpf-loader"
    fi
    ;;
esac
if [[ "$MODE" == colima || "$MODE" == ssh ]]; then
  if [[ "$ACTION" == unload && "$DRY" != 1 && "$MAINTENANCE" != 1 ]]; then
    echo '{"ok":false,"error":"shared_protection_maintenance_required"}'
    exit 2
  fi
  # Execute capability validation, pin/artifact checks, and the action inside one
  # engine-host shell invocation so colima/ssh transports pay one round trip.
  REMOTE_SCRIPT='
set -eu
cap_path=$1
action=$2
artifact=$3
artifact_sha=$4
current_dir=$5
current_loader=$6
tx=$7
input_digest=$8
netns_inum=$9
container_id=${10}
dry=${11}

if [ ! -f "$cap_path" ] || [ -L "$cap_path" ] || [ "$(stat -c "%u:%g:%a:%h" "$cap_path" 2>/dev/null || true)" != "0:0:600:1" ]; then
  echo "{\"ok\":false,\"error\":\"shared_protection_lock_lost\"}"
  exit 1
fi

if [ "$dry" = "1" ]; then
  printf "{\"ok\":true,\"schema\":\"dev.xenoid.ebpf-deployment/v2\",\"action\":\"%s\",\"dryRun\":true}\n" "$action"
  exit 0
fi

pin_state() {
  root=/sys/fs/bpf
  [ -d "$root" ] && [ ! -L "$root" ] || return 1
  for base in "$root/xenoid-shared" "$root/xenoid"; do
    if [ ! -e "$base" ] && [ ! -L "$base" ]; then continue; fi
    if [ ! -d "$base" ] || [ -L "$base" ]; then printf "present\n"; return 0; fi
    for entry in "$base"/* "$base"/.[!.]* "$base"/..?*; do
      if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then continue; fi
      if [ "$entry" = "$root/xenoid-shared/transactions" ] && [ -d "$entry" ] && [ ! -L "$entry" ]; then
        contents=$(ls -A -- "$entry")
        if [ -z "$contents" ]; then continue; fi
      fi
      printf "present\n"
      return 0
    done
  done
  printf "absent\n"
}

if [ "$action" = "unload" ]; then
  if ! active=$(docker ps -q --filter label=dev.xenoid.owner=xenoid); then
    echo "{\"ok\":false,\"error\":\"shared_protection_ownership_ambiguous\"}"
    exit 1
  fi
  if [ -n "$active" ]; then
    echo "{\"ok\":false,\"error\":\"shared_protection_in_use\"}"
    exit 1
  fi
fi

if [ "$action" = "status" ] || [ "$action" = "unload" ]; then
  if ! pins=$(pin_state) || { [ "$pins" != "absent" ] && [ "$pins" != "present" ]; }; then
    echo "{\"ok\":false,\"error\":\"shared_protection_pins_unobservable\"}"
    exit 1
  fi
  if [ "$pins" = "absent" ]; then
    if [ "$action" = "status" ]; then
      echo "{\"schema\":\"dev.xenoid.ebpf-deployment/v2\",\"ok\":false,\"loaded\":false,\"pinsAbsent\":true,\"digest\":null,\"attach\":null,\"scopeCount\":0,\"links\":[],\"maps\":[],\"probes\":[],\"replacementRequiresMaintenance\":false,\"error\":\"ebpf_not_loaded\"}"
      exit 1
    fi
    echo "{\"schema\":\"dev.xenoid.ebpf-deployment/v2\",\"ok\":true,\"loaded\":false}"
    exit 0
  fi
fi

if [ ! -f "$artifact" ] || [ ! -x "$artifact" ] || [ -L "$artifact" ] || [ "$(stat -c "%u:%g:%a:%h" "$artifact" 2>/dev/null || true)" != "0:0:700:1" ]; then
  echo "{\"ok\":false,\"error\":\"shared_protection_artifact_invalid\"}"
  exit 1
fi
if [ -n "$artifact_sha" ]; then
  if [ "$(sha256sum "$artifact" | cut -d " " -f 1)" != "$artifact_sha" ]; then
    echo "{\"ok\":false,\"error\":\"shared_protection_artifact_invalid\"}"
    exit 1
  fi
fi

case "$action" in
  status)
    exec "$current_loader" status
    ;;
  stage)
    exec "$artifact" stage "$tx" "$input_digest" "$artifact_sha"
    ;;
  prove)
    exec "$artifact" prove "$tx" "$input_digest" "$artifact_sha"
    ;;
  discard)
    exec "$artifact" discard "$tx"
    ;;
  register-scope)
    exec "$current_loader" register-scope "$netns_inum" "$container_id"
    ;;
  unregister-scope)
    exec "$current_loader" unregister-scope "$container_id"
    ;;
  activate)
    output=$("$artifact" activate "$tx" "$input_digest" "$artifact_sha") || { printf "%s\n" "$output"; exit 1; }
    install -d -o root -g root -m 0700 /var/lib/xenoid/shared-protection "$current_dir"
    temp="$current_dir/.loader-$tx.tmp"
    install -o root -g root -m 0700 "$artifact" "$temp"
    sync -f "$temp"
    mv -f "$temp" "$current_loader"
    sync -f "$current_dir"
    printf "%s\n" "$output"
    ;;
  load)
    output=$("$artifact" load "$input_digest" "$artifact_sha") || { printf "%s\n" "$output"; exit 1; }
    install -d -o root -g root -m 0700 /var/lib/xenoid/shared-protection "$current_dir"
    temp="$current_dir/.loader-load.tmp"
    install -o root -g root -m 0700 "$artifact" "$temp"
    sync -f "$temp"
    mv -f "$temp" "$current_loader"
    sync -f "$current_dir"
    printf "%s\n" "$output"
    ;;
  unload)
    output=$("$current_loader" unload) || { printf "%s\n" "$output"; exit 1; }
    pins=$(pin_state) && [ "$pins" = "absent" ] || { echo "{\"ok\":false,\"error\":\"shared_protection_unload_unverified\"}"; exit 1; }
    printf "%s\n" "$output"
    ;;
esac
'
  host_root sh -c "$REMOTE_SCRIPT" xenoid-load-ebpf \
    "$CAP_PATH" "$ACTION" "$ARTIFACT" "$ARTIFACT_SHA" "$CURRENT_DIR" "$CURRENT_LOADER" \
    "$TRANSACTION" "$INPUT_DIGEST" "$NETNS_INUM" "$CONTAINER_ID" "$DRY"
  exit $?
fi
host_root test -f "$CAP_PATH" &&
  host_root test ! -L "$CAP_PATH" &&
  [[ "$(host_root stat -c '%u:%g:%a:%h' "$CAP_PATH")" == "0:0:600:1" ]] ||
  { echo '{"ok":false,"error":"shared_protection_lock_lost"}'; exit 1; }
pin_state() {
  host_root sh -c '
set -eu
root=/sys/fs/bpf
[ -d "$root" ] && [ ! -L "$root" ] || exit 1
for base in "$root/xenoid-shared" "$root/xenoid"; do
  if [ ! -e "$base" ] && [ ! -L "$base" ]; then continue; fi
  if [ ! -d "$base" ] || [ -L "$base" ]; then printf "present\n"; exit; fi
  for entry in "$base"/* "$base"/.[!.]* "$base"/..?*; do
    if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then continue; fi
    if [ "$entry" = "$root/xenoid-shared/transactions" ] && [ -d "$entry" ] && [ ! -L "$entry" ]; then
      contents=$(ls -A -- "$entry")
      if [ -z "$contents" ]; then continue; fi
    fi
    printf "present\n"
    exit
  done
done
printf "absent\n"
' xenoid-ebpf-pin-state
}
if [[ "$DRY" == 1 ]]; then
  printf '{"ok":true,"schema":"dev.xenoid.ebpf-deployment/v2","action":"%s","dryRun":true}\n' "$ACTION"
  exit 0
fi
if [[ "$ACTION" == unload ]]; then
  [[ "$MAINTENANCE" == 1 ]] || { echo '{"ok":false,"error":"shared_protection_maintenance_required"}'; exit 2; }
  active="$(host_root docker ps -q --filter label=dev.xenoid.owner=xenoid)" ||
    { echo '{"ok":false,"error":"shared_protection_ownership_ambiguous"}'; exit 1; }
  [[ -z "$active" ]] || { echo '{"ok":false,"error":"shared_protection_in_use"}'; exit 1; }
fi
if [[ "$ACTION" == status || "$ACTION" == unload ]]; then
  pins="$(pin_state)" && [[ "$pins" == absent || "$pins" == present ]] ||
    { echo '{"ok":false,"error":"shared_protection_pins_unobservable"}'; exit 1; }
  if [[ "$pins" == absent ]]; then
    if [[ "$ACTION" == status ]]; then
      echo '{"schema":"dev.xenoid.ebpf-deployment/v2","ok":false,"loaded":false,"pinsAbsent":true,"digest":null,"attach":null,"scopeCount":0,"links":[],"maps":[],"probes":[],"replacementRequiresMaintenance":false,"error":"ebpf_not_loaded"}'
      exit 1
    fi
    echo '{"schema":"dev.xenoid.ebpf-deployment/v2","ok":true,"loaded":false}'
    exit 0
  fi
fi
if ! host_root test -f "$ARTIFACT" || ! host_root test -x "$ARTIFACT"; then
  echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'
  exit 1
fi
host_root test ! -L "$ARTIFACT" || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
[[ "$(host_root stat -c '%u:%g:%a:%h' "$ARTIFACT")" == "0:0:700:1" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
if [[ -n "$ARTIFACT_SHA" ]]; then
  [[ "$(host_root sha256sum "$ARTIFACT" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
fi
case "$ACTION" in
  status)
    host_root "$CURRENT_LOADER" status
    ;;
  stage)
    host_root "$ARTIFACT" stage "$TRANSACTION" "$INPUT_DIGEST" "$ARTIFACT_SHA"
    ;;
  prove)
    host_root "$ARTIFACT" prove "$TRANSACTION" "$INPUT_DIGEST" "$ARTIFACT_SHA"
    ;;
  discard)
    host_root "$ARTIFACT" discard "$TRANSACTION"
    ;;
  register-scope)
    host_root "$CURRENT_LOADER" register-scope "$NETNS_INUM" "$CONTAINER_ID"
    ;;
  unregister-scope)
    host_root "$CURRENT_LOADER" unregister-scope "$CONTAINER_ID"
    ;;
  activate)
    output="$(host_root "$ARTIFACT" activate "$TRANSACTION" "$INPUT_DIGEST" "$ARTIFACT_SHA")" || { printf '%s\n' "$output"; exit 1; }
    host_root install -d -o root -g root -m 0700 /var/lib/xenoid/shared-protection "$CURRENT_DIR"
    temp="$CURRENT_DIR/.loader-$TRANSACTION.tmp"
    host_root install -o root -g root -m 0700 "$ARTIFACT" "$temp"
    host_root sync -f "$temp"
    host_root mv -f "$temp" "$CURRENT_LOADER"
    host_root sync -f "$CURRENT_DIR"
    printf '%s\n' "$output"
    ;;
  load)
    output="$(host_root "$ARTIFACT" load "$INPUT_DIGEST" "$ARTIFACT_SHA")" || { printf '%s\n' "$output"; exit 1; }
    host_root install -d -o root -g root -m 0700 /var/lib/xenoid/shared-protection "$CURRENT_DIR"
    temp="$CURRENT_DIR/.loader-load.tmp"
    host_root install -o root -g root -m 0700 "$ARTIFACT" "$temp"
    host_root sync -f "$temp"
    host_root mv -f "$temp" "$CURRENT_LOADER"
    host_root sync -f "$CURRENT_DIR"
    printf '%s\n' "$output"
    ;;
  unload)
    output="$(host_root "$CURRENT_LOADER" unload)" || { printf '%s\n' "$output"; exit 1; }
    pins="$(pin_state)" && [[ "$pins" == absent ]] ||
      { echo '{"ok":false,"error":"shared_protection_unload_unverified"}'; exit 1; }
    printf '%s\n' "$output"
    ;;
esac
