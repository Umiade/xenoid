#!/usr/bin/env bash
set -euo pipefail
OBSERVE_ONLY=false
[[ "${1:-}" == "--observe-only" ]] && OBSERVE_ONLY=true
json_escape() { python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }
find_cmd() { command -v "$1" 2>/dev/null || { [[ "$1" == docker && -x /Applications/Docker.app/Contents/Resources/bin/docker ]] && echo /Applications/Docker.app/Contents/Resources/bin/docker; } || { [[ "$1" == colima && -x /opt/homebrew/bin/colima ]] && echo /opt/homebrew/bin/colima; } || { [[ "$1" == brew && -x /opt/homebrew/bin/brew ]] && echo /opt/homebrew/bin/brew; } || true; }
check_cmd() { [[ -n "$(find_cmd "$1")" ]]; }
OS="$(uname -s)"
ARCH="$(uname -m)"
OK=true
checks=()
add_check() {
  local name="$1" ok="$2" detail="$3" fix="${4:-}"
  [[ "$ok" == true ]] || OK=false
  checks+=("$(printf '{"name":%s,"ok":%s,"detail":%s,"fix":%s}' \
    "$(printf '%s' "$name" | json_escape)" "$ok" "$(printf '%s' "$detail" | json_escape)" "$(printf '%s' "$fix" | json_escape)")")
}
add_check host true "$OS $ARCH" ""
DOCKER_BIN="$(find_cmd docker)"
if [[ -n "$DOCKER_BIN" ]]; then
  if DOCKER_INFO="$("$DOCKER_BIN" info 2>&1)"; then add_check docker true "$(printf '%s\n' "$DOCKER_INFO" | sed -n '1,5p' | tr '\n' ' ')" ""
  else add_check docker false "$DOCKER_INFO" "start Docker/Colima daemon"
  fi
  if BUILDX_VERSION="$("$DOCKER_BIN" buildx version 2>&1)"; then
    add_check buildx true "$BUILDX_VERSION" ""
  else
    add_check buildx false "Docker CLI Buildx plugin is unavailable" "macOS: ./xenoid install-runtime; Linux: install the Docker Buildx plugin"
  fi
else add_check docker false "not found" "macOS: ./xenoid install-runtime; Linux: install docker and its Buildx plugin"
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE_MODE=""
ENGINE_SSH_JSON=""
if ENGINE_INFO="$(PYTHONPATH="$ROOT/src" python3 - <<'PY' 2>/dev/null
import json, os
from pathlib import Path
from xenoid.backend import RuntimeManager
from xenoid.config import resolve_instance
root = Path(os.environ.get("XENOID_PROJECT") or ".").resolve()
name = os.environ.get("XENOID_INSTANCE")
context, cfg, lease = resolve_instance(name, project_root=root)
mgr = RuntimeManager(context, cfg, lease)
ssh_cmd = mgr.remote_docker_ssh_cmd()
endpoint = mgr.docker_endpoint_host()
mode = "remote-ssh" if ssh_cmd else ("unreachable" if endpoint.startswith("tcp://") else ("colima" if mgr.should_use_colima() else "local"))
print(json.dumps({"mode": mode, "ssh": ssh_cmd or []}))
PY
)"; then
  ENGINE_MODE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["mode"])' "$ENGINE_INFO")"
  ENGINE_SSH_JSON="$ENGINE_INFO"
else
  ENGINE_MODE="unreachable"
fi

colima_ssh() {
  local colima_bin
  colima_bin="$(find_cmd colima)"
  [[ -n "$colima_bin" ]] || return 1
  local command=("$colima_bin")
  [[ -z "${XENOID_COLIMA_PROFILE:-}" ]] || command+=(--profile "$XENOID_COLIMA_PROFILE")
  "${command[@]}" ssh -- "$@"
}

run_engine_probe() {
  local probe_script="$1"
  if [[ "$ENGINE_MODE" == "remote-ssh" ]]; then
    python3 - "$ENGINE_SSH_JSON" "$probe_script" <<'PY' 2>/dev/null || true
import json, shlex, subprocess, sys
ssh_cmd = json.loads(sys.argv[1])["ssh"]
remote_cmd = shlex.join(["sh", "-c", sys.argv[2]])
proc = subprocess.run([*ssh_cmd, remote_cmd], text=True, capture_output=True, timeout=30)
if proc.returncode == 0:
    sys.stdout.write(proc.stdout)
PY
  elif [[ "$ENGINE_MODE" == "colima" ]]; then
    colima_ssh sh -c "$probe_script" 2>/dev/null || true
  else
    sh -c "$probe_script" 2>/dev/null || true
  fi
}

read -r -d '' BPFLSM_PRIVILEGED_PROBE <<'EOF' || true
PATH="/usr/sbin:/sbin:/usr/bin:/bin:$PATH"
if [ ! -r /sys/kernel/btf/vmlinux ]; then
  printf 'bpflsm=missing_btf\n'
  exit 0
fi
if [ ! -r /sys/kernel/security/lsm ] || ! grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm; then
  printf 'bpflsm=missing_lsm\n'
  exit 0
fi
if ! command -v bpftool >/dev/null 2>&1; then
  printf 'bpflsm=missing_bpftool\n'
  exit 0
fi
btf_rc=0
btf_state="$(bpftool btf dump file /sys/kernel/btf/vmlinux 2>&1 | awk '
BEGIN {
  q = sprintf("%c", 39)
  req = "bpf_lsm_file_open bpf_lsm_inode_getattr bpf_lsm_inode_permission bpf_lsm_inode_readlink bpf_lsm_socket_create bpf_lsm_ptrace_access_check bpf_lsm_path_unlink bpf_lsm_path_rmdir bpf_lsm_path_rename"
  n = split(req, arr, " ")
  for (i = 1; i <= n; i++) need[arr[i]] = 1
}
/Operation not permitted|Permission denied/ { denied = 1 }
$0 ~ "^\\[[0-9]+\\] STRUCT " q "net" q " " { in_net = 1; next }
/^\[[0-9]+\] / { in_net = 0 }
in_net && $0 ~ "[ \t]" q "net_cookie" q " type_id=" { has_net_cookie = 1 }
$0 ~ "^\\[[0-9]+\\] FUNC " q "bpf_lsm_" {
  split($0, parts, q)
  if (parts[2] in need) seen[parts[2]] = 1
}
END {
  if (denied) { print "auth_required"; exit }
  if (NR == 0) { print "missing_btf"; exit }
  missing = 0
  for (i = 1; i <= n; i++) if (!(arr[i] in seen)) missing = 1
  if (missing) print "missing_hooks"
  else if (!has_net_cookie) print "missing_net_cookie"
  else print "ok"
}
')" || btf_rc=$?
if [ "$btf_rc" -ne 0 ]; then
  printf 'bpflsm=missing_btf\n'
  exit 0
fi
if [ "$btf_state" != "ok" ]; then
  printf 'bpflsm=%s\n' "$btf_state"
  exit 0
fi
feat_rc=0
feat_out="$(bpftool feature probe kernel 2>&1)" || feat_rc=$?
if printf '%s\n' "$feat_out" | grep -Eiq 'Operation not permitted|Permission denied|need root'; then
  printf 'bpflsm=auth_required\n'
  exit 0
fi
if printf '%s\n' "$feat_out" | grep -q 'eBPF map_type cgroup_array is available'; then
  printf 'bpflsm=ready\n'
  exit 0
fi
cap_eff="$(awk '/^CapEff:/ {print $2; exit}' /proc/self/status 2>/dev/null || true)"
if [ -n "$cap_eff" ] && command -v python3 >/dev/null 2>&1; then
  if ! python3 -c 'import sys; cap=int(sys.argv[1], 16); sys.exit(0 if (cap & ((1 << 21) | (1 << 39))) else 1)' "$cap_eff" 2>/dev/null; then
    printf 'bpflsm=auth_required\n'
    exit 0
  fi
fi
if [ "$feat_rc" -ne 0 ]; then
  printf 'bpflsm=missing_cgroup_array\n'
  exit 0
fi
printf 'bpflsm=missing_cgroup_array\n'
EOF

run_engine_bpflsm_probe() {
  local wrapper
  wrapper="$(cat <<'WRAPPER'
printf 'transport=ok\n'
if [ "$(id -u)" -eq 0 ]; then
  sh -c "$1"
elif command -v sudo >/dev/null 2>&1; then
  out="$(sudo -n sh -c "$1" 2>/dev/null)" || true
  case "$out" in
    *bpflsm=*) printf '%s\n' "$out" ;;
    *) printf 'bpflsm=auth_required\n' ;;
  esac
else
  printf 'bpflsm=auth_required\n'
fi
WRAPPER
)"
  if [[ "$ENGINE_MODE" == "remote-ssh" ]]; then
    python3 - "$ENGINE_SSH_JSON" "$wrapper" "$BPFLSM_PRIVILEGED_PROBE" <<'PY' 2>/dev/null || true
import json, shlex, subprocess, sys
ssh_cmd = json.loads(sys.argv[1])["ssh"]
remote_cmd = shlex.join(["sh", "-c", sys.argv[2], "xenoid-bpflsm-probe", sys.argv[3]])
proc = subprocess.run([*ssh_cmd, remote_cmd], text=True, capture_output=True, timeout=30)
if proc.returncode == 0:
    sys.stdout.write(proc.stdout)
PY
  elif [[ "$ENGINE_MODE" == "colima" ]]; then
    colima_ssh sh -c "$wrapper" xenoid-bpflsm-probe "$BPFLSM_PRIVILEGED_PROBE" 2>/dev/null || true
  else
    sh -c "$wrapper" xenoid-bpflsm-probe "$BPFLSM_PRIVILEGED_PROBE" 2>/dev/null || true
  fi
}

record_bpflsm_check() {
  local probe_out="$1" target_label="$2"
  local transport state
  transport="$(printf '%s\n' "$probe_out" | sed -n 's/^transport=//p' | head -n 1)"
  state="$(printf '%s\n' "$probe_out" | sed -n 's/^bpflsm=//p' | head -n 1)"
  if [[ "$transport" != "ok" || -z "$state" ]]; then
    add_check bpf_lsm false "shared_protection_engine_unreachable: engine host probe failed on $target_label; BPF LSM support was not observed" "Ensure the selected engine host is running and reachable over its configured transport"
    return
  fi
  case "$state" in
    ready)
      add_check bpf_lsm true "BPF LSM, required call sites, BTF net_cookie, and cgroup_array active on $target_label" ""
      ;;
    auth_required)
      add_check bpf_lsm false "shared_protection_probe_unauthorized: privileged transport (passwordless sudo / CAP_BPF) is required to probe BPF LSM features on $target_label; kernel support was not proven missing" "Grant non-interactive sudo (sudo -n) or CAP_BPF on the selected engine host and re-run preflight"
      ;;
    missing_bpftool)
      add_check bpf_lsm false "shared_protection_probe_tool_missing: bpftool is unavailable on $target_label; kernel support was not proven missing" "Install bpftool on the selected engine host"
      ;;
    missing_btf|missing_lsm|missing_hooks|missing_net_cookie|missing_cgroup_array)
      add_check bpf_lsm false "shared_protection_access_hooks_unavailable: required BPF LSM support unavailable on $target_label ($state)" "Enable BPF LSM, BTF (net_cookie), required LSM hooks, and cgroup_array on the selected kernel"
      ;;
    *)
      add_check bpf_lsm false "shared_protection_engine_unreachable: unexpected BPF LSM probe state on $target_label" "Inspect privileged transport and bpftool on the selected engine host"
      ;;
  esac
}

if [[ "$ENGINE_MODE" == "unreachable" ]]; then
  add_check engine_transport false "selected instance engine transport could not be resolved" "Fix instance configuration or Docker SSH context; preflight will not guess another engine"
elif [[ "$ENGINE_MODE" == "remote-ssh" ]]; then
  REMOTE_PROBE="$(run_engine_probe '
    arch=$(uname -m 2>/dev/null || echo unknown)
    if [ -e /dev/binderfs/binder-control ] || [ -e /dev/binder ]; then
      binder=ready
    elif [ "'"$OBSERVE_ONLY"'" != "true" ] && sudo -n modprobe binder_linux 2>/dev/null; then
      binder=modprobe-ok
    else
      binder=missing
    fi
    printf "arch=%s\nbinder=%s\n" "$arch" "$binder"
  ')"
  R_ARCH="$(printf '%s\n' "$REMOTE_PROBE" | sed -n 's/^arch=//p' | head -n 1)"
  R_BINDER="$(printf '%s\n' "$REMOTE_PROBE" | sed -n 's/^binder=//p' | head -n 1)"
  if [[ "$R_ARCH" == aarch64 || "$R_ARCH" == arm64 ]]; then
    add_check linux_arm true "remote engine $R_ARCH" ""
  else
    add_check linux_arm false "${R_ARCH:-unreachable}" "ensure remote ARM64 Linux Docker engine is reachable over SSH"
  fi
  case "$R_BINDER" in
    ready) add_check binder true "binder device present on remote engine host" "" ;;
    modprobe-ok) add_check binder true "binder_linux module loaded on remote engine host (binderfs mount pending)" "" ;;
    *) add_check binder false "binderfs is unavailable on the selected remote engine host" "Run ./xenoid up to prepare binder_linux and binderfs on the selected engine host" ;;
  esac
  record_bpflsm_check "$(run_engine_bpflsm_probe)" "remote engine host"
elif [[ "$OS" == Darwin ]]; then
  COLIMA_BIN="$(find_cmd colima)"
  if [[ -n "$COLIMA_BIN" ]]; then add_check colima true "$COLIMA_BIN" ""; else add_check colima false "not found" "brew install colima"; fi
  add_check binder true "macOS has no host binder; the Colima Linux VM provides it and xenoid start ensures it automatically" ""

  if [[ -n "${COLIMA_BIN:-}" ]]; then
    if [[ "$OBSERVE_ONLY" == true ]]; then
      BINDER_PROBE="$(run_engine_probe 'test -e /dev/binderfs/binder-control && echo binderfs-ready || echo missing')"
    else
      BINDER_PROBE="$(run_engine_probe 'test -e /dev/binderfs/binder-control && echo binderfs-ready || (sudo -n modprobe binder_linux 2>/dev/null && echo modprobe-ok) || echo missing')"
    fi
    case "$BINDER_PROBE" in
      *binderfs-ready*) add_check colima_binder true "binderfs mounted inside Colima VM" "" ;;
      *modprobe-ok*) add_check colima_binder true "binder_linux module loaded inside Colima VM (binderfs mount pending)" "" ;;
      *) add_check colima_binder false "Colima binderfs is unavailable or its engine-host probe failed; this does not prove the kernel module is missing" "Run ./xenoid up to restore binder_linux and the binderfs mount on the engine host" ;;
    esac
    record_bpflsm_check "$(run_engine_bpflsm_probe)" "Colima VM"
  fi
else
  if [[ -e /dev/binderfs || -e /dev/binder ]]; then add_check binder true "binder device present" ""; else add_check binder false "no /dev/binderfs or /dev/binder" "load binder_linux and mount binderfs at /dev/binderfs; xenoid start performs this automatically"
  fi
  if [[ -e /dev/ashmem ]]; then add_check ashmem true "/dev/ashmem present" ""; else add_check ashmem true "/dev/ashmem absent; redroid boots with androidboot.use_memfd=true (forced in run/compose)" ""; fi
  if [[ "$ARCH" == aarch64 || "$ARCH" == arm64 ]]; then add_check linux_arm true "$ARCH" ""; else add_check linux_arm false "$ARCH" "use Linux ARM server for target deployment"
  fi
  record_bpflsm_check "$(run_engine_bpflsm_probe)" "local engine host"
fi

if [[ "$OBSERVE_ONLY" != true && "$OS" == Darwin && -n "${DOCKER_BIN:-}" && -z "${COLIMA_BIN:-}" ]]; then
  if "$DOCKER_BIN" image inspect redroid/redroid:13.0.0_64only-latest >/dev/null 2>&1; then
    PROBE_JSON="$(./scripts/probe-redroid-docker.sh 2>/dev/null || true)"
    if echo "$PROBE_JSON" | grep -q '"ExitCode": 129'; then
      add_check redroid_docker_desktop false "redroid exits 129 under Docker Desktop; use Colima/Linux binderfs backend" "brew install colima && colima start --arch aarch64 --vm-type vz --memory 8 --cpu 8"
    fi
  fi
fi

if check_cmd adb || [[ -x "${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb" ]]; then add_check adb true "available" ""; else add_check adb false "not found" "install Android platform-tools"; fi
printf '{"ok":%s,"checks":[%s]}\n' "$OK" "$(IFS=,; echo "${checks[*]}")"
