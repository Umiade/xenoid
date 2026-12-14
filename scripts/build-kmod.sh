#!/usr/bin/env bash
# Stage, publish, install, or maintenance-unload the shared kernel module.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; SRC="$ROOT/native/xenoid-kmod"
if [[ ! "${XENOID_SHARED_PROTECTION_CAPABILITY:-}" =~ ^[0-9a-f]{64}$ ]]; then exec python3 "$ROOT/runtime/engine/with-shared-protection-lock.py" "$0" "$@"; fi
MODE=""; COLIMA_PROFILE=""; SSH_TARGET=""; SSH_PORT=""; INPUT_DIGEST=""; ARTIFACT_SHA=""; ROLLBACK_INPUT=""; ROLLBACK_SHA=""; TRANSACTION=""; ACTION=stage; MAINTENANCE=0; DRY=0
while [[ $# -gt 0 ]]; do case "$1" in
  --colima) MODE=colima; shift;; --colima-profile) COLIMA_PROFILE="${2:-}"; shift 2;; --local) MODE=local; shift;; --ssh) MODE=ssh; SSH_TARGET="${2:-}"; shift 2;; --ssh-port) SSH_PORT="${2:-}"; shift 2;;
  --input-digest) INPUT_DIGEST="${2:-}"; shift 2;; --artifact-sha256) ARTIFACT_SHA="${2:-}"; shift 2;; --rollback-input-digest) ROLLBACK_INPUT="${2:-}"; shift 2;; --rollback-artifact-sha256) ROLLBACK_SHA="${2:-}"; shift 2;; --transaction) TRANSACTION="${2:-}"; shift 2;;
  --build-only|--stage-only) ACTION=stage; shift;; --publish-staged) ACTION=publish; shift;; --install) ACTION=install; shift;; --unload) ACTION=unload; shift;; --maintenance) MAINTENANCE=1; shift;; --dry-run) DRY=1; shift;;
  *) echo '{"ok":false,"error":"shared_protection_command_invalid"}'; exit 2;; esac; done
[[ -n "$MODE" ]] || { [[ "$(uname -s)" == Darwin ]] && MODE=colima || MODE=local; }; [[ "$MODE" != ssh || -n "$SSH_TARGET" ]] || { echo '{"ok":false,"error":"shared_protection_engine_unavailable"}'; exit 2; }
if [[ "$ACTION" != unload ]]; then [[ "$INPUT_DIGEST" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_manager_required"}'; exit 2; }; fi
if [[ "$ACTION" =~ ^(stage|publish)$ ]]; then [[ "$TRANSACTION" =~ ^[0-9a-f]{32}$ ]] || { echo '{"ok":false,"error":"shared_protection_manager_required"}'; exit 2; }; fi
if [[ "$ACTION" =~ ^(publish|install)$ ]]; then [[ "$ARTIFACT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 2; }; fi
[[ -z "$ROLLBACK_INPUT" || "$ROLLBACK_INPUT" =~ ^[0-9a-f]{64}$ ]]; [[ -z "$ROLLBACK_SHA" || "$ROLLBACK_SHA" =~ ^[0-9a-f]{64}$ ]]
SSH=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new); [[ -z "$SSH_PORT" ]] || SSH+=(-p "$SSH_PORT"); [[ -z "$SSH_TARGET" ]] || SSH+=("$SSH_TARGET")
COLIMA=(colima); [[ -z "$COLIMA_PROFILE" ]] || COLIMA+=(--profile "$COLIMA_PROFILE")
WATCHDOG='cap=$1; shift; parent=$PPID; target=$$; (trap "" TERM; while kill -0 "$parent" 2>/dev/null && sudo -n test -f "$cap" 2>/dev/null; do sleep 0.1; done; kill -TERM -- -"$target" 2>/dev/null || true; sleep 5; kill -KILL -- -"$target" 2>/dev/null || true) & watcher=$!; set +e; "$@"; rc=$?; set -e; kill -KILL "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; exit "$rc"'
host() { case "$MODE" in colima) "${COLIMA[@]}" ssh -- setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@";; ssh) local c; printf -v c '%q ' setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@"; "${SSH[@]}" "$c";; local) setsid --wait sh -c "$WATCHDOG" xenoid-protection "$CAP_PATH" "$@";; esac; }; host_root() { host sudo -n "$@"; }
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
  if [[ "$MODE" != local ]] && ! host_root sh -c 'command -v make >/dev/null 2>&1 && test -d "/lib/modules/$(uname -r)/build"'; then
    host_root sh -c 'apt-get update -qq && apt-get install -y -qq build-essential "linux-headers-$(uname -r)"' >&2 || { echo '{"ok":false,"error":"shared_protection_kmod_headers_unavailable"}'; exit 1; }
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
module_abi_mode() {
  local mod="$1" info
  info="$(host_root modinfo "$mod")" || return 1
  if printf '%s\n' "$info" | grep -Eq '^parm(type)?:[[:space:]]*statfs_abi:'; then
    printf 'v2\n'
  else
    printf 'v1\n'
  fi
}
valid_post_flag_v2_statfs() {
  local sym="$1" abi="$2"
  if [[ "$sym" == "statfs_by_dentry" && "$abi" == "dentry_wrapper_int" ]]; then
    return 0
  fi
  [[ "$sym" =~ ^vfs_statfs([.][A-Za-z0-9_.-]+)?$ ]] || return 1
  case "$abi" in
    path_void|path_int|vfsmount_void|vfsmount_int) return 0 ;;
    *) return 1 ;;
  esac
}
resolve_v2_statfs() {
  host_root python3 - <<'PY'
import os
import re
import subprocess
import sys

text = subprocess.check_output(
    ["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux"],
    text=True,
)
lines = text.splitlines()
types = {}
funcs = {}
protos = {}
for index, line in enumerate(lines):
    match = re.match(r"\[(\d+)\] (PTR|CONST|VOLATILE|RESTRICT|TYPEDEF|TYPE_TAG) '([^']*)' type_id=(\d+)", line)
    if match:
        types[int(match.group(1))] = (match.group(2), match.group(3), int(match.group(4)))
        continue
    match = re.match(r"\[(\d+)\] (STRUCT|INT) '([^']*)'", line)
    if match:
        types[int(match.group(1))] = (match.group(2), match.group(3), None)
        continue
    match = re.match(r"\[(\d+)\] FWD '([^']*)' fwd_kind=struct\b", line)
    if match:
        types[int(match.group(1))] = ("STRUCT", match.group(2), None)
        continue
    match = re.match(r"\[(\d+)\] FUNC '([^']+)' type_id=(\d+)", line)
    if match:
        funcs[match.group(2)] = int(match.group(3))
        continue
    match = re.match(r"\[(\d+)\] FUNC_PROTO '[^']*' ret_type_id=(\d+) vlen=(\d+)", line)
    if match:
        proto_id = int(match.group(1))
        ret_id = int(match.group(2))
        vlen = int(match.group(3))
        args = []
        for follow in lines[index + 1 : index + 1 + vlen]:
            arg = re.match(r"\s+'([^']*)' type_id=(\d+)", follow)
            if not arg:
                break
            args.append((arg.group(1), int(arg.group(2))))
        if len(args) == vlen:
            protos[proto_id] = (ret_id, args)

def peel(tid):
    seen = set()
    while tid in types and tid not in seen:
        seen.add(tid)
        kind, name, target = types[tid]
        if kind in {"CONST", "VOLATILE", "RESTRICT", "TYPEDEF", "TYPE_TAG"} and target is not None:
            tid = target
            continue
        return kind, name, target
    return None, None, None

def ptr_struct_name(tid):
    kind, _name, target = peel(tid)
    if kind != "PTR" or target is None:
        return None
    t_kind, t_name, _ = peel(target)
    return t_name if t_kind == "STRUCT" else None

def return_abi(ret_id):
    if ret_id == 0:
        return "void"
    kind, name, _ = peel(ret_id)
    if kind == "INT" and name == "int":
        return "int"
    return None

def ptr_char(tid):
    kind, _name, target = peel(tid)
    if kind != "PTR" or target is None:
        return False
    t_kind, t_name, _ = peel(target)
    return t_kind == "INT" and t_name in {"char", "signed char", "unsigned char"}

def is_int_type(tid):
    kind, name, _ = peel(tid)
    return kind == "INT" and name == "int"

def verify_btf_symbol(symbol):
    proto_id = funcs.get(symbol)
    if proto_id is None or proto_id not in protos:
        return None
    ret_id, args = protos[proto_id]
    if len(args) != 2:
        return None
    if ptr_struct_name(args[1][1]) != "kstatfs":
        return None
    arg0 = ptr_struct_name(args[0][1])
    if arg0 == "path":
        prefix = "path"
    elif arg0 == "vfsmount":
        prefix = "vfsmount"
    else:
        return None
    ret = return_abi(ret_id)
    if ret is None:
        return None
    return f"{prefix}_{ret}"

def verify_btf_dentry_wrapper():
    if not (
        "statfs_by_dentry" in kallsyms
        and "user_statfs" in global_kallsyms
        and "fd_statfs" in global_kallsyms
    ):
        return False
    for sym in ("statfs_by_dentry", "user_statfs", "fd_statfs"):
        proto_id = funcs.get(sym)
        if proto_id is None or proto_id not in protos:
            return False
        ret_id, args = protos[proto_id]
        if len(args) != 2 or return_abi(ret_id) != "int" or ptr_struct_name(args[1][1]) != "kstatfs":
            return False
        if sym == "statfs_by_dentry" and ptr_struct_name(args[0][1]) != "dentry":
            return False
        if sym == "user_statfs" and not ptr_char(args[0][1]):
            return False
        if sym == "fd_statfs" and not is_int_type(args[0][1]):
            return False
    return True

kallsyms = set()
global_kallsyms = set()
with open("/proc/kallsyms", encoding="ascii") as handle:
    for line in handle:
        parts = line.split()
        if len(parts) >= 3 and parts[1] in {"t", "T"}:
            kallsyms.add(parts[2])
            if parts[1] == "T":
                global_kallsyms.add(parts[2])

# 1. Prefer a BTF-verified post-flag vfs_statfs IPA clone when BTF describes it.
#    Never select unverified clones or bare statfs_by_dentry (flags overwritten).
ipa_clones = sorted(
    sym for sym in kallsyms
    if re.match(r"^vfs_statfs\.(part|isra|constprop)(\.|$)", sym)
)
for symbol in ipa_clones:
    abi = verify_btf_symbol(symbol)
    if abi is not None:
        print(f"{symbol} {abi}")
        sys.exit(0)
if any(sym in funcs for sym in ipa_clones):
    sys.exit(1)

# 2. Canonical vfs_statfs directly verified in BTF when no IPA clone bypasses it.
if not ipa_clones and "vfs_statfs" in kallsyms and "vfs_statfs" in funcs:
    abi = verify_btf_symbol("vfs_statfs")
    if abi is not None:
        print(f"vfs_statfs {abi}")
        sys.exit(0)
    sys.exit(1)

# 3. BTF-verified canonical statfs_by_dentry + user_statfs/fd_statfs wrapper mode
#    (handles split/partially-inlined kernels like Ubuntu 6.8 where user_statfs and
#    fd_statfs call an omitted vfs_statfs.part.* clone that calls statfs_by_dentry
#    and then overwrites f_flags before returning to user_statfs/fd_statfs).
if verify_btf_dentry_wrapper():
    print("statfs_by_dentry dentry_wrapper_int")
    sys.exit(0)

# 4. Narrow header-verified fallback ONLY when no IPA clone exists to bypass
#    canonical vfs_statfs and BTF omits vfs_statfs: require exported `T vfs_statfs`
#    plus exact `extern int vfs_statfs(const struct path *, struct kstatfs *);`
#    in matching kernel headers -> `vfs_statfs path_int`.
if not ipa_clones and "vfs_statfs" in global_kallsyms and "vfs_statfs" not in funcs:
    header_path = f"/lib/modules/{os.uname().release}/build/include/linux/fs.h"
    try:
        with open(header_path, encoding="utf-8", errors="strict") as handle:
            header = handle.read()
    except OSError:
        sys.exit(1)
    header = re.sub(r"/\*.*?\*/", " ", header, flags=re.S)
    header = re.sub(r"//[^\n]*", " ", header)
    if re.search(
        r"\bextern\s+int\s+vfs_statfs\s*\(\s*const\s+struct\s+path\s*\*\s*(?:[A-Za-z_]\w*)?\s*,\s*struct\s+kstatfs\s*\*\s*(?:[A-Za-z_]\w*)?\s*\)\s*;",
        header,
    ):
        print("vfs_statfs path_int")
        sys.exit(0)

sys.exit(1)
PY
}
resolve_legacy_statfs_symbol() {
  local sym
  sym="$(host_root sh -c "awk '\$2 ~ /^[tT]\$/ && \$3 ~ /^vfs_statfs([.]|\$)/ {print \$3; exit}' /proc/kallsyms")"
  [[ -n "$sym" ]] || sym=vfs_statfs
  [[ "$sym" =~ ^vfs_statfs([.][A-Za-z0-9_.-]+)?$ ]] || return 1
  printf '%s\n' "$sym"
}
verify_loaded_kmod() {
  local mode="$1" expected_input="$2" expected_sha="$3" expected_build_id="$4" expected_sym="$5" expected_abi="$6"
  local loaded_sym loaded_abi
  [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/deployment_digest 2>/dev/null || true)" == "$expected_input" ]] || return 1
  [[ "$(host_root cat /sys/module/xenoid_kmod/parameters/artifact_digest 2>/dev/null || true)" == "$expected_sha" ]] || return 1
  [[ "$(loaded_build_id || true)" == "$expected_build_id" ]] || return 1
  loaded_sym="$(host_root cat /sys/module/xenoid_kmod/parameters/statfs_symbol 2>/dev/null || true)"
  if [[ -n "$expected_sym" ]]; then
    [[ "$loaded_sym" == "$expected_sym" ]] || return 1
  fi
  if [[ "$mode" == v2 ]]; then
    loaded_abi="$(host_root cat /sys/module/xenoid_kmod/parameters/statfs_abi 2>/dev/null || true)"
    valid_post_flag_v2_statfs "$loaded_sym" "$loaded_abi" || return 1
    if [[ -n "$expected_abi" ]]; then
      [[ "$loaded_abi" == "$expected_abi" ]] || return 1
    fi
    [[ -n "$(host_root cat /sys/module/xenoid_kmod/parameters/active_probes 2>/dev/null || true)" ]] || return 1
  else
    host_root test ! -e /sys/module/xenoid_kmod/parameters/statfs_abi || return 1
    host_root test ! -e /sys/module/xenoid_kmod/parameters/active_probes || return 1
  fi
  host test -r /sys/fs/selinux/enforce && host test -r /sys/fs/selinux/policyvers
}
require_zero_active
host_root test -f "$ARTIFACT" && host_root test ! -L "$ARTIFACT" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$ARTIFACT")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$ARTIFACT" | cut -d ' ' -f 1)" == "$ARTIFACT_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
ARTIFACT_BUILD_ID="$(host_root sh -c "readelf -n '$ARTIFACT' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$ARTIFACT_BUILD_ID" =~ ^[0-9a-f]{40}$ ]] || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
ARTIFACT_MODE="$(module_abi_mode "$ARTIFACT")" || { echo '{"ok":false,"error":"shared_protection_artifact_invalid"}'; exit 1; }
if verify_loaded_kmod "$ARTIFACT_MODE" "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID" "" ""; then
  printf '{"ok":true,"schema":"dev.xenoid.protection-deploy/v1","component":"kmod","deploymentDigest":"%s","artifactSha256":"%s","buildId":"%s","reused":true}\n' "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID"
  exit 0
fi
ROLLBACK=""; ROLLBACK_BUILD_ID=""; ROLLBACK_MODE=""; ROLLBACK_LOADED_SYM=""; ROLLBACK_LOADED_ABI=""
if host test -d /sys/module/xenoid_kmod; then
  [[ "$ROLLBACK_INPUT" =~ ^[0-9a-f]{64}$ && "$ROLLBACK_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }
  ROLLBACK="$BASE/artifacts/kmod/$ROLLBACK_INPUT/xenoid_kmod.ko"
  host_root test -f "$ROLLBACK" && host_root test ! -L "$ROLLBACK" && [[ "$(host_root stat -c '%u:%g:%a:%h' "$ROLLBACK")" == 0:0:600:1 ]] && [[ "$(host_root sha256sum "$ROLLBACK" | cut -d ' ' -f 1)" == "$ROLLBACK_SHA" ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }
  ROLLBACK_BUILD_ID="$(host_root sh -c "readelf -n '$ROLLBACK' | awk '/Build ID:/ {print \$3; exit}'")"; [[ "$ROLLBACK_BUILD_ID" =~ ^[0-9a-f]{40}$ ]] || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }
  ROLLBACK_MODE="$(module_abi_mode "$ROLLBACK")" || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }
  ROLLBACK_LOADED_SYM="$(host_root cat /sys/module/xenoid_kmod/parameters/statfs_symbol 2>/dev/null || true)"
  ROLLBACK_LOADED_ABI="$(host_root cat /sys/module/xenoid_kmod/parameters/statfs_abi 2>/dev/null || true)"
fi
SYM=""; STATFS_ABI=""; LEGACY_SYM=""
if [[ "$ARTIFACT_MODE" == v2 ]]; then
  STATFS_INFO="$(resolve_v2_statfs)" || { echo '{"ok":false,"error":"shared_protection_access_hooks_unavailable"}'; exit 1; }
  SYM="${STATFS_INFO%% *}"; STATFS_ABI="${STATFS_INFO##* }"
fi
if [[ "$ARTIFACT_MODE" == v1 || "$ROLLBACK_MODE" == v1 ]]; then
  LEGACY_SYM="$(resolve_legacy_statfs_symbol)" || { echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'; exit 1; }
fi
if [[ "$ARTIFACT_MODE" == v2 ]]; then
  ARTIFACT_INSMOD_ARGS=("statfs_symbol=$SYM" "statfs_abi=$STATFS_ABI")
  ARTIFACT_EXPECTED_SYM="$SYM"
  ARTIFACT_EXPECTED_ABI="$STATFS_ABI"
else
  ARTIFACT_INSMOD_ARGS=("statfs_symbol=$LEGACY_SYM")
  ARTIFACT_EXPECTED_SYM="$LEGACY_SYM"
  ARTIFACT_EXPECTED_ABI=""
fi
host_root rmmod xenoid_kmod 2>/dev/null || true
if host_root insmod "$ARTIFACT" "${ARTIFACT_INSMOD_ARGS[@]}" "deployment_digest=$INPUT_DIGEST" "artifact_digest=$ARTIFACT_SHA" \
  && verify_loaded_kmod "$ARTIFACT_MODE" "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID" "$ARTIFACT_EXPECTED_SYM" "$ARTIFACT_EXPECTED_ABI"; then
  printf '{"ok":true,"schema":"dev.xenoid.protection-deploy/v1","component":"kmod","deploymentDigest":"%s","artifactSha256":"%s","buildId":"%s","reused":false}\n' "$INPUT_DIGEST" "$ARTIFACT_SHA" "$ARTIFACT_BUILD_ID"
  exit 0
fi
host_root rmmod xenoid_kmod 2>/dev/null || true
if [[ -n "$ROLLBACK" ]]; then
  if [[ "$ROLLBACK_MODE" == v2 ]]; then
    # Only restore a v2 rollback if its previously loaded hook was itself a
    # validated post-flag vfs_statfs ABI; never silently reclassify an old
    # pre-flag statfs_by_dentry/dentry_int deployment as path_int.
    if valid_post_flag_v2_statfs "$ROLLBACK_LOADED_SYM" "$ROLLBACK_LOADED_ABI" \
      && host_root insmod "$ROLLBACK" "statfs_symbol=$ROLLBACK_LOADED_SYM" "statfs_abi=$ROLLBACK_LOADED_ABI" "deployment_digest=$ROLLBACK_INPUT" "artifact_digest=$ROLLBACK_SHA" \
      && verify_loaded_kmod v2 "$ROLLBACK_INPUT" "$ROLLBACK_SHA" "$ROLLBACK_BUILD_ID" "$ROLLBACK_LOADED_SYM" "$ROLLBACK_LOADED_ABI"; then
      echo '{"ok":false,"error":"shared_protection_kmod_replacement_failed","rollbackVerified":true}'
      exit 1
    fi
  elif host_root insmod "$ROLLBACK" "statfs_symbol=$LEGACY_SYM" "deployment_digest=$ROLLBACK_INPUT" "artifact_digest=$ROLLBACK_SHA" \
    && verify_loaded_kmod v1 "$ROLLBACK_INPUT" "$ROLLBACK_SHA" "$ROLLBACK_BUILD_ID" "$LEGACY_SYM" ""; then
    echo '{"ok":false,"error":"shared_protection_kmod_replacement_failed","rollbackVerified":true}'
    exit 1
  fi
fi
echo '{"ok":false,"error":"shared_protection_rollback_unverified","rollbackVerified":false}'
exit 1
