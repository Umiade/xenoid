#!/usr/bin/env bash
# Live stealth & coherence runtime gate.
# Supports optional --case access|process|identity|graphics|hal (default: all).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

SCHEMA="dev.xenoid.stealth-runtime/v1"
PACKAGE="org.example.stealthruntimeprobe"
REMOTE_DIR="/sdcard/Android/data/$PACKAGE/files"
REMOTE_HAL_HELPER="/data/local/tmp/.xenoid-hal-priv-probe"
INSTANCE_ARG=""
CASE_MODE="all"
OUT_PATH=""

emit_error() {
  local code="$1"
  local detail="${2:-}"
  local inst="${INSTANCE_ARG:-${XENOID_INSTANCE:-}}"
  local payload
  payload="$(python3 - "$SCHEMA" "$code" "$inst" "$CASE_MODE" "$detail" <<'PY'
import json
import sys
print(json.dumps({
    "ok": False,
    "schema": sys.argv[1],
    "error": sys.argv[2],
    "instance": sys.argv[3],
    "case": sys.argv[4],
    "detail": sys.argv[5],
}, separators=(",", ":")))
PY
)"
  if [[ -n "$OUT_PATH" ]]; then
    mkdir -p "$(dirname "$OUT_PATH")"
    printf '%s\n' "$payload" > "$OUT_PATH"
  fi
  printf '%s\n' "$payload"
}

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

run_bounded_seconds() {
  local seconds="$1"
  shift
  python3 - "$seconds" "$@" <<'PY'
import os
import signal
import subprocess
import sys

timeout_s = float(sys.argv[1])
cmd = sys.argv[2:]
if timeout_s <= 0.0:
    print("command_timeout_seconds=0.000", file=sys.stderr)
    raise SystemExit(124)

proc = subprocess.Popen(
    cmd,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    start_new_session=True,
)
try:
    stdout, stderr = proc.communicate(timeout=timeout_s)
except subprocess.TimeoutExpired:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.communicate(timeout=2.0)
    except Exception:
        pass
    print(f"command_timeout_seconds={timeout_s:.3f}", file=sys.stderr)
    raise SystemExit(124)

sys.stdout.buffer.write(stdout)
sys.stderr.buffer.write(stderr)
raise SystemExit(proc.returncode)
PY
}

run_until_deadline_ms() {
  local deadline_ms="$1"
  local cap_seconds="$2"
  shift 2
  python3 - "$deadline_ms" "$cap_seconds" "$@" <<'PY'
import os
import signal
import subprocess
import sys
import time

deadline_s = float(sys.argv[1]) / 1000.0
cap_s = float(sys.argv[2])
cmd = sys.argv[3:]

rem = deadline_s - time.monotonic()
if cap_s > 0.0:
    rem = min(rem, cap_s)
if rem <= 0.0:
    print("command_timeout_seconds=0.000", file=sys.stderr)
    raise SystemExit(124)

proc = subprocess.Popen(
    cmd,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    start_new_session=True,
)
try:
    stdout, stderr = proc.communicate(timeout=rem)
except subprocess.TimeoutExpired:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.communicate(timeout=2.0)
    except Exception:
        pass
    print(f"command_timeout_seconds={rem:.3f}", file=sys.stderr)
    raise SystemExit(124)

sys.stdout.buffer.write(stdout)
sys.stderr.buffer.write(stderr)
raise SystemExit(proc.returncode)
PY
}

daemon_root_exec() {
  local instance="$1"
  local command="$2"
  python3 - "$ROOT" "$instance" "$command" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
instance = sys.argv[2]
command = sys.argv[3]
sys.path.insert(0, str(root / "src"))
from xenoid.backend import RuntimeManager
from xenoid.config import resolve_instance
from xenoid.daemon_client import DaemonClient

context, cfg, lease = resolve_instance(instance, project_root=root)
manager = RuntimeManager(context, cfg, lease)
client = DaemonClient(context, lease, manager.docker_base_cmd())
result = client.root_exec(command)
print(json.dumps(result, separators=(",", ":")))
raise SystemExit(0 if result.get("ok") else 1)
PY
}

run_post_slow_keybox_check() {
  local deadline_ms="$1"
  local xenoid_bin="$2"
  local instance="$3"
  local out_json="$4"
  local err_log="$5"
  local result_json="$6"
  local rc=0
  run_until_deadline_ms "$deadline_ms" 0 "$xenoid_bin" --instance "$instance" device keybox status --check >"$out_json" 2>"$err_log" || rc=$?
  python3 - "$rc" "$out_json" "$result_json" <<'PY'
import json
import pathlib
import re
import sys

rc = int(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
result_path = pathlib.Path(sys.argv[3])
safe_code_re = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

def write_result(doc):
    result_path.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    raise SystemExit(0 if doc.get("ok") is True else 1)

if rc == 124:
    write_result({
        "ok": False,
        "checked": False,
        "ready": False,
        "configured": None,
        "active": None,
        "reason": "keybox_status_check_timeout",
    })

parsed = None
if out_path.is_file():
    try:
        raw = out_path.read_text(encoding="utf-8").strip()
        if raw:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
    except Exception:
        parsed = None

if rc != 0:
    err = parsed.get("error") if isinstance(parsed, dict) else None
    reason = err if isinstance(err, str) and safe_code_re.fullmatch(err) else "keybox_status_check_failed"
    write_result({
        "ok": False,
        "checked": False,
        "ready": False,
        "configured": None,
        "active": None,
        "reason": reason,
    })

if parsed is None:
    write_result({
        "ok": False,
        "checked": False,
        "ready": False,
        "configured": None,
        "active": None,
        "reason": "keybox_status_check_invalid",
    })

expected_keys = {"ok", "configured", "ready", "active", "checked", "algorithms"}
alg = parsed.get("algorithms")
configured = parsed.get("configured")
alg_ok = False
if (
    isinstance(configured, bool)
    and isinstance(alg, dict)
    and set(alg.keys()) == {"rsa", "ecdsa", "rsaChainCount", "ecdsaChainCount"}
):
    low, high = (2, 64) if configured else (0, 0)
    rsa_count = alg.get("rsaChainCount")
    ecdsa_count = alg.get("ecdsaChainCount")
    alg_ok = (
        alg.get("rsa") is configured
        and alg.get("ecdsa") is configured
        and isinstance(rsa_count, int)
        and not isinstance(rsa_count, bool)
        and low <= rsa_count <= high
        and isinstance(ecdsa_count, int)
        and not isinstance(ecdsa_count, bool)
        and low <= ecdsa_count <= high
    )

valid = (
    set(parsed.keys()) == expected_keys
    and parsed.get("ok") is True
    and parsed.get("checked") is True
    and parsed.get("ready") is True
    and isinstance(configured, bool)
    and parsed.get("active") is configured
    and alg_ok
)

if valid:
    write_result({
        "ok": True,
        "checked": True,
        "ready": True,
        "configured": configured,
        "active": configured,
        "algorithms": alg,
        "reason": "ok",
    })

write_result({
    "ok": False,
    "checked": parsed.get("checked") is True,
    "ready": parsed.get("ready") is True,
    "configured": configured if isinstance(configured, bool) else None,
    "active": parsed.get("active") if isinstance(parsed.get("active"), bool) else None,
    "reason": "keybox_status_check_invalid",
})
PY
}

poll_probe_until_deadline() {
  local exec_start_ms="$1"
  local deadline_ms="$2"
  local case_mode="$3"
  local adb_bin="$4"
  local adb_target="$5"
  local remote_dir="$6"
  local xenoid_bin="$7"
  local instance="$8"
  local tap_json="$9"
  local tap_err="${10}"
  local probe_json="${11}"
  python3 - "$exec_start_ms" "$deadline_ms" "$case_mode" "$adb_bin" "$adb_target" \
    "$remote_dir" "$xenoid_bin" "$instance" "$tap_json" "$tap_err" "$probe_json" <<'PY'
import json
import os
import pathlib
import signal
import subprocess
import sys
import time

(
    exec_start_ms_raw,
    deadline_ms_raw,
    case_mode,
    adb_bin,
    adb_target,
    remote_dir,
    xenoid_bin,
    instance,
    tap_json_path,
    tap_err_path,
    probe_json_path,
) = sys.argv[1:12]

exec_start_s = float(exec_start_ms_raw) / 1000.0
deadline_s = float(deadline_ms_raw) / 1000.0

def remaining_s(cap_s=None):
    rem = deadline_s - time.monotonic()
    if cap_s is not None:
        rem = min(rem, cap_s)
    return rem

def run_cmd_bounded(cmd, cap_s=None):
    rem = remaining_s(cap_s)
    if rem <= 0.0:
        return 124, b"", b"deadline_exceeded"
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=rem)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            pass
        return 124, b"", b"deadline_exceeded"

def sleep_bounded(seconds):
    rem = remaining_s()
    if rem > 0.0:
        time.sleep(min(seconds, rem))

ready_seen = False
tap_ok = False
timed_out = False

if case_mode == "all":
    while remaining_s() > 0.0:
        rc_ready, _, _ = run_cmd_bounded(
            [adb_bin, "-s", adb_target, "shell", f"test -f '{remote_dir}/ready-for-tap.txt'"]
        )
        if rc_ready == 0:
            ready_seen = True
            break
        if rc_ready == 124 or remaining_s() <= 0.0:
            timed_out = True
            break
        rc_done, _, _ = run_cmd_bounded(
            [adb_bin, "-s", adb_target, "shell", f"test -f '{remote_dir}/probe-result.json'"]
        )
        if rc_done == 0:
            break
        if rc_done == 124 or remaining_s() <= 0.0:
            timed_out = True
            break
        sleep_bounded(0.15)
    if ready_seen and remaining_s() > 0.0:
        rc_tap, out_tap, err_tap = run_cmd_bounded(
            [xenoid_bin, "--instance", instance, "input", "tap", "720", "1560"]
        )
        pathlib.Path(tap_json_path).write_bytes(out_tap)
        pathlib.Path(tap_err_path).write_bytes(err_tap)
        if rc_tap == 0:
            tap_ok = True
        elif rc_tap == 124:
            timed_out = True
        if not timed_out and remaining_s() > 0.0:
            rc_mark, _, _ = run_cmd_bounded(
                [adb_bin, "-s", adb_target, "shell",
                 f"printf 'dispatched=1\\n' > '{remote_dir}/tap-dispatched.txt'"]
            )
            if rc_mark == 124:
                timed_out = True

result_ready = False
while not timed_out and remaining_s() > 0.0:
    rc_exists, _, _ = run_cmd_bounded(
        [adb_bin, "-s", adb_target, "shell", f"test -f '{remote_dir}/probe-result.json'"]
    )
    if rc_exists == 124 or remaining_s() <= 0.0:
        timed_out = True
        break
    if rc_exists == 0:
        rc_cat, out_cat, _ = run_cmd_bounded(
            [adb_bin, "-s", adb_target, "exec-out", "cat", f"{remote_dir}/probe-result.json"],
            cap_s=5.0,
        )
        if rc_cat == 124:
            timed_out = True
            break
        if rc_cat == 0 and out_cat:
            try:
                parsed = json.loads(out_cat.decode("utf-8"))
                if isinstance(parsed, dict) and parsed.get("schema") == "dev.xenoid.stealth-runtime-probe/v1":
                    pathlib.Path(probe_json_path).write_bytes(out_cat)
                    result_ready = True
                    break
            except Exception:
                pass
    sleep_bounded(0.2)

if not result_ready and remaining_s() <= 0.0:
    timed_out = True

elapsed_ms = max(0, int((time.monotonic() - exec_start_s) * 1000.0))
print(json.dumps({
    "resultReady": result_ready,
    "readySeen": ready_seen,
    "tapOk": tap_ok,
    "elapsedMs": elapsed_ms,
    "timedOut": timed_out,
}, separators=(",", ":"), sort_keys=True))
PY
}

cleanup() {
  if [[ "${HELPER_PUSHED:-0}" == 1 ]]; then
    run_bounded_seconds 5 "$XENOID_BIN" --instance "$INSTANCE" root exec "rm -f '$REMOTE_HAL_HELPER'" >/dev/null 2>&1 || true
    run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" shell "rm -f '$REMOTE_HAL_HELPER'" >/dev/null 2>&1 || true
  fi
  if [[ "${INSTALLED:-0}" == 1 ]]; then
    run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" shell am force-stop "$PACKAGE" >/dev/null 2>&1 || true
    run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" uninstall "$PACKAGE" >/dev/null 2>&1 || true
  fi
  if [[ -n "${TMP:-}" ]]; then
    rm -rf "$TMP"
  fi
}

main() {
cd "$ROOT"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --instance)
      [[ $# -ge 2 ]] || { emit_error "invalid_arguments" "--instance requires a value"; exit 2; }
      INSTANCE_ARG="$2"
      export XENOID_INSTANCE="$2"
      shift 2
      ;;
    --case)
      [[ $# -ge 2 ]] || { emit_error "invalid_arguments" "--case requires access|process|identity|graphics|hal"; exit 2; }
      case "$2" in
        access|process|identity|graphics|hal)
          CASE_MODE="$2"
          ;;
        *)
          emit_error "invalid_arguments" "unsupported --case '$2' (expected access|process|identity|graphics|hal)"
          exit 2
          ;;
      esac
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || { emit_error "invalid_arguments" "--out requires a path"; exit 2; }
      OUT_PATH="$2"
      shift 2
      ;;
    *)
      emit_error "invalid_arguments" "unknown argument: $1"
      exit 2
      ;;
  esac
done

XENOID_BIN="$ROOT/xenoid"
[[ -x "$XENOID_BIN" ]] || XENOID_BIN="$ROOT/bin/xenoid"
[[ -x "$XENOID_BIN" ]] || { emit_error "xenoid_cli_unavailable" "cannot find ./xenoid"; exit 1; }

ADB_BIN="$(python3 - <<'PY'
import sys
sys.path.insert(0, "src")
from xenoid.util import which
print(which("adb") or "")
PY
)"
if [[ -z "$ADB_BIN" || ! -x "$ADB_BIN" ]]; then
  emit_error "runtime_unavailable" "adb binary is not available on host"
  exit 1
fi

if ! VERIFIED_JSON="$(python3 "$ROOT/scripts/verify-adb-instance.py" ${INSTANCE_ARG:+--instance "$INSTANCE_ARG"} --json 2>&1)"; then
  emit_error "runtime_unavailable" "$VERIFIED_JSON"
  exit 1
fi
ADB_TARGET="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["adbTarget"])' "$VERIFIED_JSON")"
INSTANCE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["instanceName"])' "$VERIFIED_JSON")"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-stealth-runtime.XXXXXX")"
INSTALLED=0
HELPER_PUSHED=0
trap cleanup EXIT

BUILD_START_MS="$(now_ms)"
if ! APK="$("$ROOT/tests/stealth-runtime-probe/build.sh" 2>"$TMP/build.err")"; then
  emit_error "probe_build_failed" "$(tail -n 25 "$TMP/build.err")"
  exit 1
fi
HAL_HELPER="$ROOT/dist/stealth-runtime-probe/xenoid-hal-privileged-probe"
if [[ ! -s "$APK" || ! -x "$HAL_HELPER" ]]; then
  emit_error "probe_build_failed" "probe APK or native HAL helper output missing"
  exit 1
fi

"$ADB_BIN" -s "$ADB_TARGET" uninstall "$PACKAGE" >/dev/null 2>&1 || true
if ! "$ADB_BIN" -s "$ADB_TARGET" install "$APK" >"$TMP/install.out" 2>&1; then
  emit_error "probe_install_failed" "$(cat "$TMP/install.out")"
  exit 1
fi
INSTALLED=1

for permission in \
  android.permission.RECORD_AUDIO \
  android.permission.ACCESS_COARSE_LOCATION \
  android.permission.ACCESS_FINE_LOCATION \
  android.permission.CAMERA; do
  if ! "$ADB_BIN" -s "$ADB_TARGET" shell pm grant "$PACKAGE" "$permission" >"$TMP/grant.out" 2>&1; then
    emit_error "probe_permission_failed" "failed to grant $permission: $(cat "$TMP/grant.out")"
    exit 1
  fi
done


if [[ "$CASE_MODE" == "all" || "$CASE_MODE" == "hal" ]]; then
  if ! "$ADB_BIN" -s "$ADB_TARGET" push "$HAL_HELPER" "$REMOTE_HAL_HELPER" >"$TMP/push.out" 2>&1; then
    emit_error "probe_install_failed" "failed to stage HAL helper: $(cat "$TMP/push.out")"
    exit 1
  fi
  HELPER_PUSHED=1
  daemon_root_exec "$INSTANCE" "chown 0:0 '$REMOTE_HAL_HELPER' && chmod 0700 '$REMOTE_HAL_HELPER'" >/dev/null
fi

BUILD_INSTALL_MS="$(( $(now_ms) - BUILD_START_MS ))"

"$ADB_BIN" -s "$ADB_TARGET" shell "rm -rf '$REMOTE_DIR'" >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell input keyevent KEYCODE_MENU >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell wm dismiss-keyguard >/dev/null 2>&1 || true

UI_DUMP_JSON="$TMP/ui-dump.json"
UI_DUMP_OK=1
if [[ "$CASE_MODE" == "all" || "$CASE_MODE" == "identity" ]]; then
  UI_DUMP_OK=0
  if "$XENOID_BIN" --instance "$INSTANCE" ui dump >"$UI_DUMP_JSON" 2>"$TMP/ui-dump.err"; then
    UI_DUMP_OK=1
  fi
fi

# Verify SELinux control node is readable as root before asserting app EACCES (missing != denied)
ROOT_SELINUX_OK=1
if [[ "$CASE_MODE" == "all" || "$CASE_MODE" == "access" ]]; then
  ROOT_SELINUX_OK=0
  if daemon_root_exec "$INSTANCE" "test \"\$(cat /sys/fs/selinux/enforce)\" = 1 && test -n \"\$(cat /sys/fs/selinux/policyvers)\"" >"$TMP/root-selinux.json" 2>&1; then
    if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("ok") is True' "$TMP/root-selinux.json" 2>/dev/null; then
      ROOT_SELINUX_OK=1
    fi
  fi
fi

# Capture logcat cursor before the timed case budget (bounded so stalled ADB cannot hang).
LOGCAT_SINCE="$(run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" shell date '+%m-%d %H:%M:%S.000' 2>/dev/null | tr -d '\r' || true)"

# Per-case probe execution budget (Step 2: 30s for hal, 15s for other single cases, 90s for full 'all')
if [[ "$CASE_MODE" == "hal" ]]; then
  CASE_DEADLINE_MS=30000
elif [[ "$CASE_MODE" == "all" ]]; then
  CASE_DEADLINE_MS=90000
else
  CASE_DEADLINE_MS=15000
fi

EXEC_START_MS="$(now_ms)"
EXEC_DEADLINE_MS="$(( EXEC_START_MS + CASE_DEADLINE_MS ))"

HAL_PRIV_JSON="$TMP/hal-priv.json"
POST_SLOW_CONFIG_RESULT_JSON="$TMP/kb-check-result.json"
if [[ "$CASE_MODE" == "all" || "$CASE_MODE" == "hal" ]]; then
  if ! run_until_deadline_ms "$EXEC_DEADLINE_MS" 20 python3 -c 'import json,pathlib,sys; root,inst,cmd=pathlib.Path(sys.argv[1]),sys.argv[2],sys.argv[3]; sys.path.insert(0,str(root/"src")); from xenoid.backend import RuntimeManager; from xenoid.config import resolve_instance; from xenoid.daemon_client import DaemonClient; ctx,cfg,lease=resolve_instance(inst,project_root=root); res=DaemonClient(ctx,lease,RuntimeManager(ctx,cfg,lease).docker_base_cmd()).root_exec(cmd); print(json.dumps(res,separators=(",",":"))); raise SystemExit(0 if res.get("ok") else 1)' "$ROOT" "$INSTANCE" "$REMOTE_HAL_HELPER" >"$TMP/hal-priv-wrap.json" 2>"$TMP/hal-priv.err"; then
    emit_error "hal_privileged_probe_failed" "$(cat "$TMP/hal-priv-wrap.json" "$TMP/hal-priv.err" 2>/dev/null | tail -c 600)"
    exit 1
  fi
  python3 - "$TMP/hal-priv-wrap.json" "$HAL_PRIV_JSON" <<'PY' || {
import json, pathlib, sys
wrap = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
stdout = str(wrap.get("stdout") or "").strip()
doc = json.loads(stdout.splitlines()[-1])
pathlib.Path(sys.argv[2]).write_text(json.dumps(doc), encoding="utf-8")
PY
    emit_error "hal_privileged_probe_invalid" "malformed HAL helper output"
    exit 1
  }
  # Exercise non-destructive authenticated KeyMint config -> ACK revalidation after slow-peer test.
  run_post_slow_keybox_check "$EXEC_DEADLINE_MS" "$XENOID_BIN" "$INSTANCE" \
    "$TMP/kb-check.json" "$TMP/kb-check.err" "$POST_SLOW_CONFIG_RESULT_JSON" || true
fi

START_RC=0
run_until_deadline_ms "$EXEC_DEADLINE_MS" 0 "$ADB_BIN" -s "$ADB_TARGET" shell am start -S -W -n "$PACKAGE/.ProbeActivity" --es case "$CASE_MODE" >"$TMP/start.out" 2>&1 || START_RC=$?
if [[ "$START_RC" -eq 124 ]]; then
  PROBE_EXEC_MS="$(( $(now_ms) - EXEC_START_MS ))"
  emit_error "probe_timeout" "elapsedMs=${PROBE_EXEC_MS} budgetMs=${CASE_DEADLINE_MS} launch_timed_out"
  exit 1
elif [[ "$START_RC" -ne 0 ]]; then
  emit_error "probe_launch_failed" "$(cat "$TMP/start.out")"
  exit 1
fi

TAP_JSON="$TMP/tap.json"
PROBE_JSON="$TMP/probe-result.json"
POLL_OUT="$(poll_probe_until_deadline "$EXEC_START_MS" "$EXEC_DEADLINE_MS" "$CASE_MODE" \
  "$ADB_BIN" "$ADB_TARGET" "$REMOTE_DIR" "$XENOID_BIN" "$INSTANCE" \
  "$TAP_JSON" "$TMP/tap.err" "$PROBE_JSON")"
RESULT_READY="$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("resultReady") is True else "0")' "$POLL_OUT")"
READY_SEEN="$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("readySeen") is True else "0")' "$POLL_OUT")"
TAP_OK="$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1]).get("tapOk") is True else "0")' "$POLL_OUT")"
PROBE_EXEC_MS="$(python3 -c 'import json,sys; print(int(json.loads(sys.argv[1]).get("elapsedMs", 0)))' "$POLL_OUT")"

if [[ "$RESULT_READY" != 1 || "$PROBE_EXEC_MS" -gt "$CASE_DEADLINE_MS" ]]; then
  if [[ -n "$LOGCAT_SINCE" ]]; then
    run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" logcat -d -T "$LOGCAT_SINCE" -s XenoidStealthProbe:I AndroidRuntime:E chromium:F DEBUG:F >"$TMP/logcat.txt" 2>/dev/null || true
  else
    run_bounded_seconds 5 "$ADB_BIN" -s "$ADB_TARGET" logcat -d -t 30 -s XenoidStealthProbe:I AndroidRuntime:E chromium:F DEBUG:F >"$TMP/logcat.txt" 2>/dev/null || true
  fi
  emit_error "probe_timeout" "elapsedMs=${PROBE_EXEC_MS} budgetMs=${CASE_DEADLINE_MS} $(tail -n 20 "$TMP/logcat.txt" 2>/dev/null || true)"
  exit 1
fi

FEATURES_XML="$TMP/features.xml"
PM_FEATURES="$TMP/pm-features.txt"
SETTINGS_TRUTH="$TMP/settings-truth.json"
if [[ "$CASE_MODE" == "all" ]]; then
  run_bounded_seconds 10 "$ADB_BIN" -s "$ADB_TARGET" exec-out cat /system/etc/permissions/xenoid-hardware-features.xml >"$FEATURES_XML" 2>/dev/null || true
  run_bounded_seconds 10 "$ADB_BIN" -s "$ADB_TARGET" shell pm list features >"$PM_FEATURES" 2>/dev/null || true
fi
if [[ "$CASE_MODE" == "all" || "$CASE_MODE" == "identity" ]]; then
  run_bounded_seconds 10 python3 -c 'import json,pathlib,sys; root,inst=pathlib.Path(sys.argv[1]),sys.argv[2]; sys.path.insert(0,str(root/"src")); from xenoid.backend import RuntimeManager; from xenoid.config import resolve_instance; from xenoid.daemon_client import DaemonClient; ctx,cfg,lease=resolve_instance(inst,project_root=root); cmd="printf \"{\\\"adb\\\":\\\"%s\\\",\\\"dev\\\":\\\"%s\\\",\\\"boot\\\":\\\"%s\\\"}\\n\" \"$(settings get global adb_enabled)\" \"$(settings get global development_settings_enabled)\" \"$(settings get global boot_count)\""; res=DaemonClient(ctx,lease,RuntimeManager(ctx,cfg,lease).docker_base_cmd()).root_exec(cmd); print(json.dumps(res,separators=(",",":")))' "$ROOT" "$INSTANCE" >"$SETTINGS_TRUTH" 2>/dev/null || true
fi

set +e
REPORT="$(evaluate_stealth_report "$SCHEMA" "$INSTANCE" "$ADB_TARGET" "$CASE_MODE" \
  "$BUILD_INSTALL_MS" "$PROBE_EXEC_MS" "$CASE_DEADLINE_MS" \
  "$PROBE_JSON" "$UI_DUMP_JSON" "$UI_DUMP_OK" "$TAP_JSON" "$TAP_OK" "$READY_SEEN" \
  "$FEATURES_XML" "$PM_FEATURES" "$ROOT_SELINUX_OK" "$HAL_PRIV_JSON" "$POST_SLOW_CONFIG_RESULT_JSON" \
  "$SETTINGS_TRUTH")"
EXIT_CODE=$?
set -e

if [[ -n "$OUT_PATH" ]]; then
  mkdir -p "$(dirname "$OUT_PATH")"
  printf '%s\n' "$REPORT" > "$OUT_PATH"
fi
printf '%s\n' "$REPORT"
exit "$EXIT_CODE"
}

evaluate_stealth_report() {
python3 - "$@" <<'PY'
import json
import pathlib
import subprocess
import sys

(
    schema,
    instance,
    adb_target,
    case_mode,
    build_install_ms_raw,
    probe_exec_ms_raw,
    case_deadline_ms_raw,
    probe_path,
    ui_dump_path,
    ui_dump_ok_raw,
    tap_path,
    tap_ok_raw,
    ready_seen_raw,
    features_xml_path,
    pm_features_path,
    root_selinux_ok_raw,
    hal_priv_path,
    post_slow_config_result_path,
    settings_truth_path,
) = sys.argv[1:20]

build_install_ms = int(build_install_ms_raw)
probe_exec_ms = int(probe_exec_ms_raw)
case_deadline_ms = int(case_deadline_ms_raw)
ui_dump_ok = ui_dump_ok_raw == "1"
tap_ok = tap_ok_raw == "1"
ready_seen = ready_seen_raw == "1"
root_selinux_ok = root_selinux_ok_raw == "1"
run_all = case_mode == "all"

probe = json.loads(pathlib.Path(probe_path).read_text(encoding="utf-8"))
checks = {}
failed = []

def record(name, ok, detail):
    checks[name] = {"ok": bool(ok), "detail": detail}
    if not ok:
        failed.append(name)

ordinary = probe.get("ordinary") or {}
isolated = probe.get("isolated") or {}
ord_native = ordinary.get("native") or {}
iso_native = isolated.get("native") or {}
ord_uid = ord_native.get("uid", -1)
iso_uid = iso_native.get("uid", -1)

record(
    "probe_execution_budget",
    probe.get("ok") is True and probe_exec_ms <= case_deadline_ms,
    {"probeExecutionMs": probe_exec_ms, "deadlineMs": case_deadline_ms, "compileInstallMs": build_install_ms},
)

if case_mode != "hal":
    ord_app_id = ord_uid % 100000 if isinstance(ord_uid, int) and ord_uid >= 0 else -1
    iso_app_id = iso_uid % 100000 if isinstance(iso_uid, int) and iso_uid >= 0 else -1
    record(
        "uid_isolation",
        isolated.get("ok") is True
        and 10000 <= ord_app_id < 90000
        and 90000 <= iso_app_id < 100000
        and ord_uid != iso_uid,
        {"ordinaryUid": ord_uid, "isolatedUid": iso_uid, "isolatedOk": isolated.get("ok")},
    )

# ---------------- ACCESS ----------------
if run_all or case_mode == "access":
    pkgs = ordinary.get("packages") or {}
    record(
        "control_package_hidden",
        pkgs.get("controlPackageNameNotFound") is True
        and pkgs.get("controlPackageVisible") is False
        and pkgs.get("controlPackageListed") is False
        and pkgs.get("controlLauncherVisible") is False
        and isolated.get("controlPackageVisible") is False
        and isolated.get("controlLauncherVisible") is False,
        {"ordinary": pkgs, "isolatedOutcome": isolated.get("packageCheckOutcome")},
    )

    dir_failures = {}
    for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
        dirs = nat.get("directories") or {}
        for key in ("root", "sockets", "staging", "mntVendor"):
            entry = dirs.get(key) or {}
            err = entry.get("errno")
            lerr = entry.get("libcErrno")
            ok = (
                err in (0, 13)
                and lerr == err
                and (err != 0 or entry.get("complete") is True)
                and entry.get("hidden") == 0
                and entry.get("libcHidden") == 0
                and entry.get("tailLeaks") == 0
            )
            if not ok:
                dir_failures[f"{label}.{key}"] = entry
    record("raw_getdents64_clean", not dir_failures, dir_failures or {"ok": True})

    statx_failures = {}
    for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
        items = nat.get("statxHidden") or []
        if not items:
            statx_failures[label] = "missing_statx_results"
            continue
        for item in items:
            if item.get("rawErrno") not in (2, 13) or item.get("libcErrno") != item.get("rawErrno"):
                statx_failures[f"{label}:{item.get('path')}"] = item
    record("raw_statx_hidden", not statx_failures, statx_failures or {"checkedPaths": len(ord_native.get("statxHidden") or [])})

    ord_ks = ord_native.get("kernelAndSelinux") or {}
    iso_ks = iso_native.get("kernelAndSelinux") or {}
    def xattr_domain_ok(ks, prefix):
        return (
            ks.get("selinuxXattrErrno") == 0
            and ks.get("selinuxXattrSize", 0) > 0
            and ks.get("selinuxXattrRead") == ks.get("selinuxXattrSize")
            and ks.get("selinuxXattrNulTerminated") is True
            and str(ks.get("selinuxXattrValue", "")).startswith(prefix)
        )
    selinux_ok = (
        root_selinux_ok
        and ord_ks.get("selinuxEnforceOpenErrno") == 13
        and ord_ks.get("selinuxPolicyversOpenErrno") == 13
        and ord_ks.get("selinuxEnforceAccessRErrno") == 13
        and (ord_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
        and (ord_ks.get("selinuxEnforceStatx") or {}).get("libcErrno") == 0
        and str(ord_ks.get("attrCurrent", "")).startswith("u:r:untrusted_app")
        and xattr_domain_ok(ord_ks, "u:r:untrusted_app")
        and iso_ks.get("selinuxEnforceOpenErrno") == 13
        and iso_ks.get("selinuxEnforceAccessRErrno") == 13
        and (iso_ks.get("selinuxEnforceStatx") or {}).get("rawErrno") == 0
        and str(iso_ks.get("attrCurrent", "")).startswith("u:r:isolated_app")
        and xattr_domain_ok(iso_ks, "u:r:isolated_app")
        and (iso_ks.get("procVersionStatx") or {}).get("rawErrno") == 13
        and iso_ks.get("procVersionOpenErrno") == 13
        and ord_ks.get("unameErrno") == 0
        and "5.10.107-android13" in str(ord_ks.get("unameRelease", ""))
        and ord_ks.get("unameMachine") == "aarch64"
        and ord_ks.get("iomemErrno") == 0
        and ord_ks.get("iomemHasMali") is True
        and ord_ks.get("iomemHasUfs") is True
        and ord_ks.get("iomemHasExynosUart") is True
        and ord_ks.get("iomemHasQualcomm") is False
    )
    record("selinux_and_kernel_syscalls", selinux_ok, {"rootSelinuxReadable": root_selinux_ok, "ordinary": ord_ks, "isolated": iso_ks})

    ord_acc = ord_native.get("accessExtended") or {}
    iso_acc = iso_native.get("accessExtended") or {}
    ord_iters = ord_acc.get("stressIterations")
    iso_iters = iso_acc.get("stressIterations")
    record(
        "access_boundaries_and_fd_stress",
        ord_acc.get("ok") is True
        and isinstance(ord_iters, int)
        and not isinstance(ord_iters, bool)
        and ord_iters >= 64
        and iso_acc.get("ok") is True
        and isinstance(iso_iters, int)
        and not isinstance(iso_iters, bool)
        and iso_iters == 0,
        {"ordinary": ord_acc, "isolated": iso_acc},
    )

# ---------------- PROCESS ----------------
if run_all or case_mode == "process":
    ord_proc = ord_native.get("processCoherence") or {}
    iso_proc = iso_native.get("processCoherence") or {}
    record(
        "process_libc_raw_coherence",
        ord_proc.get("ok") is True and iso_proc.get("ok") is True,
        {"ordinary": ord_proc, "isolated": iso_proc},
    )
    webview = ordinary.get("webView") or {}
    record(
        "webview_local_renderer",
        webview.get("ok") is True,
        webview,
    )

# ---------------- IDENTITY ----------------
if run_all or case_mode == "identity":
    expected_identity = {
        "ro.hardware": "raven",
        "ro.board.platform": "gs101",
        "ro.product.brand": "google",
        "ro.product.manufacturer": "Google",
        "ro.product.model": "Pixel 6 Pro",
        "ro.product.device": "raven",
        "ro.product.name": "raven",
        "ro.debuggable": "0",
        "ro.build.type": "user",
        "ro.build.tags": "release-keys",
        "ro.build.selinux": "1",
        "ro.crypto.state": "encrypted",
        "ro.crypto.type": "file",
        "ro.opengles.version": "196610",
    }
    prop_failures = {}
    for label, nat in (("ordinary", ord_native), ("isolated", iso_native)):
        p = nat.get("properties") or {}
        ident = p.get("identity") or {}
        mismatched = {k: {"expected": v, "actual": ident.get(k)} for k, v in expected_identity.items() if ident.get(k) != v}
        if (
            p.get("enumeratedCount", 0) <= 0
            or p.get("leakedCount", -1) != 0
            or bool(p.get("hiddenVisible"))
            or bool(mismatched)
            or p.get("areasRead", 0) <= 0
            or bool(p.get("readerMismatches"))
            or bool(p.get("rawAreaLeaks"))
        ):
            prop_failures[label] = {
                "enumeratedCount": p.get("enumeratedCount"),
                "areasRead": p.get("areasRead"),
                "leaked": p.get("leaked"),
                "hiddenVisible": p.get("hiddenVisible"),
                "readerMismatches": p.get("readerMismatches"),
                "rawAreaLeaks": p.get("rawAreaLeaks"),
                "identityMismatch": mismatched,
            }
    gp = ordinary.get("getprop") or {}
    if gp.get("exitCode") != 0 or gp.get("lineCount", 0) <= 0 or gp.get("leakedCount", -1) != 0:
        prop_failures["getprop"] = gp

    j_id = ordinary.get("javaIdentity") or {}
    ord_ident = ((ord_native.get("properties") or {}).get("identity") or {})
    if (
        j_id.get("brand") != ord_ident.get("ro.product.brand")
        or j_id.get("manufacturer") != ord_ident.get("ro.product.manufacturer")
        or j_id.get("model") != ord_ident.get("ro.product.model")
        or j_id.get("device") != ord_ident.get("ro.product.device")
        or j_id.get("hardware") != ord_ident.get("ro.hardware")
        or j_id.get("fingerprint") != ord_ident.get("ro.build.fingerprint")
        or len(str(j_id.get("androidId") or "")) != 16
        or j_id.get("hasQpnpPon") is not False
        or j_id.get("hasTouchscreen") is not True
    ):
        prop_failures["javaIdentity"] = j_id

    if pathlib.Path(settings_truth_path).is_file():
        try:
            wrap = json.loads(pathlib.Path(settings_truth_path).read_text(encoding="utf-8"))
            truth = json.loads(str(wrap.get("stdout") or "").strip())
            for s_key, j_key in (("adb", "adbEnabledSetting"), ("dev", "devSettingsEnabled"), ("boot", "bootCountSetting")):
                if str(truth.get(s_key)) != str(j_id.get(j_key)):
                    prop_failures[f"settings_{s_key}"] = {"truth": truth.get(s_key), "app": j_id.get(j_key)}
        except Exception as exc:
            prop_failures["settingsTruthParse"] = str(exc)

    record("properties_and_java_identity", not prop_failures, prop_failures or {"areasRead": (ord_native.get("properties") or {}).get("areasRead")})

    ord_id_ext = ord_native.get("identityExtended") or {}
    iso_id_ext = iso_native.get("identityExtended") or {}
    record(
        "statfs_rtc_input_and_sda_telemetry",
        ord_id_ext.get("ok") is True and iso_id_ext.get("ok") is True,
        {"ordinary": ord_id_ext, "isolated": iso_id_ext},
    )

    acc = ordinary.get("accessibility") or {}
    ui_dump_doc = {}
    if ui_dump_ok and pathlib.Path(ui_dump_path).is_file():
        try:
            ui_dump_doc = json.loads(pathlib.Path(ui_dump_path).read_text(encoding="utf-8"))
        except Exception:
            ui_dump_doc = {}
    acc_ok = (
        ui_dump_ok
        and ui_dump_doc.get("ok") is True
        and ui_dump_doc.get("schema") == "dev.xenoid.ui-hierarchy/v1"
        and acc.get("managerEnabled") is False
        and acc.get("enabledServiceCount") == 0
        and acc.get("secureSetting", "") == ""
    )
    record("no_accessibility_service", acc_ok, {"uiDumpOk": ui_dump_ok, "accessibility": acc})

# ---------------- GRAPHICS ----------------
if run_all or case_mode == "graphics":
    egl = ord_native.get("eglGles") or {}
    vk = ord_native.get("vulkan") or {}
    iso_gfx = isolated.get("graphics") or {}
    iso_egl = iso_gfx.get("eglGles") or {}
    iso_vk = iso_gfx.get("vulkan") or {}

    def check_egl_ok(g):
        major = g.get("glMajor")
        minor = g.get("glMinor")
        version = str(g.get("glVersion", ""))
        glsl = str(g.get("glShadingLanguageVersion", ""))
        lower_ver = version.casefold()
        lower_glsl = glsl.casefold()
        banner_leaks = ("angle", "swiftshader", "google", "mesa", "emulator", "llvmpipe", "lavapipe")
        return (
            g.get("ok") is True
            and g.get("drawReadbackOk") is True
            and major == 3
            and minor in (1, 2)
            and g.get("es32ContextCreated") is (minor == 2)
            and g.get("eglVendor") == "ARM"
            and g.get("eglExtensionsForbidden") is False
            and g.get("glVendor") == "ARM"
            and g.get("glRenderer") == "Mali-G78"
            and version.startswith(f"OpenGL ES 3.{minor} v1.r32p1-")
            and glsl == f"OpenGL ES GLSL ES 3.{minor}0"
            and not any(tok in lower_ver or tok in lower_glsl for tok in banner_leaks)
            and g.get("procGlVendor") == "ARM"
            and g.get("procGlRenderer") == "Mali-G78"
            and not g.get("forbiddenExtensions")
        )

    def check_vk_ok(v):
        expected_driver_ver = (32 << 22) | (1 << 12)
        return (
            v.get("ok") is True
            and v.get("multiInstanceCount") == 12
            and not (v.get("multiFailures") or [])
            and v.get("deviceCount", 0) >= 1
            and v.get("vendorId") == 0x13B5
            and v.get("deviceId") == 0x90910010
            and v.get("deviceType") == 1
            and v.get("deviceName") == "Mali-G78"
            and v.get("driverVersion") == expected_driver_ver
            and v.get("procVendorId") == 0x13B5
            and v.get("procDeviceName") == "Mali-G78"
            and v.get("props2VendorId") == 0x13B5
            and v.get("props2DeviceName") == "Mali-G78"
            and "swiftshader" not in str(v.get("driverName", "")).casefold()
            and "swiftshader" not in str(v.get("driverInfo", "")).casefold()
        )

    iso_egl_ok = iso_egl.get("ok") is True and check_egl_ok(iso_egl)
    iso_vk_ok = iso_vk.get("ok") is True and check_vk_ok(iso_vk)
    record("graphics_egl_gles_draw_and_identity", check_egl_ok(egl) and iso_egl_ok, {"ordinary": egl, "isolated": iso_egl})
    record("graphics_vulkan_12_instances", check_vk_ok(vk) and iso_vk_ok, {"ordinary": vk, "isolated": iso_vk})

# ---------------- HAL ----------------
if run_all or case_mode == "hal":
    bat = ordinary.get("battery") or {}
    bat_sys = ord_native.get("batterySysfs") or {}
    bat_ok = (
        bat.get("ok") is True
        and bat.get("technology") == "Li-ion"
        and bat_sys.get("technologyErrno") == 0
        and bat_sys.get("technology") == "Li-ion"
        and bat_sys.get("capacity") == bat.get("level")
        and abs(bat_sys.get("voltageNowUv", -1) - bat.get("voltageMv", -999) * 1000) <= 50000
    )
    record("battery_technology_and_units", bat_ok, {"java": bat, "sysfs": bat_sys})

    sens = ordinary.get("sensors") or {}
    record("sensors_ordinary_and_negative_period", sens.get("ok") is True, sens)

    cam = ordinary.get("camera") or {}
    cam_ok = (
        cam.get("ok") is True
        and cam.get("isLimitedLevel") is True
        and cam.get("isFullLevel") is False
        and cam.get("hardwareLevel") == 0
        and cam.get("pmHasLevelFull") is False
        and cam.get("rawStreamRejected") is True
        and cam.get("comboTimestampsMatch") is True
        and cam.get("illegalRequestRejected") is True
        and cam.get("postIllegalRecoveryOk") is True
        and cam.get("aeLockAvailable") is True
        and cam.get("awbLockAvailable") is True
        and cam.get("sawActiveScan") is True
        and cam.get("sawFocusedLocked") is True
        and cam.get("lockedLensStationary") is True
        and cam.get("aeLocked") is True
        and cam.get("awbLocked") is True
        and cam.get("cancelAfState") == 0
        and cam.get("framesDelivered", 0) >= 2
    )
    record("camera2_limited_and_recovery", cam_ok, cam)

    fp = ordinary.get("fingerprint") or {}
    fp_ok = (
        fp.get("featurePresent") is True
        and fp.get("managerPresent") is True
        and fp.get("hardwareDetected") is True
        and fp.get("hasEnrolled") is False
        and fp.get("biometricStrongStatus") == 11
    )
    record("fingerprint_unenrolled_boundary", fp_ok, fp)

    ks = ordinary.get("keystore") or {}
    record("android_keystore_lifecycle_and_auth_deny", ks.get("ok") is True, ks)

    hal_priv = json.loads(pathlib.Path(hal_priv_path).read_text(encoding="utf-8")) if pathlib.Path(hal_priv_path).is_file() else {}
    post_slow_detail = {"ok": False, "checked": False, "ready": False, "configured": None, "active": None, "reason": "keybox_status_check_missing"}
    if post_slow_config_result_path and pathlib.Path(post_slow_config_result_path).is_file():
        try:
            parsed_ps = json.loads(pathlib.Path(post_slow_config_result_path).read_text(encoding="utf-8"))
            if isinstance(parsed_ps, dict):
                post_slow_detail = parsed_ps
        except Exception:
            post_slow_detail = {"ok": False, "checked": False, "ready": False, "configured": None, "active": None, "reason": "keybox_status_check_invalid"}
    ps_cfg = post_slow_detail.get("configured")
    ps_alg = post_slow_detail.get("algorithms")
    ps_alg_ok = False
    if (
        isinstance(ps_cfg, bool)
        and isinstance(ps_alg, dict)
        and set(ps_alg.keys()) == {"rsa", "ecdsa", "rsaChainCount", "ecdsaChainCount"}
    ):
        low, high = (2, 64) if ps_cfg else (0, 0)
        rc_cnt = ps_alg.get("rsaChainCount")
        ec_cnt = ps_alg.get("ecdsaChainCount")
        ps_alg_ok = (
            ps_alg.get("rsa") is ps_cfg
            and ps_alg.get("ecdsa") is ps_cfg
            and isinstance(rc_cnt, int)
            and not isinstance(rc_cnt, bool)
            and low <= rc_cnt <= high
            and isinstance(ec_cnt, int)
            and not isinstance(ec_cnt, bool)
            and low <= ec_cnt <= high
        )
    post_slow_config_ok = (
        post_slow_detail.get("ok") is True
        and post_slow_detail.get("checked") is True
        and post_slow_detail.get("ready") is True
        and isinstance(ps_cfg, bool)
        and post_slow_detail.get("active") is ps_cfg
        and ps_alg_ok
    )
    record(
        "hal_privileged_keymint_hat_and_sensors",
        hal_priv.get("ok") is True and post_slow_config_ok,
        {
            "privilegedProbe": hal_priv,
            "postSlowPeerConfigAck": post_slow_config_ok,
            "postSlowPeerConfigDetail": post_slow_detail,
        },
    )

# ---------------- FULL-ONLY TELEMETRY/AUDIO/GNSS/FEATURES ----------------
if run_all:
    tel = ordinary.get("telemetryAndImu") or {}
    s1 = tel.get("sample1") or {}
    s2 = tel.get("sample2") or {}
    gap_ms = float(tel.get("sampleGapMs", 0.0))
    GIB = 1024 ** 3
    si1 = s1.get("rawSysinfo") or {}
    si2 = s2.get("rawSysinfo") or {}
    li1 = s1.get("libcSysinfo") or {}
    li2 = s2.get("libcSysinfo") or {}
    mi1 = s1.get("meminfo") or {}
    mi2 = s2.get("meminfo") or {}
    def mem_sample_valid(si, li, mi):
        free_b = si.get("freeramBytes", 0)
        total_b = si.get("totalramBytes", 0)
        procs = si.get("procs", 0)
        libc_free_b = li.get("freeramBytes", 0)
        libc_total_b = li.get("totalramBytes", 0)
        mem_free_b = mi.get("memFreeKiB", 0) * 1024
        mem_total_b = mi.get("memTotalKiB", 0) * 1024
        return (
            si.get("errno") == 0
            and li.get("errno") == 0
            and mi.get("errno") == 0
            and total_b == 12 * GIB
            and libc_total_b == total_b
            and mem_total_b == total_b
            and int(2.9 * GIB) <= free_b <= int(4.4 * GIB)
            and 430 <= procs <= 540
            and abs(free_b - libc_free_b) <= 8192
            and abs(free_b - mem_free_b) <= 8192
        )
    record(
        "dynamic_sysinfo_freeram",
        gap_ms >= 1500.0
        and mem_sample_valid(si1, li1, mi1)
        and mem_sample_valid(si2, li2, mi2)
        and si2.get("freeramBytes") != si1.get("freeramBytes"),
        {"sampleGapMs": round(gap_ms, 1)},
    )

    irq1 = s1.get("interrupts") or {}
    irq2 = s2.get("interrupts") or {}
    expected_cpus = [f"CPU{i}" for i in range(8)]
    required_irq_substrings = (
        "arch_timer", "exynos4210-uart", "14700000.ufs",
        "1c500000.mali", "sec_ts", "Rescheduling interrupts", "IRQ work interrupts",
    )
    rows1 = {f"{r.get('label', '')}:{r.get('desc', '')}": r.get("counts") or [] for r in (irq1.get("rows") or [])}
    rows2 = {f"{r.get('label', '')}:{r.get('desc', '')}": r.get("counts") or [] for r in (irq2.get("rows") or [])}
    irq_errors = []
    if irq1.get("errno") != 0 or irq2.get("errno") != 0:
        irq_errors.append("interrupts_read_failed")
    if irq1.get("cpus") != expected_cpus or irq2.get("cpus") != expected_cpus:
        irq_errors.append("cpu_header_mismatch")
    if irq1.get("hasQualcommMarkers") or irq2.get("hasQualcommMarkers"):
        irq_errors.append("qualcomm_markers_present")
    for needle in required_irq_substrings:
        match_keys = [k for k in rows1 if needle in k and k in rows2]
        if not match_keys:
            irq_errors.append(f"missing_irq_row:{needle}")
            continue
        c1, c2 = rows1[match_keys[0]], rows2[match_keys[0]]
        if len(c1) != 8 or len(c2) != 8 or not all(c2[i] > c1[i] for i in range(8)):
            irq_errors.append(f"irq_not_monotonic:{match_keys[0]}")
    record("tensor_8cpu_monotonic_interrupts", not irq_errors, {"errors": irq_errors})

    audio = ordinary.get("audio") or {}
    record(
        "audio_mic_nonzero_rms",
        audio.get("ok") is True
        and audio.get("samplesRead", 0) >= 4800
        and audio.get("nonZeroSamples", 0) > 0
        and audio.get("distinctValues", 0) >= 8
        and float(audio.get("rms", 0.0)) > 1.0,
        audio,
    )

    gnss = ordinary.get("gnss") or {}
    record(
        "gnss_satellites_in_fix",
        gnss.get("ok") is True
        and gnss.get("satelliteCount", 0) >= 10
        and gnss.get("usedInFixCount", 0) >= 10
        and gnss.get("hasLocationFix") is True,
        gnss,
    )

    imu = tel.get("imu") or {}
    base_az = float(imu.get("baselineAccelZPeak", 0.0))
    base_az_rms = float(imu.get("baselineAccelZRms", 0.0))
    tap_az = float(imu.get("tapAccelZPeak", 0.0))
    base_gyro_rms = float(imu.get("baselineGyroRms", 0.0))
    base_gyro_x_rms = float(imu.get("baselineGyroXRms", 0.0))
    tap_gyro = float(imu.get("tapGyroPeak", 0.0))
    tap_gyro_x = float(imu.get("tapGyroXPeak", 0.0))
    accel_delta_ms = abs(float(imu.get("peakAccelDeltaMs", 9999.0)))
    gyro_delta_ms = abs(float(imu.get("peakGyroDeltaMs", 9999.0)))
    imu_ok = (
        ready_seen
        and tap_ok
        and imu.get("touchEventReceived") is True
        and imu.get("baselineAccelSamples", 0) >= 5
        and imu.get("tapAccelSamples", 0) >= 5
        and imu.get("baselineGyroSamples", 0) >= 5
        and imu.get("tapGyroSamples", 0) >= 5
        and tap_az > max(base_az_rms * 5.0, base_az + 0.03)
        and tap_gyro > max(base_gyro_rms * 2.5, 0.0065)
        and tap_gyro_x > max(base_gyro_x_rms * 3.5, 0.0055)
        and accel_delta_ms <= 450.0
        and gyro_delta_ms <= 450.0
    )
    record("touch_imu_response", imu_ok, {"readySeen": ready_seen, "tapCommandOk": tap_ok, "imu": imu})

    app_feats = ordinary.get("features") or {}
    hw_proc = subprocess.run(
        [sys.executable, "tests/smoke/smoke-hardware-features.py", "--contract", features_xml_path, "--pm-features", pm_features_path],
        text=True, capture_output=True, timeout=15,
    )
    hw_doc = json.loads(hw_proc.stdout.strip()) if hw_proc.stdout.strip().startswith("{") else {}
    record(
        "hardware_features_parity",
        not (app_feats.get("missing") or [])
        and not (app_feats.get("presentForbidden") or [])
        and hw_proc.returncode == 0
        and hw_doc.get("ok") is True,
        {"appMissing": app_feats.get("missing"), "appForbidden": app_feats.get("presentForbidden"), "contractCheck": hw_doc},
    )

report = {
    "ok": not failed,
    "schema": schema,
    "instance": instance,
    "case": case_mode,
    "adbTarget": adb_target,
    "compileInstallMs": build_install_ms,
    "probeExecutionMs": probe_exec_ms,
    "ordinaryUid": ord_uid,
    "isolatedUid": iso_uid,
    "failedChecks": failed,
    "checks": checks,
}
print(json.dumps(report, separators=(",", ":"), sort_keys=True))
sys.exit(0 if report["ok"] else 1)
PY
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
