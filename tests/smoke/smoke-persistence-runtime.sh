#!/usr/bin/env bash
# Verify persistent /data identity and Android app state across runtime recreation.
# Uses an ordinary, non-system app to read Settings, SharedPreferences, SQLite,
# KeyStore, credential-encrypted and device-protected storage.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
INSTANCE="${XENOID_INSTANCE:-default}"
xenoid_cli() { ./xenoid --instance "$INSTANCE" "$@"; }
PACKAGE="org.example.persistenceruntimeprobe"
SECOND_INSTANCE="${XENOID_SECOND_INSTANCE:-phone-b}"
PROBE_DIR="$ROOT/tests/persistence-runtime-probe"
PROBE_BUILD="$PROBE_DIR/build.sh"
OUT_DIR="${XENOID_STATE_ROOT:-$HOME/.xenoid/instances}/persistence-probe"
mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"
REPORT="$OUT_DIR/report.json"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-persistence.XXXXXX")"
chmod 0700 "$TMP"
cleanup() {
  ./xenoid --instance "$INSTANCE" adb uninstall "$PACKAGE" >/dev/null 2>&1 || true
  ./xenoid --instance "$SECOND_INSTANCE" adb uninstall "$PACKAGE" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

json_ok() { python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") else 1)' </dev/null; }
json_get() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1],""))' "$1"; }

log() { echo "[persistence] $*" >&2; }
fail() { echo "[persistence] FAIL: $*" >&2; exit 1; }

adb_shell() { xenoid_cli adb shell "$@"; }

read_runtime_status() {
  local out="$1"
  xenoid_cli status > "$out" 2>"$TMP/status.err" || true
  python3 - "$out" <<'PY'
import json, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
data = json.loads(raw)
ri = data.get("runtimeIdentity") if isinstance(data.get("runtimeIdentity"), dict) else {}
running = "true" if data.get("running") is True else "false"
cid = str(ri.get("containerId") or "")
duuid = str(ri.get("dataUuid") or "")
print(f"{running}\t{cid}\t{duuid}")
PY
}

collect_probe() {
  local phase="$1"
  local out="$TMP/probe-$phase.json"
  adb_shell "am start -W -n $PACKAGE/.ProbeActivity" >/dev/null 2>&1 || true
  local attempt
  for attempt in $(seq 1 15); do
    sleep 2
    if adb_shell "logcat -d -s XenoidPersistenceProbe:I" | python3 -c '
import json, sys
response = json.load(sys.stdin)
raw = response.get("stdout", "") if isinstance(response, dict) else ""
for line in reversed(raw.splitlines()):
    if "{" in line and "}" in line:
        payload = line[line.index("{"):line.rindex("}") + 1]
        try:
            data = json.loads(payload)
            if data.get("ok"):
                print(json.dumps(data))
                sys.exit(0)
        except Exception:
            continue
sys.exit(1)
' > "$out"; then
      break
    fi
    if [ "$attempt" = 15 ]; then
      fail "probe output missing in phase $phase"
    fi
  done
  cat "$out"
}

compare_phase() {
  local phase="$1"
  python3 - "$TMP/baseline.json" "$TMP/probe-$phase.json" "$phase" <<'PY'
import json
import sys
from pathlib import Path

baseline = json.loads(Path(sys.argv[1]).read_text())
actual = json.loads(Path(sys.argv[2]).read_text())
phase = sys.argv[3]
paths = (
    ("marker",),
    ("androidId",),
    ("firstInstallTime",),
    ("credentialEncryptedFiles", "exists"),
    ("credentialEncryptedFiles", "value"),
    ("cache", "exists"),
    ("cache", "value"),
    ("sharedPreferences", "marker"),
    ("sharedPreferences", "loginToken"),
    ("sharedPreferences", "firstInstallTime"),
    ("sqlite", "marker"),
    ("sqlite", "token"),
    ("deviceProtectedStorage", "exists"),
    ("deviceProtectedStorage", "value"),
    ("keystoreToken", "token"),
    ("appScopedExternal", "available"),
    ("appScopedExternal", "exists"),
    ("appScopedExternal", "value"),
    ("appScopedMedia", "available"),
    ("appScopedMedia", "exists"),
    ("appScopedMedia", "value"),
)

def value(document, path):
    current = document
    for item in path:
        if not isinstance(current, dict) or item not in current:
            raise KeyError(".".join(path))
        current = current[item]
    return current

for required in (
    ("credentialEncryptedFiles", "exists"),
    ("cache", "exists"),
    ("deviceProtectedStorage", "exists"),
    ("appScopedExternal", "available"),
    ("appScopedExternal", "exists"),
    ("appScopedMedia", "available"),
    ("appScopedMedia", "exists"),
):
    if value(baseline, required) is not True:
        raise SystemExit(f"baseline storage surface unavailable: {'.'.join(required)}")
for path in paths:
    expected = value(baseline, path)
    observed = value(actual, path)
    if isinstance(expected, str) and path[-1] not in {"available", "exists"} and not expected:
        raise SystemExit(f"baseline value empty: {'.'.join(path)}")
    if expected != observed:
        raise SystemExit(
            f"{phase} mismatch at {'.'.join(path)}: expected={expected!r} actual={observed!r}"
        )
PY
}

log "building persistence probe"
[[ -x "$PROBE_BUILD" ]] || fail "probe build script missing"
APK="$("$PROBE_BUILD")"
[[ -f "$APK" ]] || fail "probe APK missing"

IFS=$'\t' read -r BASE_RUNNING BASE_CONTAINER_ID BASE_DATA_UUID < <(read_runtime_status "$TMP/status-initial.json")
[[ "$BASE_RUNNING" == "true" ]] || fail "instance is not running before initial phase"
[[ -n "$BASE_CONTAINER_ID" && -n "$BASE_DATA_UUID" ]] || fail "initial runtimeIdentity containerId/dataUuid missing"

xenoid_cli adb uninstall "$PACKAGE" >/dev/null 2>&1 || true
log "phase 0: install probe and collect baseline"
installed=0
for attempt in $(seq 1 5); do
  if xenoid_cli adb install -r "$APK" >"$TMP/install.log" 2>&1 \
    && ! grep -q "Failure" "$TMP/install.log"; then
    installed=1
    break
  fi
  sleep 3
done
[ "$installed" = 1 ] || { tail -3 "$TMP/install.log" >&2; fail "probe install failed"; }
for attempt in $(seq 1 10); do
  if xenoid_cli adb shell "pm path $PACKAGE" 2>/dev/null | grep -q "package:"; then
    break
  fi
  sleep 2
done
collect_probe initial > "$TMP/baseline.json"
BASE_MARKER="$(cat "$TMP/baseline.json" | json_get marker)"
BASE_ANDROID_ID="$(cat "$TMP/baseline.json" | json_get androidId)"
BASE_FIRST_INSTALL="$(cat "$TMP/baseline.json" | json_get firstInstallTime)"
compare_phase initial

log "recreate: perform explicit container recreation (start --recreate) and verify identity/data persistence"
xenoid_cli start --recreate >"$TMP/recreate-start.log" 2>&1 || fail "start --recreate failed"
xenoid_cli up --skip-build >"$TMP/recreate-up.log" 2>&1 || fail "up --skip-build after recreate failed"
IFS=$'\t' read -r RECREATE_RUNNING RECREATE_CONTAINER_ID RECREATE_DATA_UUID < <(read_runtime_status "$TMP/status-recreate.json")
[[ "$RECREATE_RUNNING" == "true" ]] || fail "instance not running after recreate"
[[ -n "$RECREATE_CONTAINER_ID" && "$RECREATE_CONTAINER_ID" != "$BASE_CONTAINER_ID" ]] \
  || fail "containerId did not change across explicit recreate"
[[ -n "$RECREATE_DATA_UUID" && "$RECREATE_DATA_UUID" == "$BASE_DATA_UUID" ]] \
  || fail "dataUuid changed across explicit recreate"
collect_probe recreate > "$TMP/recreate.json"
compare_phase recreate

log "stop-up: verify persistence across explicit stop -> up restart"
xenoid_cli stop >"$TMP/stop.log" 2>&1 || fail "stop failed"
IFS=$'\t' read -r STOPPED_RUNNING _ _ < <(read_runtime_status "$TMP/status-stopped.json")
[[ "$STOPPED_RUNNING" == "false" ]] || fail "instance still reported running after stop"
if ! xenoid_cli up --skip-build >"$TMP/up-after-stop.log" 2>&1; then
  python3 - "$TMP/up-after-stop.log" <<'PY' >&2
import json
import sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
code = None
for line in raw.splitlines():
    line = line.strip()
    if line.startswith("{") and '"error"' in line:
        try:
            code = json.loads(line).get("error") or code
        except ValueError:
            continue
if code is None and '"error":' in raw:
    import re
    match = re.search(r'"error":\s*"([a-z0-9_]+)"', raw)
    code = match.group(1) if match else None
print(f"up after stop failed: {code or raw[-200:]}")
PY
  exit 1
fi
IFS=$'\t' read -r RESTART_RUNNING RESTART_CONTAINER_ID RESTART_DATA_UUID < <(read_runtime_status "$TMP/status-restart.json")
[[ "$RESTART_RUNNING" == "true" ]] || fail "instance not running after stop -> up"
[[ -n "$RESTART_CONTAINER_ID" && -n "$RESTART_DATA_UUID" && "$RESTART_DATA_UUID" == "$BASE_DATA_UUID" ]] \
  || fail "dataUuid mismatch after stop -> up"
collect_probe stopped > "$TMP/stopped.json"
compare_phase stopped

log "dual: verify second instance isolation"
DUAL_VERIFIED=false
if ./xenoid --instance "$SECOND_INSTANCE" status 2>/dev/null \
  | python3 -c 'import json,sys; raise SystemExit(0 if json.load(sys.stdin).get("running") is True else 1)'
then
  ./xenoid --instance "$SECOND_INSTANCE" adb uninstall "$PACKAGE" >/dev/null 2>&1 || true
  ./xenoid --instance "$SECOND_INSTANCE" adb install -r "$APK" >/dev/null 2>&1 \
    || fail "second instance probe install failed"
  ./xenoid --instance "$SECOND_INSTANCE" adb shell "am start -W -n $PACKAGE/.ProbeActivity" >/dev/null 2>&1
  sleep 2
  ./xenoid --instance "$SECOND_INSTANCE" adb shell "logcat -d -s XenoidPersistenceProbe:I" | python3 -c '
import json, sys
response = json.load(sys.stdin)
raw = response.get("stdout", "") if isinstance(response, dict) else ""
for line in reversed(raw.splitlines()):
    if "{" in line and "}" in line:
        payload = line[line.index("{"):line.rindex("}") + 1]
        try:
            data = json.loads(payload)
            if data.get("ok"):
                print(json.dumps(data))
                sys.exit(0)
        except Exception:
            continue
sys.exit(1)
' > "$TMP/second.json" || fail "second instance probe output missing"
  B_MARKER="$(cat "$TMP/second.json" | json_get marker)"
  [[ -n "$B_MARKER" && "$B_MARKER" != "$BASE_MARKER" ]] \
    || fail "second instance marker identical to first"
  B_ANDROID_ID="$(cat "$TMP/second.json" | json_get androidId)"
  [[ -n "$B_ANDROID_ID" && "$B_ANDROID_ID" != "$BASE_ANDROID_ID" ]] \
    || fail "second instance Android ID identical to first"
  xenoid_cli hide status >/dev/null 2>&1 \
    || fail "primary instance protection changed during dual-instance run"
  ./xenoid --instance "$SECOND_INSTANCE" hide status >/dev/null 2>&1 \
    || fail "second instance protection changed during primary-instance up"
  DUAL_VERIFIED=true
else
  log "second instance not initialized; skipping dual-instance isolation check"
fi

python3 - "$REPORT" \
  "$INSTANCE" \
  "$BASE_MARKER" \
  "$BASE_ANDROID_ID" \
  "$BASE_FIRST_INSTALL" \
  "$BASE_CONTAINER_ID" \
  "$BASE_DATA_UUID" \
  "$RECREATE_CONTAINER_ID" \
  "$RECREATE_DATA_UUID" \
  "$RESTART_CONTAINER_ID" \
  "$RESTART_DATA_UUID" \
  "$DUAL_VERIFIED" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

(
    report_path,
    instance,
    base_marker,
    base_android_id,
    base_first_install,
    base_cid,
    base_duuid,
    recreate_cid,
    recreate_duuid,
    restart_cid,
    restart_duuid,
    dual_verified,
) = sys.argv[1:13]

def h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

private_report = {
    "ok": True,
    "instance": instance,
    "marker": base_marker,
    "androidId": base_android_id,
    "firstInstallTime": base_first_install,
    "initial": {"containerId": base_cid, "dataUuid": base_duuid},
    "recreate": {"containerId": recreate_cid, "dataUuid": recreate_duuid},
    "restart": {"containerId": restart_cid, "dataUuid": restart_duuid},
    "phases": {
        "initial": "verified",
        "recreate": "verified",
        "restart": "verified",
        "dualIsolation": "verified" if dual_verified == "true" else "skipped",
    },
}
target = Path(report_path)
fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(private_report, indent=2, sort_keys=True) + "\n")
os.chmod(target, 0o600)

proof = {
    "schema": "dev.xenoid.persistence-proof/v1",
    "ok": True,
    "initial": {
        "state": "verified",
        "containerIdSha256": h(base_cid),
        "dataUuidSha256": h(base_duuid),
        "probeMatch": True,
    },
    "recreate": {
        "state": "verified",
        "beforeContainerIdSha256": h(base_cid),
        "afterContainerIdSha256": h(recreate_cid),
        "containerIdChanged": recreate_cid != base_cid,
        "beforeDataUuidSha256": h(base_duuid),
        "afterDataUuidSha256": h(recreate_duuid),
        "dataUuidPreserved": recreate_duuid == base_duuid,
        "probeMatch": True,
    },
    "restart": {
        "state": "verified",
        "stopObserved": True,
        "startObserved": True,
        "afterContainerIdSha256": h(restart_cid),
        "afterDataUuidSha256": h(restart_duuid),
        "dataUuidPreserved": restart_duuid == base_duuid,
        "probeMatch": True,
    },
}
sys.stdout.write(json.dumps(proof, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
PY

log "all persistence phases passed"
