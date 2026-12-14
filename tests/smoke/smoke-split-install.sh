#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

INSTANCE_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --instance) INSTANCE_ARG="$2"; shift 2 ;;
    *) echo '{"ok":false,"error":"invalid_arguments"}' >&2; exit 2 ;;
  esac
done

XENOID_BIN="$ROOT/xenoid"
PACKAGE="org.example.installsetprobe"
VERIFIED_JSON="$(python3 "$ROOT/scripts/verify-adb-instance.py" ${INSTANCE_ARG:+--instance "$INSTANCE_ARG"} --json)"
ADB_TARGET="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["adbTarget"])' "$VERIFIED_JSON")"
INSTANCE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["instanceName"])' "$VERIFIED_JSON")"
ADB_BIN="$(python3 -c 'import sys; sys.path.insert(0,"src"); from xenoid.util import which; print(which("adb") or "adb")')"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-split-smoke.XXXXXX")"
chmod 0700 "$TMP"
cleanup() {
  "$XENOID_BIN" --instance "$INSTANCE" app uninstall "$PACKAGE" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

OUT_DIR="$("$ROOT/tests/install-set-probe/build.sh" "$TMP/probe" 2>"$TMP/build.err")"
OTHER_DIR="$("$ROOT/tests/install-set-probe/build.sh" "$TMP/other-signer" 2>"$TMP/build2.err")"

# 1. Negative pre-upload rejections: missing feature split and mismatched signer
if "$XENOID_BIN" --instance "$INSTANCE" app install "$OUT_DIR/base.apk" \
  --split "$OUT_DIR/config.arm64_v8a.apk" >"$TMP/missing-feature.json" 2>&1; then
  echo '{"ok":false,"error":"missing_feature_split_was_accepted"}' >&2
  exit 1
fi
if "$XENOID_BIN" --instance "$INSTANCE" app install "$OUT_DIR/base.apk" \
  --split "$OTHER_DIR/feature.apk" \
  --split "$OUT_DIR/config.arm64_v8a.apk" >"$TMP/mismatched-signer.json" 2>&1; then
  echo '{"ok":false,"error":"mismatched_signer_split_was_accepted"}' >&2
  exit 1
fi

# 2. Positive atomic base + feature + arm64 split install and runtime execution check
"$XENOID_BIN" --instance "$INSTANCE" app uninstall "$PACKAGE" >/dev/null 2>&1 || true
"$XENOID_BIN" --instance "$INSTANCE" app install "$OUT_DIR/base.apk" \
  --split "$OUT_DIR/feature.apk" \
  --split "$OUT_DIR/config.arm64_v8a.apk" >"$TMP/install-splits.json"

"$ADB_BIN" -s "$ADB_TARGET" shell am force-stop "$PACKAGE" >/dev/null 2>&1 || true
"$ADB_BIN" -s "$ADB_TARGET" shell rm -f "/data/data/$PACKAGE/files/result.json" >/dev/null 2>&1 || true
"$XENOID_BIN" --instance "$INSTANCE" app start "$PACKAGE/.ProbeActivity" --wait >"$TMP/start.json"
result_json=""
for _ in $(seq 1 25); do
  result_json="$("$XENOID_BIN" --instance "$INSTANCE" root exec "cat /data/data/$PACKAGE/files/result.json 2>/dev/null || true" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("stdout") or "").strip())')"
  [[ -n "$result_json" ]] && break
  sleep 0.2
done
pm_paths="$("$ADB_BIN" -s "$ADB_TARGET" shell pm path "$PACKAGE" | tr -d '\r')"

python3 - "$TMP/install-splits.json" "$TMP/missing-feature.json" "$TMP/mismatched-signer.json" "$result_json" "$pm_paths" <<'PY'
import json, sys
install_res = json.loads(open(sys.argv[1]).read())
missing_res = json.loads(open(sys.argv[2]).read())
signer_res = json.loads(open(sys.argv[3]).read())
raw_probe, pm_paths = sys.argv[4:6]

assert missing_res.get("ok") is False and missing_res.get("errorCode") == "apk_split_missing", missing_res
assert signer_res.get("ok") is False and signer_res.get("errorCode") == "apk_signer_mismatch", signer_res
assert install_res.get("ok") is True and install_res.get("schema") == "dev.xenoid.research-app/v1", install_res
assert install_res.get("packageName") == "org.example.installsetprobe", install_res
assert install_res.get("versionCode") == 1, install_res
assert install_res.get("splitCount") == 2, install_res
assert isinstance(install_res.get("setSha256"), str) and len(install_res["setSha256"]) == 64, install_res
assert raw_probe, "probe did not produce result.json"
data = json.loads(raw_probe)
assert data.get("ok") is True, f"probe failed: {data}"
assert data.get("featureText") == "split execution ok", f"feature execution/resource failed: {data}"
assert data.get("nativeToken") == "split-arm64-ok", f"abi split native lib failed: {data}"
assert "feature" in data.get("splitNames", []), f"feature split missing: {data}"
assert "config.arm64_v8a" in data.get("splitNames", []), f"abi split missing: {data}"
lines = [l for l in pm_paths.splitlines() if l.startswith("package:")]
assert len(lines) >= 3, f"expected >=3 APK paths, got {lines}"

print(json.dumps({
    "ok": True,
    "schema": "dev.xenoid.split-install-smoke/v1",
    "packageName": install_res["packageName"],
    "versionCode": install_res["versionCode"],
    "splitCount": install_res["splitCount"],
    "setSha256": install_res["setSha256"],
    "featureExecuted": True,
    "nativeLoaded": True,
    "missingSplitRejected": True,
    "mismatchedSignerRejected": True,
}, sort_keys=True, separators=(",", ":")))
PY
