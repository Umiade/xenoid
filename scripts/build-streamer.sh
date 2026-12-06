#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export TZ=UTC

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/android-sdk-root.sh"

SDK="$(xenoid_android_sdk_root)"
API="${ANDROID_API:-35}"
BT="${ANDROID_BUILD_TOOLS:-$SDK/build-tools/35.0.0}"
ANDROID_JAR="$SDK/platforms/android-$API/android.jar"
D8="$BT/d8"
if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/javac" ]]; then
  JAVAC="$JAVA_HOME/bin/javac"
else
  JAVAC="$(command -v javac || true)"
fi

[[ -n "$JAVAC" && -x "$JAVAC" ]] || { echo "missing javac" >&2; exit 127; }
[[ -x "$D8" ]] || { echo "missing $D8" >&2; exit 127; }
[[ -f "$ANDROID_JAR" ]] || { echo "missing $ANDROID_JAR" >&2; exit 127; }
command -v python3 >/dev/null 2>&1 || { echo "missing python3" >&2; exit 127; }

SRC_DIR="$ROOT/native/xenoid-streamer/src"
OUT_JAR="$ROOT/native/xenoid-streamer/xenoid-streamer.jar"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/xenoid-streamer-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex"

SOURCES=()
while IFS= read -r rel; do
  [[ -n "$rel" ]] && SOURCES+=("$rel")
done < <(cd "$SRC_DIR" && find . -type f -name '*.java' | sed 's|^\./||' | LC_ALL=C sort)

[[ "${#SOURCES[@]}" -gt 0 ]] || { echo "no Java sources under $SRC_DIR" >&2; exit 1; }

(
  cd "$SRC_DIR"
  "$JAVAC" -source 8 -target 8 -encoding UTF-8 -Xlint:-options \
    -classpath "$ANDROID_JAR" \
    -d "$WORK/classes" \
    "${SOURCES[@]}"
)

CLASSES=()
while IFS= read -r cls; do
  [[ -n "$cls" ]] && CLASSES+=("$cls")
done < <(find "$WORK/classes" -type f -name '*.class' | LC_ALL=C sort)

[[ "${#CLASSES[@]}" -gt 0 ]] || { echo "javac produced no class files" >&2; exit 1; }

"$D8" --release --min-api 33 --lib "$ANDROID_JAR" --output "$WORK/dex" "${CLASSES[@]}"

[[ -f "$WORK/dex/classes.dex" ]] || { echo "d8 did not emit classes.dex" >&2; exit 1; }

python3 - "$ROOT/scripts" "$WORK/dex/classes.dex" "$WORK/raw.jar" "$OUT_JAR" <<'PY'
import sys
import zipfile
from pathlib import Path

scripts_dir = Path(sys.argv[1])
dex_path = Path(sys.argv[2])
raw_jar = Path(sys.argv[3])
out_jar = Path(sys.argv[4])

sys.path.insert(0, str(scripts_dir))
from xenoid_archive import canonicalize_zip  # noqa: E402

dex_bytes = dex_path.read_bytes()
if len(dex_bytes) < 40 or not dex_bytes.startswith(b"dex\n") or dex_bytes[7:8] != b"\x00":
    raise SystemExit("invalid classes.dex header")
if b"Ldev/xenoid/streamer/StreamerMain;" not in dex_bytes:
    raise SystemExit("classes.dex missing StreamerMain entrypoint")

forbidden = (b"xenoid-mock", b"mock", b"replay", b"/Users/", b"/home/")
dex_lower = dex_bytes.lower()
for marker in forbidden:
    if marker.lower() in dex_lower:
        raise SystemExit(f"prohibited marker in classes.dex: {marker.decode('ascii', 'replace')}")

manifest = (
    b"Manifest-Version: 1.0\n"
    b"Main-Class: dev.xenoid.streamer.StreamerMain\n"
)

with zipfile.ZipFile(raw_jar, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    zf.writestr("META-INF/MANIFEST.MF", manifest)
    zf.writestr("classes.dex", dex_bytes)

canonicalize_zip(raw_jar, out_jar)

with zipfile.ZipFile(out_jar, "r") as zf:
    names = zf.namelist()
    if names != sorted(names) or "classes.dex" not in names or "META-INF/MANIFEST.MF" not in names:
        raise SystemExit(f"unexpected jar entries: {names}")
    for info in zf.infolist():
        if info.date_time != (1980, 1, 1, 0, 0, 0):
            raise SystemExit(f"non-canonical timestamp on {info.filename}: {info.date_time}")

jar_lower = out_jar.read_bytes().lower()
for marker in forbidden:
    if marker.lower() in jar_lower:
        raise SystemExit(f"prohibited marker in jar: {marker.decode('ascii', 'replace')}")
PY

printf '%s\n' "$OUT_JAR"
