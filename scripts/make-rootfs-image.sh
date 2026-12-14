#!/usr/bin/env bash
# Build /data/xenoid-rootfs.img and perform one explicit operation on the
# persistent /data/xenoid-data.img. The caller owns the Docker volume and keeps
# a crash-safe storage transaction in private instance state.
#
# Usage: make-rootfs-image.sh IMAGE VOLUME ROOTFS_MB DATA_BYTES ACTION EXPECTED_UUID TRANSACTION [LEGACY_VOLUME] [BACKUP_IMAGE] [BACKUP_UUID] [GOOGLE_PROVIDER] [EXPECTED_ROOTFS_UUID] [SEED_BOOT_ID] [SEED_STATFS_FSID] [SEED_EFFECTIVE_JSON_B64] [SEED_LOCATION_PROFILE_B64] [SEED_PERSIST_PROPS_B64] [SEED_DRM_ID]
# ACTION is initialize, preserve, grow, or migrate. There is deliberately no
# implicit "missing means mkfs" fallback.
# Requires: docker, e2fsprogs (mkfs.ext4/blkid) on the Docker engine host.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_IMAGE="${1:-xenoid/redroid:local}"
VOLUME="${2:-xenoid-data}"
SIZE_MB="${3:-3072}"
DATA_SIZE_BYTES="${4:-128000000000}"
DATA_ACTION="${5:-}"
EXPECTED_UUID="${6:--}"
STORAGE_TRANSACTION="${7:--}"
LEGACY_VOLUME="${8:--}"
BACKUP_IMAGE="${9:--}"
BACKUP_UUID="${10:--}"
GOOGLE_PROVIDER="${11:-none}"
EXPECTED_ROOTFS_UUID="${12:--}"
SEED_BOOT_ID="${13:--}"
SEED_STATFS_FSID="${14:--}"
SEED_EFFECTIVE_JSON_B64="${15:--}"
SEED_LOCATION_PROFILE_B64="${16:--}"
SEED_PERSIST_PROPS_B64="${17:--}"
SEED_DRM_ID="${18:--}"
[[ "$DATA_ACTION" =~ ^(initialize|preserve|grow|migrate)$ ]] || { echo "explicit data action required" >&2; exit 2; }
[[ "$EXPECTED_UUID" == "-" || "$EXPECTED_UUID" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "invalid expected data UUID" >&2; exit 2; }
[[ "$STORAGE_TRANSACTION" == "-" || "$STORAGE_TRANSACTION" =~ ^[0-9a-f]{32}$ ]] || { echo "invalid storage transaction" >&2; exit 2; }
[[ "$LEGACY_VOLUME" == "-" || "$LEGACY_VOLUME" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || { echo "invalid legacy volume" >&2; exit 2; }
[[ "$BACKUP_IMAGE" == "-" || "$BACKUP_IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "invalid backup image" >&2; exit 2; }
[[ "$BACKUP_UUID" == "-" || "$BACKUP_UUID" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "invalid backup UUID" >&2; exit 2; }
[[ "$EXPECTED_ROOTFS_UUID" == "-" || "$EXPECTED_ROOTFS_UUID" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "invalid expected rootfs UUID" >&2; exit 2; }
[[ "$GOOGLE_PROVIDER" == "none" || "$GOOGLE_PROVIDER" == "mindthegapps" || "$GOOGLE_PROVIDER" == "microg" ]] || { echo "invalid Google services provider" >&2; exit 2; }
[[ "$SEED_BOOT_ID" == "-" || "$SEED_BOOT_ID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || { echo "invalid seed boot ID" >&2; exit 2; }
[[ "$SEED_STATFS_FSID" == "-" || ( "$SEED_STATFS_FSID" =~ ^[0-9a-f]{16}$ && "$SEED_STATFS_FSID" != "0000000000000000" ) ]] || { echo "invalid seed statfs FSID" >&2; exit 2; }
[[ "$SEED_EFFECTIVE_JSON_B64" == "-" || "$SEED_EFFECTIVE_JSON_B64" =~ ^[A-Za-z0-9+/=]+$ ]] || { echo "invalid seed effective profile encoding" >&2; exit 2; }
[[ "$SEED_LOCATION_PROFILE_B64" == "-" || "$SEED_LOCATION_PROFILE_B64" =~ ^[A-Za-z0-9+/=]+$ ]] || { echo "invalid seed location profile encoding" >&2; exit 2; }
[[ "$SEED_PERSIST_PROPS_B64" == "-" || "$SEED_PERSIST_PROPS_B64" =~ ^[A-Za-z0-9+/=]+$ ]] || { echo "invalid seed persistent properties encoding" >&2; exit 2; }
[[ "$SEED_DRM_ID" == "-" || "$SEED_DRM_ID" =~ ^[0-9a-f]{32}$ ]] || { echo "invalid seed DRM ID" >&2; exit 2; }
SEED_EFFECTIVE_BYTES="0"
SEED_LOCATION_BYTES="0"
SEED_PERSIST_PROPS_BYTES="0"
if [[ "$SEED_BOOT_ID" != "-" || "$SEED_STATFS_FSID" != "-" || "$SEED_EFFECTIVE_JSON_B64" != "-" || "$SEED_LOCATION_PROFILE_B64" != "-" || "$SEED_PERSIST_PROPS_B64" != "-" || "$SEED_DRM_ID" != "-" ]]; then
  [[ "$DATA_ACTION" == "initialize" ]] || { echo "seed arguments are valid only for initialize" >&2; exit 2; }
  SEED_LEAVES_TAR_B64="-"
  if [[ "$SEED_EFFECTIVE_JSON_B64" != "-" ]]; then
    SEED_EFFECTIVE_BYTES="$(python3 -c 'import base64,json,sys; raw=base64.b64decode(sys.argv[1].encode("ascii"), validate=True); assert 0 < len(raw) <= 262144; doc=json.loads(raw.decode("utf-8")); assert isinstance(doc, dict); print(len(raw))' "$SEED_EFFECTIVE_JSON_B64")" || { echo "invalid seed effective profile payload" >&2; exit 2; }
    SEED_LEAVES_TAR_B64="$(python3 - "$SEED_EFFECTIVE_JSON_B64" <<'PYLEAVES'
import base64, io, json, sys, tarfile
doc = json.loads(base64.b64decode(sys.argv[1].encode("ascii"), validate=True).decode("utf-8"))
leaves = {}
b = doc.get("build") or {}
for k, name in (
    ("manufacturer", "device_manufacturer"),
    ("model", "device_model"),
    ("hardware", "device_hardware"),
    ("platform", "device_platform"),
    ("sku", "device_sku"),
    ("kernel_version_date", "kernel_version_date"),
    ("kernel_tty", "kernel_tty"),
):
    if isinstance(b.get(k), str) and b[k]:
        leaves[name] = b[k] + "\n"
kern = doc.get("kernel") or {}
if isinstance(kern.get("tty"), str) and kern["tty"]:
    leaves["kernel_tty"] = kern["tty"] + "\n"
if isinstance(kern.get("version"), str) and kern["version"]:
    kv = kern["version"]
    if kv.startswith("#1 SMP PREEMPT "):
        kv = kv[len("#1 SMP PREEMPT "):]
    leaves["kernel_version_date"] = kv + "\n"
d = doc.get("display") or {}
for k, name in (
    ("width", "display_width"),
    ("height", "display_height"),
    ("densityDpi", "display_density_dpi"),
    ("physicalPpi", "display_physicalPpi"),
    ("defaultRefreshRateHz", "display_defaultRefreshRateHz"),
    ("peakRefreshRateHz", "display_peakRefreshRateHz"),
    ("fbName", "display_fb_name"),
):
    if d.get(k) is not None:
        leaves[name] = str(d[k]) + "\n"
c = doc.get("cpu") or {}
if isinstance(c.get("implementer"), str) and c["implementer"]:
    leaves["cpu_implementer"] = c["implementer"] + "\n"
if isinstance(c.get("allowedFeatures"), str) and c["allowedFeatures"]:
    leaves["cpu_allowed_features"] = c["allowedFeatures"] + "\n"
cores_list = c.get("cores") or []
if cores_list:
    leaves["cpu_count"] = str(len(cores_list)) + "\n"
for i, core in enumerate(cores_list):
    if not isinstance(core, dict):
        continue
    for k in ("part", "model", "variant", "revision", "capacity"):
        if core.get(k) is not None:
            leaves[f"cpu_{i}_{k}"] = str(core[k]) + "\n"
g = doc.get("gpu") or {}
for k in (
    "vendor", "renderer", "glVersion", "glVersion31", "glslVersion", "glslVersion31",
    "vkDriverName", "vkDriverInfo", "vkVendorId", "vkDeviceId", "vkDriverId",
    "vkDriverVersionMajor", "vkDriverVersionMinor",
):
    if g.get(k) is not None:
        leaves[f"gpu_{k}"] = str(g[k]) + "\n"
st = doc.get("storage") or {}
if isinstance(st.get("mountSource"), str) and st["mountSource"]:
    leaves["storage_mount_source"] = st["mountSource"] + "\n"
    leaves["storage_mountSource"] = st["mountSource"] + "\n"
s_rows = []
for s in (doc.get("sensors") or [])[:32]:
    if isinstance(s, dict) and s.get("handle") and s.get("type"):
        s_rows.append("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in (
            s["handle"], s["type"], s.get("typeString", ""), s.get("name", ""), s.get("vendor", ""),
            s.get("version", 1), s.get("maximumRange", 1.0), s.get("resolution", 1.0),
            s.get("powerMa", 0.0), s.get("minimumDelayUs", 0), s.get("maximumDelayUs", 0), s.get("flags", 0),
        )))
if s_rows:
    leaves["sensors_catalog.tsv"] = "\n".join(s_rows) + "\n"
c_rows = []
for cam in (doc.get("cameras") or [])[:4]:
    if isinstance(cam, dict) and str(cam.get("id")) in ("0", "1"):
        px = cam.get("sensorPixelArray") or {}
        mm = cam.get("sensorPhysicalSizeMm") or {}
        c_rows.append("\t".join(str(x) for x in (
            cam["id"], px.get("width", 0), px.get("height", 0), mm.get("width", 0.0), mm.get("height", 0.0),
            cam.get("focalLengthMm", 0.0), cam.get("aperture", 0.0), "1" if cam.get("flashAvailable") else "0",
        )))
if c_rows:
    leaves["camera_profiles.tsv"] = "\n".join(c_rows) + "\n"
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
    for name in sorted(leaves):
        data = leaves[name].encode("utf-8")
        ti = tarfile.TarInfo(name=name)
        ti.size = len(data)
        ti.mode = 0o644
        ti.uid = 0
        ti.gid = 0
        ti.mtime = 0
        tf.addfile(ti, io.BytesIO(data))
print(base64.b64encode(buf.getvalue()).decode("ascii"))
PYLEAVES
)" || { echo "invalid seed leaf payload" >&2; exit 2; }
  fi
  if [[ "$SEED_LOCATION_PROFILE_B64" != "-" ]]; then
    SEED_LOCATION_BYTES="$(python3 -c 'import base64,sys; raw=base64.b64decode(sys.argv[1].encode("ascii"), validate=True); assert 0 < len(raw) <= 65536; print(len(raw))' "$SEED_LOCATION_PROFILE_B64")" || { echo "invalid seed location profile payload" >&2; exit 2; }
  fi
  if [[ "$SEED_PERSIST_PROPS_B64" != "-" ]]; then
    SEED_PERSIST_PROPS_BYTES="$(python3 -c 'import base64,sys; raw=base64.b64decode(sys.argv[1].encode("ascii"), validate=True); assert 0 < len(raw) <= 65536; print(len(raw))' "$SEED_PERSIST_PROPS_B64")" || { echo "invalid seed persistent properties payload" >&2; exit 2; }
  fi
fi
[[ "$DATA_SIZE_BYTES" =~ ^[0-9]+$ ]] && (( DATA_SIZE_BYTES == 128000000000 )) || {
  echo "data image size must be the canonical 128000000000 bytes" >&2
  exit 2
}
[[ "$SIZE_MB" =~ ^[0-9]+$ ]] && (( SIZE_MB <= 3072 )) || {
  echo "rootfs capacity exceeds the 3 GiB limit" >&2
  exit 61
}
DOCKER=(docker)
if [[ -n "${XENOID_DOCKER_CONTEXT:-}" ]]; then
  DOCKER+=(--context "$XENOID_DOCKER_CONTEXT")
fi

ENGINE_SSH="${XENOID_ENGINE_SSH:-}"
ENGINE_SSH_PORT="${XENOID_ENGINE_SSH_PORT:-}"
SSH=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
[[ -n "$ENGINE_SSH_PORT" ]] && SSH+=(-p "$ENGINE_SSH_PORT")
COLIMA=(colima)
[[ -z "${XENOID_COLIMA_PROFILE:-}" ]] || COLIMA+=(--profile "$XENOID_COLIMA_PROFILE")

is_darwin() { [[ "$(uname -s)" == "Darwin" ]]; }
host_sh() {
  if [[ -n "$ENGINE_SSH" ]]; then
    printf '%s\n' "$1" | "${SSH[@]}" "$ENGINE_SSH" sudo sh -s
  elif is_darwin; then
    "${COLIMA[@]}" ssh -- sudo sh -c "$1"
  else
    sudo sh -c "$1"
  fi
}
host_extract() {
  local container="$1" destination="$2"
  host_sh "rm -rf '$destination'; mkdir -p '$destination'"
  if [[ -n "$ENGINE_SSH" ]]; then
    "${DOCKER[@]}" export "$container" |
      "${SSH[@]}" "$ENGINE_SSH" "sudo tar -C '$destination' -xf -"
  elif is_darwin; then
    "${DOCKER[@]}" export "$container" |
      "${COLIMA[@]}" ssh -- sudo tar -C "$destination" -xf -
  else
    "${DOCKER[@]}" export "$container" |
      sudo tar -C "$destination" -xf -
  fi
}

VOL_PATH="$("${DOCKER[@]}" volume inspect "$VOLUME" --format '{{.Mountpoint}}')"
[[ -n "$VOL_PATH" ]] || { echo "cannot resolve Docker volume $VOLUME" >&2; exit 1; }

digest="$("${DOCKER[@]}" image inspect "$SRC_IMAGE" --format '{{.Id}}')"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "image $SRC_IMAGE has invalid immutable identity" >&2; exit 1; }
SCRIPT_SHA256="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$0")"
E2FSPROGS_IDENTITY="$(host_sh "mkfs.ext4 -V 2>&1 | tr '\\n' ' '")"
ROOTFS_SOURCE_SHA256="$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps({"runtimeImageId":sys.argv[1],"recipeSha256":sys.argv[2],"rootfsSizeMiB":int(sys.argv[3]),"googleProvider":sys.argv[4],"e2fsprogs":sys.argv[5]},sort_keys=True,separators=(",",":")).encode("ascii")).hexdigest())' "$digest" "$SCRIPT_SHA256" "$SIZE_MB" "$GOOGLE_PROVIDER" "$E2FSPROGS_IDENTITY")"
ROOTFS_SOURCE_UUID="$(python3 -c 'import sys,uuid; print(uuid.uuid5(uuid.UUID("542fba76-f57d-5f23-8a61-9b5d02a9f38c"),sys.argv[1]))' "$ROOTFS_SOURCE_SHA256")"
ROOTFS_PUBLISH_UUID="$ROOTFS_SOURCE_UUID"
if [[ "$EXPECTED_ROOTFS_UUID" != "-" ]]; then
  ROOTFS_PUBLISH_UUID="$(printf '%s' "$EXPECTED_ROOTFS_UUID" | tr 'A-F' 'a-f')"
fi
cur="$(host_sh "cat '$VOL_PATH/xenoid-rootfs.img.source.sha256' 2>/dev/null" || true)"
rootfs_uuid="$(host_sh "blkid -p -s UUID -o value -- '$VOL_PATH/xenoid-rootfs.img' 2>/dev/null | tr A-F a-f" || true)"
if [[ "$cur" == "$ROOTFS_SOURCE_SHA256" && "$rootfs_uuid" == "$ROOTFS_PUBLISH_UUID" ]] && host_sh "set -eu; p='$VOL_PATH/xenoid-rootfs.img'; m='$VOL_PATH/xenoid-rootfs.img.source.sha256'; expected=$((SIZE_MB * 1024 * 1024)); test -f \"\$m\"; test ! -L \"\$m\"; test \"\$(stat -c %u -- \"\$m\")\" -eq 0; test -f \"\$p\"; test ! -L \"\$p\"; test -s \"\$p\"; test \"\$(blkid -p -s TYPE -o value -- \"\$p\" 2>/dev/null)\" = ext4; test \"\$(stat -c %s -- \"\$p\")\" -eq \"\$expected\"; set -- \$(tune2fs -l \"\$p\" 2>/dev/null | awk -F: '/Block count:/ {gsub(/[[:space:]]/,\"\",\$2); c=\$2} /Block size:/ {gsub(/[[:space:]]/,\"\",\$2); s=\$2} END {print c,s}'); test \"\$#\" -eq 2; test \$((\$1 * \$2)) -eq \"\$expected\"" >/dev/null 2>&1; then
  echo "rootfs image current ($ROOTFS_SOURCE_SHA256)"
else
  echo "building rootfs image from immutable source ($ROOTFS_SOURCE_SHA256)"
  docker_root="$("${DOCKER[@]}" info --format '{{.DockerRootDir}}')"
  [[ "$docker_root" =~ ^/[A-Za-z0-9._/-]+$ && "$docker_root" != *"/../"* ]] || {
    echo "Docker root directory is unsafe" >&2
    exit 1
  }
  scratch_root="$docker_root/xenoid-rootfs-work"
  work_dir="$scratch_root/${VOLUME}-${STORAGE_TRANSACTION}"
  host_sh "set -eu
root='$scratch_root'
if [ -e \"\$root\" ]; then
  [ -d \"\$root\" ] && [ ! -L \"\$root\" ] && [ \"\$(stat -c %u -- \"\$root\")\" -eq 0 ]
else
  mkdir -m 0700 -- \"\$root\"
fi
chmod 0700 -- \"\$root\"
rm -rf -- '$work_dir'
mkdir -m 0700 -- '$work_dir'"
  rootfs_new="$VOL_PATH/.xenoid-rootfs.img.$$"
  cid="$("${DOCKER[@]}" create "$SRC_IMAGE")"
  cleanup_rootfs_build() {
    if [[ -n "${cid:-}" ]]; then
      "${DOCKER[@]}" rm -f "$cid" >/dev/null 2>&1 || true
    fi
    host_sh "rm -rf '$work_dir' '$rootfs_new'" >/dev/null 2>&1 || true
  }
  trap cleanup_rootfs_build EXIT
  host_extract "$cid" "$work_dir"
  "${DOCKER[@]}" rm -f "$cid" >/dev/null 2>&1 || true
  cid=""
  IFS= read -r -d '' ROOTFS_BUILD_SCRIPT <<EOF || true
set -e
export E2FSPROGS_FAKE_TIME=0 SOURCE_DATE_EPOCH=0
cd '$work_dir'
rm -rf proc sys dev data mnt tmp run oldroot .dockerenv
mkdir -p proc sys dev data mnt mnt/vendor/persist_staging tmp oldroot
# remove the setuid su binary and empty 0750 xbin dir: root lives exclusively in the token-gated rootd
rm -rf system/xbin
# Provide app-visible SoC-appropriate EGL/Vulkan aliases on the read-only rootfs.
# Symlinks preserve the target inode so Bionic deduplicates ANGLE's libGLESv2.
board_platform=""
if [ -f "vendor/build.prop" ]; then
  board_platform="\$(awk -F= '/^ro\.board\.platform=/ {v=\$2} END {print v}' vendor/build.prop | tr 'A-Z' 'a-z' | tr -d '\r\n ')"
fi
gpu_alias="mali"
case "\$board_platform" in
  sm*|qcm*|sdm*|lahaina*|taro*|kalama*|parrot*|holi*|blair*)
    gpu_alias="adreno"
    ;;
esac
for n in EGL GLESv1_CM GLESv2; do
  if [ -f "vendor/lib64/egl/lib\${n}_angle.so" ]; then
    ln -sfn "lib\${n}_angle.so" "vendor/lib64/egl/lib\${n}_\${gpu_alias}.so"
  elif [ -f "vendor/lib64/egl/lib\${n}_swiftshader.so" ]; then
    ln -sfn "lib\${n}_swiftshader.so" "vendor/lib64/egl/lib\${n}_\${gpu_alias}.so"
  fi
done
if [ -f "vendor/lib64/hw/vulkan.pastel.so" ]; then
  ln -sfn "vulkan.pastel.so" "vendor/lib64/hw/vulkan.\${gpu_alias}.so"
fi
if [ '$GOOGLE_PROVIDER' = mindthegapps ]; then
  rm -rf system/system_ext/priv-app/Provision
  [ ! -e system/system_ext/priv-app/Provision ] ||
    { echo 'failed to remove conflicting AOSP Provision package' >&2; exit 61; }
fi
mkfs.ext4 -q -F -U '$ROOTFS_SOURCE_UUID' -d '$work_dir' '$rootfs_new' ${SIZE_MB}M
rootfs_stats="\$(tune2fs -l '$rootfs_new' 2>/dev/null | awk -F: '
  /Block count:/ { gsub(/[[:space:]]/, "", \$2); blocks=\$2 }
  /Free blocks:/ { gsub(/[[:space:]]/, "", \$2); free=\$2 }
  /Block size:/ { gsub(/[[:space:]]/, "", \$2); size=\$2 }
  END { print blocks, free, size }
')"
set -- \$rootfs_stats
[ "\$#" -eq 3 ] || { echo 'cannot inspect generated rootfs capacity' >&2; exit 61; }
free_bytes=\$((\$2 * \$3))
[ "\$free_bytes" -ge \$((128 * 1024 * 1024)) ] ||
  { echo 'generated rootfs has less than 128 MiB free' >&2; exit 61; }
if [ '$ROOTFS_SOURCE_UUID' != '$ROOTFS_PUBLISH_UUID' ]; then
  tune2fs -U '$ROOTFS_PUBLISH_UUID' '$rootfs_new' >/dev/null ||
    { echo 'cannot retarget staged rootfs identity' >&2; exit 60; }
fi
[ "\$(blkid -p -s UUID -o value -- '$rootfs_new' | tr A-F a-f)" = '$ROOTFS_PUBLISH_UUID' ] ||
  { echo 'staged rootfs identity verification failed' >&2; exit 60; }
rootfs_backup='$VOL_PATH/xenoid-rootfs.img.pre-source-$STORAGE_TRANSACTION'
if [ -e '$VOL_PATH/xenoid-rootfs.img' ]; then
  [ -f '$VOL_PATH/xenoid-rootfs.img' ] && [ ! -L '$VOL_PATH/xenoid-rootfs.img' ] &&
    [ "\$(blkid -p -s TYPE -o value -- '$VOL_PATH/xenoid-rootfs.img' 2>/dev/null)" = ext4 ] ||
    { echo 'existing rootfs image is invalid' >&2; exit 41; }
  [ '$STORAGE_TRANSACTION' != - ] ||
    { echo 'rootfs replacement requires a storage transaction' >&2; exit 43; }
  if [ -e "\$rootfs_backup" ]; then
    [ -f "\$rootfs_backup" ] && [ ! -L "\$rootfs_backup" ] &&
      [ "\$(blkid -p -s TYPE -o value -- "\$rootfs_backup" 2>/dev/null)" = ext4 ] ||
      { echo 'rootfs backup is invalid' >&2; exit 41; }
    rm -- '$VOL_PATH/xenoid-rootfs.img'
  else
    mv '$VOL_PATH/xenoid-rootfs.img' "\$rootfs_backup"
  fi
  sync -f '$VOL_PATH'
fi
mv '$rootfs_new' '$VOL_PATH/xenoid-rootfs.img'
printf '%s' '$digest' > '$VOL_PATH/.xenoid-rootfs.img.sha256.$$'
chmod 0644 '$VOL_PATH/.xenoid-rootfs.img.sha256.$$'
mv '$VOL_PATH/.xenoid-rootfs.img.sha256.$$' '$VOL_PATH/xenoid-rootfs.img.sha256'
printf '%s' '$ROOTFS_SOURCE_SHA256' > '$VOL_PATH/.xenoid-rootfs.img.source.sha256.$$'
chmod 0644 '$VOL_PATH/.xenoid-rootfs.img.source.sha256.$$'
mv '$VOL_PATH/.xenoid-rootfs.img.source.sha256.$$' '$VOL_PATH/xenoid-rootfs.img.source.sha256'
sync -f '$VOL_PATH'
EOF
  host_sh "$ROOTFS_BUILD_SCRIPT"
  cleanup_rootfs_build
  trap - EXIT
  echo "rootfs image rebuilt"
fi

IFS= read -r -d '' ROOTFS_INFO_SCRIPT <<EOF || true
set -eu
rootfs='$VOL_PATH/xenoid-rootfs.img'
[ -f "\$rootfs" ] && [ ! -L "\$rootfs" ] && [ -s "\$rootfs" ] &&
  [ "\$(blkid -p -s TYPE -o value -- "\$rootfs" 2>/dev/null)" = ext4 ] ||
  { echo 'rootfs image missing or invalid' >&2; exit 41; }
actual="\$(blkid -p -s UUID -o value -- "\$rootfs" | tr A-F a-f)"
[ "\$actual" = '$ROOTFS_PUBLISH_UUID' ] ||
  { echo 'rootfs image UUID mismatch' >&2; exit 42; }
marker='$VOL_PATH/xenoid-rootfs.img.source.sha256'
[ -f "\$marker" ] && [ ! -L "\$marker" ] &&
  [ "\$(stat -c %u -- "\$marker")" = 0 ] ||
  { echo 'rootfs source marker is unsafe' >&2; exit 41; }
[ "\$(cat '$VOL_PATH/xenoid-rootfs.img.source.sha256' 2>/dev/null)" = '$ROOTFS_SOURCE_SHA256' ] ||
  { echo 'rootfs source marker mismatch' >&2; exit 41; }
printf 'XENOID_ROOTFS_UUID=%s\n' "\$actual"
printf 'XENOID_ROOTFS_SOURCE_SHA256=%s\n' '$ROOTFS_SOURCE_SHA256'
printf 'XENOID_ROOTFS_LOGICAL_SIZE=%s\n' "\$(stat -c %s -- "\$rootfs")"
backup='$VOL_PATH/xenoid-rootfs.img.pre-source-$STORAGE_TRANSACTION'
if [ '$STORAGE_TRANSACTION' != - ] && [ -e "\$backup" ]; then
  [ -f "\$backup" ] && [ ! -L "\$backup" ] && [ -s "\$backup" ] &&
    [ "\$(blkid -p -s TYPE -o value -- "\$backup" 2>/dev/null)" = ext4 ] ||
    { echo 'rootfs backup is invalid' >&2; exit 41; }
  printf 'XENOID_ROOTFS_BACKUP_IMAGE=%s\n' 'xenoid-rootfs.img.pre-source-$STORAGE_TRANSACTION'
  printf 'XENOID_ROOTFS_BACKUP_UUID=%s\n' "\$(blkid -p -s UUID -o value -- "\$backup" | tr A-F a-f)"
  printf 'XENOID_ROOTFS_BACKUP_SIZE=%s\n' "\$(stat -c %s -- "\$backup")"
fi
EOF
ROOTFS_INFO="$(host_sh "$ROOTFS_INFO_SCRIPT")"

DATA_PATH="$VOL_PATH/xenoid-data.img"
SOURCE_VOL_PATH=""
if [[ "$DATA_ACTION" == "migrate" ]]; then
  [[ "$LEGACY_VOLUME" != "-" ]] || { echo "legacy volume required for migrate" >&2; exit 2; }
  SOURCE_VOL_PATH="$("${DOCKER[@]}" volume inspect "$LEGACY_VOLUME" --format '{{.Mountpoint}}')"
  [[ -n "$SOURCE_VOL_PATH" ]] || { echo "cannot resolve legacy Docker volume" >&2; exit 1; }
fi

IFS= read -r -d '' DATA_SCRIPT <<EOF || true
set -eu
target='$DATA_PATH'
tmp='$VOL_PATH/.xenoid-data.img.$STORAGE_TRANSACTION.new'
action='$DATA_ACTION'
expected_uuid='$EXPECTED_UUID'
legacy_volume_path='$SOURCE_VOL_PATH'
backup_image='$BACKUP_IMAGE'
backup_uuid='$BACKUP_UUID'
volume_path='$VOL_PATH'
data_size_bytes='$DATA_SIZE_BYTES'
seed_boot_id='$SEED_BOOT_ID'
seed_statfs_fsid='$SEED_STATFS_FSID'
seed_effective_b64='$SEED_EFFECTIVE_JSON_B64'
seed_effective_bytes='$SEED_EFFECTIVE_BYTES'
seed_leaves_tar_b64='${SEED_LEAVES_TAR_B64:--}'
seed_location_b64='$SEED_LOCATION_PROFILE_B64'
seed_location_bytes='$SEED_LOCATION_BYTES'
seed_persist_props_b64='$SEED_PERSIST_PROPS_B64'
seed_persist_props_bytes='$SEED_PERSIST_PROPS_BYTES'
seed_drm_id='$SEED_DRM_ID'

lower_uuid() { printf '%s' "\$1" | tr 'A-F' 'a-f'; }
valid_image() {
  [ -f "\$1" ] && [ ! -L "\$1" ] && [ -s "\$1" ] &&
    [ "\$(blkid -p -s TYPE -o value -- "\$1" 2>/dev/null)" = ext4 ]
}
image_uuid() { blkid -p -s UUID -o value -- "\$1" | tr 'A-F' 'a-f'; }
logical_size() { stat -c %s -- "\$1"; }
filesystem_size() {
  set -- \$(tune2fs -l "\$1" 2>/dev/null | awk -F: '
    /Block count:/ { gsub(/[[:space:]]/, "", \$2); blocks=\$2 }
    /Block size:/ { gsub(/[[:space:]]/, "", \$2); size=\$2 }
    END { print blocks, size }
  ')
  [ "\$#" -eq 2 ] && [ "\$1" -gt 0 ] && [ "\$2" -gt 0 ] || return 1
  printf '%s\n' "\$((\$1 * \$2))"
}
backing_guard() {
  set -- \$(df -B1 --output=avail "\$volume_path" | awk 'NR==2 {print \$1}')
  [ "\$#" -eq 1 ] && [ "\$1" -ge 536870912 ] ||
    { echo 'Docker backing filesystem lacks 512 MiB for ext4 metadata' >&2; exit 62; }
}
emit() {
  emitted_image="\$1"
  logical="\$(logical_size "\$emitted_image")"
  filesystem="\$(filesystem_size "\$emitted_image")"
  allocated="\$(( \$(stat -c %b -- "\$emitted_image") * 512 ))"
  set -- \$(df -B1 --output=size,avail "\$volume_path" | awk 'NR==2 {print \$1, \$2}')
  [ "\$#" -eq 2 ] || { echo 'cannot inspect Docker backing filesystem' >&2; exit 58; }
  printf 'XENOID_DATA_UUID=%s\n' "\$(image_uuid "\$emitted_image")"
  printf 'XENOID_DATA_LOGICAL_SIZE=%s\n' "\$logical"
  printf 'XENOID_DATA_FILESYSTEM_SIZE=%s\n' "\$filesystem"
  printf 'XENOID_DATA_ALLOCATED_SIZE=%s\n' "\$allocated"
  printf 'XENOID_DATA_BACKING_TOTAL=%s\n' "\$1"
  printf 'XENOID_DATA_BACKING_AVAILABLE=%s\n' "\$2"
}
grow_image() {
  image="\$1"
  required_uuid="\$2"
  valid_image "\$image" || { echo 'grow target is not ext4' >&2; exit 58; }
  actual_uuid="\$(image_uuid "\$image")"
  [ "\$actual_uuid" = "\$(lower_uuid "\$required_uuid")" ] ||
    { echo 'grow target UUID mismatch' >&2; exit 42; }
  logical="\$(logical_size "\$image")"
  filesystem="\$(filesystem_size "\$image")"
  [ "\$logical" -le "\$data_size_bytes" ] && [ "\$filesystem" -le "\$logical" ] ||
    { echo 'refusing to shrink oversized or invalid data image' >&2; exit 58; }
  backing_guard
  if [ "\$logical" -lt "\$data_size_bytes" ]; then
    truncate -s "\$data_size_bytes" "\$image"
    sync -f "\$image"
  fi
  set +e
  e2fsck -pf "\$image"
  fsck_status=\$?
  set -e
  [ "\$fsck_status" -le 1 ] ||
    { echo 'data image e2fsck failed' >&2; exit 59; }
  resize2fs "\$image" >/dev/null ||
    { echo 'data image resize2fs failed' >&2; exit 60; }
  sync -f "\$image"
  [ "\$(image_uuid "\$image")" = "\$actual_uuid" ] &&
    [ "\$(logical_size "\$image")" -eq "\$data_size_bytes" ] &&
    [ "\$(filesystem_size "\$image")" -eq "\$data_size_bytes" ] ||
    { echo 'grown data image geometry verification failed' >&2; exit 60; }
}
has_seed_payload() {
  [ "\$seed_boot_id" != - ] || [ "\$seed_statfs_fsid" != - ] ||
    [ "\$seed_effective_b64" != - ] || [ "\$seed_location_b64" != - ] ||
    [ "\$seed_persist_props_b64" != - ] || [ "\$seed_drm_id" != - ]
}
prepare_seed_dir() {
  seed_dir="\$(mktemp -d "\${TMPDIR:-/tmp}/xenoid-data-seed.XXXXXXXX")"
  chmod 0755 "\$seed_dir"
  if [ "\$seed_boot_id" != - ] || [ "\$seed_statfs_fsid" != - ] || [ "\$seed_effective_b64" != - ] || [ "\$seed_drm_id" != - ]; then
    mkdir -p "\$seed_dir/local/tmp/xenoid-profile"
    chown 0:0 "\$seed_dir/local" && chmod 0751 "\$seed_dir/local"
    chown 2000:2000 "\$seed_dir/local/tmp" && chmod 0771 "\$seed_dir/local/tmp"
    chown 0:0 "\$seed_dir/local/tmp/xenoid-profile" && chmod 0700 "\$seed_dir/local/tmp/xenoid-profile"
    if [ "\$seed_boot_id" != - ]; then
      printf '%s\n' "\$seed_boot_id" > "\$seed_dir/local/tmp/xenoid-profile/boot_id"
      chown 0:0 "\$seed_dir/local/tmp/xenoid-profile/boot_id"
      chmod 0644 "\$seed_dir/local/tmp/xenoid-profile/boot_id"
    fi
    if [ "\$seed_statfs_fsid" != - ]; then
      printf '%s\n' "\$seed_statfs_fsid" > "\$seed_dir/local/tmp/xenoid-profile/statfs_fsid"
      chown 0:0 "\$seed_dir/local/tmp/xenoid-profile/statfs_fsid"
      chmod 0644 "\$seed_dir/local/tmp/xenoid-profile/statfs_fsid"
    fi
    if [ "\$seed_drm_id" != - ]; then
      printf '%s\n' "\$seed_drm_id" > "\$seed_dir/local/tmp/xenoid-profile/drm_device_unique_id"
      chown 0:0 "\$seed_dir/local/tmp/xenoid-profile/drm_device_unique_id"
      chmod 0644 "\$seed_dir/local/tmp/xenoid-profile/drm_device_unique_id"
    fi
    if [ "\$seed_effective_b64" != - ]; then
      printf '%s' "\$seed_effective_b64" | base64 -d > "\$seed_dir/local/tmp/xenoid-profile/effective.json"
      [ "\$(stat -c %s -- "\$seed_dir/local/tmp/xenoid-profile/effective.json")" -eq "\$seed_effective_bytes" ] ||
        { rm -rf -- "\$seed_dir"; echo 'seed effective profile size mismatch' >&2; exit 63; }
      chown 0:0 "\$seed_dir/local/tmp/xenoid-profile/effective.json"
      chmod 0600 "\$seed_dir/local/tmp/xenoid-profile/effective.json"
      if [ "\$seed_leaves_tar_b64" != - ]; then
        printf '%s' "\$seed_leaves_tar_b64" | base64 -d | tar -xzf - -C "\$seed_dir/local/tmp/xenoid-profile"
        chown -R 0:0 "\$seed_dir/local/tmp/xenoid-profile"
        if [ -f "\$seed_dir/local/tmp/xenoid-profile/camera_profiles.tsv" ]; then
          mkdir -p "\$seed_dir/misc/camera"
          chown 0:0 "\$seed_dir/misc" && chmod 0771 "\$seed_dir/misc"
          chown 0:0 "\$seed_dir/misc/camera" && chmod 0700 "\$seed_dir/misc/camera"
          cp "\$seed_dir/local/tmp/xenoid-profile/camera_profiles.tsv" "\$seed_dir/misc/camera/profiles.tsv"
          chown 0:0 "\$seed_dir/misc/camera/profiles.tsv" && chmod 0644 "\$seed_dir/misc/camera/profiles.tsv"
        fi
      fi
    fi
  fi
  if [ "\$seed_location_b64" != - ]; then
    mkdir -p "\$seed_dir/vendor/radio/xenoid"
    chown 0:0 "\$seed_dir/vendor" && chmod 0771 "\$seed_dir/vendor"
    chown 1001:1001 "\$seed_dir/vendor/radio" && chmod 0770 "\$seed_dir/vendor/radio"
    chown 1001:1001 "\$seed_dir/vendor/radio/xenoid" && chmod 0750 "\$seed_dir/vendor/radio/xenoid"
    printf '%s' "\$seed_location_b64" | base64 -d > "\$seed_dir/vendor/radio/xenoid/profile.v1"
    [ "\$(stat -c %s -- "\$seed_dir/vendor/radio/xenoid/profile.v1")" -eq "\$seed_location_bytes" ] ||
      { rm -rf -- "\$seed_dir"; echo 'seed location profile size mismatch' >&2; exit 63; }
    chown 1001:1001 "\$seed_dir/vendor/radio/xenoid/profile.v1"
    chmod 0640 "\$seed_dir/vendor/radio/xenoid/profile.v1"
  fi
  if [ "\$seed_persist_props_b64" != - ]; then
    mkdir -p "\$seed_dir/property"
    chown 0:0 "\$seed_dir/property" && chmod 0700 "\$seed_dir/property"
    printf '%s' "\$seed_persist_props_b64" | base64 -d > "\$seed_dir/property/persistent_properties"
    [ "\$(stat -c %s -- "\$seed_dir/property/persistent_properties")" -eq "\$seed_persist_props_bytes" ] ||
      { rm -rf -- "\$seed_dir"; echo 'seed persistent properties size mismatch' >&2; exit 63; }
    chown 0:0 "\$seed_dir/property/persistent_properties"
    chmod 0600 "\$seed_dir/property/persistent_properties"
  fi
  printf '%s\n' "\$seed_dir"
}
verify_seed_payload() {
  seed_path="\$1"; seed_payload="\$2"
  expected_hash="\$(printf '%s' "\$seed_payload" | base64 -d | sha256sum)"
  expected_hash="\${expected_hash%% *}"
  actual_hash="\$(debugfs -R "cat \$seed_path" "\$image" 2>/dev/null | sha256sum)"
  actual_hash="\${actual_hash%% *}"
  [ "\$expected_hash" = "\$actual_hash" ] ||
    { echo 'seeded data payload digest mismatch' >&2; exit 63; }
}
verify_seeded_image() {
  image="\$1"
  if [ "\$seed_boot_id" != - ]; then
    actual="\$(debugfs -R 'cat local/tmp/xenoid-profile/boot_id' "\$image" 2>/dev/null || true)"
    [ "\$actual" = "\$seed_boot_id" ] ||
      { echo 'seeded boot_id verification failed' >&2; exit 63; }
  fi
  if [ "\$seed_statfs_fsid" != - ]; then
    actual="\$(debugfs -R 'cat local/tmp/xenoid-profile/statfs_fsid' "\$image" 2>/dev/null || true)"
    [ "\$actual" = "\$seed_statfs_fsid" ] ||
      { echo 'seeded statfs_fsid verification failed' >&2; exit 63; }
  fi
  if [ "\$seed_drm_id" != - ]; then
    actual="\$(debugfs -R 'cat local/tmp/xenoid-profile/drm_device_unique_id' "\$image" 2>/dev/null || true)"
    [ "\$actual" = "\$seed_drm_id" ] ||
      { echo 'seeded drm_device_unique_id verification failed' >&2; exit 63; }
  fi
  if [ "\$seed_effective_b64" != - ]; then
    actual_size="\$(debugfs -R 'stat local/tmp/xenoid-profile/effective.json' "\$image" 2>/dev/null | awk '/Size:/ {for(i=1;i<=NF;i++) if(\$i=="Size:") {print \$(i+1); exit}}')"
    [ "\$actual_size" = "\$seed_effective_bytes" ] ||
      { echo 'seeded effective.json verification failed' >&2; exit 63; }
    verify_seed_payload local/tmp/xenoid-profile/effective.json "\$seed_effective_b64"
  fi
  if [ "\$seed_location_b64" != - ]; then
    actual_size="\$(debugfs -R 'stat vendor/radio/xenoid/profile.v1' "\$image" 2>/dev/null | awk '/Size:/ {for(i=1;i<=NF;i++) if(\$i=="Size:") {print \$(i+1); exit}}')"
    [ "\$actual_size" = "\$seed_location_bytes" ] ||
      { echo 'seeded location profile verification failed' >&2; exit 63; }
    verify_seed_payload vendor/radio/xenoid/profile.v1 "\$seed_location_b64"
  fi
  if [ "\$seed_persist_props_b64" != - ]; then
    actual_size="\$(debugfs -R 'stat property/persistent_properties' "\$image" 2>/dev/null | awk '/Size:/ {for(i=1;i<=NF;i++) if(\$i=="Size:") {print \$(i+1); exit}}')"
    [ "\$actual_size" = "\$seed_persist_props_bytes" ] ||
      { echo 'seeded persistent properties verification failed' >&2; exit 63; }
    verify_seed_payload property/persistent_properties "\$seed_persist_props_b64"
  fi
}

case "\$action" in
  preserve)
    valid_image "\$target" || { echo 'persistent data image missing or invalid' >&2; exit 41; }
    actual="\$(image_uuid "\$target")"
    [ "\$expected_uuid" != - ] && [ "\$actual" = "\$(lower_uuid "\$expected_uuid")" ] ||
      { echo 'persistent data image UUID mismatch' >&2; exit 42; }
    [ "\$(logical_size "\$target")" -eq "\$data_size_bytes" ] &&
      [ "\$(filesystem_size "\$target")" -eq "\$data_size_bytes" ] ||
      { echo 'persistent data image requires explicit growth' >&2; exit 58; }
    emit "\$target"
    ;;
  grow)
    [ '$STORAGE_TRANSACTION' != - ] && [ "\$expected_uuid" != - ] ||
      { echo 'grow transaction and UUID are required' >&2; exit 43; }
    grow_image "\$target" "\$expected_uuid"
    emit "\$target"
    ;;
  initialize)
    [ '$STORAGE_TRANSACTION' != - ] || { echo 'storage transaction required' >&2; exit 43; }
    if valid_image "\$target"; then
      grow_image "\$target" "\$(image_uuid "\$target")"
      verify_seeded_image "\$target"
      emit "\$target"
      exit 0
    fi
    [ ! -e "\$target" ] || { echo 'refusing to replace invalid data image' >&2; exit 44; }
    for candidate in "\$volume_path"/.xenoid-data.img.*.new; do
      [ ! -e "\$candidate" ] || [ "\$candidate" = "\$tmp" ] ||
        { echo 'unexpected data-image transaction file' >&2; exit 45; }
    done
    if [ -e "\$tmp" ] && ! valid_image "\$tmp"; then
      rm -f -- "\$tmp"
    fi
    if [ ! -e "\$tmp" ]; then
      backing_guard
      truncate -s "\$data_size_bytes" "\$tmp"
      seed_dir=""
      if has_seed_payload; then
        seed_dir="\$(prepare_seed_dir)"
      fi
      mkfs_ok=1
      if [ -n "\$seed_dir" ]; then
        if [ "\$expected_uuid" = - ]; then
          mkfs.ext4 -q -F -d "\$seed_dir" "\$tmp" || mkfs_ok=0
        else
          mkfs.ext4 -q -F -U "\$(lower_uuid "\$expected_uuid")" -d "\$seed_dir" "\$tmp" || mkfs_ok=0
        fi
        rm -rf -- "\$seed_dir"
      else
        if [ "\$expected_uuid" = - ]; then
          mkfs.ext4 -q -F "\$tmp" || mkfs_ok=0
        else
          mkfs.ext4 -q -F -U "\$(lower_uuid "\$expected_uuid")" "\$tmp" || mkfs_ok=0
        fi
      fi
      [ "\$mkfs_ok" -eq 1 ] ||
        { echo 'mkfs.ext4 failed, possibly due to backing storage exhaustion' >&2; exit 62; }
      sync -f "\$tmp"
    fi
    valid_image "\$tmp" || { echo 'initialized data image is invalid' >&2; exit 46; }
    verify_seeded_image "\$tmp"
    grow_image "\$tmp" "\$(image_uuid "\$tmp")"
    mv -- "\$tmp" "\$target"
    sync -f "\$volume_path"
    emit "\$target"
    ;;
  migrate)
    [ '$STORAGE_TRANSACTION' != - ] || { echo 'storage transaction required' >&2; exit 47; }
    source="\$legacy_volume_path/xenoid-data.img"
    valid_image "\$source" || { echo 'legacy data image missing or invalid' >&2; exit 48; }
    source_uuid="\$(image_uuid "\$source")"
    [ "\$expected_uuid" != - ] && [ "\$source_uuid" = "\$(lower_uuid "\$expected_uuid")" ] ||
      { echo 'legacy data image UUID mismatch' >&2; exit 49; }
    [ "\$(logical_size "\$source")" -le "\$data_size_bytes" ] &&
      [ "\$(filesystem_size "\$source")" -le "\$(logical_size "\$source")" ] ||
      { echo 'legacy data image exceeds canonical capacity' >&2; exit 58; }
    if valid_image "\$target" && [ "\$(image_uuid "\$target")" = "\$source_uuid" ]; then
      grow_image "\$target" "\$source_uuid"
      emit "\$target"
      exit 0
    fi
    if [ -e "\$target" ]; then
      valid_image "\$target" || { echo 'target data image is invalid' >&2; exit 50; }
      [ "\$backup_image" != - ] && [ "\$backup_uuid" != - ] ||
        { echo 'target backup identity required' >&2; exit 51; }
      backup="\$volume_path/\$backup_image"
      if [ -e "\$backup" ]; then
        valid_image "\$backup" && [ "\$(image_uuid "\$backup")" = "\$(lower_uuid "\$backup_uuid")" ] ||
          { echo 'target backup identity mismatch' >&2; exit 52; }
        { echo 'target and backup both exist' >&2; exit 53; }
      fi
      [ "\$(image_uuid "\$target")" = "\$(lower_uuid "\$backup_uuid")" ] ||
        { echo 'target data image changed before backup' >&2; exit 54; }
      mv -- "\$target" "\$backup"
      sync -f "\$volume_path"
    elif [ "\$backup_image" != - ]; then
      backup="\$volume_path/\$backup_image"
      valid_image "\$backup" && [ "\$(image_uuid "\$backup")" = "\$(lower_uuid "\$backup_uuid")" ] ||
        { echo 'pending target backup is missing or invalid' >&2; exit 55; }
    fi
    for candidate in "\$volume_path"/.xenoid-data.img.*.new; do
      [ ! -e "\$candidate" ] || [ "\$candidate" = "\$tmp" ] ||
        { echo 'unexpected data-image transaction file' >&2; exit 56; }
    done
    if [ -e "\$tmp" ] && { ! valid_image "\$tmp" || [ "\$(image_uuid "\$tmp")" != "\$source_uuid" ]; }; then
      rm -f -- "\$tmp"
    fi
    if [ ! -e "\$tmp" ]; then
      backing_guard
      cp --sparse=always -- "\$source" "\$tmp" ||
        { echo 'sparse legacy copy failed due to backing storage exhaustion' >&2; exit 62; }
      sync -f "\$tmp"
    fi
    valid_image "\$tmp" && [ "\$(image_uuid "\$tmp")" = "\$source_uuid" ] ||
      { echo 'copied legacy data image is invalid' >&2; exit 57; }
    grow_image "\$tmp" "\$source_uuid"
    mv -- "\$tmp" "\$target"
    sync -f "\$volume_path"
    emit "\$target"
    ;;
esac
EOF
data_info="$(host_sh "$DATA_SCRIPT")"
printf '%s\n' "$ROOTFS_INFO"
printf '%s\n' "$data_info"
echo "OK rootfs=$VOL_PATH/xenoid-rootfs.img data=$DATA_PATH action=$DATA_ACTION"
