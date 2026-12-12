"""Explicit, fail-closed garbage collection for Xenoid caches and engine artifacts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import time
from typing import Any, Optional

from .backend import RuntimeManager
from .config import (
    InstanceError,
    list_instances,
    resolve_instance,
)
from .util import run, which

GC_SCHEMA = "dev.xenoid.gc/v1"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_STALE_TEMP_AGE_SECONDS = 3600.0
_ARTIFACT_OBJECT_GRACE_SECONDS = 600.0


def _dir_size(path: Path) -> int:
    total = 0
    try:
        info = path.lstat()
    except OSError:
        return 0
    if stat.S_ISLNK(info.st_mode):
        return 0
    if stat.S_ISREG(info.st_mode):
        return info.st_size
    if not stat.S_ISDIR(info.st_mode):
        return 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                st = (Path(root) / name).lstat()
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                continue
    return total


def _collect_referenced_artifact_digests(project_root: Path) -> Optional[set[str]]:
    record_dir = project_root / ".xenoid" / "cache" / "artifacts" / "v1"
    if not record_dir.is_dir():
        return set()
    referenced: set[str] = set()
    try:
        entries = list(record_dir.iterdir())
    except OSError:
        return None
    for entry in entries:
        if entry.suffix != ".json":
            continue
        try:
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                return None
            raw = json.loads(entry.read_text(encoding="ascii"))
            outputs = raw.get("outputs")
            if not isinstance(outputs, list):
                return None
            for item in outputs:
                if isinstance(item, dict):
                    digest = item.get("sha256")
                    if isinstance(digest, str) and _SHA256_RE.fullmatch(digest):
                        referenced.add(digest)
        except (OSError, ValueError, TypeError):
            # Fail closed on unreadable/corrupt artifact records.
            return None
    return referenced


def _gc_artifact_objects(project_root: Path, *, dry_run: bool) -> dict[str, Any]:
    obj_dir = project_root / ".xenoid" / "cache" / "artifacts" / "objects" / "sha256"
    if not obj_dir.is_dir():
        return {"ok": True, "removedCount": 0, "reclaimedBytes": 0}
    referenced = _collect_referenced_artifact_digests(project_root)
    if referenced is None:
        return {
            "ok": False,
            "error": "artifact_records_unreadable",
            "removedCount": 0,
            "reclaimedBytes": 0,
        }
    now = time.time()
    removed = 0
    reclaimed = 0
    for entry in sorted(obj_dir.iterdir(), key=lambda p: p.name):
        if not _SHA256_RE.fullmatch(entry.name):
            continue
        if entry.name in referenced:
            continue
        try:
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                continue
            # Preserve objects written within the grace window in case a
            # concurrent build has staged the object before writing v1/*.json.
            if now - info.st_mtime < _ARTIFACT_OBJECT_GRACE_SECONDS:
                continue
            size = info.st_size
            if not dry_run:
                entry.unlink()
            removed += 1
            reclaimed += size
        except OSError:
            continue
    return {"ok": True, "removedCount": removed, "reclaimedBytes": reclaimed}


def _gc_stale_temp_dirs(project_root: Path, *, dry_run: bool) -> dict[str, Any]:
    now = time.time()
    candidates: list[Path] = []
    tmp_dir = project_root / ".tmp"
    if tmp_dir.is_dir():
        for entry in tmp_dir.iterdir():
            if entry.name.startswith("hal-objects."):
                candidates.append(entry)
    cache_dir = project_root / ".xenoid" / "cache"
    if cache_dir.is_dir():
        for entry in cache_dir.iterdir():
            if entry.name.startswith("stage-check-"):
                candidates.append(entry)
    img_cache = cache_dir / "runtime-images"
    if img_cache.is_dir():
        for entry in img_cache.iterdir():
            if entry.name.startswith(("seed-", "build-")):
                candidates.append(entry)

    removed = 0
    reclaimed = 0
    for path in sorted(candidates, key=lambda p: str(p)):
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                continue
            if now - info.st_mtime < _STALE_TEMP_AGE_SECONDS:
                continue
            size = _dir_size(path)
            if not dry_run:
                shutil.rmtree(path, ignore_errors=False)
            removed += 1
            reclaimed += size
        except OSError:
            continue
    return {"ok": True, "removedCount": removed, "reclaimedBytes": reclaimed}


def _collect_protected_docker_images(
    project_root: Path,
    manager: RuntimeManager,
) -> Optional[tuple[set[str], set[str]]]:
    """Return (protected_image_ids, protected_input_digests) or None on probe failure."""
    proc = run(
        [*manager.docker_base_cmd(), "ps", "-a", "--format", "{{.Image}}"],
        timeout=30,
        env=manager.docker_env(),
    )
    if proc.returncode != 0:
        return None
    protected_ids: set[str] = set()
    protected_tags: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        ref = line.strip()
        if not ref:
            continue
        protected_tags.add(ref)
        insp = run(
            [*manager.docker_base_cmd(), "image", "inspect", "--format", "{{.Id}}", ref],
            timeout=15,
            env=manager.docker_env(),
        )
        if insp.returncode == 0 and insp.stdout.strip():
            protected_ids.add(insp.stdout.strip())
    protected_inputs: set[str] = set()
    for tag in protected_tags:
        match = re.search(r":xenoid-([0-9a-f]{32})$", tag)
        if match:
            protected_inputs.add(match.group(1))
    # Also retain any image pinned in an active convergence journal.
    for info in list_instances(project_root=project_root):
        try:
            ctx, _cfg, _lease = resolve_instance(
                info["instanceName"], project_root=project_root
            )
            journal_path = ctx.state_root / "convergence-v1.json"
            if journal_path.is_file() and not journal_path.is_symlink():
                raw = json.loads(journal_path.read_text(encoding="ascii"))
                plan = raw.get("plan") if isinstance(raw.get("plan"), dict) else {}
                for val in (
                    raw.get("selectedImageInputSha256"),
                    raw.get("desiredImageInputSha256"),
                    plan.get("desiredImageInputSha256"),
                    plan.get("selectedImageInputSha256"),
                ):
                    if isinstance(val, str) and len(val) >= 32:
                        protected_inputs.add(val[:32])
        except (InstanceError, OSError, ValueError):
            # Fail closed if any instance journal cannot be inspected.
            return None
    return protected_ids, protected_inputs


def _gc_runtime_images(
    project_root: Path,
    manager: Optional[RuntimeManager],
    *,
    dry_run: bool,
    keep_recent: int = 2,
) -> dict[str, Any]:
    if manager is None or which("docker") is None or not manager.engine_reachable():
        return {
            "ok": True,
            "skipped": True,
            "reason": "engine_unavailable",
            "removedImages": 0,
            "removedRecords": 0,
        }
    protected = _collect_protected_docker_images(project_root, manager)
    if protected is None:
        return {
            "ok": False,
            "error": "docker_inventory_unobservable",
            "removedImages": 0,
            "removedRecords": 0,
        }
    protected_ids, protected_prefixes = protected

    # Enumerate only xenoid content-addressed derived tags.
    listed = run(
        [
            *manager.docker_base_cmd(),
            "images",
            "--no-trunc",
            "--format",
            "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}",
        ],
        timeout=30,
        env=manager.docker_env(),
    )
    if listed.returncode != 0:
        return {
            "ok": False,
            "error": "docker_images_unobservable",
            "removedImages": 0,
            "removedRecords": 0,
        }
    rec_dir = project_root / ".xenoid" / "cache" / "runtime-images"
    record_mtimes: dict[str, float] = {}
    record_sha_by_prefix: dict[str, str] = {}
    if rec_dir.is_dir():
        for entry in rec_dir.iterdir():
            if entry.suffix == ".json" and _SHA256_RE.fullmatch(entry.stem):
                try:
                    record_mtimes[entry.stem[:32]] = entry.lstat().st_mtime
                    record_sha_by_prefix[entry.stem[:32]] = entry.stem
                except OSError:
                    continue

    derived: list[tuple[str, str]] = []
    for line in (listed.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ref, img_id = parts[0].strip(), parts[1].strip()
        if not re.search(r":xenoid-[0-9a-f]{32}$", ref):
            continue
        derived.append((ref, img_id))
    # Reproducible builds fix Docker CreatedAt; sort by local record mtime desc.
    derived.sort(
        key=lambda item: record_mtimes.get(item[0].rsplit(":xenoid-", 1)[1], 0.0),
        reverse=True,
    )

    removed_images = 0
    kept_unprotected = 0
    live_prefixes = set(protected_prefixes)
    for ref, img_id in derived:
        prefix = ref.rsplit(":xenoid-", 1)[1]
        if img_id in protected_ids or prefix in protected_prefixes:
            continue
        if kept_unprotected < max(0, keep_recent):
            kept_unprotected += 1
            live_prefixes.add(prefix)
            continue
        if not dry_run:
            lock_sha = record_sha_by_prefix.get(prefix) or ("0" * 64)
            with manager._runtime_image_engine_lock(f"xenoid-runtime-image-{lock_sha}"):
                rm = run(
                    [*manager.docker_base_cmd(), "image", "rm", ref],
                    timeout=60,
                    env=manager.docker_env(),
                )
            if rm.returncode != 0:
                continue
        removed_images += 1

    # Prune unreferenced runtime-image cache records matching removed tags.
    removed_records = 0
    reclaimed_record_bytes = 0
    if rec_dir.is_dir():
        for entry in sorted(rec_dir.iterdir(), key=lambda p: p.name):
            if entry.suffix != ".json":
                continue
            stem = entry.stem
            if not _SHA256_RE.fullmatch(stem):
                continue
            if stem[:32] in live_prefixes:
                continue
            try:
                info = entry.lstat()
                if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    continue
                size = info.st_size
                if not dry_run:
                    entry.unlink()
                removed_records += 1
                reclaimed_record_bytes += size
            except OSError:
                continue

    return {
        "ok": True,
        "removedImages": removed_images,
        "removedRecords": removed_records,
        "reclaimedRecordBytes": reclaimed_record_bytes,
    }


def _gc_shared_protection_artifacts(
    manager: Optional[RuntimeManager],
    *,
    dry_run: bool,
) -> dict[str, Any]:
    if manager is None or not manager.engine_reachable():
        return {"ok": True, "skipped": True, "reason": "engine_unavailable", "removedCount": 0}
    script = r'''
set -eu
base=/var/lib/xenoid/shared-protection
state="$base/v2.json"
tx="$base/transition-v2.json"
if [ -e "$tx" ] || [ -L "$tx" ]; then
  printf 'SKIP transition_active\n'
  exit 0
fi
if [ ! -f "$state" ] || [ -L "$state" ]; then
  printf 'SKIP state_absent\n'
  exit 0
fi
keep=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
vals = set()
for c in ("kmod", "ebpf"):
    v = (d.get(c) or {}).get("inputDigest")
    if isinstance(v, str) and len(v) == 64:
        vals.add(v)
print(" ".join(sorted(vals)))
' "$state" 2>/dev/null || true)
if [ -z "$keep" ]; then
  printf 'SKIP state_unreadable\n'
  exit 0
fi
dry=$1
removed=0
for comp in kmod ebpf; do
  dir="$base/artifacts/$comp"
  [ -d "$dir" ] && [ ! -L "$dir" ] || continue
  for entry in "$dir"/*; do
    [ -e "$entry" ] || continue
    name=$(basename "$entry")
    case " $keep " in *" $name "*) continue ;; esac
    case "$name" in
      *[!0-9a-f]*) continue ;;
    esac
    [ "${#name}" -eq 64 ] || continue
    if [ "$dry" != "1" ]; then
      rm -rf -- "$entry"
    fi
    removed=$((removed + 1))
  done
done
printf 'OK %s\n' "$removed"
'''
    proc = manager._engine_host_shell(
        f"sh -c {shlex.quote(script)} xenoid-gc-protection {'1' if dry_run else '0'}",
        timeout=30,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": "shared_protection_gc_failed", "removedCount": 0}
    out = (proc.stdout or "").strip()
    if out.startswith("SKIP "):
        return {"ok": True, "skipped": True, "reason": out.split(" ", 1)[1], "removedCount": 0}
    if out.startswith("OK "):
        try:
            count = int(out.split(" ", 1)[1])
        except ValueError:
            count = 0
        return {"ok": True, "removedCount": count}
    return {"ok": False, "error": "shared_protection_gc_failed", "removedCount": 0}


def _gc_engine_fstrim(
    manager: Optional[RuntimeManager],
    *,
    dry_run: bool,
) -> dict[str, Any]:
    if manager is None or not manager.engine_reachable() or not manager.should_use_colima():
        return {"ok": True, "skipped": True, "reason": "not_applicable"}
    if dry_run:
        return {"ok": True, "skipped": True, "reason": "dry_run"}
    proc = manager._engine_host_shell(
        "if [ -d /mnt/lima-colima ] && command -v fstrim >/dev/null 2>&1; then "
        "fstrim -v /mnt/lima-colima; else printf 'SKIP unavailable\\n'; fi",
        timeout=120,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": "fstrim_failed"}
    text = (proc.stdout or "").strip()
    if text.startswith("SKIP "):
        return {"ok": True, "skipped": True, "reason": "unavailable"}
    match = re.search(r"\((\d+)\s+bytes\)\s+trimmed", text)
    trimmed_bytes = int(match.group(1)) if match else None
    return {"ok": True, "trimmedBytes": trimmed_bytes}


def run_gc(
    project_root: Path,
    *,
    dry_run: bool = False,
    keep_images: int = 2,
    include_fstrim: bool = False,
    instance_name: Optional[str] = None,
) -> dict[str, Any]:
    """Reclaim unreferenced Xenoid caches, old derived images, and stale temps."""
    manager: Optional[RuntimeManager] = None
    instances = list_instances(project_root=project_root)
    target_name = instance_name or (instances[0]["instanceName"] if instances else None)
    if target_name is not None:
        try:
            ctx, cfg, lease = resolve_instance(target_name, project_root=project_root)
            manager = RuntimeManager(ctx, cfg, lease)
        except InstanceError:
            manager = None

    artifacts_res = _gc_artifact_objects(project_root, dry_run=dry_run)
    temps_res = _gc_stale_temp_dirs(project_root, dry_run=dry_run)
    if not dry_run and manager is not None and manager.engine_reachable():
        images_res = _gc_runtime_images(
            project_root,
            manager,
            dry_run=dry_run,
            keep_recent=keep_images,
        )
        with manager._shared_protection_engine_lock():
            protection_res = _gc_shared_protection_artifacts(manager, dry_run=dry_run)
    else:
        images_res = _gc_runtime_images(
            project_root,
            manager,
            dry_run=dry_run,
            keep_recent=keep_images,
        )
        protection_res = _gc_shared_protection_artifacts(manager, dry_run=dry_run)
    fstrim_res = (
        _gc_engine_fstrim(manager, dry_run=dry_run)
        if include_fstrim
        else {"ok": True, "skipped": True, "reason": "not_requested"}
    )
    ok = all(
        part.get("ok") is True
        for part in (artifacts_res, temps_res, images_res, protection_res, fstrim_res)
    )
    reclaimed_host_bytes = (
        int(artifacts_res.get("reclaimedBytes") or 0)
        + int(temps_res.get("reclaimedBytes") or 0)
        + int(images_res.get("reclaimedRecordBytes") or 0)
    )
    return {
        "schema": GC_SCHEMA,
        "ok": ok,
        "dryRun": bool(dry_run),
        "reclaimedHostBytes": reclaimed_host_bytes,
        "artifactObjects": artifacts_res,
        "tempDirs": temps_res,
        "runtimeImages": images_res,
        "sharedProtection": protection_res,
        "fstrim": fstrim_res,
    }
