#!/usr/bin/env python3
"""Contract tests for xenoid gc safety invariants."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.gc import _gc_artifact_objects, _gc_stale_temp_dirs  # noqa: E402


def _sha(ch: str) -> str:
    return ch * 64


def test_artifact_objects_preserve_referenced_and_prune_orphans() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp)
        rec_dir = project / ".xenoid" / "cache" / "artifacts" / "v1"
        obj_dir = project / ".xenoid" / "cache" / "artifacts" / "objects" / "sha256"
        rec_dir.mkdir(parents=True)
        obj_dir.mkdir(parents=True)

        referenced = _sha("a")
        orphan = _sha("b")
        (rec_dir / "daemon.json").write_text(
            json.dumps({"outputs": [{"sha256": referenced}]}),
            encoding="utf-8",
        )
        ref_file = obj_dir / referenced
        orphan_file = obj_dir / orphan
        fresh_orphan = obj_dir / _sha("e")
        ref_file.write_bytes(b"keep-me")
        orphan_file.write_bytes(b"prune-me-12345")
        fresh_orphan.write_bytes(b"in-flight-build")
        old_ts = time.time() - 1200
        os.utime(ref_file, (old_ts, old_ts))
        os.utime(orphan_file, (old_ts, old_ts))

        # Symlink inside objects directory must never be unlinked or followed.
        outside = project / "outside.txt"
        outside.write_bytes(b"do-not-delete")
        sym = obj_dir / _sha("c")
        sym.symlink_to(outside)

        dry = _gc_artifact_objects(project, dry_run=True)
        assert dry["ok"] is True
        assert dry["removedCount"] == 1
        assert dry["reclaimedBytes"] == len(b"prune-me-12345")
        assert orphan_file.exists() and ref_file.exists() and fresh_orphan.exists() and outside.exists()

        live = _gc_artifact_objects(project, dry_run=False)
        assert live["ok"] is True
        assert live["removedCount"] == 1
        assert live["reclaimedBytes"] == len(b"prune-me-12345")
        assert ref_file.exists()
        assert fresh_orphan.exists()
        assert not orphan_file.exists()
        assert sym.is_symlink() and outside.exists()


def test_artifact_objects_abort_on_corrupt_record() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp)
        rec_dir = project / ".xenoid" / "cache" / "artifacts" / "v1"
        obj_dir = project / ".xenoid" / "cache" / "artifacts" / "objects" / "sha256"
        rec_dir.mkdir(parents=True)
        obj_dir.mkdir(parents=True)

        (rec_dir / "broken.json").write_text("{not-json", encoding="utf-8")
        orphan_file = obj_dir / _sha("d")
        orphan_file.write_bytes(b"must-survive")

        res = _gc_artifact_objects(project, dry_run=False)
        assert res["ok"] is False
        assert res["removedCount"] == 0
        assert orphan_file.exists()


def test_stale_temp_dirs_respect_age_threshold() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp)
        tmp_dir = project / ".tmp"
        tmp_dir.mkdir()
        fresh = tmp_dir / "hal-objects.fresh1"
        stale = tmp_dir / "hal-objects.stale1"
        unrelated = tmp_dir / "other-dir"
        for d in (fresh, stale, unrelated):
            d.mkdir()
            (d / "file.bin").write_bytes(b"x" * 128)
        old_ts = time.time() - 7200
        os.utime(stale, (old_ts, old_ts))
        os.utime(unrelated, (old_ts, old_ts))

        res = _gc_stale_temp_dirs(project, dry_run=False)
        assert res["ok"] is True
        assert res["removedCount"] == 1
        assert fresh.exists()
        assert not stale.exists()
        assert unrelated.exists()


def main() -> int:
    test_artifact_objects_preserve_referenced_and_prune_orphans()
    test_artifact_objects_abort_on_corrupt_record()
    test_stale_temp_dirs_respect_age_threshold()
    print(json.dumps({"ok": True, "suite": "test-gc"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
