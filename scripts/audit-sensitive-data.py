#!/usr/bin/env python3
"""Reject prospective repository files (both Git index and worktree) containing private or unsafe material."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "src"))

from xenoid.google_services import registered_metadata_files
from xenoid.sensitive import scan_sensitive_bytes
from xenoid.process import run_bounded

REGISTERED_GOOGLE_METADATA = registered_metadata_files()


def joined(*parts: str) -> str:
    return "".join(parts)


FORBIDDEN_NAMES = (
    ("private analysis artifact", re.compile(joined("detec", "tion-surface|reverse-engineer|private-notes"), re.IGNORECASE)),
    (
        "private assessment target",
        re.compile(
            joined(
                r"(?:^|[-_/])(?:mo", "mo|hun", "ter|maho", "shojo|zhen", "xi|kan", "xue|her", "dr|risk", r"hider)(?:[-_.\\/]|$)"
            ),
            re.IGNORECASE,
        ),
    ),
)

FORBIDDEN_SUFFIXES = frozenset({
    ".apk", ".xapk", ".apkm", ".apks", ".zip", ".pem",
    ".key", ".p12", ".jks", ".keystore", ".img", ".dmp",
})

CJK = re.compile(r"[\u3400-\u9fff]")
NON_ENGLISH_EXEMPT = {"README_CN.md", "CHANGELOG_CN.md"}
_GIT_OBJECT_ID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_TARGET_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
_TARGET_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_TARGET_DOMAIN = re.compile(rf"{_TARGET_DOMAIN_LABEL}(?:\.{_TARGET_DOMAIN_LABEL})+")
_TARGET_SHA256 = re.compile(r"[A-Fa-f0-9]{64}")
_TARGET_INVENTORY_LIMIT = 1024 * 1024
_TARGET_FINDING = "private assessment target inventory match"


class InventoryError(RuntimeError):
    pass


def _validate_relative(relative: str) -> str:
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts or relative != candidate.as_posix():
        raise InventoryError("sensitive_inventory_invalid")
    return relative


def _candidate_names(root: Path) -> tuple[list[str], bytes]:
    captured = bytearray()
    result = run_bounded(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        deadline=time.monotonic() + 60.0,
        project_root=root,
        stdout_consumer=captured.extend,
    )
    if not result.ok:
        raise InventoryError("sensitive_inventory_unavailable")
    names: list[str] = []
    for item in bytes(captured).split(b"\0"):
        if not item:
            continue
        try:
            relative = item.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InventoryError("sensitive_inventory_invalid") from exc
        names.append(_validate_relative(relative))
    if len(names) != len(set(names)):
        raise InventoryError("sensitive_inventory_invalid")
    names.sort(key=lambda value: value.encode())
    return names, bytes(captured)


def _staged_index_entries(root: Path) -> tuple[list[tuple[str, str, str]], bytes]:
    captured = bytearray()
    result = run_bounded(
        ["git", "ls-files", "--stage", "-z"],
        cwd=root,
        deadline=time.monotonic() + 60.0,
        project_root=root,
        stdout_consumer=captured.extend,
    )
    if not result.ok:
        raise InventoryError("sensitive_index_inventory_unavailable")
    entries: list[tuple[str, str, str]] = []
    for record in bytes(captured).split(b"\0"):
        if not record:
            continue
        tab = record.find(b"\t")
        if tab <= 0:
            raise InventoryError("sensitive_index_inventory_invalid")
        meta = record[:tab].split()
        if len(meta) != 3:
            raise InventoryError("sensitive_index_inventory_invalid")
        mode_oct, oid, stage = meta
        if stage != b"0":
            raise InventoryError("sensitive_index_unmerged")
        if not re.fullmatch(rb"[0-7]{6}", mode_oct) or not _GIT_OBJECT_ID.fullmatch(oid):
            raise InventoryError("sensitive_index_inventory_invalid")
        try:
            relative = record[tab + 1 :].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InventoryError("sensitive_index_inventory_invalid") from exc
        entries.append((_validate_relative(relative), mode_oct.decode("ascii"), oid.decode("ascii")))
    entries.sort(key=lambda row: (row[0].encode(), row[2]))
    return entries, bytes(captured)


def _read_staged_blobs(
    root: Path, staged: list[tuple[str, str, str]]
) -> list[tuple[str, str, str, bytes | None]]:
    """Read every staged regular blob from the Git object database via cat-file --batch."""
    if not staged:
        return []
    regular_modes = {"100644", "100755"}
    unique_oids = sorted({oid for _, mode, oid in staged if mode in regular_modes})
    by_oid: dict[str, bytes] = {}
    if unique_oids:
        proc = subprocess.Popen(
            ["git", "--no-replace-objects", "cat-file", "--batch"],
            cwd=root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        payload = ("\n".join(unique_oids) + "\n").encode("ascii")
        write_error: list[BaseException] = []

        def _feed_stdin() -> None:
            assert proc.stdin is not None
            try:
                proc.stdin.write(payload)
            except BaseException as exc:
                write_error.append(exc)
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        feeder = threading.Thread(target=_feed_stdin, daemon=True)
        feeder.start()
        try:
            for expected_oid in unique_oids:
                header = proc.stdout.readline()
                if not header:
                    raise InventoryError("sensitive_index_blob_unreadable")
                parts = header.decode("ascii").strip().split()
                if len(parts) != 3 or parts[0] != expected_oid or parts[1] != "blob":
                    raise InventoryError("sensitive_index_blob_invalid")
                size = int(parts[2])
                data = proc.stdout.read(size)
                if len(data) != size:
                    raise InventoryError("sensitive_index_blob_truncated")
                trailing = proc.stdout.read(1)
                if trailing != b"\n":
                    raise InventoryError("sensitive_index_blob_malformed")
                by_oid[expected_oid] = data
            feeder.join(timeout=30)
            if write_error:
                raise InventoryError("sensitive_index_cat_file_failed") from write_error[0]
            rc = proc.wait(timeout=30)
            if rc != 0:
                raise InventoryError("sensitive_index_cat_file_failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return [(rel, mode, oid, by_oid[oid] if mode in regular_modes else None) for rel, mode, oid in staged]


def candidate_inventory(root: Path = ROOT) -> list[tuple[Path, bytes | None, int]]:
    names, before_inventory = _candidate_names(root)
    entries: list[tuple[Path, bytes | None, int]] = []
    missing: list[Path] = []
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    for relative in names:
        path = root / relative
        try:
            before = path.lstat()
        except FileNotFoundError:
            missing.append(path)
            continue
        except OSError as exc:
            raise InventoryError("sensitive_candidate_unreadable") from exc
        mode = stat.S_IMODE(before.st_mode)
        if stat.S_ISLNK(before.st_mode):
            entries.append((path, None, mode))
            continue
        if not stat.S_ISREG(before.st_mode):
            entries.append((path, None, mode))
            continue
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | nofollow)
            try:
                opened = os.fstat(descriptor)
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise InventoryError("sensitive_candidate_changed")
                chunks: list[bytes] = []
                while True:
                    chunk = os.read(descriptor, 1024 * 1024)
                    if not chunk:
                        break
                    chunks.append(chunk)
                after = os.fstat(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise InventoryError("sensitive_candidate_unreadable") from exc
        try:
            current = path.lstat()
        except OSError as exc:
            raise InventoryError("sensitive_candidate_changed") from exc
        identity = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        )
        if identity != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) or identity != (
            current.st_dev,
            current.st_ino,
            current.st_size,
            current.st_mtime_ns,
        ):
            raise InventoryError("sensitive_candidate_changed")
        data = b"".join(chunks)
        if len(data) != before.st_size:
            raise InventoryError("sensitive_candidate_changed")
        entries.append((path, data, mode))
    for path in missing:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise InventoryError("sensitive_candidate_changed") from exc
        raise InventoryError("sensitive_candidate_changed")
    _, after_inventory = _candidate_names(root)
    if after_inventory != before_inventory:
        raise InventoryError("sensitive_inventory_changed")
    return entries


def _prospective_inventory(root: Path) -> tuple[
    list[tuple[Path, bytes | None, int]], list[tuple[str, str, str, bytes | None]]
]:
    staged, before_raw = _staged_index_entries(root)
    worktree = candidate_inventory(root)
    blobs = _read_staged_blobs(root, staged)
    _, after_raw = _staged_index_entries(root)
    if after_raw != before_raw:
        raise InventoryError("sensitive_index_inventory_changed")
    return worktree, blobs


def inventory_evidence(
    entries: list[tuple[Path, bytes | None, int]],
    *,
    root: Path = ROOT,
    staged: list[tuple[str, str, str, bytes | None]] | None = None,
) -> dict[str, object]:
    digest = hashlib.sha256()
    for path, data, mode in entries:
        relative = path.relative_to(root).as_posix()
        record = {
            "origin": "worktree",
            "path": relative,
            "mode": mode,
            "type": "file" if data is not None else "unsafe",
            "size": len(data) if data is not None else 0,
            "sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
        }
        digest.update(json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        digest.update(b"\n")
    if staged is not None:
        for relative, mode_oct, oid, data in staged:
            record = {
                "origin": "index",
                "path": relative,
                "mode": mode_oct,
                "oid": oid,
                "type": "blob" if data is not None else "unsafe",
                "size": len(data) if data is not None else 0,
                "sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
            }
            digest.update(json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            digest.update(b"\n")
    return {
        "sha256": digest.hexdigest(),
        "count": len(entries),
        "stagedCount": len(staged) if staged is not None else 0,
    }


def _target_inventory_patterns(root: Path) -> tuple[re.Pattern[bytes], ...]:
    """Read exact disclosures from the optional ignored compatibility inventory."""
    invalid = "sensitive_target_inventory_invalid"
    try:
        with ExitStack() as stack:
            parent = None
            for directory in (root / ".xenoid", "compat"):
                parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, parent)
            descriptor = os.open(
                "targets.json", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent,
            )
            stack.callback(os.close, descriptor)
            directory_info = os.fstat(parent)
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1
                or not 0 < before.st_size <= _TARGET_INVENTORY_LIMIT
                or directory_info.st_uid != os.getuid()
                or stat.S_IMODE(directory_info.st_mode) != 0o700
            ):
                raise InventoryError(invalid)
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(_TARGET_INVENTORY_LIMIT + 1)
            after = os.fstat(descriptor)
            if len(raw) != before.st_size or (before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_mtime_ns, after.st_ctime_ns
            ):
                raise InventoryError(invalid)
        document = json.loads(raw)
    except FileNotFoundError:
        return ()
    except (OSError, ValueError, RecursionError) as exc:
        raise InventoryError(invalid) from exc

    if not isinstance(document, dict) or not isinstance(document.get("targets"), list):
        raise InventoryError(invalid)

    packages: set[str] = set()
    domains: set[str] = set()
    digests: set[str] = set()
    selectors: set[str] = set()

    def items(record: dict, name: str) -> list:
        values = record.get(name, [])
        if not isinstance(values, list):
            raise InventoryError(invalid)
        return values

    for target in document["targets"]:
        package = target.get("packageName") if isinstance(target, dict) else None
        if not isinstance(package, str) or _TARGET_PACKAGE.fullmatch(package) is None:
            raise InventoryError(invalid)
        packages.add(package)
        for domain in items(target, "domains"):
            if not isinstance(domain, str) or len(domain) > 253 or _TARGET_DOMAIN.fullmatch(domain) is None:
                raise InventoryError(invalid)
            domains.add(domain.lower())
        for apk in items(target, "apks"):
            digest = apk.get("sha256") if isinstance(apk, dict) else None
            if not isinstance(digest, str) or _TARGET_SHA256.fullmatch(digest) is None:
                raise InventoryError(invalid)
            digests.add(digest.lower())
        for selector in items(target, "selectors"):
            # Generic UI text is reviewed manually, not used as an audit token.
            if not isinstance(selector, str) or len(selector) < 12 or not selector.isprintable() or selector.strip() != selector:
                raise InventoryError(invalid)
            selectors.add(selector)

    return tuple(
        re.compile(left + b"(?:" + b"|".join(re.escape(value.encode("utf-8")) for value in sorted(values)) + b")" + right, flags)
        for values, left, right, flags in (
            (packages, rb"(?<![A-Za-z0-9_.])", rb"(?![A-Za-z0-9_])", 0),
            (domains, rb"(?<![A-Za-z0-9.-])", rb"(?![A-Za-z0-9-])", re.IGNORECASE),
            (digests, rb"(?<![A-Fa-f0-9])", rb"(?![A-Fa-f0-9])", re.IGNORECASE),
            (selectors, b"", b"", 0),
        )
        if values
    )


def _scan_entry(
    relative: str,
    data: bytes | None,
    *,
    display_prefix: str = "",
    check_google_registry: bool = True,
    target_patterns: tuple[re.Pattern[bytes], ...] = (),
) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    private_path = False
    if target_patterns:
        encoded_path = relative.encode("utf-8")
        private_path = any(pattern.search(encoded_path) for pattern in target_patterns)
    label_path = f"{display_prefix}{'<redacted-path>' if private_path else relative}"
    if private_path or (data is not None and any(pattern.search(data) for pattern in target_patterns)):
        findings.append((label_path, 0, _TARGET_FINDING))
    if relative.startswith(".xenoid/"):
        findings.append((label_path, 0, "private runtime state path"))
    if Path(relative).suffix.lower() in FORBIDDEN_SUFFIXES:
        findings.append((label_path, 0, "proprietary or unsafe binary/archive payload"))
    if check_google_registry and relative.startswith("data/google-services/"):
        expected = REGISTERED_GOOGLE_METADATA.get(relative)
        if expected is None:
            findings.append((label_path, 0, "unregistered Google release metadata"))
    for label, pattern in FORBIDDEN_NAMES:
        if pattern.search(relative):
            findings.append((label_path, 0, label))
    if data is None:
        findings.append((label_path, 0, "unsafe prospective file type"))
        return findings
    for label in scan_sensitive_bytes(data):
        findings.append((label_path, 0, label))
    if check_google_registry and relative in REGISTERED_GOOGLE_METADATA and (
        hashlib.sha256(data).hexdigest() != REGISTERED_GOOGLE_METADATA[relative]
    ):
        findings.append((label_path, 0, "Google release metadata hash mismatch"))
    try:
        text = data.decode("utf-8")
        is_text = True
    except UnicodeDecodeError:
        text = ""
        is_text = False
    if is_text and relative not in NON_ENGLISH_EXEMPT:
        for line_number, line in enumerate(text.splitlines(), 1):
            if CJK.search(line):
                findings.append((label_path, line_number, "non-English public text"))
    return findings


def audit_repository(root: Path = ROOT) -> tuple[int, list[tuple[str, int, str]], int, int]:
    worktree, staged = _prospective_inventory(root)
    target_patterns = _target_inventory_patterns(root)
    check_google = root.resolve() == ROOT.resolve()
    findings: list[tuple[str, int, str]] = []
    for path, data, _mode in worktree:
        findings.extend(_scan_entry(
            path.relative_to(root).as_posix(), data,
            check_google_registry=check_google, target_patterns=target_patterns,
        ))
    for relative, _mode_oct, _oid, blob_data in staged:
        findings.extend(_scan_entry(
            relative, blob_data, display_prefix="index:",
            check_google_registry=check_google, target_patterns=target_patterns,
        ))
    return (1 if findings else 0), findings, len(worktree), len(staged)


def main(root: Path = ROOT) -> int:
    try:
        rc, findings, wt_count, idx_count = audit_repository(root)
    except InventoryError as exc:
        print(str(exc))
        return 1
    if findings:
        for path, line_number, label in findings:
            location = f"{path}:{line_number}" if line_number else path
            print(f"{location}: {label}")
        print(f"sensitive-data audit failed: {len(findings)} finding(s)")
        return 1

    print(
        f"sensitive-data audit passed: {wt_count} worktree files, {idx_count} staged index entries"
    )
    return rc


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory-digest", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args()
    target_root = arguments.root.resolve()
    if arguments.inventory_digest:
        try:
            wt, idx = _prospective_inventory(target_root)
            print(
                json.dumps(
                    inventory_evidence(wt, root=target_root, staged=idx),
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        except InventoryError as error:
            print(str(error), file=sys.stderr)
            raise SystemExit(1)
        raise SystemExit(0)
    raise SystemExit(main(target_root))
