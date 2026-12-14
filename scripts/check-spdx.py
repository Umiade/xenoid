#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate SPDX-License-Identifier headers against Xenoid NOTICE policy."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any, Optional, Sequence

REPORT_SCHEMA = "dev.xenoid.spdx-check/v1"
ROOT = Path(__file__).resolve().parents[1]

APPROVED_LICENSES: frozenset[str] = frozenset(
    {
        "GPL-3.0-or-later",
        "GPL-2.0-only",
        "Apache-2.0",
        "MIT",
        "BSD-3-Clause",
        "ISC",
    }
)

# Path-specific constraints derived from NOTICE and CONTRIBUTING.md.
PATH_LICENSE_RULES: tuple[tuple[str, frozenset[str], str], ...] = (
    (
        "native/xenoid-kmod/xenoid_kmod.c",
        frozenset({"GPL-2.0-only"}),
        "NOTICE requires native/xenoid-kmod/xenoid_kmod.c to remain GPL-2.0-only",
    ),
    (
        "native/xenoid-kmod/*.c",
        frozenset({"GPL-2.0-only"}),
        "NOTICE requires kernel module sources under native/xenoid-kmod/ to remain GPL-2.0-only",
    ),
    (
        "native/xenoid-kmod/*.h",
        frozenset({"GPL-2.0-only"}),
        "NOTICE requires kernel module headers under native/xenoid-kmod/ to remain GPL-2.0-only",
    ),
    (
        "native/xenoid-ebpf/xenoid_pathhide.bpf.c",
        frozenset({"GPL-2.0-only"}),
        "NOTICE requires native/xenoid-ebpf/xenoid_pathhide.bpf.c to remain GPL-2.0-only",
    ),
    (
        "native/xenoid-ebpf/*.bpf.c",
        frozenset({"GPL-2.0-only"}),
        "NOTICE requires BPF kernel programs under native/xenoid-ebpf/ to remain GPL-2.0-only",
    ),
    (
        "native/xenoid-keymint/rust/teesim-km/*",
        frozenset({"GPL-3.0-or-later"}),
        "NOTICE requires native/xenoid-keymint/rust/teesim-km/ to remain GPL-3.0-or-later",
    ),
)

# Paths that already carry SPDX headers and must always preserve them in default mode.
_KERNEL_ENFORCED_PATTERNS: tuple[str, ...] = (
    "native/xenoid-kmod/xenoid_kmod.c",
    "native/xenoid-kmod/*.c",
    "native/xenoid-kmod/*.h",
    "native/xenoid-ebpf/xenoid_pathhide.bpf.c",
    "native/xenoid-ebpf/*.bpf.c",
)

SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".hh",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".aidl",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".go",
        ".rb",
        ".pl",
        ".mk",
        ".cmake",
        ".yml",
        ".yaml",
    }
)

SOURCE_BASENAMES: frozenset[str] = frozenset(
    {
        "Makefile",
        "CMakeLists.txt",
        "Dockerfile",
    }
)

EXEMPT_PATH_PREFIXES: tuple[str, ...] = (
    "LICENSES/",
    "data/",
    "examples/",
    "runtime/redroid/microg-policy/upstream/",
    "native/xenoid-keymint/.deps/",
    "native/xenoid-keymint/rust/target/",
    "native/xenoid-keymint/rust/patches/",
)

EXEMPT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".json",
        ".lock",
        ".md",
        ".txt",
        ".patch",
        ".diff",
        ".xml",
        ".toml",
        ".cfg",
        ".ini",
        ".csv",
        ".tsv",
        ".svg",
        ".png",
        ".jpg",
        ".jpeg",
        ".ico",
        ".pdf",
        ".syms",
    }
)

EXEMPT_BASENAMES: frozenset[str] = frozenset(
    {
        "LICENSE",
        "NOTICE",
        ".gitignore",
        ".gitattributes",
        "Cargo.lock",
        "sources.lock",
    }
)

SPDX_LINE_RE = re.compile(
    r"^\s*(?:#|//|/\*|<!--|--|;)\s*SPDX-License-Identifier:\s*"
    r"([A-Za-z0-9.+-]+(?:\s+(?:AND|OR|WITH)\s+[A-Za-z0-9.+-]+)*)\s*"
    r"(?:\*/|-->)?\s*$"
)
SPDX_TOKEN_RE = re.compile(r"SPDX-License-Identifier:")


def _is_exempt_path(rel_posix: str) -> bool:
    for prefix in EXEMPT_PATH_PREFIXES:
        if rel_posix.startswith(prefix):
            return True
    name = Path(rel_posix).name
    if name in EXEMPT_BASENAMES:
        return True
    suffix = Path(rel_posix).suffix.lower()
    if suffix in EXEMPT_EXTENSIONS:
        return True
    return False


def _is_source_file(rel_posix: str, raw_head: bytes) -> bool:
    if _is_exempt_path(rel_posix):
        return False
    if b"\x00" in raw_head:
        return False
    name = Path(rel_posix).name
    if name in SOURCE_BASENAMES:
        return True
    suffix = Path(rel_posix).suffix.lower()
    if suffix in SOURCE_EXTENSIONS:
        return True
    if raw_head.startswith(b"#!"):
        return True
    return False


def _matching_path_rules(rel_posix: str) -> list[tuple[frozenset[str], str]]:
    matched: list[tuple[frozenset[str], str]] = []
    for pattern, allowed, reason in PATH_LICENSE_RULES:
        if fnmatch.fnmatch(rel_posix, pattern):
            matched.append((allowed, reason))
    return matched


def _is_kernel_enforced_path(rel_posix: str) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pat) for pat in _KERNEL_ENFORCED_PATTERNS)


def check_file_spdx(
    path: Path,
    rel_posix: str,
    *,
    require_header: bool = True,
) -> dict[str, Any]:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "file_missing",
            "message": f"file does not exist: {rel_posix}",
            "license": None,
        }
    except OSError as exc:
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "file_unreadable",
            "message": f"cannot stat file: {exc}",
            "license": None,
        }

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return {
            "path": rel_posix,
            "status": "skipped",
            "reason": "not a regular file",
            "license": None,
        }

    try:
        with path.open("rb") as handle:
            head_bytes = handle.read(4096)
    except OSError as exc:
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "file_unreadable",
            "message": f"cannot read file: {exc}",
            "license": None,
        }

    if b"\x00" in head_bytes:
        return {
            "path": rel_posix,
            "status": "skipped",
            "reason": "binary file",
            "license": None,
        }

    try:
        head_text = head_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "path": rel_posix,
            "status": "skipped",
            "reason": "non-UTF-8 file",
            "license": None,
        }

    is_source = _is_source_file(rel_posix, head_bytes)
    lines = head_text.splitlines()
    first_line = lines[0] if lines else ""
    if not is_source and SPDX_LINE_RE.match(first_line) is None:
        return {
            "path": rel_posix,
            "status": "skipped",
            "reason": "non-source file",
            "license": None,
        }
    if not lines:
        if not require_header:
            return {"path": rel_posix, "status": "skipped", "reason": "empty file", "license": None}
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "spdx_missing",
            "message": "empty source file is missing SPDX-License-Identifier header",
            "license": None,
        }

    expected_idx = 1 if lines[0].startswith("#!") else 0
    header_line = lines[expected_idx] if len(lines) > expected_idx else ""
    match = SPDX_LINE_RE.match(header_line)

    if match is None:
        # Check if an SPDX tag exists on another line or has invalid syntax on expected line.
        if SPDX_TOKEN_RE.search(header_line):
            return {
                "path": rel_posix,
                "status": "violation",
                "code": "spdx_malformed",
                "message": (
                    f"malformed SPDX-License-Identifier header on line {expected_idx + 1}: "
                    f"{header_line.strip()!r}"
                ),
                "license": None,
            }
        for idx, line in enumerate(lines[:20]):
            if idx != expected_idx and SPDX_TOKEN_RE.search(line):
                return {
                    "path": rel_posix,
                    "status": "violation",
                    "code": "spdx_misplaced",
                    "message": (
                        f"SPDX-License-Identifier must appear on line {expected_idx + 1}, "
                        f"found on line {idx + 1}"
                    ),
                    "license": None,
                }
        if not require_header:
            return {
                "path": rel_posix,
                "status": "skipped",
                "reason": "legacy file without SPDX header",
                "license": None,
            }
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "spdx_missing",
            "message": f"missing SPDX-License-Identifier header on line {expected_idx + 1}",
            "license": None,
        }

    license_id = match.group(1).strip()
    if license_id not in APPROVED_LICENSES:
        return {
            "path": rel_posix,
            "status": "violation",
            "code": "spdx_unapproved",
            "message": (
                f"unapproved SPDX license {license_id!r}; "
                f"approved set: {sorted(APPROVED_LICENSES)}"
            ),
            "license": license_id,
        }

    for allowed, reason in _matching_path_rules(rel_posix):
        if license_id not in allowed:
            return {
                "path": rel_posix,
                "status": "violation",
                "code": "spdx_path_rule_violation",
                "message": (
                    f"{reason} (found {license_id!r}, expected one of {sorted(allowed)})"
                ),
                "license": license_id,
            }

    return {
        "path": rel_posix,
        "status": "ok",
        "license": license_id,
    }


def _git_lines(root: Path, args: Sequence[str]) -> tuple[int, list[str], str]:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace").strip()
    lines = [line for line in out.splitlines() if line]
    return proc.returncode, lines, err


def _blob_had_spdx(root: Path, ref: str, rel_posix: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(root), "show", f"{ref}:{rel_posix}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        return False
    head = proc.stdout[:4096]
    return b"SPDX-License-Identifier:" in head


def _collect_changed_since(root: Path, ref: str) -> tuple[list[tuple[Path, str, bool]], Optional[str]]:
    # Verify ref resolves.
    rc, _, err = _git_lines(root, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if rc != 0:
        return [], f"invalid git reference {ref!r}: {err}"

    # Try three-dot (branch diff from merge-base); fall back to two-dot.
    rc, added_committed, _ = _git_lines(
        root, ["diff", "--name-only", "--diff-filter=A", f"{ref}...HEAD"]
    )
    if rc != 0:
        rc, added_committed, err = _git_lines(
            root, ["diff", "--name-only", "--diff-filter=A", f"{ref}..HEAD"]
        )
        if rc != 0:
            return [], f"git diff failed for {ref}: {err}"

    rc_mod, modified_committed, _ = _git_lines(
        root, ["diff", "--name-only", "--diff-filter=MRC", f"{ref}...HEAD"]
    )
    if rc_mod != 0:
        _, modified_committed, _ = _git_lines(
            root, ["diff", "--name-only", "--diff-filter=MRC", f"{ref}..HEAD"]
        )

    # Include staged additions/modifications and untracked non-ignored files in worktree.
    _, added_staged, _ = _git_lines(
        root, ["diff", "--cached", "--name-only", "--diff-filter=A"]
    )
    _, modified_worktree, _ = _git_lines(
        root, ["diff", "--name-only", "--diff-filter=MRC", "HEAD"]
    )
    _, untracked, _ = _git_lines(
        root, ["ls-files", "--others", "--exclude-standard"]
    )

    required_set = set(added_committed) | set(added_staged) | set(untracked)
    modified_set = (set(modified_committed) | set(modified_worktree)) - required_set

    targets: list[tuple[Path, str, bool]] = []
    for rel in sorted(required_set):
        full = root / rel
        if full.exists():
            targets.append((full, rel, True))

    for rel in sorted(modified_set):
        full = root / rel
        if not full.exists():
            continue
        must_have = bool(_matching_path_rules(rel)) or _blob_had_spdx(root, ref, rel)
        targets.append((full, rel, must_have))

    return targets, None


def _collect_all_repo_files(root: Path) -> tuple[list[str], Optional[str]]:
    rc, tracked, err = _git_lines(root, ["ls-files", "--cached", "--others", "--exclude-standard"])
    if rc != 0:
        return [], f"git ls-files failed: {err}"
    return sorted(set(tracked)), None


def _resolve_explicit_file(root: Path, raw_path: str) -> tuple[Path, str]:
    candidate = Path(raw_path)
    full = candidate if candidate.is_absolute() else (root / candidate)
    resolved_root = root.resolve()
    try:
        rel_posix = full.resolve().relative_to(resolved_root).as_posix()
    except ValueError:
        rel_posix = candidate.as_posix().lstrip("./")
    return full, rel_posix


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate SPDX-License-Identifier headers against Xenoid NOTICE policy."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (default: auto-detected).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--changed-since",
        metavar="REF",
        default=None,
        help="Check newly introduced files and modified SPDX/NOTICE-governed files since REF.",
    )
    mode.add_argument(
        "--files",
        nargs="+",
        metavar="FILE",
        default=None,
        help="Check the specified file paths.",
    )
    mode.add_argument(
        "--strict-all",
        action="store_true",
        default=False,
        help="Require valid SPDX headers on every source file in the repository.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = args.root.resolve()

    targets: list[tuple[Path, str, bool]] = []
    mode_name = "default"
    setup_error: Optional[str] = None

    if args.files is not None:
        mode_name = "files"
        for item in args.files:
            full, rel = _resolve_explicit_file(root, item)
            targets.append((full, rel, True))
    elif args.changed_since is not None:
        mode_name = f"changed-since:{args.changed_since}"
        targets, setup_error = _collect_changed_since(root, args.changed_since)
    elif args.strict_all:
        mode_name = "strict-all"
        all_files, setup_error = _collect_all_repo_files(root)
        for rel in all_files:
            full = root / rel
            if full.exists():
                targets.append((full, rel, True))
    else:
        mode_name = "default"
        all_files, setup_error = _collect_all_repo_files(root)
        if setup_error is None:
            _, untracked, _ = _git_lines(root, ["ls-files", "--others", "--exclude-standard"])
            untracked_set = set(untracked)
            for rel in all_files:
                full = root / rel
                if not full.exists():
                    continue
                require = rel in untracked_set or _is_kernel_enforced_path(rel)
                targets.append((full, rel, require))

    if setup_error is not None:
        payload = {
            "schema": REPORT_SCHEMA,
            "ok": False,
            "mode": mode_name,
            "error": setup_error,
            "approvedLicenses": sorted(APPROVED_LICENSES),
            "checkedCount": 0,
            "skippedCount": 0,
            "results": [],
            "violations": [],
        }
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {setup_error}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    checked_count = 0
    skipped_count = 0

    for full, rel, require_header in targets:
        outcome = check_file_spdx(full, rel, require_header=require_header)
        if outcome["status"] == "skipped":
            skipped_count += 1
            continue
        checked_count += 1
        results.append(outcome)
        if outcome["status"] == "violation":
            violations.append(outcome)

    ok = len(violations) == 0
    payload = {
        "schema": REPORT_SCHEMA,
        "ok": ok,
        "mode": mode_name,
        "approvedLicenses": sorted(APPROVED_LICENSES),
        "checkedCount": checked_count,
        "skippedCount": skipped_count,
        "results": results,
        "violations": violations,
    }

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if ok:
            print(
                f"OK: SPDX check passed ({checked_count} checked, {skipped_count} skipped, mode={mode_name})"
            )
        else:
            for item in violations:
                print(
                    f"SPDX VIOLATION [{item['code']}] {item['path']}: {item['message']}",
                    file=sys.stderr,
                )

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
