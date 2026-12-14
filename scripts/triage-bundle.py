#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory triage analyzer for Xenoid bugreport ZIP bundles and log files."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Optional

TRIAGE_SCHEMA = "dev.xenoid.triage/v1"

MAX_ZIP_MEMBERS = 64
MAX_MEMBER_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 65536
_SAMPLE_MAX_CHARS = 160

_XENOID_CODE_RE = re.compile(
    r"\b((?:google_services|shared_protection|convergence|runtime_image)_[a-z0-9_]+)\b"
)
_FATAL_EXCEPTION_RE = re.compile(r"\bFATAL EXCEPTION\b")
_ABORT_MESSAGE_RE = re.compile(r"\bAbort message:\s*", re.IGNORECASE)
_SIGSEGV_RE = re.compile(r"\bSIGSEGV\b")
_SIGABRT_RE = re.compile(r"\bSIGABRT\b")
_TOMBSTONE_RE = re.compile(
    r"(?:^|\s)\*\*\* \*\*\* \*\*\* \*\*\* \*\*\*"
    r"|\bWrote tombstone\b"
    r"|\btombstone(?:d|_[0-9]+)?\b.*(?:\bcrash|\bwritten|\bsaved|\bfatal|\bdump|\bsignal\b)",
    re.IGNORECASE,
)
_AVC_DENIED_RE = re.compile(r"\bavc:\s+denied\b", re.IGNORECASE)
_ASHMEM_SYMBOL_RE = re.compile(r"\b(ASHMEM_[A-Z0-9_]+)\b")
_ASHMEM_ERROR_RE = re.compile(
    r"(?:\bashmem\b.*(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b|\binvalid\b|\bno such\b"
    r"|\bnot supported\b|\berrno\b|\bENOTTY\b|\bEPERM\b|\bEACCES\b|\bENOENT\b|\bENOSYS\b)"
    r"|(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b).*\bashmem\b)",
    re.IGNORECASE,
)
_BINDER_FAILED_TX_RE = re.compile(r"\bFAILED BINDER TRANSACTION\b")
_BINDER_SYMBOL_RE = re.compile(r"\b(BINDER_[A-Z0-9_]+)\b")
_BINDER_ERROR_RE = re.compile(
    r"(?:\bbinder(?:_ioctl|_thread|_driver)?\b.*(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b"
    r"|\bdead\b|\brefused\b|\binvalid\b|\bno such\b|\berrno\b|\bEPERM\b|\bEACCES\b|\bENOENT\b|\bEPIPE\b|\bEINVAL\b)"
    r"|(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b).*\bbinder\b)",
    re.IGNORECASE,
)
_MEMFD_ERROR_RE = re.compile(
    r"(?:\bmemfd(?:_create)?\b.*(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b|\binvalid\b"
    r"|\bnot implemented\b|\bnot supported\b|\berrno\b|\bENOSYS\b|\bEPERM\b|\bEACCES\b|\bEINVAL\b)"
    r"|(?:\berror\b|\bfail(?:ed|ure)?\b|\bdenied\b).*\bmemfd(?:_create)?\b)",
    re.IGNORECASE,
)
_ANDROID_RUNTIME_ERR_RE = re.compile(
    r"(?:^|\s)E(?:/AndroidRuntime\b|\s+AndroidRuntime\s*:)"
)

_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


class TriageError(RuntimeError):
    """Structured triage input validation failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _validate_zip_member_info(info: zipfile.ZipInfo) -> str:
    name = info.filename
    if not name or "\x00" in name:
        raise TriageError("zip_unsafe_member", "archive contains an empty or NUL member name")
    if name.startswith(("/", "\\")) or "\\" in name:
        raise TriageError("zip_path_traversal", f"unsafe archive member path: {name!r}")
    if len(name) >= 2 and name[1] == ":":
        raise TriageError("zip_path_traversal", f"drive-prefixed archive member path: {name!r}")
    posix_parts = PurePosixPath(name).parts
    if ".." in posix_parts or ".." in name.split("/"):
        raise TriageError("zip_path_traversal", f"path traversal in archive member: {name!r}")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise TriageError("zip_symlink_member", f"archive contains symlink member: {name!r}")
    if info.file_size > MAX_MEMBER_BYTES:
        raise TriageError(
            "zip_member_too_large",
            f"archive member {name!r} exceeds {MAX_MEMBER_BYTES} bytes",
        )
    return name


def _read_bounded_zip(path: Path) -> dict[str, bytes]:
    try:
        zf_ctx = zipfile.ZipFile(path, mode="r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise TriageError("invalid_zip", f"failed to open ZIP archive: {exc}") from exc

    members: dict[str, bytes] = {}
    total_read = 0
    declared_total = 0
    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise TriageError(
                "zip_too_many_members",
                f"archive contains {len(infos)} members (limit {MAX_ZIP_MEMBERS})",
            )
        for info in infos:
            name = _validate_zip_member_info(info)
            if info.is_dir():
                continue
            declared_total += max(0, info.file_size)
            if declared_total > MAX_TOTAL_BYTES:
                raise TriageError(
                    "zip_total_too_large",
                    f"archive declared size exceeds {MAX_TOTAL_BYTES} bytes",
                )
            if name in members:
                raise TriageError("zip_duplicate_member", f"duplicate archive member: {name!r}")
            buf = bytearray()
            try:
                with zf.open(info, mode="r") as stream:
                    while True:
                        chunk = stream.read(_READ_CHUNK_BYTES)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        total_read += len(chunk)
                        if len(buf) > MAX_MEMBER_BYTES:
                            raise TriageError(
                                "zip_member_too_large",
                                f"archive member {name!r} decompressed past {MAX_MEMBER_BYTES} bytes",
                            )
                        if total_read > MAX_TOTAL_BYTES:
                            raise TriageError(
                                "zip_total_too_large",
                                f"archive decompressed total exceeded {MAX_TOTAL_BYTES} bytes",
                            )
            except TriageError:
                raise
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                raise TriageError("invalid_zip", f"corrupt archive member {name!r}: {exc}") from exc
            members[name] = bytes(buf)
    return members


def _read_bounded_file(path: Path) -> bytes:
    buf = bytearray()
    try:
        with open(path, "rb") as stream:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > MAX_TOTAL_BYTES:
                    raise TriageError(
                        "log_file_too_large",
                        f"log file exceeds {MAX_TOTAL_BYTES} bytes",
                    )
    except TriageError:
        raise
    except OSError as exc:
        raise TriageError("input_unreadable", f"failed to read input file: {exc}") from exc
    return bytes(buf)


def _is_zip_input(path: Path) -> bool:
    if path.suffix.lower() == ".zip":
        return True
    try:
        with open(path, "rb") as stream:
            header = stream.read(4)
    except OSError as exc:
        raise TriageError("input_unreadable", f"cannot open input path: {exc}") from exc
    return header in _ZIP_MAGIC_PREFIXES


def _parse_device_txt(raw: bytes) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        if key:
            parsed[key] = value.strip()
    return parsed


def _parse_json_mapping(raw: bytes, label: str, warnings: list[str]) -> Optional[dict[str, Any]]:
    try:
        loaded = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        warnings.append(f"{label} is not valid JSON: {exc.msg}")
        return None
    if not isinstance(loaded, dict):
        warnings.append(f"{label} root is not a JSON object")
        return None
    return loaded


def _extract_failed_doctor_checks(
    doctor: Optional[Mapping[str, Any]],
) -> tuple[list[str], list[dict[str, str]]]:
    if not isinstance(doctor, Mapping):
        return [], []
    failed_names: list[str] = []
    details: list[dict[str, str]] = []
    seen: set[str] = set()

    def record(name: str, reason: str = "") -> None:
        if name in seen:
            return
        seen.add(name)
        failed_names.append(name)
        entry: dict[str, str] = {"name": name}
        if reason:
            entry["reason"] = reason
        details.append(entry)

    top_checks = doctor.get("checks")
    if isinstance(top_checks, list):
        for item in top_checks:
            if isinstance(item, Mapping) and item.get("ok") is False:
                name = str(item.get("name") or "unknown")
                reason = str(
                    item.get("reason")
                    or item.get("errorCode")
                    or item.get("error")
                    or item.get("detail")
                    or ""
                ).strip()
                record(name, reason)

    sections = doctor.get("sections")
    if isinstance(sections, Mapping):
        host = sections.get("host")
        if isinstance(host, Mapping) and isinstance(host.get("checks"), list):
            for item in host["checks"]:
                if isinstance(item, Mapping) and item.get("ok") is False:
                    sub_name = str(item.get("name") or "unknown")
                    if sub_name == "scrcpy":
                        continue
                    reason = str(item.get("detail") or item.get("reason") or "").strip()
                    record(f"host:{sub_name}", reason)

        gates = sections.get("gates")
        if isinstance(gates, Mapping) and gates.get("ok") is False:
            failed_gate = gates.get("failedGate")
            if isinstance(failed_gate, str) and failed_gate:
                reason = str(gates.get("errorCode") or gates.get("reason") or "").strip()
                record(f"gates:{failed_gate}", reason)

        runtime = sections.get("runtime")
        if isinstance(runtime, Mapping):
            acceptance = runtime.get("acceptance")
            if isinstance(acceptance, Mapping) and isinstance(acceptance.get("checks"), Mapping):
                for check_name, check_val in acceptance["checks"].items():
                    if isinstance(check_val, Mapping) and check_val.get("ok") is False:
                        reason = str(check_val.get("code") or check_val.get("reason") or "").strip()
                        record(f"runtime:{check_name}", reason)

    return failed_names, details


def _classify_log_line(line: str) -> list[tuple[str, str]]:
    """Return list of (category, signature) matches for one log line."""
    matches: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(category: str, signature: str) -> None:
        key = (category, signature)
        if key not in seen:
            seen.add(key)
            matches.append(key)

    # Xenoid structured error codes can coexist with any log format.
    for code in _XENOID_CODE_RE.findall(line):
        add("xenoid_error", code)

    # Android Java/runtime crashes.
    fatal_matched = False
    if _FATAL_EXCEPTION_RE.search(line):
        add("android_crash", "FATAL EXCEPTION")
        fatal_matched = True
    elif _ANDROID_RUNTIME_ERR_RE.search(line):
        add("android_runtime", "E/AndroidRuntime")

    # Native aborts & tombstones/signals.
    if _ABORT_MESSAGE_RE.search(line):
        add("native_abort", "Abort message")

    signal_matched = False
    if _SIGSEGV_RE.search(line):
        add("native_crash", "SIGSEGV")
        signal_matched = True
    if _SIGABRT_RE.search(line):
        add("native_crash", "SIGABRT")
        signal_matched = True
    if not signal_matched and _TOMBSTONE_RE.search(line):
        add("native_crash", "Tombstone")

    # SELinux denials.
    if _AVC_DENIED_RE.search(line):
        add("selinux_denial", "avc: denied")

    # Kernel IPC / shared memory failures (ashmem, binder, memfd).
    ashmem_syms = _ASHMEM_SYMBOL_RE.findall(line)
    if ashmem_syms:
        for sym in ashmem_syms:
            add("ashmem", sym)
    elif _ASHMEM_ERROR_RE.search(line):
        add("ashmem", "ashmem error")

    if _BINDER_FAILED_TX_RE.search(line):
        add("binder", "FAILED BINDER TRANSACTION")
    else:
        binder_syms = _BINDER_SYMBOL_RE.findall(line)
        if binder_syms and _BINDER_ERROR_RE.search(line):
            for sym in binder_syms:
                add("binder", sym)
        elif _BINDER_ERROR_RE.search(line):
            add("binder", "binder error")

    if _MEMFD_ERROR_RE.search(line):
        add("memfd", "memfd error")

    _ = fatal_matched
    return matches


def _collect_signatures(log_sources: Sequence[tuple[str, str]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for source_name, text in log_sources:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            hits = _classify_log_line(line)
            if not hits:
                continue
            sample = line[:_SAMPLE_MAX_CHARS]
            for category, signature in hits:
                key = (category, signature)
                bucket = grouped.get(key)
                if bucket is None:
                    grouped[key] = {
                        "signature": signature,
                        "category": category,
                        "count": 1,
                        "sources": [source_name],
                        "sample": sample,
                    }
                else:
                    bucket["count"] += 1
                    if source_name not in bucket["sources"]:
                        bucket["sources"].append(source_name)

    ordered = sorted(
        grouped.values(),
        key=lambda item: (-int(item["count"]), str(item["signature"]), str(item["category"])),
    )
    for item in ordered:
        item["sources"] = sorted(item["sources"])
    return ordered


def _verify_manifest(
    manifest: Mapping[str, Any],
    members: Mapping[str, bytes],
    warnings: list[str],
) -> bool:
    declared = manifest.get("members")
    if not isinstance(declared, Mapping):
        warnings.append("manifest.json missing members map")
        return False
    verified = True
    for name, meta in declared.items():
        if not isinstance(name, str) or not isinstance(meta, Mapping):
            verified = False
            warnings.append("manifest.json contains malformed member metadata")
            continue
        payload = members.get(name)
        if payload is None:
            verified = False
            warnings.append(f"manifest member missing from archive: {name}")
            continue
        actual_sha = hashlib.sha256(payload).hexdigest()
        if meta.get("sha256") != actual_sha or meta.get("size") != len(payload):
            verified = False
            warnings.append(f"manifest integrity mismatch for member: {name}")
    return verified


def triage_path(path: Path, *, top: Optional[int] = None) -> dict[str, Any]:
    """Inspect a bugreport ZIP or plain log file and return a structured triage report."""
    if not path.exists():
        raise TriageError("input_not_found", f"input path does not exist: {path}")
    if path.is_dir():
        raise TriageError("input_is_directory", f"input path is a directory: {path}")

    warnings: list[str] = []
    device: dict[str, str] = {}
    status_doc: Optional[dict[str, Any]] = None
    doctor_doc: Optional[dict[str, Any]] = None
    manifest_summary: Optional[dict[str, Any]] = None
    log_sources: list[tuple[str, str]] = []

    if _is_zip_input(path):
        input_kind = "bugreport-zip"
        members = _read_bounded_zip(path)
        if "manifest.json" in members:
            manifest_doc = _parse_json_mapping(members["manifest.json"], "manifest.json", warnings)
            if manifest_doc is not None:
                sha_ok = _verify_manifest(manifest_doc, members, warnings)
                manifest_warnings = manifest_doc.get("warnings")
                manifest_summary = {
                    "schema": manifest_doc.get("schema"),
                    "version": manifest_doc.get("version"),
                    "redactionCount": manifest_doc.get("redactionCount"),
                    "memberCount": len(members) - 1,
                    "sha256Verified": sha_ok,
                    "warnings": list(manifest_warnings) if isinstance(manifest_warnings, list) else [],
                }
        if "device.txt" in members:
            device = _parse_device_txt(members["device.txt"])
        if "status.json" in members:
            status_doc = _parse_json_mapping(members["status.json"], "status.json", warnings)
        if "doctor.json" in members:
            doctor_doc = _parse_json_mapping(members["doctor.json"], "doctor.json", warnings)
        for log_name in ("logs/docker.log", "logs/logcat.txt"):
            if log_name in members:
                log_sources.append((log_name, members[log_name].decode("utf-8", errors="replace")))
        # Also include any other .log/.txt under logs/ if present.
        for name in sorted(members):
            if name.startswith("logs/") and name not in {"logs/docker.log", "logs/logcat.txt"}:
                if name.endswith((".log", ".txt")):
                    log_sources.append((name, members[name].decode("utf-8", errors="replace")))
    else:
        input_kind = "log-file"
        raw = _read_bounded_file(path)
        log_sources.append((path.name, raw.decode("utf-8", errors="replace")))

    failed_checks, failed_details = _extract_failed_doctor_checks(doctor_doc)
    drift_reasons: list[str] = []
    recommended_action: Optional[str] = None
    status_ok: Optional[bool] = None
    running: Optional[bool] = None
    if isinstance(status_doc, Mapping):
        if isinstance(status_doc.get("ok"), bool):
            status_ok = status_doc["ok"]
        if isinstance(status_doc.get("running"), bool):
            running = status_doc["running"]
        raw_action = status_doc.get("recommendedAction")
        if isinstance(raw_action, str) and raw_action:
            recommended_action = raw_action
        raw_drift = status_doc.get("driftReasons")
        if isinstance(raw_drift, list):
            drift_reasons = [str(item) for item in raw_drift]

    signatures = _collect_signatures(log_sources)
    total_matches = sum(int(item["count"]) for item in signatures)
    if top is not None and top >= 0:
        signatures = signatures[:top]

    report: dict[str, Any] = {
        "ok": True,
        "schema": TRIAGE_SCHEMA,
        "inputKind": input_kind,
        "device": device,
        "status": {
            "ok": status_ok,
            "running": running,
            "recommendedAction": recommended_action,
            "driftReasons": drift_reasons,
            "failedDoctorChecks": failed_checks,
            "failedDoctorDetails": failed_details,
        },
        "signatures": signatures,
        "totalSignatureMatches": total_matches,
        "logSourcesAnalyzed": [name for name, _ in log_sources],
        "warnings": warnings,
    }
    if manifest_summary is not None:
        report["manifest"] = manifest_summary
    return report


def _render_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], len(cell))
    lines = [
        "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip(),
        "  ".join("-" * widths[i] for i in range(len(headers))).rstrip(),
    ]
    for row in rows:
        lines.append(
            "  ".join(
                (row[i] if i < len(row) else "").ljust(widths[i])
                for i in range(len(headers))
            ).rstrip()
        )
    return "\n".join(lines)


def render_human(report: Mapping[str, Any]) -> str:
    lines: list[str] = [f"Xenoid Triage ({report.get('inputKind', 'unknown')})"]

    device = report.get("device")
    if isinstance(device, Mapping) and device:
        lines.append("")
        lines.append("Device Summary")
        lines.append(
            _render_table(
                ("Field", "Value"),
                [(str(k), str(v)) for k, v in device.items()],
            )
        )

    status = report.get("status")
    if isinstance(status, Mapping):
        status_rows = [
            ("recommendedAction", str(status.get("recommendedAction") or "unknown")),
            ("running", str(status.get("running"))),
            (
                "driftReasons",
                ", ".join(status.get("driftReasons") or []) or "none",
            ),
            (
                "failedDoctorChecks",
                ", ".join(status.get("failedDoctorChecks") or []) or "none",
            ),
        ]
        lines.append("")
        lines.append("Status & Doctor Summary")
        lines.append(_render_table(("Field", "Value"), status_rows))

    signatures = report.get("signatures")
    lines.append("")
    lines.append("Top Failure Signatures")
    if isinstance(signatures, list) and signatures:
        sig_rows = [
            (
                str(item.get("count", 0)),
                str(item.get("category", "")),
                str(item.get("signature", "")),
                ",".join(item.get("sources") or []),
            )
            for item in signatures
        ]
        lines.append(_render_table(("Count", "Category", "Signature", "Sources"), sig_rows))
    else:
        lines.append("  No failure signatures detected.")

    warnings: list[str] = []
    if isinstance(report.get("warnings"), list):
        warnings.extend(str(w) for w in report["warnings"])
    manifest = report.get("manifest")
    if isinstance(manifest, Mapping) and isinstance(manifest.get("warnings"), list):
        warnings.extend(str(w) for w in manifest["warnings"])
    if warnings:
        lines.append("")
        lines.append("Warnings")
        for warn in warnings:
            lines.append(f"  - {warn}")

    return "\n".join(lines) + "\n"


def _resolve_json_mode(args: argparse.Namespace) -> bool:
    if args.json:
        return True
    if args.human:
        return False
    try:
        return not sys.stdout.isatty()
    except Exception:
        return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyze a Xenoid bugreport ZIP bundle or extracted log file in memory."
    )
    parser.add_argument("path", help="Path to a bugreport .zip archive or extracted log file")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--json",
        action="store_true",
        help="Emit canonical JSON output",
    )
    mode_group.add_argument(
        "--human",
        action="store_true",
        help="Force compact human-readable table output",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        help="Limit output to the top N failure signatures",
    )
    args = parser.parse_args(argv)
    if args.top is not None and args.top < 0:
        parser.error("--top must be >= 0")

    json_mode = _resolve_json_mode(args)
    try:
        report = triage_path(Path(args.path), top=args.top)
    except TriageError as exc:
        if json_mode:
            payload = {"ok": False, "error": exc.code, "message": str(exc)}
            sys.stderr.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"ERROR [{exc.code}]: {exc}\n")
        return 1

    if json_mode:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_human(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
