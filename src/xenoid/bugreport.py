# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only diagnostic bugreport archive builder with fail-closed redaction."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
import tempfile
import time
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Optional

from . import __version__
from . import doctor as _doctor_mod
from .archetypes import load_archetype
from .backend import RuntimeManager
from .config import InstanceContext, InstanceLease, XenoidConfig
from .process import run_bounded
from .sensitive import scan_sensitive_bytes

BUGREPORT_SCHEMA = "dev.xenoid.bugreport/v1"

_MAX_LOG_LINES = 20000
_MAX_LOG_BYTES = 1024 * 1024
_DOCKER_LOG_TIMEOUT_SECONDS = 15.0
_LOGCAT_TIMEOUT_SECONDS = 15.0
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:auth|bearer|cookie|credential|password|passwd|secret|token|api[_-]?key)",
    re.IGNORECASE,
)


def _j(*parts: str) -> str:
    return "".join(parts)


_TEXT_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # Multiline PEM private key blocks and standalone truncated headers.
    (
        re.compile(
            _j(r"-----BEG", r"IN [A-Z0-9 ]*PRIV", r"ATE KEY-----")
            + r".*?"
            + _j(r"-----E", r"ND [A-Z0-9 ]*PRIV", r"ATE KEY-----"),
            re.DOTALL,
        ),
        "[REDACTED:private-key]",
    ),
    (
        re.compile(_j(r"-----BEG", r"IN [A-Z0-9 ]*PRIV", r"ATE KEY-----")),
        "[REDACTED:private-key]",
    ),
    # Full and truncated attestation keybox XML blocks.
    (
        re.compile(
            _j(r"<", r"Keybox\b[^>]*>.*?</", r"Keybox>"),
            re.IGNORECASE | re.DOTALL,
        ),
        "[REDACTED:keybox]",
    ),
    (
        re.compile(_j(r"<", r"Keybox[^\n]*"), re.IGNORECASE),
        "[REDACTED:keybox]",
    ),
    # Personal host paths and local file URIs.
    (
        re.compile(_j(r"/", r"Users/") + r"[^\s\"'<>`,;)}\]]+"),
        "$HOME",
    ),
    (
        re.compile(_j(r"/", r"home/") + r"[^\s\"'<>`,;)}\]]+"),
        "$HOME",
    ),
    (
        re.compile(r"[A-Za-z]:\\" + _j(r"Us", r"ers") + r"\\[^\s\"'<>`,;)}\]]+"),
        "$HOME",
    ),
    (
        re.compile(_j(r"/Vol", r"umes/") + r"[^\s\"'<>`,;)}\]]+"),
        "$VOLUME",
    ),
    (
        re.compile(_j(r"/(?:private/)?var/", r"folders/") + r"[^\s\"'<>`,;)}\]]+"),
        "$TMP",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_.-])~/[^\s\"'<>`,;)}\]]*"),
        "$HOME",
    ),
    (
        re.compile(_j(r"fi", r"le://") + r"[^\s\"'<>`,;)}\]]*", re.IGNORECASE),
        "[REDACTED:file-uri]",
    ),
    # URI userinfo and sensitive query parameters.
    (
        re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,63}://)(?!\[REDACTED\]@)([^/\s:@]+(?::[^@\s]*)?)@"),
        r"\1[REDACTED]@",
    ),
    (
        re.compile(
            r"([?&])(?:password|passwd|secret|token|access[_-]?token|api[_-]?key"
            r"|auth|credential|cookie|signature|sig)=[^&#\s\"'<>]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    # Bearer, Authorization headers, JWTs, and cloud/provider API tokens.
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"),
        "Bearer [REDACTED]",
    ),
    (
        re.compile(
            r"\bAuthorization\s*:\s*(?:Basic|Token|ApiKey|Digest)\s+[^\s\"',;]+",
            re.IGNORECASE,
        ),
        "Authorization: [REDACTED]",
    ),
    (
        re.compile(_j(r"\bey", r"J") + r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bgithub_", r"pat_") + r"[A-Za-z0-9_]{16,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bgh", r"[opusr]_") + r"[A-Za-z0-9_]{16,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\b(?:AK", r"IA|AS", r"IA)") + r"[0-9A-Z]{16}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bxox", r"[aboprs]-") + r"[A-Za-z0-9-]{16,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bnpm", r"_") + r"[A-Za-z0-9]{20,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bAI", r"za") + r"[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(_j(r"\bsk", r"-") + r"(?:proj-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED]",
    ),
    # Embedded credential assignments (key=value / key: "value").
    (
        re.compile(
            r"\b((?:password|passwd|secret|access[_-]?token|api[_-]?key"
            r"|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*)"
            r"(?!\[REDACTED\b)(?:\"[^\"\n]{4,}\"|'[^'\n]{4,}'|[^\s\"',;}{]{8,})",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)

_SENSITIVE_KEY_EXACT = frozenset({
    "token",
    "secret",
    "password",
    "passwd",
    "keybox",
    "proxysource",
    "sourceurl",
    "privatekey",
    "authorization",
    "cookie",
    "cookies",
    "setcookie",
    "imsi",
    "iccid",
    "msisdn",
    "serialno",
    "serial",
    "androidid",
    "gsfid",
    "gaid",
    "imei",
    "imeisv",
    "meid",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "bearertoken",
    "clientsecret",
    "credential",
    "credentials",
    "passphrase",
})

_SENSITIVE_KEY_SUFFIXES = (
    "token",
    "secret",
    "password",
    "passwd",
    "privatekey",
    "apikey",
    "keybox",
    "proxysource",
    "sourceurl",
    "authorization",
    "cookie",
)


class BugreportError(RuntimeError):
    """Stable, secret-free bugreport generation error."""

    def __init__(self, code: str, message: Optional[str] = None) -> None:
        self.code = code
        super().__init__(message or code)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": False, "error": self.code, "message": str(self)}


def _normalize_key(key: str) -> str:
    return "".join(ch for ch in key.lower() if ch.isalnum())


def _is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key(key)
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_KEY_SUFFIXES)


def _literal_replacements(
    *,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
    extra_values: Sequence[str] = (),
) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    if project_root is not None:
        pairs.append((str(project_root), "$PROJECT"))
        try:
            pairs.append((str(project_root.resolve()), "$PROJECT"))
        except OSError:
            pass
    if state_root is not None:
        pairs.append((str(state_root), "$STATE"))
        try:
            pairs.append((str(state_root.resolve()), "$STATE"))
        except OSError:
            pass
    try:
        home = Path.home()
        pairs.append((str(home), "$HOME"))
        pairs.append((str(home.resolve()), "$HOME"))
    except OSError:
        pass
    try:
        tmp = Path(tempfile.gettempdir())
        pairs.append((str(tmp), "$TMP"))
        pairs.append((str(tmp.resolve()), "$TMP"))
    except OSError:
        pass
    for key, value in os.environ.items():
        if _SECRET_ENV_KEY_RE.search(key) and isinstance(value, str) and len(value) >= 8:
            pairs.append((value, "[REDACTED]"))
    for value in extra_values:
        if isinstance(value, str) and len(value) >= 4:
            pairs.append((value, "[REDACTED]"))
    # Keep longest literal first so child paths are redacted before parent paths.
    deduped: dict[str, str] = {}
    for needle, replacement in sorted(pairs, key=lambda item: len(item[0]), reverse=True):
        if needle and needle not in deduped:
            deduped[needle] = replacement
    return tuple(deduped.items())


def _redact_text_counted(
    text: str,
    *,
    replacements: tuple[tuple[str, str], ...],
) -> tuple[str, int]:
    if not text:
        return "", 0
    cleaned = _CONTROL_RE.sub("?", text)
    count = 0
    for needle, replacement in replacements:
        if needle in cleaned:
            occurrences = cleaned.count(needle)
            cleaned = cleaned.replace(needle, replacement)
            count += occurrences
    for pattern, replacement in _TEXT_REDACTION_RULES:
        cleaned, replaced = pattern.subn(replacement, cleaned)
        count += replaced
    return cleaned, count


def redact_text(
    text: str,
    *,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
    extra_values: Sequence[str] = (),
) -> str:
    """Redact personal host paths, credentials, tokens, keyboxes, and PEM keys from text."""
    replacements = _literal_replacements(
        project_root=project_root,
        state_root=state_root,
        extra_values=extra_values,
    )
    cleaned, _ = _redact_text_counted(text, replacements=replacements)
    return cleaned


def _redact_mapping_counted(
    obj: Any,
    *,
    replacements: tuple[tuple[str, str], ...],
) -> tuple[Any, int]:
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj, 0
    if isinstance(obj, str):
        return _redact_text_counted(obj, replacements=replacements)
    if isinstance(obj, (bytes, bytearray)):
        decoded = bytes(obj).decode("utf-8", errors="replace")
        return _redact_text_counted(decoded, replacements=replacements)
    if isinstance(obj, Path):
        return _redact_text_counted(str(obj), replacements=replacements)
    if is_dataclass(obj) and not isinstance(obj, type):
        return _redact_mapping_counted(asdict(obj), replacements=replacements)
    if isinstance(obj, Mapping):
        total = 0
        out: dict[str, Any] = {}
        for raw_key, value in obj.items():
            key_str = str(raw_key)
            redacted_key, key_hits = _redact_text_counted(key_str, replacements=replacements)
            total += key_hits
            if _is_sensitive_key(key_str):
                if value is None:
                    out[redacted_key] = None
                else:
                    out[redacted_key] = "[REDACTED]"
                    total += 1
            else:
                redacted_val, val_hits = _redact_mapping_counted(value, replacements=replacements)
                out[redacted_key] = redacted_val
                total += val_hits
        return out, total
    if isinstance(obj, (list, tuple)):
        total = 0
        items: list[Any] = []
        for item in obj:
            redacted_item, hits = _redact_mapping_counted(item, replacements=replacements)
            items.append(redacted_item)
            total += hits
        return items, total
    if isinstance(obj, (set, frozenset)):
        total = 0
        items = []
        for item in sorted(obj, key=lambda elem: str(elem)):
            redacted_item, hits = _redact_mapping_counted(item, replacements=replacements)
            items.append(redacted_item)
            total += hits
        return items, total
    return _redact_text_counted(str(obj), replacements=replacements)


def redact_mapping(
    obj: Any,
    *,
    project_root: Optional[Path] = None,
    state_root: Optional[Path] = None,
    extra_values: Sequence[str] = (),
) -> Any:
    """Recursively redact sensitive keys and string values across mappings and sequences."""
    replacements = _literal_replacements(
        project_root=project_root,
        state_root=state_root,
        extra_values=extra_values,
    )
    cleaned, _ = _redact_mapping_counted(obj, replacements=replacements)
    return cleaned


def _slug_label(label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    return slug or "sensitive"


def _audit_text_member_bytes(data: bytes) -> tuple[bytes, int]:
    """Fail-closed self-audit on text/log member bytes before ZIP insertion."""
    findings = scan_sensitive_bytes(data)
    if not findings:
        return data, 0
    extra = 0
    lines = data.decode("utf-8", errors="replace").splitlines(keepends=True)
    remediated_lines: list[str] = []
    for line in lines:
        line_findings = scan_sensitive_bytes(line.encode("utf-8"))
        if line_findings:
            ending = "\n" if line.endswith("\n") else ""
            remediated_lines.append(f"[REDACTED:{_slug_label(line_findings[0])}]{ending}")
            extra += 1
        else:
            remediated_lines.append(line)
    candidate = "".join(remediated_lines).encode("utf-8")
    remaining = scan_sensitive_bytes(candidate)
    if remaining:
        candidate = f"[REDACTED:{_slug_label(remaining[0])}]\n".encode("utf-8")
        extra += 1
        if scan_sensitive_bytes(candidate):
            candidate = b"[REDACTED]\n"
            extra += 1
    if scan_sensitive_bytes(candidate):
        raise BugreportError("bugreport_redaction_failed", "unable to sanitize text archive member")
    return candidate, extra


def _audit_json_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        findings = scan_sensitive_bytes(value.encode("utf-8"))
        if findings:
            return f"[REDACTED:{_slug_label(findings[0])}]", 1
        return value, 0
    if isinstance(value, list):
        total = 0
        out_list: list[Any] = []
        for item in value:
            cleaned, hits = _audit_json_value(item)
            out_list.append(cleaned)
            total += hits
        return out_list, total
    if isinstance(value, dict):
        total = 0
        out_dict: dict[str, Any] = {}
        for key, item in value.items():
            key_findings = scan_sensitive_bytes(key.encode("utf-8"))
            clean_key = key
            if key_findings:
                clean_key = f"[REDACTED:{_slug_label(key_findings[0])}]"
                total += 1
            cleaned, hits = _audit_json_value(item)
            out_dict[clean_key] = cleaned
            total += hits
        return out_dict, total
    return value, 0


def _serialize_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _audit_json_member_bytes(obj: Any) -> tuple[bytes, int]:
    """Fail-closed self-audit on both unescaped JSON strings and serialized bytes."""
    cleaned_obj, extra = _audit_json_value(obj)
    candidate = _serialize_json_bytes(cleaned_obj)
    remaining = scan_sensitive_bytes(candidate)
    if remaining:
        candidate = _serialize_json_bytes(
            {"redacted": True, "reason": _slug_label(remaining[0])}
        )
        extra += 1
        if scan_sensitive_bytes(candidate):
            candidate = _serialize_json_bytes({"redacted": True})
            extra += 1
    if scan_sensitive_bytes(candidate):
        raise BugreportError("bugreport_redaction_failed", "unable to sanitize JSON archive member")
    return candidate, extra


def _validate_line_bound(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return min(value, _MAX_LOG_LINES)


def _reject_unsafe_destination(out_path: Path) -> None:
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise BugreportError("bugreport_destination_invalid", f"cannot inspect output path: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise BugreportError(
            "bugreport_symlink_destination",
            "refusing to write bugreport to a symlink destination",
        )
    if stat.S_ISDIR(st.st_mode):
        raise BugreportError(
            "bugreport_destination_invalid",
            "refusing to overwrite directory destination",
        )


def run_doctor(
    manager: Any,
    *,
    full: bool = False,
    require_runtime: bool = False,
) -> dict[str, Any]:
    """Run one strictly read-only doctor observation for a runtime manager."""
    custom = getattr(manager, "run_doctor", None)
    if callable(custom):
        result = custom(full=full, require_runtime=require_runtime)
        if not isinstance(result, Mapping):
            raise RuntimeError("manager.run_doctor returned a non-mapping result")
        return dict(result)

    context = getattr(manager, "context", None)
    cfg = getattr(manager, "cfg", None)
    lease = getattr(manager, "lease", None)
    if (
        isinstance(manager, RuntimeManager)
        or (
            isinstance(context, InstanceContext)
            and isinstance(cfg, XenoidConfig)
            and isinstance(lease, InstanceLease)
        )
    ):
        return _doctor_mod.build_doctor_report(
            context,
            cfg,
            lease,
            full=full,
            require_runtime=require_runtime,
        )

    doctor_fn = getattr(manager, "doctor", None)
    if callable(doctor_fn):
        raw_checks = doctor_fn()
        checks: list[dict[str, Any]] = []
        for item in raw_checks:
            if is_dataclass(item) and not isinstance(item, type):
                checks.append(asdict(item))
            elif isinstance(item, Mapping):
                checks.append(dict(item))
            else:
                checks.append({
                    "name": str(getattr(item, "name", "check")),
                    "ok": bool(getattr(item, "ok", False)),
                    "detail": str(getattr(item, "detail", "")),
                })
        host_ok = all(
            bool(check.get("ok")) or check.get("name") == "scrcpy"
            for check in checks
        )
        return {
            "schema": "dev.xenoid.doctor/v1",
            "ok": host_ok,
            "full": bool(full),
            "runtimeRequired": bool(require_runtime),
            "checks": [{"name": "host", "ok": host_ok}],
            "sections": {
                "host": {"ok": host_ok, "checks": checks},
            },
        }

    raise RuntimeError("doctor observation is unavailable on manager")


def _manager_roots(manager: Any) -> tuple[Optional[Path], Optional[Path]]:
    context = getattr(manager, "context", None)
    project_root: Optional[Path] = None
    state_root: Optional[Path] = None
    raw_project = getattr(context, "project_root", None) if context is not None else None
    raw_state = getattr(context, "state_root", None) if context is not None else None
    if isinstance(raw_project, (str, Path)) and str(raw_project):
        project_root = Path(raw_project)
    if isinstance(raw_state, (str, Path)) and str(raw_state):
        state_root = Path(raw_state)
    return project_root, state_root


def _resolve_android_api(
    manager: Any,
    status_data: Optional[Mapping[str, Any]],
    archetype_name: str,
    project_root: Optional[Path],
) -> str:
    cfg = getattr(manager, "cfg", None)
    for attr in ("android_api", "api_level"):
        val = getattr(cfg, attr, None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return str(val)
    if isinstance(status_data, Mapping):
        for section_key in ("identity", "runtimeImage", "googleServices", "runtime"):
            section = status_data.get(section_key)
            if isinstance(section, Mapping):
                for key in ("androidApi", "apiLevel", "sdk", "android_api"):
                    val = section.get(key)
                    if isinstance(val, (int, str)) and not isinstance(val, bool) and str(val).isdigit():
                        return str(val)
    if archetype_name and archetype_name != "unknown" and project_root is not None:
        try:
            loaded = load_archetype(archetype_name, project_root)
            if isinstance(loaded.api_level, int) and loaded.api_level > 0:
                return str(loaded.api_level)
        except Exception:
            pass
    return "unknown"


def _resolve_container_state(
    status_data: Optional[Mapping[str, Any]],
    container: Optional[Mapping[str, Any]],
) -> str:
    if isinstance(status_data, Mapping):
        if status_data.get("running") is True:
            return "running"
        rt = status_data.get("runtime")
        if isinstance(rt, Mapping) and isinstance(rt.get("state"), str) and rt["state"]:
            return str(rt["state"])
    if isinstance(container, Mapping):
        st = container.get("State")
        if isinstance(st, Mapping):
            if st.get("Running") is True:
                return "running"
            if isinstance(st.get("Status"), str) and st["Status"]:
                return str(st["Status"])
            return "stopped"
    if isinstance(status_data, Mapping):
        drift = status_data.get("driftReasons")
        drift_set = set(drift) if isinstance(drift, list) else set()
        if "container_stopped" in drift_set:
            return "stopped"
        if "container_absent" in drift_set:
            return "absent"
        action = status_data.get("recommendedAction")
        if action == "start":
            return "stopped"
        if action == "create":
            return "absent"
        if status_data.get("running") is False:
            return "stopped"
    return "unknown"


def _resolve_protection_state(status_data: Optional[Mapping[str, Any]]) -> str:
    if not isinstance(status_data, Mapping):
        return "unknown"
    prot = status_data.get("protection")
    if isinstance(prot, Mapping):
        state = prot.get("state")
        if isinstance(state, str) and state.strip():
            return state.strip()
        if prot.get("ok") is True:
            return "matching"
        err = prot.get("error")
        if isinstance(err, str) and err.strip():
            return err.strip()
        if prot.get("ok") is False:
            return "degraded"
    return "unknown"


def _build_device_summary(
    manager: Any,
    status_data: Optional[Mapping[str, Any]],
    container: Optional[Mapping[str, Any]],
    project_root: Optional[Path],
) -> str:
    context = getattr(manager, "context", None)
    cfg = getattr(manager, "cfg", None)

    kernel_release = (
        os.uname().release if hasattr(os, "uname") else platform.release()
    )

    backend = str(getattr(cfg, "backend", "") or "").strip() or "unknown"
    instance_name = str(getattr(context, "instance_name", "") or "").strip()
    if not instance_name and isinstance(status_data, Mapping):
        inst = status_data.get("instance")
        if isinstance(inst, Mapping):
            instance_name = str(inst.get("instanceName") or inst.get("name") or "").strip()
    instance_name = instance_name or "unknown"

    archetype = str(getattr(cfg, "device_archetype", "") or "").strip()
    if not archetype and isinstance(status_data, Mapping):
        ident = status_data.get("identity")
        if isinstance(ident, Mapping):
            archetype = str(ident.get("archetype") or "").strip()
    archetype = archetype or "unknown"

    android_api = _resolve_android_api(manager, status_data, archetype, project_root)
    recommended_action = (
        str(status_data.get("recommendedAction") or "").strip()
        if isinstance(status_data, Mapping)
        else ""
    ) or "unknown"
    container_state = _resolve_container_state(status_data, container)
    protection_state = _resolve_protection_state(status_data)

    rows = (
        ("xenoid_version", __version__),
        ("host_os", platform.system() or "unknown"),
        ("host_release", platform.release() or "unknown"),
        ("host_machine", platform.machine() or "unknown"),
        ("kernel_release", kernel_release or "unknown"),
        ("python_version", platform.python_version() or "unknown"),
        ("backend", backend),
        ("instance_name", instance_name),
        ("archetype", archetype),
        ("android_api", android_api),
        ("recommended_action", recommended_action),
        ("container_state", container_state),
        ("protection_state", protection_state),
    )
    lines = [
        f"{key}={str(value).replace(chr(10), ' ').replace(chr(13), ' ').strip()}"
        for key, value in rows
    ]
    return "\n".join(lines) + "\n"


def _concise_error(exc: Exception) -> str:
    msg = str(exc).strip()
    if not msg:
        return type(exc).__name__
    first_line = msg.splitlines()[0].strip()
    return first_line[:160]


def _collect_docker_logs(
    manager: Any,
    *,
    tail_lines: int,
    project_root: Optional[Path],
) -> tuple[Optional[str], Optional[dict[str, Any]], Optional[str]]:
    if tail_lines <= 0:
        return None, None, None

    custom_logs = getattr(manager, "docker_logs", None)
    if callable(custom_logs):
        try:
            raw = custom_logs(tail=tail_lines)
        except Exception as exc:
            return None, None, f"docker logs failed: {_concise_error(exc)}"
        if isinstance(raw, str):
            text = raw if (not raw or raw.endswith("\n")) else raw + "\n"
            return text, None, None
        if isinstance(raw, Mapping):
            stdout = str(raw.get("stdout") or "")
            stderr = str(raw.get("stderr") or "")
            combined = "\n".join(part for part in (stdout, stderr) if part)
            if combined and not combined.endswith("\n"):
                combined += "\n"
            if raw.get("ok") is False:
                err = str(raw.get("error") or raw.get("message") or "failed").splitlines()[0][:120]
                return (combined or None), None, f"docker logs unavailable: {err}"
            return combined, None, None
        return None, None, "docker logs skipped: unavailable"

    engine_probe = getattr(manager, "engine_reachable", None)
    if callable(engine_probe):
        try:
            if not bool(engine_probe()):
                return None, None, "docker logs skipped: docker engine unreachable"
        except Exception as exc:
            return None, None, f"docker logs skipped: engine probe failed ({_concise_error(exc)})"

    inspect_owned = getattr(manager, "_owned_container_record", None)
    if not callable(inspect_owned):
        return None, None, "docker logs skipped: container inspection unavailable"

    try:
        container, err = inspect_owned(timeout=10)
    except Exception as exc:
        return None, None, f"docker logs skipped: container inspect failed ({_concise_error(exc)})"
    if not isinstance(container, Mapping) or not container.get("Id"):
        detail = str(err or "owned container absent").splitlines()[0][:120]
        return None, None, f"docker logs skipped: {detail}"

    container_dict = dict(container)
    base_cmd_fn = getattr(manager, "docker_base_cmd", None)
    if not callable(base_cmd_fn):
        return None, container_dict, "docker logs skipped: docker command unavailable"

    try:
        cmd = [*base_cmd_fn(), "logs", "--tail", str(tail_lines), str(container_dict["Id"])]
        env_fn = getattr(manager, "docker_env", None)
        env = env_fn() if callable(env_fn) else None
    except Exception as exc:
        return None, container_dict, f"docker logs failed: {_concise_error(exc)}"

    cwd = project_root if (project_root is not None and project_root.is_dir()) else Path.cwd()
    result = run_bounded(
        cmd,
        cwd=cwd,
        deadline=time.monotonic() + _DOCKER_LOG_TIMEOUT_SECONDS,
        env=env,
        project_root=project_root or cwd,
        max_output_bytes=_MAX_LOG_BYTES,
    )
    parts = [part for part in (result.stdout_tail, result.stderr_tail) if part]
    combined = "\n".join(parts)
    if combined and not combined.endswith("\n"):
        combined += "\n"
    if not result.ok:
        warning = f"docker logs incomplete: {result.error_code or result.state}"
        return (combined or None), container_dict, warning
    return combined, container_dict, None


def _collect_logcat(
    manager: Any,
    *,
    tail_lines: int,
    container_running: bool,
) -> tuple[Optional[str], Optional[str]]:
    if tail_lines <= 0:
        return None, None
    if not container_running:
        return None, "logcat skipped: container not running"

    # Stay strictly read-only on remote SSH Docker engines: never spawn a new tunnel.
    is_remote_fn = getattr(manager, "_docker_host_is_remote", None)
    if callable(is_remote_fn):
        try:
            is_remote = bool(is_remote_fn())
        except Exception:
            is_remote = False
        if is_remote:
            lease = getattr(manager, "lease", None)
            port = getattr(lease, "host_adb_port", None)
            probe = getattr(manager, "_adb_tunnel_port_listening", None)
            if callable(probe) and isinstance(port, int) and not probe(port):
                return None, "logcat skipped: remote adb tunnel not active"

    adb_fn = getattr(manager, "adb", None)
    if not callable(adb_fn):
        return None, "logcat skipped: adb interface unavailable"

    args = ["logcat", "-d", "-t", str(tail_lines)]
    try:
        try:
            raw = adb_fn(args, timeout=_LOGCAT_TIMEOUT_SECONDS, output_limit=_MAX_LOG_BYTES)
        except TypeError:
            raw = adb_fn(args)
    except Exception as exc:
        return None, f"logcat failed: {_concise_error(exc)}"

    if isinstance(raw, str):
        text = raw if (not raw or raw.endswith("\n")) else raw + "\n"
        return text, None
    if isinstance(raw, Mapping):
        stdout = str(raw.get("stdout") or "")
        stderr = str(raw.get("stderr") or "")
        if raw.get("ok") is True:
            text = stdout if (not stdout or stdout.endswith("\n")) else stdout + "\n"
            return text, None
        reason = str(
            raw.get("error")
            or raw.get("errorCode")
            or raw.get("message")
            or stderr
            or "adb unreachable"
        ).strip()
        reason_line = reason.splitlines()[0][:120] if reason else "adb unreachable"
        if stdout.strip():
            text = stdout if stdout.endswith("\n") else stdout + "\n"
            return text, f"logcat incomplete: {reason_line}"
        return None, f"logcat skipped: {reason_line}"
    return None, "logcat skipped: unexpected adb response"


def _write_atomic_zip(out_path: Path, members: Sequence[tuple[str, bytes]]) -> tuple[int, str]:
    _reject_unsafe_destination(out_path)
    parent = out_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{out_path.name}.",
        suffix=".tmp",
        dir=str(parent),
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            with zipfile.ZipFile(stream, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for name, payload in members:
                    info = zipfile.ZipInfo(filename=name, date_time=_ZIP_EPOCH)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o600 << 16
                    zf.writestr(info, payload)
            stream.flush()
            os.fsync(stream.fileno())

        # Re-check destination immediately before atomic replace to fail closed on symlinks.
        _reject_unsafe_destination(out_path)
        os.replace(tmp_name, out_path)
        os.chmod(out_path, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        try:
            if tmp_path.exists() or os.path.lexists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass

    digest = hashlib.sha256()
    size = 0
    with open(out_path, "rb") as reader:
        while True:
            chunk = reader.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def create_bugreport(
    manager: Any,
    *,
    out_path: Path,
    include_doctor: bool = True,
    logcat_lines: int = 400,
    docker_log_lines: int = 400,
) -> dict[str, Any]:
    """Collect read-only redacted Xenoid diagnostics into an atomic 0600 ZIP archive."""
    destination = Path(out_path)
    _reject_unsafe_destination(destination)

    effective_logcat = _validate_line_bound("logcat_lines", logcat_lines)
    effective_docker = _validate_line_bound("docker_log_lines", docker_log_lines)

    project_root, state_root = _manager_roots(manager)
    replacements = _literal_replacements(project_root=project_root, state_root=state_root)

    warnings: list[str] = []
    redaction_count = 0
    archive_members: dict[str, bytes] = {}

    def add_warning(message: str) -> None:
        nonlocal redaction_count
        cleaned, hits = _redact_text_counted(message, replacements=replacements)
        redaction_count += hits
        if scan_sensitive_bytes(cleaned.encode("utf-8")):
            cleaned = "[REDACTED:warning]"
            redaction_count += 1
        warnings.append(cleaned)

    def add_text_member(name: str, text: str) -> None:
        nonlocal redaction_count
        cleaned, hits = _redact_text_counted(text, replacements=replacements)
        redaction_count += hits
        audited, audit_hits = _audit_text_member_bytes(cleaned.encode("utf-8"))
        redaction_count += audit_hits
        archive_members[name] = audited

    def add_json_member(name: str, obj: Any) -> Any:
        nonlocal redaction_count
        cleaned, hits = _redact_mapping_counted(obj, replacements=replacements)
        redaction_count += hits
        audited, audit_hits = _audit_json_member_bytes(cleaned)
        redaction_count += audit_hits
        archive_members[name] = audited
        if audit_hits > 0:
            return json.loads(audited.decode("utf-8"))
        return cleaned

    # 1. status.json (strictly read-only).
    status_data: Optional[dict[str, Any]] = None
    status_fn = getattr(manager, "status", None)
    if callable(status_fn):
        try:
            raw_status = status_fn()
            if isinstance(raw_status, Mapping):
                status_data = add_json_member("status.json", dict(raw_status))
            else:
                add_warning("status collection failed: unexpected non-mapping response")
        except Exception as exc:
            add_warning(f"status collection failed: {_concise_error(exc)}")
    else:
        add_warning("status collection skipped: status interface unavailable")

    # 2. doctor.json (strictly read-only; never executes mutating gates).
    if include_doctor:
        try:
            raw_doctor = run_doctor(manager, full=False, require_runtime=False)
            add_json_member("doctor.json", raw_doctor)
        except Exception as exc:
            add_warning(f"doctor collection failed: {_concise_error(exc)}")

    # 3. logs/docker.log (bounded tail, only if owned container exists and engine reachable).
    docker_text, inspected_container, docker_warn = _collect_docker_logs(
        manager,
        tail_lines=effective_docker,
        project_root=project_root,
    )
    if docker_warn:
        add_warning(docker_warn)
    if docker_text is not None:
        add_text_member("logs/docker.log", docker_text)

    # 4. logs/logcat.txt (bounded tail, only if container running and ADB reachable).
    container_state = _resolve_container_state(status_data, inspected_container)
    logcat_text, logcat_warn = _collect_logcat(
        manager,
        tail_lines=effective_logcat,
        container_running=(container_state == "running"),
    )
    if logcat_warn:
        add_warning(logcat_warn)
    if logcat_text is not None:
        add_text_member("logs/logcat.txt", logcat_text)

    # 5. device.txt (concise non-identifying summary).
    device_text = _build_device_summary(
        manager,
        status_data,
        inspected_container,
        project_root,
    )
    add_text_member("device.txt", device_text)

    # 6. manifest.json (hashes and sizes of all non-manifest archive members).
    ordered_names = [
        name
        for name in ("device.txt", "status.json", "doctor.json", "logs/docker.log", "logs/logcat.txt")
        if name in archive_members
    ]
    manifest_members: dict[str, dict[str, Any]] = {}
    for name in ordered_names:
        payload = archive_members[name]
        manifest_members[name] = {
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    manifest: dict[str, Any] = {
        "schema": BUGREPORT_SCHEMA,
        "version": __version__,
        "members": manifest_members,
        "redactionCount": redaction_count,
        "warnings": warnings,
    }
    manifest_bytes, manifest_audit_hits = _audit_json_member_bytes(manifest)
    if manifest_audit_hits:
        redaction_count += manifest_audit_hits
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if isinstance(manifest, dict) and "redactionCount" in manifest:
            manifest["redactionCount"] = redaction_count
            manifest_bytes, _ = _audit_json_member_bytes(manifest)

    final_members: list[tuple[str, bytes]] = [("manifest.json", manifest_bytes)]
    for name in ordered_names:
        final_members.append((name, archive_members[name]))

    # Final belt-and-suspenders verification across every member before writing disk bytes.
    for name, payload in final_members:
        if scan_sensitive_bytes(payload):
            raise BugreportError(
                "bugreport_redaction_failed",
                f"unredacted sensitive pattern remained in {name}",
            )

    archive_size, archive_sha256 = _write_atomic_zip(destination, final_members)
    return {
        "ok": True,
        "schema": BUGREPORT_SCHEMA,
        "version": __version__,
        "path": str(destination),
        "size": archive_size,
        "sha256": archive_sha256,
        "members": manifest_members,
        "redactionCount": redaction_count,
        "warnings": list(warnings),
    }


__all__ = [
    "BUGREPORT_SCHEMA",
    "BugreportError",
    "create_bugreport",
    "redact_mapping",
    "redact_text",
    "run_doctor",
]
