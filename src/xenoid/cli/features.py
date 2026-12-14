# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Callable,
    Iterator,
    Mapping,
    Optional,
)
from urllib.parse import urlsplit

from ..backend import RuntimeManager
from ..cellular import CellularError, encode_profile_v1
from ..config import (
    InstanceError,
    merge_config,
    save_config,
)
from ..daemon_client import (
    DaemonClient,
    KEYBOX_MAX_SOURCE_BYTES,
    PROXY_MAX_SOURCE_BYTES,
    _keybox_public_response,
)
from ..google_services import (
    AVAILABILITY_PRODUCTION,
    GoogleServicesError,
    PROVIDER_NONE,
    import_microg,
    import_mindthegapps,
    load_release_spec,
    quick_validate_assets,
    registry_public,
)
from ..location import (
    DEFAULT_COUNTRY,
    LocationError,
    LocationStateStore,
    STAGE_SCHEMA,
    location_runtime_epoch,
    masked_android_status,
    normalize_country,
    public_summary,
    supported_countries,
)
from ..proxy_controller import ProxyController
from ._common import _pkg


_KEYBOX_CHUNK_BYTES = 1024 * 1024


_KEYBOX_PRIVATE_MODES = frozenset({0o400, 0o600})


class _KeyboxFileError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _same_keybox_file(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev == right.st_dev
        and left.st_ino == right.st_ino
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
    )


def _private_keybox_file(state: os.stat_result) -> bool:
    return (
        stat.S_ISREG(state.st_mode)
        and state.st_uid == _pkg().os.getuid()
        and stat.S_IMODE(state.st_mode) in _KEYBOX_PRIVATE_MODES
        and 0 < state.st_size <= KEYBOX_MAX_SOURCE_BYTES
    )


@contextmanager
def _validated_keybox_source(
    path: str,
) -> Iterator[tuple[BinaryIO, int, str, os.stat_result]]:
    try:
        source = Path(path).expanduser()
        before = _pkg().os.lstat(source)
    except (OSError, RuntimeError, ValueError) as exc:
        raise _KeyboxFileError("keybox_file_invalid") from exc
    if not _pkg()._private_keybox_file(before):
        raise _KeyboxFileError("keybox_file_invalid")

    nofollow = getattr(_pkg().os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise _KeyboxFileError("keybox_file_invalid")
    flags = _pkg().os.O_RDONLY | nofollow | getattr(_pkg().os, "O_CLOEXEC", 0)
    try:
        descriptor = _pkg().os.open(source, flags)
    except (OSError, ValueError) as exc:
        raise _KeyboxFileError("keybox_file_invalid") from exc

    try:
        stream = _pkg().os.fdopen(descriptor, "rb", closefd=True)
    except (OSError, ValueError) as exc:
        try:
            _pkg().os.close(descriptor)
        except OSError:
            pass
        raise _KeyboxFileError("keybox_file_invalid") from exc
    try:
        try:
            opened = _pkg().os.fstat(descriptor)
            linked = _pkg().os.lstat(source)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        if (
            not _pkg()._private_keybox_file(opened)
            or not _pkg()._same_keybox_file(before, opened)
            or not _pkg()._same_keybox_file(opened, linked)
        ):
            raise _KeyboxFileError("keybox_file_changed")

        digest = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = stream.read(_KEYBOX_CHUNK_BYTES)
            except OSError as exc:
                raise _KeyboxFileError("keybox_file_changed") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > KEYBOX_MAX_SOURCE_BYTES:
                raise _KeyboxFileError("keybox_file_changed")
            digest.update(chunk)

        try:
            after = _pkg().os.fstat(descriptor)
            linked_after = _pkg().os.lstat(source)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        if (
            total != before.st_size
            or not _pkg()._private_keybox_file(after)
            or not _pkg()._same_keybox_file(opened, after)
            or not _pkg()._same_keybox_file(after, linked_after)
        ):
            raise _KeyboxFileError("keybox_file_changed")
        try:
            stream.seek(0)
        except OSError as exc:
            raise _KeyboxFileError("keybox_file_changed") from exc
        yield stream, total, digest.hexdigest(), after
    finally:
        try:
            stream.close()
        except OSError:
            pass


_KEYBOX_SAFE_PUBLIC_ERRORS = frozenset({
    "attestation_self_test_failed",
    "clear_failed",
    "daemon_busy",
    "daemon_response_invalid",
    "daemon_unauthorized",
    "daemon_unreachable",
    "daemon_token_unavailable",
    "daemon_transport_timeout",
    "daemon_transport_unavailable",
    "bootstrap_timeout",
    "rootd_unauthorized",
    "rootd_command_timeout",
    "rootd_unavailable",
    "rootd_resource_conflict",
    "invalid_keybox",
    "invalid_request",
    "invalid_stage",
    "key_migration_unavailable",
    "keybox_daemon_unavailable",
    "keybox_file_changed",
    "keybox_file_invalid",
    "keybox_request_failed",
    "keybox_set_failed",
    "keybox_upload_failed",
    "method_not_allowed",
    "native_rejected",
    "native_unavailable",
    "response_too_large",
    "state_persist_failed",
    "unsupported_keybox",
})


def _public_keybox_result(value: Any, *, check: bool = False) -> dict[str, Any]:
    if isinstance(value, dict) and value.get("ok") is False:
        error = value.get("error")
        return {
            "ok": False,
            "error": (
                error
                if isinstance(error, str) and error in _KEYBOX_SAFE_PUBLIC_ERRORS
                else "keybox_request_failed"
            ),
        }

    return _keybox_public_response(value, check=check)


def _emit_keybox_result(value: Any, *, check: bool = False) -> int:
    result = _pkg()._public_keybox_result(value, check=check)
    _pkg().print_json(result)
    return 0 if result["ok"] is True else 1


def _keybox_mutation_client(
    args: argparse.Namespace,
) -> tuple[Optional[RuntimeManager], Optional[DaemonClient], Optional[str]]:
    try:
        manager = _pkg().runtime(args)
        reconciled = manager.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            return None, None, _pkg()._bootstrap_error(
                reconciled,
                "keybox_daemon_unavailable",
            )
        return manager, _pkg().daemon(args, manager), None
    except InstanceError as exc:
        return None, None, exc.code
    except Exception:
        return None, None, "keybox_daemon_unavailable"


def cmd_device_keybox_set(args: argparse.Namespace) -> int:
    try:
        with _pkg()._validated_keybox_source(args.file) as validated:
            stream, size, digest, validated_state = validated
            manager, client, bootstrap_error = _pkg()._keybox_mutation_client(args)
            if manager is None or client is None:
                return _pkg()._emit_keybox_result(
                    {
                        "ok": False,
                        "error": bootstrap_error or "keybox_daemon_unavailable",
                    }
                )

            try:
                current = _pkg().os.fstat(stream.fileno())
            except OSError as exc:
                raise _KeyboxFileError("keybox_file_changed") from exc
            if (
                not _pkg()._private_keybox_file(current)
                or not _pkg()._same_keybox_file(validated_state, current)
            ):
                raise _KeyboxFileError("keybox_file_changed")

            staging_path: Optional[str] = None
            try:
                try:
                    staged = manager.stage_keybox_source(stream, size)
                except Exception:
                    staged = {"ok": False}
                if not isinstance(staged, dict) or staged.get("ok") is not True:
                    return _pkg()._emit_keybox_result(
                        {"ok": False, "error": "keybox_upload_failed"}
                    )
                candidate = staged.get("stagingPath")
                if not isinstance(candidate, str):
                    return _pkg()._emit_keybox_result(
                        {"ok": False, "error": "keybox_upload_failed"}
                    )
                staging_path = candidate
                try:
                    result = client.keybox_source(staging_path, size, digest)
                except Exception:
                    result = {"ok": False, "error": "keybox_set_failed"}
                return _pkg()._emit_keybox_result(result)
            finally:
                if staging_path is not None:
                    try:
                        manager.cleanup_keybox_staging(staging_path)
                    except Exception:
                        pass
    except _KeyboxFileError as exc:
        return _pkg()._emit_keybox_result({"ok": False, "error": exc.code})


def cmd_device_keybox_status(args: argparse.Namespace) -> int:
    check = getattr(args, "check", False)
    try:
        if check:
            result = _pkg().daemon(args).keybox_status(check=True)
        else:
            _, client, bootstrap_error = _pkg()._keybox_mutation_client(args)
            result = client.keybox_status() if client is not None else {
                "ok": False,
                "error": bootstrap_error or "keybox_daemon_unavailable",
            }
    except InstanceError as exc:
        result = {"ok": False, "error": exc.code}
    except Exception:
        result = {"ok": False, "error": "keybox_daemon_unavailable"}
    return _pkg()._emit_keybox_result(result, check=check)


def cmd_device_keybox_clear(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _pkg()._keybox_mutation_client(args)
    if client is None:
        return _pkg()._emit_keybox_result(
            {
                "ok": False,
                "error": bootstrap_error or "keybox_daemon_unavailable",
            }
        )
    try:
        result = client.keybox_clear()
    except Exception:
        result = {"ok": False, "error": "keybox_request_failed"}
    return _pkg()._emit_keybox_result(result)


def cmd_google_services_import(args: argparse.Namespace) -> int:
    result = import_mindthegapps(
        args.context.project_root,
        Path(args.archive).expanduser(),
        Path(args.certificate).expanduser(),
    )
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_import_microg(args: argparse.Namespace) -> int:
    result = import_microg(
        args.context.project_root,
        Path(args.gmscore).expanduser(),
        Path(args.gsfproxy).expanduser(),
    )
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_status(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).google_services_status(
        require_runtime=bool(args.require_runtime),
    )
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_rollback_store(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).rollback_google_play_store()
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def _google_services_enable_result(args: argparse.Namespace) -> dict[str, Any]:
    spec = load_release_spec(args.context.project_root, args.release)
    if spec.availability != AVAILABILITY_PRODUCTION:
        raise GoogleServicesError(
            "google_services_release_retired",
            "the requested Google services release is retired and cannot be newly selected",
        )
    if (
        args.config.google_services_provider == spec.provider
        and args.config.google_services_release == args.release
    ):
        result = _pkg().runtime(args).google_services_status()
        result["unchanged"] = True
        result["runtimeReady"] = bool(result.get("ready"))
        result["runtimeError"] = result.get("error")
        result["ok"] = bool(result.get("configured") and result.get("hostReady"))
        return result
    quick_validate_assets(args.context.project_root, spec)
    mutable = _pkg().runtime(args).google_services_configuration_mutable()
    if mutable.get("ok") is not True:
        return mutable
    cfg = merge_config(
        args.context,
        {
            "google_services_provider": spec.provider,
            "google_services_release": args.release,
            "auto_build_runtime_image": True,
        },
    )
    save_config(args.context, cfg)
    args.config = cfg
    manager = _pkg().RuntimeManager(args.context, cfg, args.lease)
    manager.operation_lock_held = bool(
        getattr(args, "_operation_lock_held", False)
    )
    result = manager.google_services_status()
    result["changed"] = True
    result["runtimeReady"] = bool(result.get("ready"))
    result["runtimeError"] = result.get("error")
    result["error"] = None
    result["ok"] = True
    result["nextActions"] = [
        f"./xenoid --instance {args.context.instance_name} up"
    ]
    return result


def cmd_google_services_enable(args: argparse.Namespace) -> int:
    result = _pkg()._google_services_enable_result(args)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def _google_services_disable_result(args: argparse.Namespace) -> dict[str, Any]:
    if (
        args.config.google_services_provider == PROVIDER_NONE
        and args.config.google_services_release == PROVIDER_NONE
    ):
        result = _pkg().runtime(args).google_services_status()
        result["unchanged"] = True
        return result
    mutable = _pkg().runtime(args).google_services_configuration_mutable()
    if mutable.get("ok") is not True:
        return mutable
    cfg = merge_config(
        args.context,
        {
            "google_services_provider": PROVIDER_NONE,
            "google_services_release": PROVIDER_NONE,
        },
    )
    save_config(args.context, cfg)
    args.config = cfg
    manager = _pkg().RuntimeManager(args.context, cfg, args.lease)
    manager.operation_lock_held = bool(
        getattr(args, "_operation_lock_held", False)
    )
    result = manager.google_services_status()
    result["changed"] = True
    return result


def cmd_google_services_disable(args: argparse.Namespace) -> int:
    result = _pkg()._google_services_disable_result(args)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_google_services_registry(args: argparse.Namespace) -> int:
    _pkg().print_json({"ok": True, "releases": registry_public()})
    return 0


_PROXY_ENDPOINT_SCHEMES = {"http", "https", "socks5", "socks5h"}


_PROXY_URI_SCHEMES = {
    "anytls",
    "hysteria",
    "hysteria2",
    "http",
    "https",
    "hy2",
    "mierus",
    "shadowsocks",
    "socks",
    "socks5",
    "socks5h",
    "ss",
    "ssr",
    "trojan",
    "tuic",
    "vless",
    "vmess",
}


_PROXY_CLASH_KEYS = {
    "proxies",
    "proxy-groups",
    "proxy-providers",
}


_PROXY_PRIVATE_KEYS = {
    "authorization",
    "ciphertext",
    "cookie",
    "header",
    "headers",
    "key",
    "masterkey",
    "password",
    "path",
    "privatekey",
    "source",
    "sourcevalue",
    "stagingpath",
    "subscription",
    "token",
    "uri",
    "url",
    "userinfo",
    "value",
}


def _proxy_failure(code: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": code}


def _is_stable_proxy_code(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and "a" <= value[0] <= "z"
        and all(("a" <= ch <= "z") or ch.isdigit() or ch == "_" for ch in value)
    )


def _is_sensitive_proxy_text(value: str) -> bool:
    lowered = value.lower()
    if "://" in lowered or value.startswith(("/", "~/")):
        return True
    if "@" in value:
        userinfo = value.split("@", 1)[0]
        if ":" in userinfo and not any(ch.isspace() for ch in userinfo):
            return True
    return False


def _sanitize_proxy_result(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _pkg()._is_sensitive_proxy_text(name):
                continue
            normalized = "".join(ch for ch in name.lower() if ch.isalnum())
            private = (
                normalized in _PROXY_PRIVATE_KEYS
                or normalized.endswith(
                    (
                        "authorization",
                        "ciphertext",
                        "cookie",
                        "headers",
                        "masterkey",
                        "password",
                        "privatekey",
                        "sourcevalue",
                        "stagingpath",
                        "token",
                        "userinfo",
                    )
                )
            )
            if private:
                continue
            if normalized in ("error", "message") and not _pkg()._is_stable_proxy_code(item):
                clean[name] = "proxy_request_failed"
            else:
                clean[name] = _pkg()._sanitize_proxy_result(item)
        return clean
    if isinstance(value, (list, tuple)):
        return [_pkg()._sanitize_proxy_result(item) for item in value]
    if isinstance(value, str) and _pkg()._is_sensitive_proxy_text(value):
        return "[redacted]"
    return value


def _emit_proxy_result(
    result: dict[str, Any],
    args: Optional[argparse.Namespace] = None,
    *,
    view: Optional[str] = None,
) -> int:
    sanitized = _pkg()._sanitize_proxy_result(result)
    if not isinstance(sanitized, dict):
        sanitized = _pkg()._proxy_failure("proxy_request_failed")
    _pkg().emit_result(sanitized, args, view=view)
    return 0 if sanitized.get("ok") is True else 1


def _call_proxy_daemon(
    args: argparse.Namespace,
    operation: Callable[[DaemonClient], dict[str, Any]],
) -> dict[str, Any]:
    try:
        client = _pkg().bootstrap_client(args)
        result = operation(client)
    except InstanceError as exc:
        return _pkg()._proxy_failure(exc.code)
    except Exception:
        return _pkg()._proxy_failure("daemon_unreachable")
    if not isinstance(result, dict):
        return _pkg()._proxy_failure("daemon_response_invalid")
    return result


def _call_proxy_controller(
    args: argparse.Namespace,
    operation: Callable[[ProxyController], dict[str, Any]],
    *,
    require_bootstrap: bool = True,
) -> dict[str, Any]:
    try:
        manager = _pkg().runtime(args)
        if require_bootstrap:
            reconciled = manager.reconcile_bootstrap()
            if (
                not isinstance(reconciled, dict)
                or reconciled.get("transportReady") is not True
                or reconciled.get("controlReady") is not True
            ):
                return _pkg()._proxy_failure(_pkg()._bootstrap_error(reconciled))
        controller = _pkg().ProxyController(
            args.context,
            args.config,
            args.lease,
            manager,
            _pkg().daemon(args, manager),
        )
        result = operation(controller)
    except InstanceError as exc:
        return _pkg()._proxy_failure(exc.code)
    except Exception:
        return _pkg()._proxy_failure("proxy_reconcile_failed")
    if not isinstance(result, dict):
        return _pkg()._proxy_failure("proxy_reconcile_failed")
    return result


def _read_bounded_proxy_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    remaining = PROXY_MAX_SOURCE_BYTES + 1
    while remaining > 0:
        chunk = _pkg().os.read(fd, min(64 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_proxy_source_file(value: str) -> tuple[Optional[str], Optional[str]]:
    fd: Optional[int] = None
    try:
        source_path = _pkg().os.path.expanduser(_pkg().os.fspath(value))
        before = _pkg().os.lstat(source_path)
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before.st_uid != _pkg().os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o600
        ):
            return None, "source_file_invalid"
        if before.st_size > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
        flags = _pkg().os.O_RDONLY | getattr(_pkg().os, "O_CLOEXEC", 0) | getattr(_pkg().os, "O_NOFOLLOW", 0)
        fd = _pkg().os.open(source_path, flags)
        opened = _pkg().os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != _pkg().os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            return None, "source_file_invalid"
        raw = _pkg()._read_bounded_proxy_fd(fd)
        after = _pkg().os.fstat(fd)
        if (
            len(raw) > PROXY_MAX_SOURCE_BYTES
            or after.st_size > PROXY_MAX_SOURCE_BYTES
        ):
            return None, "source_too_large"
        if (
            not raw
            or not stat.S_ISREG(after.st_mode)
            or after.st_uid != _pkg().os.getuid()
            or stat.S_IMODE(after.st_mode) != 0o600
            or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or after.st_size != len(raw)
        ):
            return None, "source_file_invalid"
        return raw.decode("utf-8"), None
    except UnicodeError:
        return None, "source_invalid"
    except (OSError, TypeError, ValueError):
        return None, "source_file_invalid"
    finally:
        if fd is not None:
            try:
                _pkg().os.close(fd)
            except OSError:
                pass


def _read_proxy_stdin() -> tuple[Optional[str], Optional[str]]:
    try:
        binary_stream = getattr(sys.stdin, "buffer", None)
        if binary_stream is not None:
            raw = binary_stream.read(PROXY_MAX_SOURCE_BYTES + 1)
        else:
            raw = sys.stdin.read(PROXY_MAX_SOURCE_BYTES + 1).encode("utf-8")
        if len(raw) > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
        if not raw:
            return None, "source_invalid"
        return raw.decode("utf-8"), None
    except UnicodeError:
        return None, "source_invalid"
    except (OSError, ValueError):
        return None, "source_read_failed"


def _read_proxy_prompt() -> tuple[Optional[str], Optional[str]]:
    try:
        value = getpass.getpass("Proxy source: ")
    except (EOFError, KeyboardInterrupt, OSError):
        return None, "source_read_failed"
    try:
        if not value:
            return None, "source_invalid"
        if len(value.encode("utf-8")) > PROXY_MAX_SOURCE_BYTES:
            return None, "source_too_large"
    except UnicodeError:
        return None, "source_invalid"
    return value, None


def _uri_lines_kind(text: str) -> Optional[str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    schemes: list[str] = []
    for line in lines:
        try:
            parsed = urlsplit(line)
        except ValueError:
            return None
        scheme = parsed.scheme.lower()
        if (
            scheme not in _PROXY_URI_SCHEMES
            or not line.lower().startswith(f"{scheme}://")
        ):
            return None
        schemes.append(scheme)
    if len(lines) == 1 and schemes[0] in _PROXY_ENDPOINT_SCHEMES:
        parsed = urlsplit(lines[0])
        if schemes[0] in {"http", "https"} and (
            (parsed.path and parsed.path != "/") or bool(parsed.query)
        ):
            return "subscription"
        return "endpoint"
    return "uri_list"


def _infer_proxy_kind(text: str) -> Optional[str]:
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return None
    try:
        parsed_json = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        parsed_json = None
    if (
        isinstance(parsed_json, dict)
        and any(key in parsed_json for key in _PROXY_CLASH_KEYS)
    ):
        return "clash"

    top_level_keys: set[str] = set()
    for line in stripped.splitlines():
        if not line or line[0].isspace() or ":" not in line:
            continue
        key = line.split(":", 1)[0].strip()
        if key:
            top_level_keys.add(key)
    if top_level_keys.intersection(_PROXY_CLASH_KEYS):
        return "clash"

    direct = _pkg()._uri_lines_kind(stripped)
    if direct is not None:
        return direct

    compact = "".join(stripped.split())
    if compact and all(ch.isalnum() or ch in "+/=_-" for ch in compact):
        standard = compact.replace("-", "+").replace("_", "/")
        standard += "=" * ((-len(standard)) % 4)
        try:
            decoded = base64.b64decode(standard, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError, ValueError):
            decoded = ""
        if _pkg()._uri_lines_kind(decoded) is not None:
            return "uri_list"
    return None


def _proxy_source_input(
    args: argparse.Namespace,
) -> tuple[Optional[str], Optional[str]]:
    if getattr(args, "prompt", False):
        return _pkg()._read_proxy_prompt()
    if getattr(args, "stdin", False):
        return _pkg()._read_proxy_stdin()
    file_value = getattr(args, "source_file", None)
    if file_value is None:
        file_value = getattr(args, "file", None)
    if not isinstance(file_value, str):
        return None, "source_file_invalid"
    return _pkg()._read_proxy_source_file(file_value)


def cmd_proxy_status(args: argparse.Namespace) -> int:
    result = _pkg()._call_proxy_controller(
        args,
        lambda controller: controller.status(check=args.check),
    )
    return _pkg()._emit_proxy_result(result, args, view="proxy_status")


def cmd_proxy_set(args: argparse.Namespace) -> int:
    source, error = _pkg()._proxy_source_input(args)
    if error is not None or source is None:
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure(error or "source_invalid"))
    kind = args.kind or _pkg()._infer_proxy_kind(source)
    if kind is None:
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure("source_invalid"))
    result = _pkg()._call_proxy_controller(
        args,
        lambda controller: controller.set_source(
            kind,
            source,
            args.enable,
            selected_node=args.name or "",
            udp_allowed=args.udp,
            allow_insecure_http=args.allow_insecure_http,
            ipv6_allowed=args.ipv6,
        ),
    )
    return _pkg()._emit_proxy_result(result)


def cmd_proxy_enabled(args: argparse.Namespace) -> int:
    result = _pkg()._call_proxy_controller(
        args,
        lambda controller: controller.set_enabled(args.proxy_enabled),
    )
    return _pkg()._emit_proxy_result(result)


def cmd_proxy_clear(args: argparse.Namespace) -> int:
    return _pkg()._emit_proxy_result(
        _pkg()._call_proxy_controller(
            args,
            lambda controller: controller.clear(
                discard_unreadable_state=args.discard_unreadable_state
            ),
        )
    )


def cmd_proxy_reconcile(args: argparse.Namespace) -> int:
    return _pkg()._emit_proxy_result(
        _pkg()._call_proxy_controller(args, lambda controller: controller.reconcile_desired())
    )


def cmd_proxy_list(args: argparse.Namespace) -> int:
    status_result = _pkg()._call_proxy_controller(
        args,
        lambda controller: controller.reconcile_for_list(),
    )
    if not status_result.get("ok"):
        return _pkg()._emit_proxy_result(status_result)
    report = status_result.get("report")
    nodes: list[str] = []
    node_count = 0
    selected = ""
    if isinstance(report, dict):
        observed_nodes = report.get("nodes")
        if isinstance(observed_nodes, list):
            nodes = [node for node in observed_nodes if isinstance(node, str)]
        observed_count = report.get("nodeCount")
        if isinstance(observed_count, int) and not isinstance(observed_count, bool):
            node_count = max(0, observed_count)
        observed_selected = report.get("selectedNode")
        if isinstance(observed_selected, str):
            selected = observed_selected
    if not nodes and isinstance(selected, str) and selected and node_count > 0:
        nodes = [selected]
    return _pkg()._emit_proxy_result(
        {
            "ok": True,
            "nodeCount": node_count,
            "selectedNode": selected if isinstance(selected, str) else "",
            "nodes": nodes,
            "complete": len(nodes) == node_count,
        },
        args,
        view="proxy_list",
    )


def cmd_proxy_select(args: argparse.Namespace) -> int:
    return _pkg()._emit_proxy_result(
        _pkg()._call_proxy_controller(args, lambda controller: controller.select(args.name))
    )


def cmd_proxy_export(args: argparse.Namespace) -> int:
    exported = _pkg()._call_proxy_daemon(args, lambda client: client.proxy_export())
    if not exported.get("ok"):
        return _pkg()._emit_proxy_result(exported)
    source = exported.get("source")
    if not isinstance(source, dict):
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure("source_missing"))
    kind = source.get("kind")
    value = source.get("value")
    if kind not in ("endpoint", "uri_list", "clash", "subscription") or not isinstance(value, str):
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure("daemon_response_invalid"))
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure("daemon_response_invalid"))
    if not raw or len(raw) > PROXY_MAX_SOURCE_BYTES:
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure("daemon_response_invalid"))
    error = _pkg()._atomic_write_private_output(args.out, raw, operation="export")
    if error is not None:
        return _pkg()._emit_proxy_result(_pkg()._proxy_failure(error))
    return _pkg()._emit_proxy_result(
        {
            "ok": True,
            "kind": kind,
            "digest": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
        }
    )


def cmd_proxy_prepare(args: argparse.Namespace) -> int:
    return _pkg()._emit_proxy_result(
        _pkg()._call_proxy_controller(
            args,
            lambda controller: controller.prepare(args.asset),
            require_bootstrap=False,
        )
    )


_CAMERA_PRIVATE_KEYS = {
    "bytes",
    "command",
    "digest",
    "path",
    "sha256",
    "token",
    "upload",
    "uri",
    "url",
}


def _sanitize_camera_result(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            normalized = "".join(ch for ch in str(key).lower() if ch.isalnum())
            private = (
                normalized in _CAMERA_PRIVATE_KEYS
                or normalized.endswith(("bytes", "command", "digest", "path", "sha256", "token", "uri", "url"))
                or normalized.startswith("original")
                or "decoder" in normalized
                or "mediabytes" in normalized
                or "stagingpath" in normalized
            )
            if not private:
                clean[str(key)] = _pkg()._sanitize_camera_result(item)
        return clean
    if isinstance(value, list):
        return [_pkg()._sanitize_camera_result(item) for item in value]
    return value


def _emit_camera_result(result: dict[str, Any]) -> int:
    sanitized = _pkg()._sanitize_camera_result(result)
    if not isinstance(sanitized, dict):
        sanitized = {"ok": False, "error": "invalid camera response"}
    _pkg().print_json(sanitized)
    return 0 if bool(sanitized.get("ok")) else 1


def _camera_ready(
    args: argparse.Namespace,
) -> tuple[Optional[RuntimeManager], Optional[DaemonClient], Optional[str]]:
    try:
        manager = _pkg().runtime(args)
        reconciled = manager.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            return None, None, _pkg()._bootstrap_error(reconciled, "camera_unavailable")
        return manager, _pkg().daemon(args, manager), None
    except InstanceError as exc:
        return None, None, exc.code
    except Exception:
        return None, None, "camera_unavailable"


def _camera_request(call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        result = call()
    except Exception:
        return {"ok": False, "error": "camera request failed"}
    if not isinstance(result, dict):
        return {"ok": False, "error": "invalid camera response"}
    return result


def _start_camera_self_test(manager: RuntimeManager, client: DaemonClient) -> dict[str, Any]:
    try:
        permission = manager.grant_daemon_camera_permission()
    except Exception:
        permission = {"ok": False}
    if not permission.get("ok"):
        return {"ok": False, "error": "camera_permission_grant_failed"}
    run_id = secrets.token_hex(16)
    authorization = _pkg()._camera_request(lambda: client.camera_self_test_start(run_id))
    if authorization.get("ok") is not True:
        return {**authorization, "runId": run_id, "state": "error"}
    try:
        launch = manager.launch_camera_self_test(run_id)
    except Exception:
        launch = {"ok": False}
    if not launch.get("ok"):
        return {"ok": False, "runId": run_id, "state": "error", "error": "camera_self_test_launch_failed"}
    return {"ok": True, "runId": run_id, "state": "running"}


def cmd_camera_status(args: argparse.Namespace) -> int:
    manager, client, bootstrap_error = _pkg()._camera_ready(args)
    if manager is None or client is None:
        return _pkg()._emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    if not args.check:
        return _pkg()._emit_camera_result(_pkg()._camera_request(client.camera_status))
    started = _pkg()._start_camera_self_test(manager, client)
    if started.get("ok") is not True:
        return _pkg()._emit_camera_result(started)
    run_id = started["runId"]

    deadline = time.monotonic() + 90.0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        status = _pkg()._camera_request(lambda: client.camera_self_test_status(timeout=min(5.0, remaining)))
        if status.get("runId") == run_id:
            state = status.get("state")
            if state == "success":
                result = dict(status)
                result["ok"] = bool(status.get("ok"))
                if not result["ok"]:
                    result.setdefault("error", "camera self-test failed")
                return _pkg()._emit_camera_result(result)
            if state == "error":
                result = dict(status)
                result["ok"] = False
                result.setdefault("error", "camera self-test failed")
                return _pkg()._emit_camera_result(result)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.5, remaining))
    return _pkg()._emit_camera_result({
        "ok": False,
        "runId": run_id,
        "state": "error",
        "error": "camera self-test timed out",
    })


def cmd_camera_set(args: argparse.Namespace) -> int:
    try:
        source = Path(args.file).expanduser().resolve(strict=True)
        source_stat = source.stat()
    except (OSError, RuntimeError, TypeError):
        return _pkg()._emit_camera_result({
            "ok": False,
            "error": "camera source must be a nonempty regular file",
        })
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size <= 0:
        return _pkg()._emit_camera_result({
            "ok": False,
            "error": "camera source must be a nonempty regular file",
        })

    manager, client, bootstrap_error = _pkg()._camera_ready(args)
    if manager is None or client is None:
        return _pkg()._emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )

    staging_path: Optional[str] = None
    result: dict[str, Any]
    try:
        staged = manager.stage_camera_source(source)
        if not staged.get("ok"):
            result = {"ok": False, "error": str(staged.get("error") or "camera source upload failed")}
        else:
            staging_path = staged.get("stagingPath")
            size = staged.get("size")
            digest = staged.get("sha256")
            if not isinstance(staging_path, str) or not isinstance(size, int) or not isinstance(digest, str):
                result = {"ok": False, "error": "camera source staging failed"}
            else:
                result = _pkg()._camera_request(lambda: client.camera_source(args.kind, staging_path, size, digest))
    except Exception:
        result = {"ok": False, "error": "camera source staging failed"}
    finally:
        if staging_path is not None:
            try:
                manager.cleanup_camera_staging(staging_path)
            except Exception:
                pass
    return _pkg()._emit_camera_result(result)


def cmd_camera_mode(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _pkg()._camera_ready(args)
    if client is None:
        return _pkg()._emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _pkg()._emit_camera_result(_pkg()._camera_request(lambda: client.camera_settings(args.mode)))


def cmd_camera_clear(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _pkg()._camera_ready(args)
    if client is None:
        return _pkg()._emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _pkg()._emit_camera_result(_pkg()._camera_request(lambda: client.camera_clear(args.kind)))


def cmd_camera_apply(args: argparse.Namespace) -> int:
    _, client, bootstrap_error = _pkg()._camera_ready(args)
    if client is None:
        return _pkg()._emit_camera_result(
            {"ok": False, "error": bootstrap_error or "camera_unavailable"}
        )
    return _pkg()._emit_camera_result(_pkg()._camera_request(client.camera_apply))


def _location_failure(code: str) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": code}


# Bounded control-plane failures may trigger one retry through the same
# listener/root/bootstrap coordinator path.
_LOCATION_REPAIRABLE_CODES = frozenset({
    "daemon_unreachable",
    "location_profile_publish_failed",
    "location_state_publish_failed",
    "location_property_publish_failed",
    "location_apn_publish_failed",
})


def _location_daemon_apk(args: argparse.Namespace) -> Optional[str]:
    apk = args.project_root / "daemon" / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    return str(apk) if apk.is_file() else None


def _location_epoch(manager: RuntimeManager) -> str:
    container_id = manager.location_runtime_container_id()
    return location_runtime_epoch(container_id) if container_id else ""


def _location_android_status(client: DaemonClient) -> Optional[dict[str, Any]]:
    try:
        status = client.location_status()
    except Exception:
        return None
    if not isinstance(status, dict) or status.get("ok") is not True:
        return None
    if status.get("state") == "absent":
        return None
    return status


def _location_error_code(result: Any, fallback: str) -> str:
    if isinstance(result, dict):
        for key in ("code", "error"):
            candidate = result.get(key)
            if isinstance(candidate, str):
                if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", candidate):
                    return candidate
                # Daemon exceptions arrive as "java.lang.IllegalStateException:
                # location_<code>"; recover the stable code token.
                embedded = re.search(r"location_[a-z0-9_]{1,63}", candidate)
                if embedded:
                    return embedded.group(0)
    return fallback


def _location_stage(
    store: LocationStateStore,
    client: DaemonClient,
    state: Mapping[str, Any],
    runtime_epoch: str,
    *,
    mark: bool,
) -> None:
    profile = store.target_profile(state)
    encoded = encode_profile_v1(profile)
    request = {
        "schema": STAGE_SCHEMA,
        "profile": profile,
        "encodedProfile": base64.b64encode(encoded).decode("ascii"),
        "profileDigest": profile["identityDigest"],
        "locationKey": profile["locationKey"],
        "runtimeEpoch": runtime_epoch,
        "gnss": store.target_gnss(state),
    }
    result = client.location_stage(request)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise LocationError(_pkg()._location_error_code(result, "location_stage_failed"))
    if mark:
        store.mark_staged(runtime_epoch)


def cmd_location_list(args: argparse.Namespace) -> int:
    try:
        store = _pkg().LocationStateStore(args.context.state_root)
        try:
            state = store.load()
        except LocationError:
            state = None
        active = state.get("active") if isinstance(state, Mapping) else None
        result = {
            "ok": True,
            "defaultCountry": DEFAULT_COUNTRY,
            "desiredCountry": state.get("desiredCountry") if isinstance(state, Mapping) else None,
            "activeCountry": active.get("country") if isinstance(active, Mapping) else None,
            "countries": supported_countries(),
        }
    except (CellularError, LocationError) as exc:
        result = _pkg()._location_failure(exc.code)
    _pkg().emit_result(result, args, view="location_list")
    return 0 if result.get("ok") else 1


def cmd_location_status(args: argparse.Namespace) -> int:
    try:
        store = _pkg().LocationStateStore(args.context.state_root)
        state = store.load()
        host = public_summary(state)
        manager = _pkg().runtime(args)
        epoch = _pkg()._location_epoch(manager)
        android: dict[str, Any] = {"ok": False, "error": "runtime_not_running"}
        if epoch:
            try:
                reconciled = manager.reconcile_bootstrap()
                if (
                    reconciled.get("transportReady") is not True
                    or reconciled.get("controlReady") is not True
                ):
                    android = {
                        "ok": False,
                        "error": _pkg()._bootstrap_error(reconciled),
                    }
                else:
                    android = masked_android_status(
                        _pkg().daemon(args, manager).location_status()
                    )
            except Exception:
                android = {"ok": False, "error": "daemon_unreachable"}
        checked = True
        if args.check:
            active = state.get("active") if isinstance(state, Mapping) else None
            checked = bool(
                isinstance(active, Mapping)
                and android.get("ok") is True
                and android.get("state") == "active"
                and android.get("profileDigest") == active.get("profileDigest")
                and epoch
                and android.get("runtimeEpoch") == epoch
            )
        result: dict[str, Any] = {"ok": bool(checked), "host": host, "android": android}
        if bool(getattr(args, "verbose", False)) and epoch:
            props: dict[str, str] = {}
            for name in (
                "persist.xenoid.radio.profile_digest",
                "persist.xenoid.radio.lte_band",
                "persist.xenoid.radio.lte_bandwidth_khz",
                "gsm.operator.numeric",
                "gsm.sim.state",
                "persist.sys.locale",
                "persist.sys.timezone",
            ):
                out = manager.adb(["shell", "getprop", name])
                props[name] = out.get("stdout", "").strip() if out.get("ok") else ""
            result["radio"] = props
    except (CellularError, LocationError, InstanceError) as exc:
        result = _pkg()._location_failure(exc.code)
    except Exception:
        result = _pkg()._location_failure("location_status_failed")
    _pkg().emit_result(result, args, view="location_status")
    return 0 if result.get("ok") else 1


def cmd_location_set(args: argparse.Namespace) -> int:
    try:
        manager = _pkg().runtime(args)
        store = _pkg().LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        target = normalize_country(args.country)
        store.ensure(args.context.instance_id, target)
        store.set_desired(target)
        stage_only = bool(getattr(args, "stage", False))
        if stage_only or manager.location_runtime_container_id() is None:
            state = store.load()
            result: dict[str, Any] = {
                "ok": True,
                "pending": True,
                "staged": stage_only,
                "host": public_summary(state),
                "nextActions": [
                    f"./xenoid --instance {args.context.instance_name} up",
                ],
            }
        else:
            converged = _pkg()._execute_convergence(
                args,
                manager=manager,
                skip_build=True,
            )
            state = store.load()
            result = {
                "ok": converged.get("ok") is True,
                "identity": public_summary(state),
                "convergence": converged,
            }
            if result["ok"] is not True:
                result["error"] = str(converged.get("error") or "location_convergence_failed")
    except (CellularError, LocationError, InstanceError) as exc:
        result = _pkg()._location_failure(exc.code)
    except Exception:
        result = _pkg()._location_failure("location_convergence_failed")
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1


def _location_set_coords_result(
    args: argparse.Namespace, manager: RuntimeManager, client: Callable[[], DaemonClient],
) -> dict[str, Any]:
    try:
        store = _pkg().LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        store.ensure(args.context.instance_id)
        state, changed = store.set_coords(
            args.latitude, args.longitude,
            altitude_m=args.altitude, accuracy_m=args.accuracy,
        )
        published: Any = {"ok": True, "skipped": True, "reason": "location_runtime_stopped"}
        if manager.location_runtime_container_id() is not None:
            coordinates = state["gnss"]["coordinates"]
            guard = store.gnss_request(state)
            published = client().location_set_coords(
                coordinates["latitude"], coordinates["longitude"],
                coordinates["altitudeM"], coordinates["accuracyM"],
                country_code=guard["countryCode"],
                profile_digest=guard["profileDigest"],
            )
        result = {
            "ok": bool(published.get("ok")) if isinstance(published, dict) else False,
            "changed": changed,
            "host": public_summary(state),
            "android": published,
        }
        if not result["ok"]:
            result["error"] = str(published.get("error") or "location_coords_publish_failed") if isinstance(published, dict) else "location_coords_publish_failed"
    except (CellularError, LocationError, InstanceError) as exc:
        result = _pkg()._location_failure(exc.code)
    except Exception:
        result = _pkg()._location_failure("location_coords_publish_failed")
    return result


def cmd_location_set_coords(args: argparse.Namespace) -> int:
    manager = _pkg().runtime(args)
    result = _pkg()._location_set_coords_result(args, manager, lambda: _pkg().daemon(args, manager))
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_location_apply(args: argparse.Namespace) -> int:
    """Explicitly converge the persisted Location state through ConvergenceExecutor."""
    try:
        manager = _pkg().runtime(args)
        store = _pkg().LocationStateStore(args.context.state_root, manager.cfg.network_dns_servers)
        default = normalize_country(args.default) if args.default else None
        state, _ = store.ensure(args.context.instance_id, default)
        store.set_desired(str(state["desiredCountry"]))
        converged = _pkg()._execute_convergence(args, manager=manager, skip_build=True)
        result: dict[str, Any] = {
            "ok": converged.get("ok") is True,
            "identity": public_summary(store.load()),
            "convergence": converged,
        }
        if result["ok"] is not True:
            result["error"] = str(converged.get("error") or "location_convergence_failed")
    except (CellularError, LocationError, InstanceError) as exc:
        result = _pkg()._location_failure(exc.code)
    except Exception:
        result = _pkg()._location_failure("location_convergence_failed")
    _pkg().emit_result(result, args)
    return 0 if result.get("ok") else 1
