# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

from ..config import InstanceError
from ..fleet import MAX_INLINE_SCRIPT_BYTES
from ._common import _pkg


def _read_automation_source(path: Path) -> str:
    if not path.is_file():
        raise InstanceError("script_unreadable", "automation script must be a regular file")
    try:
        with path.open("rb") as stream:
            source = stream.read(MAX_INLINE_SCRIPT_BYTES + 1)
    except OSError as exc:
        raise InstanceError("script_unreadable", "automation script could not be read") from exc
    if len(source) > MAX_INLINE_SCRIPT_BYTES:
        raise InstanceError("script_too_large", "automation script exceeds 512 KiB")
    try:
        script = source.decode("utf-8")
    except UnicodeError as exc:
        raise InstanceError("script_invalid_encoding", "automation script must be UTF-8") from exc
    if not script.strip():
        raise InstanceError("script_empty", "automation script must not be empty")
    return script


def cmd_automation_job(args: argparse.Namespace) -> int:
    action = args.job_action
    if action == "start":
        path = Path(args.script).expanduser()
        script = _pkg()._read_automation_source(path)
        result = _pkg().bootstrap_client(args).automation_job_start(args.name or path.name, script, args.timeout_ms)
    elif action == "cancel":
        result = _pkg().bootstrap_client(args).automation_job_cancel(args.job_id)
    elif action == "status":
        result = _pkg().transport_client(args).automation_job_status(args.job_id)
    else:
        result = _pkg().transport_client(args).automation_jobs()
    _pkg().print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_input_deploy(args: argparse.Namespace) -> int:
    result = _pkg().runtime(args).deploy_input_helper(args.path, args.remote_path)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1


def cmd_input_tap(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).tap(args.x, args.y)
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_input_swipe(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).swipe(args.x1, args.y1, args.x2, args.y2, args.duration_ms)
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


_INPUT_KEY_CODES = {
    "power": 116, "volume-up": 115, "volume-down": 114, "back": 158,
    "home": 172, "app-switch": 580, "enter": 28, "backspace": 14,
}


_UI_SELECTOR_FIELDS = {
    "text": "text", "text_contains": "textContains", "id": "id",
    "desc": "desc", "class_name": "className", "index": "index",
}


_UI_READ_ACTIONS = frozenset({"find", "exists", "waitFor"})


def _input_key_code(value: str) -> int:
    code = _pkg()._INPUT_KEY_CODES.get(value.lower())
    if code is not None:
        return code
    try:
        code = int(value)
    except ValueError:
        code = -1
    if code not in _pkg()._INPUT_KEY_CODES.values():
        raise argparse.ArgumentTypeError("expected a supported key name or Linux key code")
    return code


def _public_input_result(result: dict[str, Any]) -> dict[str, Any]:
    # Native helper output can include the arguments that were sent to it.
    if result.get("ok") is not True:
        code = result.get("error")
        return {"ok": False, "error": (
            code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code)
            else "input_failed"
        )}
    return {"ok": True, **{
        key: result[key] for key in ("driverLayer", "fallback") if isinstance(result.get(key), bool)
    }}


def cmd_input_longpress(args: argparse.Namespace) -> int:
    if args.x < 0 or args.y < 0 or not 200 <= args.duration_ms <= 15000:
        raise InstanceError("invalid_request", "invalid longpress arguments")
    result = _pkg()._public_input_result(_pkg().transport_client(args).longpress(args.x, args.y, args.duration_ms))
    _pkg().print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_pinch(args: argparse.Namespace) -> int:
    if (
        args.cx < 0 or args.cy < 0
        or not 10 <= args.start_radius <= 2000
        or not 10 <= args.end_radius <= 2000
        or args.start_radius == args.end_radius
        or not 50 <= args.duration_ms <= 15000
    ):
        raise InstanceError("invalid_request", "invalid pinch arguments")
    result = _pkg()._public_input_result(_pkg().transport_client(args).pinch(
        args.cx, args.cy, args.start_radius, args.end_radius, args.duration_ms,
    ))
    _pkg().print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_key(args: argparse.Namespace) -> int:
    result = _pkg()._public_input_result(_pkg().transport_client(args).input_key(args.key_code))
    _pkg().print_json(result)
    return 0 if result["ok"] else 1


def cmd_input_text(args: argparse.Namespace) -> int:
    if not 0 < len(args.text) <= 2048 or "\0" in args.text:
        raise InstanceError("invalid_request", "invalid input text")
    result = _pkg()._public_input_result(_pkg().transport_client(args).input_text(args.text))
    _pkg().print_json(result)
    return 0 if result["ok"] else 1


def cmd_ui_dump(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).ui_hierarchy()
    _pkg().print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_ui_action(args: argparse.Namespace) -> int:
    selector = {
        name: value for attr, name in _pkg()._UI_SELECTOR_FIELDS.items()
        if (value := getattr(args, "selector_" + attr)) is not None
    }
    if not selector:
        raise InstanceError("invalid_selector", "specify at least one UI selector field")
    if selector.get("textContains") == "" or (
        "index" in selector and selector["index"] < 0
    ):
        raise InstanceError("invalid_selector", "invalid UI selector field")
    operation = args.ui_op
    request: dict[str, Any] = {"op": operation, "selector": selector}
    if operation == "waitFor":
        if not 0 <= args.timeout_ms <= 30000:
            raise InstanceError("invalid_request", "UI wait timeout must be between 0 and 30000 ms")
        request["timeoutMs"] = args.timeout_ms
    elif operation == "inputText":
        if not 0 < len(args.input_text) <= 2048 or "\0" in args.input_text:
            raise InstanceError("invalid_request", "invalid input text")
        request["text"] = args.input_text
    read_only = operation in _pkg()._UI_READ_ACTIONS
    client = _pkg().transport_client(args) if read_only else _pkg().bootstrap_client(args)
    result = client.ui_action(request)
    if not read_only:
        result = _pkg()._public_input_result(result)
    elif operation == "waitFor" and result.get("ok") is True and result.get("node") is None:
        result = {"ok": False, "error": "ui_node_not_found"}
    _pkg().print_json(result)
    return 0 if result.get("ok") is True else 1


def cmd_app_install(args: argparse.Namespace) -> int:
    raw_path = str(args.path)
    expanded = Path(raw_path).expanduser()
    split_paths = tuple(getattr(args, "splits", None) or ())
    no_replace = bool(getattr(args, "no_replace", False))
    grant_permissions = bool(getattr(args, "grant_permissions", False))
    is_guest_only = (
        not split_paths
        and raw_path.startswith(("/data/", "/sdcard/"))
        and not _pkg().os.path.lexists(expanded)
        and not no_replace
        and not grant_permissions
    )
    if is_guest_only:
        return _pkg()._emit_research_result(args, _pkg().bootstrap_client(args).app_install(raw_path))
    result = _pkg()._research(args, mutate=True).app_install(
        raw_path,
        split_paths=split_paths,
        replace=not no_replace,
        grant_permissions=grant_permissions,
    )
    return _pkg()._emit_research_result(args, result)


def cmd_app_uninstall(args: argparse.Namespace) -> int:
    result = _pkg()._research(args, mutate=True).app_uninstall(
        args.package,
        keep_data=bool(getattr(args, "keep_data", False)),
    )
    return _pkg()._emit_research_result(args, result)


def cmd_app_launch(args: argparse.Namespace) -> int:
    blocked = _pkg()._check_not_protected_app_target(args.component)
    if blocked is not None:
        return _pkg()._emit_research_result(args, blocked)
    result = _pkg()._research(args, mutate=True).app_start(
        args.component,
        wait=bool(getattr(args, "wait", False)),
        debug=bool(getattr(args, "debug", False)),
    )
    return _pkg()._emit_research_result(args, result)


def cmd_app_list(args: argparse.Namespace) -> int:
    if getattr(args, "third_party", False):
        scope = "third-party"
    elif getattr(args, "system", False):
        scope = "system"
    else:
        scope = "all"
    return _pkg()._emit_research_result(
        args,
        _pkg()._research(args, mutate=False).app_list(scope=scope),
        view="app_list",
    )


def cmd_app_info(args: argparse.Namespace) -> int:
    return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=False).app_info(args.package))


def cmd_app_clear(args: argparse.Namespace) -> int:
    return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=True).app_clear(args.package))


def cmd_app_stop(args: argparse.Namespace) -> int:
    return _pkg()._emit_research_result(args, _pkg()._research(args, mutate=True).app_stop(args.package))


def cmd_app_grant(args: argparse.Namespace) -> int:
    return _pkg()._emit_research_result(
        args,
        _pkg()._research(args, mutate=True).app_grant(args.package, args.permission),
    )


def cmd_app_revoke(args: argparse.Namespace) -> int:
    return _pkg()._emit_research_result(
        args,
        _pkg()._research(args, mutate=True).app_revoke(args.package, args.permission),
    )
