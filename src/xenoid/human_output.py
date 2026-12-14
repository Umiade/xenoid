"""Human-friendly TTY formatting, live stderr progress, and error hints.

Non-TTY stdout and ``--json`` mode always emit exact machine-readable JSON.
Human rendering is restricted to interactive terminals for high-frequency
operator commands plus stderr progress streaming for long-running operations.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Mapping, Optional, Sequence

from .util import json_dumps


ERROR_HINTS: dict[str, str] = {
    "instance_not_initialized": "Initialize the instance first: ./xenoid init",
    "source_file_invalid": "Proxy source file must be a regular owner-only file with mode 0600 (run: chmod 600 <file>).",
    "keybox_file_invalid": "Keybox file must be a regular owner-only file with mode 0600 or 0400 (run: chmod 600 <file>).",
    "device_regeneration_runtime_not_converged": "Converge the runtime first with './xenoid up', then retry './xenoid device regenerate'.",
    "runtime_not_running": "Start and converge the runtime first: ./xenoid up",
    "daemon_unreachable": "Daemon control plane is unreachable. Run './xenoid up' to start or repair it.",
    "docker_not_found": "Docker is not installed or not in PATH. Run './xenoid setup' first.",
    "engine_unavailable": "Container engine is not running. Start Colima/Docker or run './xenoid up'.",
    "scrcpy_not_found": "Install scrcpy (macOS: 'brew install scrcpy'; Linux: install scrcpy via your package manager) or use './xenoid console'.",
    "adb_not_found": "Install Android platform-tools (adb) or run './xenoid setup'.",
    "inspection_artifacts_present": "Run './xenoid inspect cleanup' (or './xenoid up') to clear Frida/CA artifacts and restore stealth.",
    "google_services_runtime_not_ready": "Run './xenoid up' to converge Google services.",
    "proxy_not_converged": "Run './xenoid up' or './xenoid proxy status --check' to inspect proxy health.",
    "invalid_snapshot_clone_request": "Use './xenoid instance clone <src> <dst> [--snapshot <name>]' to clone an instance.",
}


def resolve_output_mode(args: Optional[Any] = None) -> str:
    """Return ``'json'`` or ``'human'``.

    Non-TTY stdout ALWAYS returns ``'json'`` unless ``--format human`` is
    explicitly requested, preserving full script, pipe, and test compatibility.
    """
    if args is not None:
        if getattr(args, "json_output", False):
            return "json"
        fmt = getattr(args, "output_format", None)
        if fmt == "json":
            return "json"
        if fmt == "human":
            return "human"
    env_mode = os.environ.get("XENOID_OUTPUT", "").strip().lower()
    if env_mode == "json":
        return "json"
    if env_mode == "human":
        return "human"
    try:
        return "human" if sys.stdout.isatty() else "json"
    except Exception:
        return "json"


def stderr_is_human(args: Optional[Any] = None) -> bool:
    if resolve_output_mode(args) == "json":
        return False
    try:
        return bool(sys.stderr.isatty())
    except Exception:
        return False


def error_hint(code: Any, payload: Optional[Mapping[str, Any]] = None) -> Optional[str]:
    if isinstance(payload, Mapping):
        existing = payload.get("hint")
        if isinstance(existing, str) and existing.strip():
            return existing.strip()
        next_actions = payload.get("nextActions")
        if isinstance(next_actions, list) and next_actions and isinstance(next_actions[0], str):
            return f"Next: {next_actions[0]}"
    if isinstance(code, str):
        return ERROR_HINTS.get(code)
    return None


def emit_progress_event(event: Mapping[str, Any], *, human: bool = False) -> None:
    if human:
        phase = str(event.get("phase") or "work")
        state = str(event.get("state") or "")
        detail = str(event.get("detail") or "")
        duration_ms = event.get("durationMs")
        dur = (
            f" ({duration_ms / 1000.0:.1f}s)"
            if isinstance(duration_ms, (int, float)) and duration_ms > 0
            else ""
        )
        suffix = f" - {detail}" if detail else ""
        sys.stderr.write(f"  [{state or 'step'}] {phase}{suffix}{dur}\n")
        sys.stderr.flush()
        return
    sys.stderr.write(
        json.dumps(
            dict(event),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stderr.flush()


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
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


def _fmt_bytes(value: Any) -> str:
    if not isinstance(value, (int, float)) or value < 0:
        return "-"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{int(size)}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024.0
    return f"{size:.1f}TiB"


def _render_error(data: Mapping[str, Any]) -> str:
    code = data.get("error") or data.get("code") or data.get("errorCode") or "command_failed"
    msg = data.get("message")
    lines = [f"ERROR: {code}"]
    if isinstance(msg, str) and msg.strip() and msg.strip() != str(code):
        lines.append(f"  {msg.strip()}")
    hint = error_hint(code, data)
    if hint:
        lines.append(f"  Hint: {hint}")
    return "\n".join(lines)


def _render_status(data: Mapping[str, Any]) -> str:
    inst = data.get("instance") if isinstance(data.get("instance"), Mapping) else {}
    rt = data.get("runtime") if isinstance(data.get("runtime"), Mapping) else {}
    name = inst.get("instanceName") or inst.get("name") or "default"
    state = rt.get("state") or ("running" if data.get("running") else "stopped")
    action = data.get("recommendedAction") or "unknown"
    ok = "OK" if data.get("ok") else "NEEDS ATTENTION"
    lines = [
        f"Instance : {name} ({ok})",
        f"State    : {state}  |  Recommended: {action}",
    ]
    if inst.get("adbTarget"):
        lines.append(f"Endpoints: adb={inst.get('adbTarget')}  daemon=127.0.0.1:{inst.get('daemonPort', '-')}")
    drift = data.get("driftReasons")
    if isinstance(drift, list) and drift:
        lines.append(f"Drift    : {', '.join(str(x) for x in drift)}")
    if action != "no-op":
        lines.append(f"Next     : ./xenoid --instance {name} up")
    return "\n".join(lines)


def _render_instance_list(data: Mapping[str, Any]) -> str:
    items = data.get("instances")
    if not isinstance(items, list) or not items:
        return "No instances initialized. Run './xenoid init' to create the default instance."
    rows: list[list[str]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        slot = item.get("slot")
        rows.append([
            str(item.get("instanceName") or item.get("name") or "-"),
            str(item.get("instanceId") or "-")[:8],
            str(slot) if slot is not None else "-",
            str(item.get("state") or item.get("error") or "-"),
            str(item.get("resourceTag") or "-"),
        ])
    return _table(["INSTANCE", "ID", "SLOT", "STATE", "TAG"], rows)


def _render_doctor(data: Mapping[str, Any]) -> str:
    checks = data.get("checks")
    if not isinstance(checks, list):
        return json_dumps(data)
    rows: list[list[str]] = []
    for check in checks:
        if not isinstance(check, Mapping):
            continue
        name = str(check.get("name") or "-")
        absent = name == "runtime" and data.get("runtimeAvailable") is False
        if not check.get("ok"):
            status = "FAIL"
        elif check.get("skipped") or absent:
            status = "SKIP"
        else:
            status = "PASS"
        detail = str(check.get("reason") or ("runtime-absent" if absent else ""))
        rows.append([f"[{status}]", name, detail])
    verdict = "FAIL" if not data.get("ok") else "PASS" if data.get("complete") else "INCOMPLETE"
    return f"Xenoid Doctor: {verdict}\n" + _table(["STATUS", "CHECK", "DETAIL"], rows)


def _render_app_list(data: Mapping[str, Any]) -> str:
    pkgs = data.get("packages")
    if not isinstance(pkgs, list) or not pkgs:
        return "No matching packages."
    rows: list[list[str]] = []
    for p in pkgs:
        if not isinstance(p, Mapping):
            continue
        rows.append([
            str(p.get("package") or "-"),
            "system" if p.get("system") else "user",
            "enabled" if p.get("enabled", True) else "disabled",
        ])
    return f"Packages ({len(rows)}):\n" + _table(["PACKAGE", "TYPE", "STATE"], rows)


def _render_location_list(data: Mapping[str, Any]) -> str:
    countries = data.get("countries")
    if not isinstance(countries, list):
        return json_dumps(data)
    active = data.get("activeCountry") or "-"
    desired = data.get("desiredCountry") or "-"
    rows: list[list[str]] = []
    for c in countries:
        if not isinstance(c, Mapping):
            continue
        code = str(c.get("country") or c.get("code") or "-")
        marker = "*" if code == active else " "
        rows.append([
            f"{marker}{code}",
            str(c.get("name") or c.get("countryName") or "-"),
            str(c.get("carrier") or c.get("operatorName") or "-"),
            str(c.get("timezone") or "-"),
        ])
    return f"Location (active={active}, desired={desired}):\n" + _table(["CODE", "COUNTRY", "CARRIER", "TIMEZONE"], rows)


def _render_location_status(data: Mapping[str, Any]) -> str:
    host = data.get("host") if isinstance(data.get("host"), Mapping) else {}
    android = data.get("android") if isinstance(data.get("android"), Mapping) else {}
    lines = [
        f"Location : {'OK' if data.get('ok') else 'DRIFT / STOPPED'}",
        f"Active   : {host.get('activeCountry') or '-'}  |  Desired: {host.get('desiredCountry') or '-'}",
        f"Android  : {android.get('state') or android.get('error') or '-'}",
    ]
    radio = data.get("radio")
    if isinstance(radio, Mapping) and radio:
        lines.append("Radio    : " + ", ".join(f"{k}={v}" for k, v in radio.items() if v))
    return "\n".join(lines)


def _render_proxy_status(data: Mapping[str, Any]) -> str:
    report = data.get("report") if isinstance(data.get("report"), Mapping) else data
    enabled = report.get("enabled", data.get("enabled"))
    state = report.get("state", data.get("state", "-"))
    node = report.get("selectedNode", data.get("selectedNode", "")) or "-"
    ipv6 = report.get("ipv6Allowed", data.get("ipv6Allowed", "-"))
    udp = report.get("udpAllowed", data.get("udpAllowed", "-"))
    return "\n".join([
        f"Proxy  : {'ENABLED' if enabled else 'DISABLED'} (state={state})",
        f"Node   : {node}  |  Nodes: {report.get('nodeCount', data.get('nodeCount', 0))}",
        f"Policy : ipv6={ipv6}  udp={udp}",
    ])


def _render_proxy_list(data: Mapping[str, Any]) -> str:
    nodes = data.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        return "No proxy nodes configured."
    selected = str(data.get("selectedNode") or "")
    lines = [f"Proxy nodes ({data.get('nodeCount', len(nodes))}):"]
    for node in nodes:
        prefix = "* " if str(node) == selected else "  "
        lines.append(f"{prefix}{node}")
    return "\n".join(lines)


def _render_snapshot_list(data: Mapping[str, Any]) -> str:
    snaps = data.get("snapshots")
    if not isinstance(snaps, list) or not snaps:
        return "No snapshots for this instance. Create one with './xenoid snapshot create <name>'."
    rows: list[list[str]] = []
    for s in snaps:
        if not isinstance(s, Mapping):
            continue
        rows.append([
            str(s.get("name") or "-"),
            str(s.get("countryCode") or "-"),
            _fmt_bytes(s.get("allocatedBytes")),
            str(s.get("createdAt") or "-")[:19].replace("T", " "),
            str(s.get("description") or ""),
        ])
    return _table(["NAME", "COUNTRY", "SIZE", "CREATED", "DESCRIPTION"], rows)


def _render_archetypes(data: Mapping[str, Any]) -> str:
    items = data.get("archetypes")
    if not isinstance(items, list) or not items:
        return "No device archetypes found."
    rows: list[list[str]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        compat = "" if item.get("hostCompatible", True) else " [ARMv9/gated]"
        rows.append([
            str(item.get("id") or "-") + compat,
            f"A{item.get('androidRelease', '13')}",
            str(item.get("codename") or "-"),
            str(item.get("model") or "-"),
            f"{item.get('soc', '-')}/{item.get('gpu', '-')}",
            str(item.get("display") or "-"),
            f"{item.get('memoryGiB', '-')}GB",
        ])
    return _table(["ARCHETYPE", "OS", "DEVICE", "MODEL", "SOC/GPU", "DISPLAY", "RAM"], rows)


def _render_fleet_status(data: Mapping[str, Any]) -> str:
    results = data.get("results")
    if not isinstance(results, list) or not results:
        return "No fleet instances found."
    rows: list[list[str]] = []
    for r in results:
        if not isinstance(r, Mapping):
            continue
        res = r.get("result") if isinstance(r.get("result"), Mapping) else {}
        rt = res.get("runtime") if isinstance(res.get("runtime"), Mapping) else {}
        state_val = rt.get("state") or res.get("state")
        if not state_val:
            running_flag = rt.get("running") if "running" in rt else res.get("running")
            if running_flag is True:
                state_val = "running"
            elif running_flag is False:
                state_val = "stopped"
        rows.append([
            str(r.get("instance") or "-"),
            "OK" if r.get("ok") else "FAIL",
            str(state_val or "-"),
            str(r.get("error") or ""),
        ])
    return _table(["INSTANCE", "OK", "STATE", "ERROR"], rows)


def _render_lifecycle(data: Mapping[str, Any], action: str, default_instance: Optional[str] = None) -> str:
    if data.get("ok") is not True:
        return _render_error(data)
    inst = data.get("instance")
    fallback = default_instance or os.environ.get("XENOID_INSTANCE") or "default"
    name = inst.get("instanceName") if isinstance(inst, Mapping) else (inst or fallback)
    if action == "init":
        lines = [f"Initialized instance '{name}'."]
        if data.get("stagedCountry"):
            lines.append(f"  Location: {data['stagedCountry']} (applied on first up)")
        lines.append(f"  Next: ./xenoid --instance {name} up")
        return "\n".join(lines)
    if action == "up":
        if data.get("dryRun"):
            plan = data.get("plan") if isinstance(data.get("plan"), Mapping) else {}
            return f"Dry-run converged plan for '{name}': runtime={plan.get('runtimeAction', '-')}, image={plan.get('imageAction', '-')}"
        return "\n".join([
            f"Instance '{name}' is ready.",
            f"  Workbench: ./xenoid console --instance {name}",
            f"  Viewer   : ./xenoid --instance {name} view",
        ])
    if action == "stop":
        return f"Stopped instance '{name}'."
    if action == "delete":
        prefix = "[dry-run] Would delete" if data.get("dryRun") else "Deleted"
        return f"{prefix} instance '{name}'."
    if action == "setup":
        mode = data.get("mode") or "runtime"
        return f"Setup ({mode}) complete. Next: ./xenoid init && ./xenoid up"
    return json_dumps(data)


_RENDERERS = {
    "status": _render_status,
    "instance_list": _render_instance_list,
    "doctor": _render_doctor,
    "app_list": _render_app_list,
    "location_list": _render_location_list,
    "location_status": _render_location_status,
    "proxy_status": _render_proxy_status,
    "proxy_list": _render_proxy_list,
    "snapshot_list": _render_snapshot_list,
    "fleet_status": _render_fleet_status,
    "archetypes": _render_archetypes,
}


def emit_result(
    data: Any,
    args: Optional[Any] = None,
    *,
    view: Optional[str] = None,
) -> None:
    mode = resolve_output_mode(args)
    if mode == "json":
        print(json_dumps(data))
        return
    if isinstance(data, Mapping):
        if data.get("ok") is False and view not in {"doctor", "status", "location_status", "fleet_status"}:
            print(_render_error(data))
            return
        if view in {"init", "up", "stop", "delete", "setup"}:
            req_inst = getattr(args, "instance", None) if args is not None else None
            print(_render_lifecycle(data, view, default_instance=req_inst))
            return
        renderer = _RENDERERS.get(view or "")
        if renderer is not None:
            print(renderer(data))
            return
    print(json_dumps(data))
