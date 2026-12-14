# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
from typing import Any, Optional

from .. import __version__
from ..artifacts import ALL_TARGETS
from ..config import (
    InstanceError,
    resolve_instance,
    resolve_project_root,
    select_instance_name,
)
from ..device_identity import GOOGLE_IDENTITY_MODES, IdentityError
from ..fleet import DEFAULT_CONCURRENCY
from ..google_services import MICROG_PLAY_RELEASE, registered_releases
from ..operation_lock import EXPECTED_INSTANCE_ID_ENV
from ..research import _LOGCAT_LEVELS
from ._common import _pkg


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xenoid",
        description="Xenoid clean-room ARM64 Android runtime CLI",
    )
    p.add_argument(
        "--instance",
        help="immutable instance name (default: XENOID_INSTANCE or default)",
    )
    p.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="force machine-readable JSON output even on an interactive terminal",
    )
    p.add_argument(
        "--format",
        dest="output_format",
        choices=("auto", "human", "json"),
        default="auto",
        help="output format (default: auto — human on TTY, JSON on pipes/scripts)",
    )
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="top_command", required=True)

    # ------------------------------------------------------------------
    # Everyday lifecycle & setup
    # ------------------------------------------------------------------
    s = sub.add_parser(
        "setup",
        aliases=["install-runtime"],
        help="install host runtime dependencies (macOS Colima/Docker/ADB or Linux binderfs)",
    )
    s.add_argument("--dry-run", action="store_true")
    setup_mode = s.add_mutually_exclusive_group()
    setup_mode.add_argument(
        "--runtime-only",
        action="store_true",
        help="install only container/ADB/scrcpy runtime dependencies (skip Rust/NDK/JDK)",
    )
    setup_mode.add_argument(
        "--with-build-tools",
        action="store_true",
        help="also install JDK, Android SDK/NDK, CMake, Rust, and cargo-ndk for source builds",
    )
    s.set_defaults(func=_pkg().cmd_setup)

    def add_resource_flags(command: argparse.ArgumentParser) -> None:
        command.add_argument("--gpu-mode", choices=["auto", "drm", "guest"])
        command.add_argument("--gpu-render-node")
        command.add_argument("--display-refresh-hz", type=int, choices=[60, 120])
        command.add_argument("--memory-mb", type=int)
        command.add_argument("--cpus", type=float)
        command.add_argument("--shm-size-mb", type=int)
        command.add_argument("--pids-limit", type=int)

    s = sub.add_parser("init", help="initialize the selected immutable instance (auto-detects host OS)")
    s.add_argument("--archetype", metavar="ID", help="device archetype (run 'device archetypes' to list all A13/A15/A16 profiles)")
    s.add_argument("--allow-isa-mismatch", action="store_true", help="allow ARMv9 archetypes on non-SVE2 hosts (reduces ISA stealth)")
    s.add_argument("--image")
    s.add_argument("--backend")
    s.add_argument("--country", metavar="ISO", help="stage initial location country (e.g. US, GB, JP) before first boot")
    add_resource_flags(s)
    s.add_argument("--config", help="optional operational config template to merge")
    s.add_argument("--from", dest="from_instance", help="clone operational config from an existing instance")
    s.add_argument("--clone-data", action="store_true", help="copy Android data from --from")
    s.add_argument("--keep-device-identity", action="store_true", help="retain the cloned device identity")
    s.add_argument("--from-snapshot", metavar="NAME", help="copy Android data from a snapshot of --from")
    s.add_argument(
        "--no-google-services",
        action="store_true",
        help="create this instance with Google services disabled",
    )
    s.set_defaults(func=_pkg().cmd_init)

    s = sub.add_parser("up", help="converge and start the complete Xenoid runtime")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--skip-build", action="store_true", help="validate and use existing artifact records without compiling")
    s.set_defaults(func=_pkg().cmd_up)

    s = sub.add_parser("stop", help="stop and retain the owned Android runtime container")
    s.set_defaults(func=_pkg().cmd_stop)

    s = sub.add_parser("delete", help="delete the selected instance and release its owned resources")
    s.add_argument("--dry-run", action="store_true", help="report the resources that would be released without deleting")
    s.set_defaults(func=_pkg().cmd_delete)

    s = sub.add_parser("status", help="observe runtime state and report the recommended convergence action")
    s.set_defaults(func=_pkg().cmd_status)

    s = sub.add_parser("doctor", help="check host dependencies and live runtime health (strictly observational)")
    s.add_argument("--full", action="store_true", help="run deep host and live runtime checks (strictly observational)")
    s.add_argument("--require-runtime", action="store_true", help="fail when Android is not running and ready")
    s.add_argument("--out", help="also write the JSON report to this path")
    s.set_defaults(func=_pkg().cmd_doctor)

    s = sub.add_parser(
        "bugreport",
        help="collect a redacted diagnostic bundle (strictly observational)",
    )
    s.add_argument(
        "--out",
        metavar="FILE",
        help="output zip path (default: .xenoid/logs/xenoid-bugreport-<instance>-<timestamp>.zip)",
    )
    s.add_argument(
        "--no-doctor",
        action="store_true",
        help="skip running the doctor report inside the bundle",
    )
    s.add_argument(
        "--logcat-lines",
        type=int,
        default=400,
        metavar="N",
        help="maximum Android logcat lines to include (default: 400)",
    )
    s.add_argument(
        "--docker-log-lines",
        type=int,
        default=400,
        metavar="N",
        help="maximum Docker container log lines to include (default: 400)",
    )
    s.set_defaults(func=_pkg().cmd_bugreport)

    s = sub.add_parser("view", help="open native scrcpy screen viewer for the selected instance")
    s.set_defaults(func=_pkg().cmd_view)

    s = sub.add_parser("console", help="launch the authenticated Xenoid Workbench web UI on loopback")
    s.add_argument("--bind", choices=("127.0.0.1", "localhost", "::1"), default=_pkg()._CONSOLE_BIND)
    s.add_argument("--port", type=int, default=_pkg()._CONSOLE_PORT)
    s.add_argument("--instance", dest="console_instance", help="open directly into this instance workbench")
    s.add_argument(
        "--open-browser",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="open the Workbench in the default browser (default: --open-browser)",
    )
    s.add_argument(
        "--scopes",
        help="comma-separated token scopes (default: read,control,inspect,admin)",
    )
    s.add_argument(
        "--allow-root",
        action="store_true",
        help="also grant the privileged root scope to the local console token",
    )
    s.add_argument(
        "--copy-token",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="copy the ephemeral token to the clipboard via stdin (default: --copy-token)",
    )
    s.set_defaults(func=_pkg().cmd_console)

    # ------------------------------------------------------------------
    # Instance, config, snapshot & fleet management
    # ------------------------------------------------------------------
    s = sub.add_parser("instance", help="list, create, clone, or delete Xenoid instances")
    instance_sub = s.add_subparsers(dest="instance_command", required=True)
    instance_sub.add_parser("list", help="list initialized instances").set_defaults(func=_pkg().cmd_instance_list)

    ic = instance_sub.add_parser("create", help="create a new named instance")
    ic.add_argument("name", metavar="NAME")
    ic.add_argument("--archetype", metavar="ID", help="device archetype (run 'device archetypes' to list all A13/A15/A16 profiles)")
    ic.add_argument("--allow-isa-mismatch", action="store_true", help="allow ARMv9 archetypes on non-SVE2 hosts (reduces ISA stealth)")
    ic.add_argument("--country", metavar="ISO", help="stage initial country (e.g. US, GB, JP) before first boot")
    ic.add_argument("--backend")
    ic.add_argument("--image")
    ic.add_argument("--config", help="optional operational config template to merge")
    ic.add_argument("--no-google-services", action="store_true")
    add_resource_flags(ic)
    ic.set_defaults(func=_pkg().cmd_instance_create)

    icl = instance_sub.add_parser("clone", help="clone an existing instance (or snapshot) into a new instance")
    icl.add_argument("source", metavar="SOURCE")
    icl.add_argument("name", metavar="NAME")
    icl.add_argument("--snapshot", dest="from_snapshot", metavar="SNAPSHOT")
    icl.add_argument("--country", metavar="ISO", help="override staged country on the cloned instance")
    icl.add_argument("--keep-device-identity", action="store_true")
    add_resource_flags(icl)
    icl.set_defaults(func=_pkg().cmd_instance_clone)

    idel = instance_sub.add_parser("delete", help="delete a named instance and release its resources")
    idel.add_argument("name", metavar="NAME")
    idel.add_argument("--dry-run", action="store_true")
    idel.set_defaults(func=_pkg().cmd_delete)

    s = sub.add_parser("config", help="show or update selected instance config")
    csub = s.add_subparsers(required=True)
    csub.add_parser("show").set_defaults(func=_pkg().cmd_config_show)
    cset = csub.add_parser("set")
    cset.add_argument("--backend")
    cset.add_argument("--image")
    add_resource_flags(cset)
    cset.add_argument("--runtime-image-tag")
    cset.add_argument("--docker-context")
    cset.add_argument("--network-dns-server", dest="network_dns_servers", action="append", metavar="ADDRESS")
    cset.add_argument("--auto-build-runtime-image", action=argparse.BooleanOptionalAction, default=None)
    cset.set_defaults(func=_pkg().cmd_config_set)

    def add_fleet_targets(command: argparse.ArgumentParser) -> None:
        targets = command.add_mutually_exclusive_group(required=True)
        targets.add_argument("--instances", metavar="A,B,C", help="comma-separated instance names")
        targets.add_argument("--all", dest="all_instances", action="store_true", help="select all initialized instances")
        command.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)

    def add_snapshot_commands(parser: argparse.ArgumentParser, *, fleet: bool = False) -> None:
        operations = parser.add_subparsers(dest="operation" if fleet else "snapshot_action", required=True)
        for operation in ("create", "list", "restore", "delete"):
            command = operations.add_parser(operation)
            if operation != "list":
                command.add_argument("name")
            if operation == "create":
                command.add_argument("--description", default="")
            if fleet:
                add_fleet_targets(command)
            else:
                command.set_defaults(func=_pkg().cmd_snapshot)

    s = sub.add_parser("snapshot", help="manage crash-safe Android data and identity checkpoints")
    add_snapshot_commands(s)

    s = sub.add_parser("fleet", help="operate on multiple initialized instances concurrently")
    fleet = s.add_subparsers(dest="fleet_action", required=True)
    s.set_defaults(func=_pkg().cmd_fleet)
    for action in ("status", "up", "stop", "install", "location", "run"):
        command = fleet.add_parser(action)
        add_fleet_targets(command)
        if action == "up":
            command.add_argument("--skip-build", action="store_true")
            command.add_argument("--dry-run", action="store_true")
        elif action == "install":
            command.add_argument("apk_path", metavar="APK")
        elif action == "location":
            command.add_argument("country_code", metavar="COUNTRY")
            command.add_argument("--no-converge", dest="converge", action="store_false")
        elif action == "run":
            command.add_argument("script", metavar="SCRIPT")
    add_snapshot_commands(fleet.add_parser("snapshot"), fleet=True)

    # ------------------------------------------------------------------
    # Device identity, location, proxy, camera & Google services
    # ------------------------------------------------------------------
    s = sub.add_parser("device", help="device identity, regeneration, and trusted-local KeyMint keybox")
    dev = s.add_subparsers(required=True)
    c = dev.add_parser("collect")
    c.add_argument("--out")
    c.set_defaults(func=_pkg().cmd_device_collect)
    a = dev.add_parser("apply")
    a.add_argument("profile")
    identity_mode = a.add_mutually_exclusive_group()
    identity_mode.add_argument("--keep-unique", action="store_true")
    identity_mode.add_argument("--instance-identity", action="store_true")
    a.set_defaults(func=_pkg().cmd_device_apply)
    st = dev.add_parser("set")
    st.add_argument("field")
    st.add_argument("value")
    st.set_defaults(func=_pkg().cmd_device_set)
    keybox = dev.add_parser("keybox", help="manage the trusted-local KeyMint keybox")
    keybox_sub = keybox.add_subparsers(required=True)
    keybox_set = keybox_sub.add_parser("set")
    keybox_set.add_argument("file", metavar="FILE")
    keybox_set.set_defaults(func=_pkg().cmd_device_keybox_set)
    keybox_status = keybox_sub.add_parser("status")
    keybox_status.add_argument("--check", action="store_true")
    keybox_status.set_defaults(func=_pkg().cmd_device_keybox_status)
    keybox_sub.add_parser("clear").set_defaults(func=_pkg().cmd_device_keybox_clear)
    dev.add_parser("archetypes", help="list supported multi-device hardware archetypes").set_defaults(func=_pkg().cmd_device_archetypes)
    rg = dev.add_parser("regenerate", help="rotate device/SIM/boot/FS/DRM/Google identity in one soft reboot")
    rg.add_argument("--dry-run", action="store_true")
    rg.add_argument("--google-identity-mode", choices=sorted(GOOGLE_IDENTITY_MODES), default=None)
    rg.set_defaults(func=_pkg().cmd_device_regenerate)

    s = sub.add_parser("location", help="manage explicit device country, SIM/carrier, and GNSS coordinates")
    location = s.add_subparsers(required=True)
    location.add_parser("list", help="list supported countries").set_defaults(func=_pkg().cmd_location_list)
    location_status = location.add_parser("status", help="show host and Android location identity state")
    location_status.add_argument("--check", action="store_true")
    location_status.add_argument("--verbose", action="store_true", help="include live cellular radio properties")
    location_status.set_defaults(func=_pkg().cmd_location_status)
    location_set = location.add_parser("set", help="select a country and converge via ConvergenceExecutor")
    location_set.add_argument("country", help="ISO 3166-1 alpha-2 country code (see location list)")
    location_set.add_argument("--stage", action="store_true", help="persist country without converging immediately")
    location_set.set_defaults(func=_pkg().cmd_location_set)
    location_coords = location.add_parser("set-coords", help="persist and publish GNSS latitude/longitude")
    location_coords.add_argument("latitude", type=float)
    location_coords.add_argument("longitude", type=float)
    location_coords.add_argument("--altitude", type=float, default=0.0, metavar="METERS")
    location_coords.add_argument("--accuracy", type=float, default=5.0, metavar="METERS")
    location_coords.set_defaults(func=_pkg().cmd_location_set_coords)

    s = sub.add_parser("proxy", help="manage the fail-closed transparent global proxy (no credentials in argv)")
    proxy = s.add_subparsers(required=True)
    proxy_status = proxy.add_parser("status", help="show redacted proxy status")
    proxy_status.add_argument("--check", action="store_true")
    proxy_status.set_defaults(func=_pkg().cmd_proxy_status)

    proxy_set = proxy.add_parser(
        "set",
        help="configure proxy from a mode-0600 FILE, --stdin, or --prompt (auto-infers endpoint/subscription/uri_list/clash)",
    )
    proxy_set.add_argument("file", nargs="?", metavar="FILE", help="regular, owner-only mode-0600 source file")
    proxy_set.add_argument("--stdin", action="store_true", help="read at most 1 MiB from stdin")
    proxy_set.add_argument("--prompt", action="store_true", help="read one source without terminal echo")
    proxy_set.add_argument("--source-file", metavar="FILE", help="alias for positional mode-0600 FILE")
    proxy_set.add_argument("--kind", choices=["endpoint", "uri_list", "clash", "subscription"])
    proxy_set.add_argument("--name", help="desired node name")
    proxy_set.add_argument("--udp", action=argparse.BooleanOptionalAction, default=True)
    proxy_set.add_argument("--ipv6", action=argparse.BooleanOptionalAction, default=True)
    proxy_set.add_argument("--allow-insecure-http", action="store_true")
    proxy_set.add_argument("--enable", action=argparse.BooleanOptionalAction, default=True)
    proxy_set.set_defaults(func=_pkg().cmd_proxy_set)

    proxy.add_parser("on", help="enable the configured proxy").set_defaults(func=_pkg().cmd_proxy_enabled, proxy_enabled=True)
    proxy.add_parser("off", help="disable proxying while keeping the source").set_defaults(func=_pkg().cmd_proxy_enabled, proxy_enabled=False)
    proxy_clear = proxy.add_parser("clear", help="disable and clear the configured proxy source")
    proxy_clear.add_argument("--discard-unreadable-state", action="store_true")
    proxy_clear.set_defaults(func=_pkg().cmd_proxy_clear)
    proxy.add_parser("list", help="list observed proxy nodes").set_defaults(func=_pkg().cmd_proxy_list)
    proxy_select = proxy.add_parser("select", help="select an observed proxy node")
    proxy_select.add_argument("name", metavar="NAME")
    proxy_select.set_defaults(func=_pkg().cmd_proxy_select)
    proxy_export = proxy.add_parser("export", help="atomically export proxy source to a mode-0600 file")
    proxy_export.add_argument("--out", required=True, metavar="FILE")
    proxy_export.set_defaults(func=_pkg().cmd_proxy_export)

    s = sub.add_parser("camera", help="configure virtual camera media")
    camera = s.add_subparsers(required=True)
    camera_status = camera.add_parser("status")
    camera_status.add_argument("--check", action="store_true")
    camera_status.set_defaults(func=_pkg().cmd_camera_status)
    camera_set = camera.add_parser("set")
    camera_set.add_argument("kind", choices=["photo", "video"])
    camera_set.add_argument("file", metavar="FILE")
    camera_set.set_defaults(func=_pkg().cmd_camera_set)
    camera_mode = camera.add_parser("mode")
    camera_mode.add_argument("mode", choices=["naturalized", "faithful"])
    camera_mode.set_defaults(func=_pkg().cmd_camera_mode)
    camera_clear = camera.add_parser("clear")
    camera_clear.add_argument("kind", choices=["photo", "video", "all"])
    camera_clear.set_defaults(func=_pkg().cmd_camera_clear)

    s = sub.add_parser("google-services", help="manage the optional pinned Google Mobile Services runtime")
    google = s.add_subparsers(required=True)
    google_import = google.add_parser("import-mindthegapps")
    google_import.add_argument("archive")
    google_import.add_argument("certificate")
    google_import.set_defaults(func=_pkg().cmd_google_services_import)
    google_import_microg = google.add_parser("import-microg")
    google_import_microg.add_argument("gmscore")
    google_import_microg.add_argument("gsfproxy")
    google_import_microg.set_defaults(func=_pkg().cmd_google_services_import_microg)
    google.add_parser("releases").set_defaults(func=_pkg().cmd_google_services_registry)
    google_status = google.add_parser("status")
    google_status.add_argument("--require-runtime", action="store_true")
    google_status.set_defaults(func=_pkg().cmd_google_services_status)
    google.add_parser("rollback-store").set_defaults(func=_pkg().cmd_google_services_rollback_store)
    google_enable = google.add_parser("enable")
    google_enable.add_argument("--release", default=MICROG_PLAY_RELEASE, choices=list(registered_releases(selectable_only=True)))
    google_enable.set_defaults(func=_pkg().cmd_google_services_enable)
    google.add_parser("disable").set_defaults(func=_pkg().cmd_google_services_disable)

    # ------------------------------------------------------------------
    # Apps, UI, input, screenshots & automation
    # ------------------------------------------------------------------
    s = sub.add_parser("app", help="manage Android applications (excluding control daemon)")
    app = s.add_subparsers(dest="app_action", required=True)
    ai = app.add_parser("install")
    ai.add_argument("path")
    ai.add_argument("--split", action="append", default=[], dest="splits", metavar="APK")
    ai.add_argument("--no-replace", action="store_true")
    ai.add_argument("--grant-permissions", action="store_true")
    ai.set_defaults(func=_pkg().cmd_app_install)
    au = app.add_parser("uninstall")
    au.add_argument("package")
    au.add_argument("--keep-data", action="store_true")
    au.set_defaults(func=_pkg().cmd_app_uninstall)
    al = app.add_parser("launch", help="launch a package or package/.Activity component")
    al.add_argument("component", metavar="TARGET")
    al.add_argument("--wait", action="store_true")
    al.add_argument("--debug", action="store_true")
    al.set_defaults(func=_pkg().cmd_app_launch)
    alist = app.add_parser("list")
    alist_scope = alist.add_mutually_exclusive_group()
    alist_scope.add_argument("--third-party", action="store_true")
    alist_scope.add_argument("--system", action="store_true")
    alist.set_defaults(func=_pkg().cmd_app_list)
    ainfo = app.add_parser("info")
    ainfo.add_argument("package")
    ainfo.set_defaults(func=_pkg().cmd_app_info)
    aclear = app.add_parser("clear")
    aclear.add_argument("package")
    aclear.set_defaults(func=_pkg().cmd_app_clear)
    astop = app.add_parser("stop")
    astop.add_argument("package")
    astop.set_defaults(func=_pkg().cmd_app_stop)
    agrant = app.add_parser("grant")
    agrant.add_argument("package")
    agrant.add_argument("permission")
    agrant.set_defaults(func=_pkg().cmd_app_grant)
    arevoke = app.add_parser("revoke")
    arevoke.add_argument("package")
    arevoke.add_argument("permission")
    arevoke.set_defaults(func=_pkg().cmd_app_revoke)

    s = sub.add_parser("screenshot", help="capture the screen to a private host file")
    s.add_argument("--out", required=True, metavar="FILE")
    s.add_argument("--max-size", type=int, default=1080, metavar="PIXELS")
    s.add_argument("--format", choices=("png", "jpeg"), default="png")
    s.add_argument("--quality", type=int, default=85)
    s.set_defaults(func=_pkg().cmd_screenshot)

    s = sub.add_parser("ui", help="inspect or interact with UI nodes")
    ui = s.add_subparsers(required=True)
    ui.add_parser("dump").set_defaults(func=_pkg().cmd_ui_dump)
    for action, op in (("find", "find"), ("tap", "tap"), ("text", "inputText"), ("wait", "waitFor")):
        command = ui.add_parser(action)
        command.set_defaults(func=_pkg().cmd_ui_action, ui_op=op)
        if action == "text":
            command.add_argument("input_text", metavar="TEXT")
        if action == "wait":
            command.add_argument("--timeout-ms", type=int, default=5000)
        for attr in _pkg()._UI_SELECTOR_FIELDS:
            command.add_argument(
                "--" + attr.replace("_", "-"),
                dest="selector_" + attr,
                type=int if attr == "index" else str,
            )

    s = sub.add_parser("input", help="low-level touch and key injection")
    inp = s.add_subparsers(required=True)
    it = inp.add_parser("tap")
    it.add_argument("x", type=int)
    it.add_argument("y", type=int)
    it.set_defaults(func=_pkg().cmd_input_tap)
    isw = inp.add_parser("swipe")
    isw.add_argument("x1", type=int)
    isw.add_argument("y1", type=int)
    isw.add_argument("x2", type=int)
    isw.add_argument("y2", type=int)
    isw.add_argument("duration_ms", type=int, nargs="?", default=300)
    isw.set_defaults(func=_pkg().cmd_input_swipe)
    il = inp.add_parser("longpress")
    il.add_argument("x", type=int)
    il.add_argument("y", type=int)
    il.add_argument("duration_ms", type=int, nargs="?", default=800)
    il.set_defaults(func=_pkg().cmd_input_longpress)
    ip = inp.add_parser("pinch")
    ip.add_argument("cx", type=int)
    ip.add_argument("cy", type=int)
    ip.add_argument("start_radius", type=int)
    ip.add_argument("end_radius", type=int)
    ip.add_argument("duration_ms", type=int, nargs="?", default=400)
    ip.set_defaults(func=_pkg().cmd_input_pinch)
    ik = inp.add_parser("key")
    ik.add_argument("key_code", type=_pkg()._input_key_code, metavar="KEY", help=", ".join(_pkg()._INPUT_KEY_CODES))
    ik.set_defaults(func=_pkg().cmd_input_key)
    itext = inp.add_parser("text")
    itext.add_argument("text")
    itext.set_defaults(func=_pkg().cmd_input_text)

    s = sub.add_parser("automation", help="asynchronous restricted JS automation jobs")
    job = s.add_subparsers(dest="job_action", required=True)
    s.set_defaults(func=_pkg().cmd_automation_job)
    jstart = job.add_parser("start", help="start a bounded async JS automation job")
    jstart.add_argument("script", metavar="SCRIPT")
    jstart.add_argument("--name")
    jstart.add_argument("--timeout-ms", type=int, default=1800000)
    job.add_parser("list", help="list automation jobs")
    for action in ("status", "cancel"):
        job.add_parser(action).add_argument("job_id", metavar="JOB_ID")

    # ------------------------------------------------------------------
    # Debugging, security inspection, network & privileged utilities
    # ------------------------------------------------------------------
    s = sub.add_parser("inspect", help="reversible security inspection session and system CA overlay")
    insp_sub = s.add_subparsers(dest="inspect_action", required=True)
    insp_sub.add_parser("status").set_defaults(func=_pkg().cmd_inspect)
    icai = insp_sub.add_parser("ca-install")
    icai.add_argument("cert", metavar="CERT.pem")
    icai.add_argument("--no-propagate", action="store_true")
    icai.set_defaults(func=_pkg().cmd_inspect)
    insp_sub.add_parser("ca-list").set_defaults(func=_pkg().cmd_inspect)
    icac = insp_sub.add_parser("ca-clear")
    icac.add_argument("--cert", default=None, metavar="ID_OR_SHA256")
    icac.add_argument("--restart", action="store_true")
    icac.set_defaults(func=_pkg().cmd_inspect)
    insp_sub.add_parser("cleanup").set_defaults(func=_pkg().cmd_inspect)

    s = sub.add_parser("frida", help="explicit opt-in Frida inspection lifecycle")
    fr = s.add_subparsers(required=True)
    fi = fr.add_parser("install", help="download or deploy frida-server (--from-file for local binary)")
    fi.add_argument("--from-file", metavar="PATH", help="deploy an existing local frida-server binary instead of downloading")
    fi.add_argument("--version", default="latest")
    fi.add_argument("--arch", default="android-arm64")
    fi.add_argument("--out-dir")
    fi.add_argument("--remote-path", default="/data/system/.core/svc.bin")
    fi.set_defaults(func=_pkg().cmd_frida_install)
    fls = fr.add_parser("load-script")
    fls.add_argument("package")
    fls.add_argument("script")
    fls.add_argument("--spawn", action="store_true")
    fls.add_argument("--oneshot", action="store_true")
    fls.set_defaults(func=_pkg().cmd_frida_load_script)
    fs = fr.add_parser("start")
    fs.add_argument("--port", type=int, default=None)
    fs.add_argument("--random-port", action="store_true")
    fs.add_argument("--no-forward", dest="host_forward", action="store_false", default=True)
    fs.set_defaults(func=_pkg().cmd_frida_start)
    fst = fr.add_parser("stop")
    fst.add_argument("--restart", action="store_true")
    fst.set_defaults(func=_pkg().cmd_frida_stop)
    fr.add_parser("status").set_defaults(func=_pkg().cmd_frida_status)

    s = sub.add_parser("capture", help="zero-footprint host-side packet capture (PCAP)")
    cap_sub = s.add_subparsers(dest="capture_action", required=True)
    cstart = cap_sub.add_parser("start")
    cstart.add_argument("--bpf", default=None)
    cstart.add_argument("--filter", default=None)
    cstart.add_argument("--duration-sec", type=int, default=60)
    cstart.add_argument("--max-mb", type=int, default=64)
    cstart.add_argument("--interface", default="auto")
    cstart.set_defaults(func=_pkg().cmd_capture)
    cstop = cap_sub.add_parser("stop")
    cstop.add_argument("--capture-id", default=None)
    cstop.add_argument("--out", metavar="FILE.pcap", default=None)
    cstop.add_argument("--purge", action="store_true")
    cstop.add_argument("--keep-engine", action="store_true")
    cstop.set_defaults(func=_pkg().cmd_capture)
    cap_sub.add_parser("status").set_defaults(func=_pkg().cmd_capture)
    cpurge = cap_sub.add_parser("purge")
    cpurge.add_argument("--capture-id", default=None)
    cpurge.set_defaults(func=_pkg().cmd_capture)

    s = sub.add_parser("logcat", help="read bounded Android logcat or stream with --follow")
    s.add_argument("--package", metavar="PKG")
    s.add_argument("--tag", metavar="TAG")
    s.add_argument("--level", choices=_LOGCAT_LEVELS, default="V")
    s.add_argument("--lines", type=int, default=200)
    s.add_argument("--follow", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_pkg().cmd_logcat)

    s = sub.add_parser(
        "net-shape",
        aliases=["network"],
        help="host-side tc netem network conditioning profiles (zero guest footprint)",
    )
    net_sub = s.add_subparsers(dest="network_action", required=True)
    nprof = net_sub.add_parser("profile")
    nprof.add_argument("profile", choices=_pkg()._NETWORK_PROFILE_CHOICES)
    nprof.add_argument("--delay-ms", type=int, default=None)
    nprof.add_argument("--jitter-ms", type=int, default=None)
    nprof.add_argument("--loss-pct", type=float, default=None)
    nprof.add_argument("--rate-kbps", type=int, default=None)
    nprof.add_argument("--burst-bytes", type=int, default=None)
    nprof.add_argument("--tbf-latency-ms", type=int, default=None)
    nprof.add_argument("--offline", action="store_true")
    nprof.add_argument("--interface", default="auto")
    nprof.set_defaults(func=_pkg().cmd_network)
    nstat = net_sub.add_parser("status")
    nstat.add_argument("--interface", default="auto")
    nstat.set_defaults(func=_pkg().cmd_network)
    nclr = net_sub.add_parser("clear")
    nclr.add_argument("--interface", default="auto")
    nclr.set_defaults(func=_pkg().cmd_network)
    net_sub.add_parser("reconcile").set_defaults(func=_pkg().cmd_network)

    s = sub.add_parser("port", help="manage persistent instance-scoped ADB port forwards and reverses")
    port_sub = s.add_subparsers(dest="port_action", required=True)
    pf = port_sub.add_parser("forward")
    pf.add_argument("local_port", type=int, metavar="LOCAL_PORT")
    pf.add_argument("remote", metavar="REMOTE")
    pf.add_argument("--rebind", action="store_true")
    pf.set_defaults(func=_pkg().cmd_port)
    pr = port_sub.add_parser("reverse")
    pr.add_argument("guest_port", type=int, metavar="GUEST_PORT")
    pr.add_argument("host_port", metavar="HOST_PORT")
    pr.add_argument("--rebind", action="store_true")
    pr.set_defaults(func=_pkg().cmd_port)
    prem = port_sub.add_parser("remove")
    prem.add_argument("direction", choices=("forward", "reverse"))
    prem.add_argument("port", type=int)
    prem.set_defaults(func=_pkg().cmd_port)
    port_sub.add_parser("list").set_defaults(func=_pkg().cmd_port)
    pclear = port_sub.add_parser("clear")
    pclear_scope = pclear.add_mutually_exclusive_group()
    pclear_scope.add_argument("--forwards-only", action="store_true")
    pclear_scope.add_argument("--reverse-only", action="store_true")
    pclear.set_defaults(func=_pkg().cmd_port)
    port_sub.add_parser("reconcile").set_defaults(func=_pkg().cmd_port)

    s = sub.add_parser("jdwp", help="manage JDWP debug app configuration and debugger sessions")
    jdwp_sub = s.add_subparsers(dest="jdwp_action", required=True)
    jdwp_sub.add_parser("list").set_defaults(func=_pkg().cmd_jdwp)
    jset = jdwp_sub.add_parser("set", aliases=["set-debug-app"])
    jset.add_argument("package")
    jset.add_argument("--no-wait", action="store_true")
    jset.add_argument("--persistent", action="store_true")
    jset.set_defaults(func=_pkg().cmd_jdwp)
    jdwp_sub.add_parser("clear", aliases=["clear-debug-app"]).set_defaults(func=_pkg().cmd_jdwp)
    jatt = jdwp_sub.add_parser("attach")
    jatt.add_argument("target", metavar="PACKAGE_OR_PID")
    jatt.add_argument("--local-port", type=int, required=True, metavar="PORT")
    jatt.add_argument("--wait", action="store_true")
    jatt.set_defaults(func=_pkg().cmd_jdwp)
    jdet = jdwp_sub.add_parser("detach")
    jdet.add_argument("--session-id")
    jdet.add_argument("--local-port", type=int)
    jdet.add_argument("--keep-debug-app", action="store_true")
    jdet.set_defaults(func=_pkg().cmd_jdwp)


    s = sub.add_parser("root", help="token-gated root helper status and shell commands")
    root_sub = s.add_subparsers(required=True)
    root_sub.add_parser("status").set_defaults(func=_pkg().cmd_root_status)
    re_cmd = root_sub.add_parser("exec")
    re_cmd.add_argument("command", nargs=argparse.REMAINDER)
    re_cmd.set_defaults(func=_pkg().cmd_root_exec)

    s = sub.add_parser("adb", help="run adb against the selected instance (interactive TTY passthrough for shell)")
    s.add_argument("-i", "--interactive", action="store_true", help="attach terminal stdio directly without timeout")
    s.add_argument("adb_args", nargs=argparse.REMAINDER)
    s.set_defaults(func=_pkg().cmd_adb)

    s = sub.add_parser("logs", help="collect Docker/ADB runtime logs")
    s.add_argument("--out-dir")
    s.set_defaults(func=_pkg().cmd_logs)

    s = sub.add_parser("gc", help="reclaim unreferenced build objects, derived images, temp dirs, and retained backups")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--keep-images", type=int, default=2)
    s.add_argument("--include-fstrim", action="store_true")
    s.add_argument("--prune-backups", action="store_true", help="also prune retained snapshot rollback backups")
    s.set_defaults(func=_pkg().cmd_gc)

    # ------------------------------------------------------------------
    # Single-entry MCP & Remote Service
    # ------------------------------------------------------------------
    s = sub.add_parser("mcp", help="local stdio MCP server and client configuration")
    mcp_sub = s.add_subparsers(dest="mcp_command", required=True)
    mcp_sub.add_parser("serve", help="run the local stdio MCP server").set_defaults(func=_pkg().cmd_mcp_serve)
    mcp_cfg = mcp_sub.add_parser("config", help="print ready-to-paste MCP client configuration")
    mcp_cfg.add_argument("--portable", action="store_true", help="emit portable command name without absolute project paths")
    mcp_cfg.set_defaults(func=_pkg().cmd_mcp_config)

    s = sub.add_parser("service", help="remote Streamable HTTP MCP / Workbench service and token management")
    s.add_argument("service_args", nargs=argparse.REMAINDER)
    s.set_defaults(func=_pkg().cmd_service)

    # ------------------------------------------------------------------
    # Internal maintenance & contributor plumbing (maint)
    # ------------------------------------------------------------------
    s = sub.add_parser("maint", help="internal build, release, and low-level plumbing commands")
    maint = s.add_subparsers(dest="maint_command", required=True)

    mb = maint.add_parser("build", help="build daemon APK, HALs, and native helpers (all 24 targets)")
    bsub = mb.add_subparsers(required=True)
    bsub.add_parser("list", help="list all registered build targets").set_defaults(func=_pkg().cmd_build_list)
    for target in ALL_TARGETS:
        alias = _pkg()._target_cli_alias(target)
        aliases = [alias] if alias != target else []
        bt = bsub.add_parser(target, aliases=aliases)
        bt.set_defaults(
            artifact_target=target,
            artifact_force=target == "keymint",
            func=_pkg().cmd_build_target,
        )
    build_all = bsub.add_parser("all")
    build_all.add_argument("--force", action="store_true")
    build_all.set_defaults(func=_pkg().cmd_build_all)

    ms = maint.add_parser("start", help="start container without full convergence")
    ms.add_argument("--dry-run", action="store_true")
    ms.add_argument("--no-wait", action="store_true")
    ms.add_argument("--start-colima", action="store_true")
    ms.add_argument("--install-daemon")
    ms.add_argument("--no-adb-root", action="store_true")
    ms.add_argument("--skip-preflight", action="store_true")
    ms.add_argument("--recreate", action="store_true")
    ms.set_defaults(func=_pkg().cmd_start)

    md = maint.add_parser("daemon", help="low-level daemon control-plane helpers")
    dsub = md.add_subparsers(required=True)
    dsub.add_parser("health").set_defaults(func=_pkg().cmd_daemon_health)
    di = dsub.add_parser("install")
    di.add_argument("apk")
    di.set_defaults(func=_pkg().cmd_daemon_install)
    dsub.add_parser("ensure").set_defaults(func=_pkg().cmd_daemon_ensure)

    mri = maint.add_parser("runtime-build-image", help="build custom redroid Docker image")
    mri.add_argument("--image")
    mri.add_argument("--dry-run", action="store_true")
    mri.set_defaults(func=_pkg().cmd_runtime_build_image)

    mrc = maint.add_parser("runtime-context", help="create custom redroid Docker build context")
    mrc.add_argument("--image")
    mrc.set_defaults(func=_pkg().cmd_runtime_context)

    maint.add_parser("make-rootfs", help="refresh ext4 rootfs+data loop images").set_defaults(func=_pkg().cmd_make_rootfs)

    mlb = maint.add_parser("linux-binderfs", help="setup Linux binderfs devices")
    mlb.add_argument("--dry-run", action="store_true")
    mlb.set_defaults(func=_pkg().cmd_linux_binderfs)

    mvr = maint.add_parser("verify-release", help="verify a Xenoid release archive")
    mvr.add_argument("archive")
    mvr.set_defaults(func=_pkg().cmd_verify_release)

    mpr = maint.add_parser("package-release", help="package transferable Xenoid release archive")
    mpr.add_argument("--version", default=__version__)
    mpr.set_defaults(func=_pkg().cmd_package_release)

    mprof = maint.add_parser("profile", help="native profile helper operations")
    prof = mprof.add_subparsers(required=True)
    pd = prof.add_parser("deploy-helper")
    pd.add_argument("path")
    pd.add_argument("--remote-path", default="/data/local/tmp/xenoid-profile-helper")
    pd.set_defaults(func=_pkg().cmd_profile_deploy_helper)
    prof.add_parser("status").set_defaults(func=_pkg().cmd_profile_helper_status)
    prof.add_parser("env").set_defaults(func=_pkg().cmd_profile_helper_env)
    prof.add_parser("dump").set_defaults(func=_pkg().cmd_profile_helper_dump)

    mhid = maint.add_parser("hide", help="environment hiding helper and policy operations")
    hid = mhid.add_subparsers(required=True)
    hd = hid.add_parser("deploy")
    hd.add_argument("path", nargs="?", default="native/xenoid-hide/xenoid-hide-helper")
    hd.add_argument("--remote-path", default="/data/local/tmp/xenoid-hide-helper")
    hd.set_defaults(func=_pkg().cmd_hide_deploy)
    hid.add_parser("status").set_defaults(func=_pkg().cmd_hide_status)
    hid.add_parser("overlay-status").set_defaults(func=_pkg().cmd_hide_overlay_status)
    hid.add_parser("cleanup-overlay").set_defaults(func=_pkg().cmd_hide_cleanup_overlay)
    ha = hid.add_parser("apply")
    ha.add_argument("policy", nargs="?")
    ha.set_defaults(func=_pkg().cmd_hide_apply)

    meb = maint.add_parser("ebpf", help="engine-host shared kmod/eBPF protection")
    eb = meb.add_subparsers(required=True)
    eb.add_parser("build").set_defaults(func=_pkg().cmd_ebpf_build)
    eb.add_parser("load").set_defaults(func=_pkg().cmd_ebpf_action, ebpf_action="load")
    eb.add_parser("status").set_defaults(func=_pkg().cmd_ebpf_action, ebpf_action="status")
    eb.add_parser("smoke").set_defaults(func=_pkg().cmd_ebpf_action, ebpf_action="smoke")
    eb_unload = eb.add_parser("unload")
    eb_unload.add_argument("--maintenance", action="store_true")
    eb_unload.set_defaults(func=_pkg().cmd_ebpf_action, ebpf_action="unload")

    mnet = maint.add_parser("netctl", help="low-level rtnetlink network identity helper")
    net = mnet.add_subparsers(required=True)
    nd = net.add_parser("deploy")
    nd.add_argument("path", nargs="?", default="native/xenoid-netctl/xenoid-netctl-arm64")
    nd.add_argument("--remote-path", default="/data/local/tmp/xenoid-netctl")
    nd.set_defaults(func=_pkg().cmd_netctl_deploy)
    ns = net.add_parser("status")
    ns.add_argument("--ifname", default="rmnet_data0")
    ns.set_defaults(func=_pkg().cmd_netctl_status)
    nm = net.add_parser("set-mac")
    nm.add_argument("mac")
    nm.add_argument("--ifname", default="rmnet_data0")
    nm.set_defaults(func=_pkg().cmd_netctl_set_mac)

    mprec = maint.add_parser("proxy-reconcile", help="reconcile persisted proxy desired state")
    mprec.set_defaults(func=_pkg().cmd_proxy_reconcile)
    mpprep = maint.add_parser("proxy-prepare", help="prepare digest-pinned proxy engine asset on Docker host")
    mpprep.add_argument("--asset", metavar="FILE")
    mpprep.set_defaults(func=_pkg().cmd_proxy_prepare)
    maint.add_parser("camera-apply", help="reconcile persisted camera state").set_defaults(func=_pkg().cmd_camera_apply)
    mloc = maint.add_parser("location-apply", help="converge persisted location identity")
    mloc.add_argument("--default")
    mloc.set_defaults(func=_pkg().cmd_location_apply)
    minp = maint.add_parser("input-deploy", help="deploy native input helper")
    minp.add_argument("path")
    minp.add_argument("--remote-path", default="/data/local/tmp/xenoid-input")
    minp.set_defaults(func=_pkg().cmd_input_deploy)
    maint.add_parser("storage-prune-backups", help="prune retained snapshot rollback backups").set_defaults(func=_pkg().cmd_prune_backups)

    return p


_READ_ONLY_INSTANCE_COMMANDS = frozenset({
    "cmd_doctor",
    "cmd_bugreport",
    "cmd_config_show",
    "cmd_google_services_status",
    "cmd_google_services_registry",
    "cmd_logs",
    "cmd_view",
    "cmd_screenshot",
    "cmd_ui_dump",
    "cmd_status",
    "cmd_daemon_health",
    "cmd_location_list",
    "cmd_location_status",
    "cmd_hide_overlay_status",
    "cmd_mcp_config",
    "cmd_build_list",
    "cmd_app_list",
    "cmd_app_info",
    "cmd_logcat",
})


def _command_mutates_instance(args: argparse.Namespace) -> bool:
    """Fail closed: every resolved command is serialized unless proven read-only."""

    if not hasattr(args, "context"):
        return False
    handler_name = getattr(getattr(args, "func", None), "__name__", "")
    if handler_name in _pkg()._READ_ONLY_INSTANCE_COMMANDS:
        return False
    if handler_name == "cmd_ui_action" and args.ui_op in _pkg()._UI_READ_ACTIONS:
        return False
    if handler_name == "cmd_automation_job" and args.job_action in {"list", "status"}:
        return False
    if handler_name == "cmd_snapshot" and args.snapshot_action == "list":
        return False
    if handler_name == "cmd_port" and args.port_action == "list":
        return False
    if handler_name == "cmd_jdwp" and args.jdwp_action == "list":
        return False
    if handler_name == "cmd_network" and args.network_action == "status":
        return False
    if handler_name == "cmd_capture" and args.capture_action == "status":
        return False
    if handler_name == "cmd_inspect" and args.inspect_action in {"status", "ca-list"}:
        return False
    if handler_name == "cmd_gc":
        return False
    if handler_name in {"cmd_up", "cmd_delete"} and bool(getattr(args, "dry_run", False)):
        return False
    if handler_name in {"cmd_proxy_status", "cmd_device_keybox_status"} and not getattr(
        args, "check", False
    ):
        return False
    if (
        handler_name == "cmd_ebpf_action"
        and getattr(args, "ebpf_action", None) in {"status", "smoke"}
    ):
        return False
    return True


def _refresh_instance_under_lock(args: argparse.Namespace) -> None:
    initial_id = args.context.instance_id
    context, config, lease = resolve_instance(
        args.instance_name,
        project_root=args.project_root,
    )
    expected_id = _pkg().os.environ.get(EXPECTED_INSTANCE_ID_ENV) or initial_id
    if context.instance_id != initial_id or context.instance_id != expected_id:
        raise InstanceError(
            "instance_identity_mismatch",
            "instance identity changed during an operation",
        )
    args.context, args.config, args.lease = context, config, lease


def _reject_unrelated_regeneration_mutation(args: argparse.Namespace) -> Optional[dict[str, Any]]:
    handler = getattr(getattr(args, "func", None), "__name__", "")
    if handler in {"cmd_up", "cmd_device_regenerate", "cmd_delete"}:
        return None
    try:
        state = _pkg().RegenerationJournal(args.context).load()
    except IdentityError as exc:
        # Legacy/malformed journals still produce the canonical v3 envelope
        # for unrelated mutators, not a bare identity error.
        return _pkg()._regeneration_exception_result(args.context, exc)
    if state is None:
        return None
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "error": "device_regeneration_pending",
        "phase": state["phase"],
        "transactionId": state["transactionId"],
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = _pkg().build_parser()
    args = parser.parse_args(argv)
    try:
        args.project_root = resolve_project_root()
        if args.top_command == "instance" and getattr(args, "instance_command", None) == "delete":
            args.instance_name = select_instance_name(args.name)
        else:
            args.instance_name = select_instance_name(args.instance)
        unresolved = args.top_command in {
            "console",
            "fleet",
            "gc",
            "init",
            "install-runtime",
            "mcp",
            "service",
            "setup",
        }
        if args.top_command == "maint" and getattr(args, "maint_command", None) in {
            "build",
            "package-release",
            "verify-release",
        }:
            unresolved = True
        if args.top_command == "instance" and getattr(args, "instance_command", None) in {
            "list",
            "create",
            "clone",
        }:
            unresolved = True
        if not unresolved:
            args.context, args.config, args.lease = resolve_instance(
                args.instance_name,
                project_root=args.project_root,
            )
        expected_instance_id = _pkg().os.environ.get(EXPECTED_INSTANCE_ID_ENV)
        if expected_instance_id:
            expected_context = (
                args.context
                if hasattr(args, "context")
                else resolve_instance(
                    args.instance_name,
                    project_root=args.project_root,
                )[0]
            )
            if expected_context.instance_id != expected_instance_id:
                raise InstanceError(
                    "instance_identity_mismatch",
                    "instance identity changed during an operation",
                )
        if _pkg()._command_mutates_instance(args):
            with _pkg().cli_operation_lock(args):
                _pkg()._refresh_instance_under_lock(args)
                args._operation_lock_held = True
                blocked = _pkg()._reject_unrelated_regeneration_mutation(args)
                if blocked is not None:
                    _pkg().emit_result(blocked, args)
                    return 1
                if not bool(getattr(args, "dry_run", False)):
                    manager = _pkg().runtime(args)
                    is_prune_backups = (
                        args.top_command == "maint"
                        and getattr(args, "maint_command", None) == "storage-prune-backups"
                    )
                    if args.top_command not in {"up", "snapshot"} and not is_prune_backups:
                        _pkg().SnapshotStore.assert_runtime_mutation_allowed(manager)
                    manager.migrate_legacy_token_state()
                return int(args.func(args))
        return int(args.func(args))
    except InstanceError as exc:
        _pkg().emit_result(exc.as_dict(), args)
        return 1
