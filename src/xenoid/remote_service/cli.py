# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import json
import os
import ssl
import stat
import subprocess
import sys
import webbrowser
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Optional, Sequence, Union

from ..config import (
    INSTANCE_NAME_RE,
    InstanceError,
    resolve_project_root,
)
from ..util import which
from .application import ServiceApplication
from .auth import AccessStore, ServiceError
from .constants import (
    DEFAULT_CONSOLE_MAX_CONCURRENCY,
    DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_STREAMS,
    DEFAULT_REQUESTS_PER_MINUTE,
    MAX_REQUEST_BYTES,
    PROTOCOL_VERSION,
    _KNOWN_SCOPES,
    _pkg_attr,
)
from .http_server import (
    _is_loopback_bind,
    _normalize_allowed_host,
    _normalize_origin,
    create_server,
    loopback_web_allowlists,
)


def _private_tls_key(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise ServiceError("tls_key_unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise ServiceError("tls_key_permissions_invalid")


def _serve(args: argparse.Namespace, project_root: Path) -> int:
    tls_enabled = bool(args.tls_cert or args.tls_key)
    enable_web_ui = bool(getattr(args, "enable_web_ui", False))
    insecure_remote = bool(
        not _is_loopback_bind(args.bind)
        and not tls_enabled
        and args.allow_insecure_http
    )
    if tls_enabled and not (args.tls_cert and args.tls_key):
        raise ServiceError("tls_configuration_invalid")
    if not _is_loopback_bind(args.bind) and not tls_enabled and not insecure_remote:
        raise ServiceError("tls_required_for_remote_bind")
    if not args.allow_host:
        if not _is_loopback_bind(args.bind):
            raise ServiceError("allowed_host_required")
        args.allow_host = ["127.0.0.1", "localhost", "[::1]"]
    allowed_origins = list(args.allow_origin or [])
    if (
        enable_web_ui
        and _is_loopback_bind(args.bind)
        and not allowed_origins
        and 1 <= args.port <= 65535
    ):
        _, allowed_origins = _pkg_attr(
            "loopback_web_allowlists", loopback_web_allowlists
        )(args.bind, args.port, tls=tls_enabled)
    application = _pkg_attr("ServiceApplication", ServiceApplication)(project_root)
    if not application.access.has_grants():
        raise ServiceError("access_token_required")
    effective_max_concurrency = (
        args.max_concurrency
        if getattr(args, "max_concurrency", None) is not None
        else (
            DEFAULT_CONSOLE_MAX_CONCURRENCY
            if enable_web_ui
            else DEFAULT_MAX_CONCURRENCY
        )
    )
    effective_rpm = (
        args.requests_per_minute
        if getattr(args, "requests_per_minute", None) is not None
        else (
            DEFAULT_CONSOLE_REQUESTS_PER_MINUTE
            if enable_web_ui
            else DEFAULT_REQUESTS_PER_MINUTE
        )
    )
    server_kwargs: dict[str, Any] = {
        "bind": args.bind,
        "port": args.port,
        "allowed_origins": allowed_origins,
        "allowed_hosts": args.allow_host,
        "max_request_bytes": args.max_request_bytes,
        "request_timeout_seconds": args.request_timeout,
        "max_concurrency": effective_max_concurrency,
        "requests_per_minute": effective_rpm,
        "verbose": args.verbose,
    }
    max_streams = getattr(args, "max_streams", None)
    if max_streams is not None:
        server_kwargs["max_streams"] = max_streams
    if enable_web_ui:
        server_kwargs["enable_web_ui"] = True
    server = _pkg_attr("create_server", create_server)(application, **server_kwargs)
    scheme = "https" if tls_enabled else "http"
    if tls_enabled:
        key_path = Path(args.tls_key).expanduser().resolve()
        cert_path = Path(args.tls_cert).expanduser().resolve()
        _private_tls_key(key_path)
        if not cert_path.is_file():
            raise ServiceError("tls_certificate_unavailable")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.tls_context = context
    address = server.server_address
    startup = {
        "ok": True,
        "service": "xenoid",
        "listen": f"{scheme}://{address[0]}:{address[1]}/mcp",
        "protocolVersion": PROTOCOL_VERSION,
        "transportSecurity": (
            "tls" if tls_enabled else "insecure-http" if insecure_remote else "loopback"
        ),
    }
    if enable_web_ui:
        startup["webConsole"] = f"{scheme}://{address[0]}:{address[1]}/"
    if insecure_remote:
        startup["warning"] = (
            "Bearer tokens and MCP traffic are unencrypted; use only on an "
            "explicitly trusted temporary network"
        )
    sys.stderr.write(json.dumps(startup, sort_keys=True) + "\n")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _copy_secret_to_clipboard(secret: str) -> bool:
    """Copy a secret via stdin only (never argv, URL, or disk)."""
    candidates: list[list[str]] = []
    if sys.platform == "darwin":
        pbcopy = which("pbcopy")
        if pbcopy:
            candidates.append([pbcopy])
    else:
        for cmd in (
            ["wl-copy"],
            ["xclip", "-selection", "clipboard"],
            ["xsel", "--clipboard", "--input"],
        ):
            exe = which(cmd[0])
            if exe:
                candidates.append([exe, *cmd[1:]])
    for cmd in candidates:
        try:
            proc = subprocess.run(
                cmd,
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            continue
    return False


def serve_console(
    project_root: Union[str, Path],
    *,
    bind: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
    state_home: Optional[Path] = None,
    scopes: Sequence[str] = ("read", "control", "inspect", "admin"),
    token_name: str = "console-session",
    instance: Optional[str] = None,
    copy_token: bool = False,
    human: bool = False,
    max_request_bytes: int = MAX_REQUEST_BYTES,
    request_timeout_seconds: int = 30,
    max_concurrency: int = DEFAULT_CONSOLE_MAX_CONCURRENCY,
    requests_per_minute: int = DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
    max_streams: int = DEFAULT_MAX_STREAMS,
    verbose: bool = False,
    on_ready: Optional[Callable[[dict[str, Any]], None]] = None,
    browser_opener: Optional[Callable[[str], Any]] = None,
) -> int:
    """Serve the authenticated Web Console + Streamable HTTP MCP on loopback.

    Mints an in-memory ephemeral session token (never written to disk or passed
    in URLs), configures loopback Host/Origin allowlists, enables the built-in
    Web Console static assets on the single ``XenoidHTTPServer`` instance, and
    optionally opens the console URL in the local browser.
    """
    if not _is_loopback_bind(bind):
        raise ServiceError("host_invalid")
    if isinstance(port, bool) or not isinstance(port, int) or (
        port != 0 and not 1 <= port <= 65535
    ):
        raise ServiceError("listen_port_invalid")
    resolved_root = Path(project_root).resolve()
    allowlists_fn = _pkg_attr("loopback_web_allowlists", loopback_web_allowlists)
    if port == 0:
        initial_hosts = ["127.0.0.1", "localhost", "[::1]"]
        initial_origins: list[str] = []
    else:
        initial_hosts, initial_origins = allowlists_fn(bind, port)

    application = _pkg_attr("ServiceApplication", ServiceApplication)(
        resolved_root, state_home=state_home
    )
    grant, secret = application.access.mint_ephemeral(
        token_name,
        scopes=scopes,
        all_instances=True,
    )
    server = _pkg_attr("create_server", create_server)(
        application,
        bind=bind,
        port=port,
        allowed_origins=initial_origins,
        allowed_hosts=initial_hosts,
        max_request_bytes=max_request_bytes,
        request_timeout_seconds=request_timeout_seconds,
        max_concurrency=max_concurrency,
        requests_per_minute=requests_per_minute,
        max_streams=max_streams,
        verbose=verbose,
        enable_web_ui=True,
    )
    try:
        address = server.server_address
        bound_port = int(address[1])
        if port == 0:
            hosts, origins = allowlists_fn(bind, bound_port)
            norm_host = _pkg_attr("_normalize_allowed_host", _normalize_allowed_host)
            norm_origin = _pkg_attr("_normalize_origin", _normalize_origin)
            server.settings = replace(
                server.settings,
                allowed_hosts=frozenset(norm_host(value) for value in hosts),
                allowed_origins=frozenset(norm_origin(value) for value in origins),
            )
        rendered_host = f"[{address[0]}]" if ":" in str(address[0]) else str(address[0])
        base_url = f"http://{rendered_host}:{bound_port}/"
        open_url = base_url
        if instance is not None:
            if not INSTANCE_NAME_RE.fullmatch(instance):
                raise ServiceError("instance_invalid")
            # Non-secret UI navigation fragment only; tokens never enter URLs.
            open_url = f"{base_url}#instance={instance}"
        copy_fn = _pkg_attr("_copy_secret_to_clipboard", _copy_secret_to_clipboard)
        copied = copy_fn(secret) if copy_token else False
        startup: dict[str, Any] = {
            "ok": True,
            "service": "xenoid",
            "url": open_url,
            "webConsole": open_url,
            "listen": f"http://{rendered_host}:{bound_port}/mcp",
            "protocolVersion": PROTOCOL_VERSION,
            "transportSecurity": "loopback",
            "access": grant.public_dict(),
            "token": secret,
            "tokenCopied": copied,
            "notice": (
                "Paste this ephemeral session token into the Xenoid Workbench; "
                "it is never stored on disk or passed in URLs."
            ),
        }
        if on_ready is not None:
            on_ready(startup)
        elif human:
            clip_note = " (copied to clipboard — click 'Paste & Sign In' in browser)" if copied else ""
            sys.stderr.write(
                "\n"
                f"  Xenoid Workbench : {open_url}\n"
                f"  MCP Endpoint     : http://{rendered_host}:{bound_port}/mcp ({PROTOCOL_VERSION})\n"
                f"  Session Token    : {secret}{clip_note}\n"
                f"  Scopes           : {', '.join(sorted(grant.scopes))}\n"
                "  Press Ctrl-C to stop.\n\n"
            )
            sys.stderr.flush()
        else:
            sys.stdout.write(
                json.dumps(startup, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            )
            sys.stdout.flush()
        if open_browser:
            wb_mod = _pkg_attr("webbrowser", webbrowser)
            opener = browser_opener or wb_mod.open
            try:
                opener(open_url)
            except OSError:
                pass
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xenoid-service",
        description="Authenticated multi-instance Xenoid MCP service",
    )
    parser.add_argument(
        "--project",
        help="fixed Xenoid project root (default: XENOID_PROJECT or installation root)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    token = commands.add_parser("token", help="manage project-scoped access tokens")
    token_commands = token.add_subparsers(dest="token_command", required=True)
    create = token_commands.add_parser("create", help="create and print a token once")
    create.add_argument("--name", required=True)
    target = create.add_mutually_exclusive_group(required=True)
    target.add_argument("--all-instances", action="store_true")
    target.add_argument("--instance", action="append", dest="instances")
    create.add_argument(
        "--scope",
        action="append",
        choices=sorted(_KNOWN_SCOPES),
        default=None,
        help="repeat to grant more scopes (default: read)",
    )
    token_commands.add_parser("list", help="list token metadata without secrets")
    revoke = token_commands.add_parser("revoke", help="revoke a token by name")
    revoke.add_argument("name")

    serve = commands.add_parser("serve", help="run the Streamable HTTP service")
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--allow-host", action="append", default=None)
    serve.add_argument("--allow-origin", action="append", default=None)
    serve.add_argument("--tls-cert")
    serve.add_argument("--tls-key")
    serve.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help=(
            "allow explicit non-loopback cleartext HTTP for temporary trusted-"
            "network testing; bearer tokens and requests are not encrypted"
        ),
    )
    serve.add_argument(
        "--enable-web-ui",
        action="store_true",
        help="serve the built-in zero-dependency Web Console static assets",
    )
    serve.add_argument("--max-request-bytes", type=int, default=MAX_REQUEST_BYTES)
    serve.add_argument("--request-timeout", type=int, default=30)
    serve.add_argument(
        "--max-concurrency",
        type=int,
        default=None,
        help="max concurrent HTTP requests (default: 8, or 16 with --enable-web-ui)",
    )
    serve.add_argument("--max-streams", type=int, default=DEFAULT_MAX_STREAMS)
    serve.add_argument(
        "--requests-per-minute",
        type=int,
        default=None,
        help="per-token/source request budget per minute (default: 120, or 600 with --enable-web-ui)",
    )
    serve.add_argument("--verbose", action="store_true")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _pkg_attr("build_parser", build_parser)()
    args = parser.parse_args(argv)
    try:
        project_root = resolve_project_root(args.project)
        store = _pkg_attr("AccessStore", AccessStore)(project_root)
        if args.command == "token":
            if args.token_command == "create":
                grant, secret = store.create(
                    args.name,
                    scopes=args.scope or ["read"],
                    instances=args.instances,
                    all_instances=bool(args.all_instances),
                )
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "access": grant.public_dict(),
                            "token": secret,
                            "notice": "This token is shown once; store it securely.",
                        },
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.token_command == "list":
                print(
                    json.dumps(
                        {"ok": True, "access": store.list_public()},
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            revoked = store.revoke(args.name)
            print(json.dumps({"ok": revoked, "name": args.name}, sort_keys=True))
            return 0 if revoked else 1
        return _pkg_attr("_serve", _serve)(args, project_root)
    except (ServiceError, InstanceError) as exc:
        code = exc.code if isinstance(exc, (ServiceError, InstanceError)) else "service_failed"
        print(json.dumps({"ok": False, "error": code}, sort_keys=True))
        return 1
