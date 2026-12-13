#!/usr/bin/env python3
"""Runtime-free contract suite for standard Streamable HTTP MCP & Remote Service security."""
from __future__ import annotations

import http.client
import json
import os
import stat
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.config import initialize_instance  # noqa: E402
from xenoid.remote_service import (  # noqa: E402
    DEFAULT_REQUESTS_PER_MINUTE,
    PROTOCOL_VERSION,
    REMOTE_TOOL_POLICIES,
    SUPPORTED_PROTOCOL_VERSIONS,
    AccessStore,
    RateLimiter,
    ServiceApplication,
    ServiceError,
    _normalize_allowed_host,
    _normalize_origin,
    create_server,
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _http_json(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    token: Optional[str] = None,
    body: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        hdrs: dict[str, str] = {"Host": f"{host}:{port}"}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        raw_body = b""
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Accept"] = "application/json"
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=raw_body if body is not None else None, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


class _FakeServerFixture:
    def __init__(self, *, rpm: int = DEFAULT_REQUESTS_PER_MINUTE) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="xenoid-remote-test-")
        base = Path(self._td.name).resolve()
        self.project = base / "project"
        self.project.mkdir()
        (self.project / "src" / "xenoid").mkdir(parents=True)
        self.home = base / "home"
        self.home.mkdir()
        self.rows = {
            "phone-a": initialize_instance("phone-a", project_root=self.project, state_home=self.home),
            "phone-b": initialize_instance("phone-b", project_root=self.project, state_home=self.home),
        }
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

        def fake_tool_caller(rt: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
            self.calls.append((rt.context.instance_name, name, dict(args)))
            return {
                "content": [{
                    "type": "text",
                    "text": json.dumps({
                        "ok": True,
                        "tool": name,
                        "instance": rt.context.instance_name,
                        "args": args,
                        "secretLeak": f"Authorization: Bearer xnd_secret {self.project}/leak.txt",
                    }),
                }]
            }

        self.app = ServiceApplication(
            self.project,
            state_home=self.home,
            tool_caller=fake_tool_caller,
        )
        _, self.read_a = self.app.access.create("read-a", scopes=["read"], instances=["phone-a"])
        _, self.ctrl_a = self.app.access.create("ctrl-a", scopes=["control"], instances=["phone-a"])
        _, self.inspect_all = self.app.access.create("inspect-all", scopes=["inspect"], all_instances=True)
        _, self.admin_all = self.app.access.create("admin-all", scopes=["admin"], all_instances=True)
        _, self.root_all = self.app.access.create("root-all", scopes=["root"], all_instances=True)

        self.server = create_server(
            self.app,
            bind="127.0.0.1",
            port=0,
            allowed_hosts=["127.0.0.1", "localhost"],
            allowed_origins=["http://localhost:3000"],
            requests_per_minute=rpm,
        )
        self.host, self.port = self.server.server_address[:2]
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3.0)
        self._td.cleanup()


def test_standard_mcp_handshake_and_scope_pruned_catalog() -> None:
    fx = _FakeServerFixture()
    try:
        # 1. Standard MCP initialize works WITHOUT any proprietary Mcp-* headers and with plain Accept: application/json
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        )
        doc = json.loads(raw)
        require(st == 200 and doc["result"]["protocolVersion"] == "2025-03-26", f"standard initialize failed: {st} {doc}")

        # 2. notifications/initialized returns 202 Accepted
        st, _, _ = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        require(st == 202, f"notifications/initialized expected 202, got {st}")

        # 3. ping returns empty result object
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 2, "method": "ping"},
        )
        require(st == 200 and json.loads(raw)["result"] == {}, "ping failed")

        # 4. Unsupported MCP-Protocol-Version rejected cleanly
        st, _, _ = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 3, "method": "ping"},
            headers={"MCP-Protocol-Version": "1999-01-01"},
        )
        require(st == 400, f"bogus protocol version not rejected: {st}")

        # 5. Scope-pruned tools/list: read token only sees read ops and NEVER sees root_exec or admin create/delete
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        )
        require(st == 200, "tools/list failed for read token")
        read_tools = {t["name"]: t for t in json.loads(raw)["result"]["tools"]}
        require("xenoid_instances" in read_tools, "xenoid_instances missing")
        require(read_tools["xenoid_instances"]["inputSchema"]["properties"]["op"]["enum"] == ["list"], "read token got write instance ops")
        require("xenoid_up" not in read_tools and "xenoid_stop" not in read_tools, "read token saw control lifecycle tools")
        require("xenoid_root_exec" not in read_tools, "read token saw root_exec")
        require(read_tools["xenoid_inspect"]["inputSchema"]["properties"]["op"]["enum"] == ["status", "ca_list"], "read token got mutating inspect ops")

        # 6. Admin token gets create/clone/delete in xenoid_instances, still NOT root_exec
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.admin_all,
            body={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
        )
        admin_tools = {t["name"]: t for t in json.loads(raw)["result"]["tools"]}
        require(
            set(admin_tools["xenoid_instances"]["inputSchema"]["properties"]["op"]["enum"]) == {"list", "create", "clone", "delete"},
            "admin token missing instance CRUD ops",
        )
        require("xenoid_root_exec" not in admin_tools, "admin token saw root_exec")

        # 7. Root token sees xenoid_root_exec
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.root_all,
            body={"jsonrpc": "2.0", "id": 6, "method": "tools/list"},
        )
        root_tools = {t["name"]: t for t in json.loads(raw)["result"]["tools"]}
        require("xenoid_root_exec" in root_tools, "root token missing xenoid_root_exec")
    finally:
        fx.close()


def test_acl_scope_enforcement_and_redaction() -> None:
    fx = _FakeServerFixture()
    try:
        # Read token sees only phone-a via xenoid_instances(op='list')
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "xenoid_instances", "arguments": {"op": "list"}}},
        )
        listed = json.loads(raw)["result"]["structuredContent"]
        require(st == 200 and [i["instanceName"] for i in listed["instances"]] == ["phone-a"], f"ACL list leak: {listed}")

        # Read token denied mutating op on xenoid_proxy
        st, _, _ = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "xenoid_proxy", "arguments": {"instance": "phone-a", "op": "clear"}}},
        )
        require(st == 403, f"read token allowed mutating proxy clear: {st}")

        # Read token cannot reach unauthorized phone-b
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "xenoid_status", "arguments": {"instance": "phone-b"}}},
        )
        doc = json.loads(raw)["result"]["structuredContent"]
        require(st == 200 and doc["ok"] is False and doc["error"] == "instance_not_available", f"phone-b leaked: {doc}")

        # Authorized read call succeeds and redacts host path + Bearer token
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "xenoid_status", "arguments": {"instance": "phone-a"}}},
        )
        require(st == 200, f"status failed: {st}")
        require(b"xnd_secret" not in raw and str(fx.project).encode() not in raw, f"secret/path leaked: {raw!r}")

        # Admin token can create and delete an instance via xenoid_instances MCP tool
        st, _, raw = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.admin_all,
            body={"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {
                "name": "xenoid_instances",
                "arguments": {"op": "create", "name": "phone-c", "country": "US", "noGoogleServices": True},
            }},
        )
        created = json.loads(raw)["result"]["structuredContent"]
        require(st == 200 and created["ok"] is True and created.get("stagedCountry") == "US", f"create failed: {created}")
    finally:
        fx.close()


def test_host_origin_auth_and_rate_limiting() -> None:
    fx = _FakeServerFixture(rpm=8)
    try:
        # Missing auth -> 401
        st, _, _ = _http_json(fx.host, fx.port, "POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        require(st == 401, f"missing auth expected 401, got {st}")

        # Bad Host -> 400/403 rejected
        st, _, _ = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Host": "evil.example:8765"},
        )
        require(st in (400, 403), f"evil Host expected 400/403, got {st}")

        # Bad Origin -> 403
        st, _, _ = _http_json(
            fx.host, fx.port, "POST", "/mcp",
            token=fx.read_a,
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Origin": "https://evil.example"},
        )
        require(st == 403, f"evil Origin expected 403, got {st}")

        # Allowed Origin succeeds until rate limit trips -> 429
        statuses = []
        for i in range(10):
            st, _, _ = _http_json(
                fx.host, fx.port, "POST", "/mcp",
                token=fx.read_a,
                body={"jsonrpc": "2.0", "id": 100 + i, "method": "ping"},
                headers={"Origin": "http://localhost:3000"},
            )
            statuses.append(st)
        require(statuses[0] == 200 and 429 in statuses, f"rate limiter mismatch: {statuses}")
    finally:
        fx.close()


def test_access_store_permissions_and_revocation() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-access-") as td:
        root = Path(td).resolve()
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "home"
        initialize_instance("phone-a", project_root=root, state_home=home)
        store = AccessStore(root, state_home=home)
        grant, secret = store.create("ci-bot", scopes=["read", "control"], instances=["phone-a"])
        require(stat.S_IMODE(store.path.stat().st_mode) == 0o600, "access.json mode must be 0600")
        require(store.authenticate(f"Bearer {secret}") == grant, "valid token rejected")
        require(store.revoke("ci-bot") is True, "revoke failed")
        require(store.authenticate(f"Bearer {secret}") is None, "revoked token still accepted")


def test_helpers() -> None:
    require(PROTOCOL_VERSION == "2025-06-18", f"unexpected PROTOCOL_VERSION: {PROTOCOL_VERSION}")
    require("2025-03-26" in SUPPORTED_PROTOCOL_VERSIONS, "2025-03-26 missing")
    require(len(REMOTE_TOOL_POLICIES) == 25, f"expected 25 remote policies, got {len(REMOTE_TOOL_POLICIES)}")
    require(_normalize_allowed_host("localhost:8765") == "localhost:8765", "host normalize failed")
    require(_normalize_origin("http://127.0.0.1:8765") == "http://127.0.0.1:8765", "origin normalize failed")
    lim = RateLimiter(2)
    require(lim.allow("p1") and lim.allow("p1") and not lim.allow("p1"), "RateLimiter broken")


def main() -> int:
    cases = (
        test_helpers,
        test_access_store_permissions_and_revocation,
        test_standard_mcp_handshake_and_scope_pruned_catalog,
        test_acl_scope_enforcement_and_redaction,
        test_host_origin_auth_and_rate_limiting,
    )
    for fn in cases:
        fn()
    print(json.dumps({"ok": True, "suite": "test-remote-service", "cases": [c.__name__ for c in cases]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
