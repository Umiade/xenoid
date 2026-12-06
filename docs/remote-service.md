# Remote multi-instance service

`xenoid-service` runs an authenticated control plane on an Apple Silicon Mac or
Linux ARM64 host. One process serves every initialized instance in one fixed
Xenoid project and exposes a scope-filtered MCP 2026-07-28 Streamable HTTP
endpoint.

The service is distinct from a remote Docker context. A Docker context lets a
local CLI control a remote engine; `xenoid-service` is the network service that
remote users and model clients connect to.

## Boundary and lifecycle

- One service process is fixed to one `XENOID_PROJECT`.
- It discovers instances under `<project>/.xenoid/instances/`.
- Every tool call except `xenoid_instances_list` requires an explicit
  `instance` argument.
- Every request re-resolves config, lease, runtime manager, and daemon client.
  External config changes are therefore visible without restarting the service.
- Mutations are serialized per instance in-process and across service processes.
  Different instances may run concurrently.
- `xenoid_up` calls the shared in-process convergence executor. It is the only remote operation whose success means the complete production runtime passed fresh acceptance.
- Its only optional tool property is `skipBuild`; the service-added `instance` remains required. Runtime reuse is automatic.
- `xenoid_status` and other reads are strictly observational and never start/repair bootstrap, build, retag, reconcile, or claim the full `up` contract.
- Initialized instances are discovered automatically. Create, clone, and delete require the separate `admin` scope and remain restricted to this fixed project; ordinary control tokens cannot change lifecycle.

The service must run as the same OS user, with the same `HOME`, project root,
Docker/Colima access, and private `~/.xenoid` state as the normal Xenoid CLI.
On macOS, use a user LaunchAgent rather than a root LaunchDaemon so the service
sees the operator's Colima VM and instance state.

Remote `xenoid_stop` quarantines, syncs, and stops the owned container but retains its immutable container ID and data volume. A following `xenoid_up` selects `start` for that same compatible container. Create/recreate decisions remain owned by the convergence planner.

The daemon is listener-first: transport binds before component reconciliation, and runtime tools join the same authenticated root/component bootstrap used by CLI and stdio MCP. The service never stores a daemon/root credential; the runtime adapter may hold the app-private credential only in a container-ID-bound memory buffer. Missing/malformed credentials, failed root proof, proxy unreadability, and unowned listeners remain fail-closed.

## Create access

Initialize instances locally first:

```bash
./xenoid --instance phone-a init --config examples/config-macos-colima.json --no-google-services
./xenoid --instance phone-b init --from phone-a
```

Create a least-privilege token. The secret is printed once; the access store
contains only its SHA-256 digest and is kept under the ignored, mode-`0700`
`.xenoid/service/` directory.

```bash
./xenoid-service token create \
  --name observer \
  --instance phone-a \
  --scope read

./xenoid-service token create \
  --name operator \
  --all-instances \
  --scope read \
  --scope control
```

A named `--instance` grant is bound to that instance's immutable UUID, not only
its name. Recreating a name does not inherit the old grant. `--all-instances`
is an explicit wildcard and also grants access to instances initialized later.

Inspect or revoke metadata without printing secrets:

```bash
./xenoid-service token list
./xenoid-service token revoke observer
```

Scopes are cumulative:

| Scope | Capability |
| --- | --- |
| `read` | Authorized instance inventory and redacted status/health tools |
| `control` | `read` plus `up`, stop, proxy/location/input/app/device and OTA control |
| `root` | `read` plus explicit Android root-helper command execution |
| `inspect` | `read` plus explicit Frida/CA/PCAP and other bounded inspection controls |
| `admin` | `read` and `control` plus fixed-project instance create/clone/delete |

`root` and `inspect` are not implied by `control`. `admin` is not implied by
`inspect` or `root`. Create separate tokens when an analysis client genuinely
needs those boundaries.

## Web Console

`./xenoid console --bind 127.0.0.1 --port 8765` starts the same authenticated
service with its zero-dependency SPA enabled. `xenoid-service serve
--enable-web-ui` enables the same assets on an existing deployment. Loopback is
the default; Host and Origin allowlists are derived from the bind address and
any explicit remote allowlist.

- `/`, `/app.js`, and `/styles.css` are served only when the UI is enabled, with
  a self-only CSP, `frame-ancestors 'none'`, and `X-Frame-Options: DENY`.
- `/v1/instances/<instance>/stream` is an RFC 6455 endpoint. Authentication uses
  `Sec-WebSocket-Protocol: xenoid.v1, xenoid.token.<token>`; credentials never
  appear in query strings. Authenticated streams move out of the HTTP worker
  pool into a dedicated stream pool (`--max-streams`, default `32`) with passive
  ping/pong keepalive so a full 32-tile wall never starves HTTP/MCP traffic.
  Active streams retain only the token SHA-256 digest, revalidate grants on a
  bounded 1-second cadence and immediately before every control or stream-config
  message, and close with status `1008` on revocation or scope/instance loss.
  Binary messages carry the streamer's bounded XNDS frames. Input messages
  additionally require `control`; read-only policy violations close with status
  `1008`.
- `GET /v1/instances` includes `"limits": {"requestsPerMinute": ..., "maxStreams": ...}`,
  and `GET /v1/fleet/status?instances=...&concurrency=4` batches visible-page
  telemetry (convergence state, country, proxy health, battery, foreground app)
  into one request. The SPA derives JPEG fallback pacing directly from the
  server's `requestsPerMinute` budget and reuses live tile DOM/streams in place
  across telemetry refreshes and density/search updates.
- Screenshot, APK/camera media, and proxy-source routes enforce the same token,
  instance UUID, Host/Origin, scope, and size contracts as MCP. APK uploads use
  random guest staging paths, stream in bounded chunks (up to 1 GiB), and clean
  up in `finally`. Admin create/clone/delete never escapes the fixed project.
- SPA tokens remain in `sessionStorage`, not `localStorage` or URLs. The UI
  supports H.264/Opus playback with budgeted JPEG fallback, 4/9/16/32 fleet wall
  with master sync, selector automation, snapshots, and role-gated inspection
  controls.

## Start safely

The safest default is loopback behind SSH, a private tunnel, or a TLS/OAuth
gateway:

```bash
./xenoid-service serve --bind 127.0.0.1 --port 8765
```

For direct network TLS, the private key must be a regular non-symlink file,
owned by the service user, with no group/other permission bits:

```bash
chmod 600 /secure/xenoid-service.key
./xenoid-service serve \
  --bind 0.0.0.0 \
  --port 8765 \
  --allow-host mcp.example.com \
  --allow-origin https://agent.example.com \
  --tls-cert /secure/xenoid-service.crt \
  --tls-key /secure/xenoid-service.key
```

A non-loopback bind fails unless direct TLS is configured by default. For a
temporary test on an explicitly trusted network, cleartext HTTP requires a
deliberate opt-in and still requires an exact Host allowlist:

```bash
./xenoid-service serve \
  --bind 0.0.0.0 \
  --port 8765 \
  --allow-host 192.0.2.10 \
  --allow-insecure-http
```

Clients connect to the host's actual LAN address, not `0.0.0.0`. This mode
marks startup as `transportSecurity: insecure-http`; bearer tokens and all MCP
traffic are visible in plaintext to the network. Do not use it on public,
shared, or untrusted networks, and revoke the test token afterwards.

`--allow-host` is required for non-loopback listeners and protects against DNS
rebinding and confused proxy routing. Repeat it for every externally forwarded
Host value. Browser clients also need an exact `--allow-origin`; requests that
do not carry an Origin header, such as server-to-server model clients, remain
valid. An unlisted Origin is rejected.

The built-in bearer tokens are deployment credentials, not an OAuth 2.1
authorization server. For a public endpoint, terminate TLS and standards-based
OAuth at a trusted gateway, keep Xenoid on loopback, and have the gateway replace
the external Authorization value with a dedicated private Xenoid bearer token
only on that loopback hop. Do not expose or return that private token to clients.

## MCP client

Configure the client with the service URL and inject the token through its
secret manager rather than committing it to a config file:

```json
{
  "mcpServers": {
    "xenoid-remote": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <secret-from-client-store>"
      }
    }
  }
}
```

The transport is stateless HTTP. Clients call `server/discover`, then `tools/list`, then `xenoid_instances_list`; every instance tool includes a required `instance` property with the MCP `Instance` parameter-header binding. The service validates the 2026-07-28 request metadata and the `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and `Mcp-Param-Instance` headers against the JSON body. It returns one `application/json` response per POST; server-sent event streaming and GET sessions are not needed.

`xenoid_up` accepts `{instance,skipBuild?}`. `skipBuild=true` validates required content-addressed artifact records and immutable objects and fails on stale/missing evidence instead of compiling. With no pending regeneration, the final value is `dev.xenoid.convergence/v1` with plan/resume, safe phase summaries, immutable before/after identifiers, and `nextActions`. CLI-only pre-hash JSONL progress/heartbeats are represented by those sanitized final phase summaries rather than raw remote streams.

When a validated v3 regeneration journal is pending, remote `xenoid_up` resumes its recorded fixed targets through the same shared API and returns the canonical top-level `dev.xenoid.device-regenerate/v3` result; successful results include `runtimeOnly=true`, `containerRecreated=false`, and the compatibility `regeneration` mirror. A completed microG regeneration enters `googleIdentityMode=offline-seeded`, where FCM registration/delivery are unavailable and `cloudMessaging` is reported `unsupported`. Legacy v1/v2 journals fail with `device_regeneration_legacy_pending`; deleting the recorded files and rerunning remains trusted-local CLI recovery only.

Those dynamic `Mcp-*` headers are emitted by a 2026-07-28-compatible MCP HTTP
transport, not by the static client configuration above. A client that only
implements an older Streamable HTTP revision will be rejected with a stable
protocol/header error; upgrade the client rather than hard-coding per-tool
headers in configuration.

Endpoints:

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `POST /mcp` | Bearer token | MCP Streamable HTTP |
| `GET /v1/instances` | Bearer token with `read` | Authorized redacted inventory and effective server limits |
| `GET /v1/fleet/status` | Bearer token with `read` | Batched telemetry for up to 32 authorized instances |
| `GET /v1/instances/<name>/stream` | WebSocket subprotocol token (`read`; `control` for input) | RFC 6455 H.264/Opus XNDS stream + low-latency input bridge |
| `GET /v1/instances/<name>/screenshot` | Bearer token with `read` | Authenticated PNG/JPEG screenshot (`maxSize`, `format`, `quality`) |
| `POST /v1/instances/<name>/apk` | Bearer token with `control` | Chunked APK upload (≤ 1 GiB) and install with `finally` cleanup |
| `POST /v1/instances/<name>/camera/<kind>` | Bearer token with `control` | Chunked photo/video camera media upload |
| `POST /v1/instances/<name>/proxy-source` | Bearer token with `control` | Direct proxy source import into daemon encrypted state |
| `POST /v1/instances` / `DELETE /v1/instances/<name>` | Bearer token with `admin` | Fixed-project instance create/clone/delete |
| `GET /`, `/app.js`, `/styles.css` | None when `--enable-web-ui` is set (Host/Origin/CSP enforced) | Built-in zero-dependency Web Console static assets |
| `GET /healthz` | None, Host/Origin checks still apply | Process liveness only |
The remote MCP catalog is deliberately smaller than local `xenoid-mcp`. Unrestricted host paths/code, builds, packaging, deployment, binderfs, kernel/eBPF changes, Keybox operations, credential-bearing proxy imports, and regeneration's destructive legacy escape are never network tools. Read tokens never implicitly start or repair daemon/rootd; call `xenoid_up` explicitly when convergence is required.

`xenoid_proxy_clear` accepts optional `discardUnreadableState`. Omitted/false performs ordinary clear and refuses unreadable state. True is an explicit evidence-preserving source-less recovery that retains quarantine until absence of proxy routing/agent state is proved; authenticated import remains trusted-local CLI only.

## macOS LaunchAgent

Use absolute paths and replace `OPERATOR_HOME` and the project path. Save the plist
as `$HOME/Library/LaunchAgents/dev.xenoid.service.plist` while logged in as the user
who owns Colima and `~/.xenoid`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.xenoid.service</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/xenoid/xenoid-service</string>
    <string>--project</string><string>/opt/xenoid</string>
    <string>serve</string>
    <string>--bind</string><string>127.0.0.1</string>
    <string>--port</string><string>8765</string>
  </array>
  <key>WorkingDirectory</key><string>/opt/xenoid</string>
  <key>EnvironmentVariables</key>
  <dict><key>HOME</key><string>OPERATOR_HOME</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/tmp/xenoid-service.out.log</string>
  <key>StandardErrorPath</key><string>/tmp/xenoid-service.err.log</string>
</dict>
</plist>
```

Load it with
`launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.xenoid.service.plist"`
and inspect it with `launchctl print "gui/$(id -u)/dev.xenoid.service"`. Keep logs
in an operator-only location for production; the example `/tmp` paths are only
a starting point.

## Linux ARM64 systemd

Run under the existing Xenoid/Docker operator, never a different empty home:

```ini
[Unit]
Description=Xenoid multi-instance MCP service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xenoid
Group=xenoid
Environment=HOME=OPERATOR_HOME
WorkingDirectory=/opt/xenoid
ExecStart=/opt/xenoid/xenoid-service --project /opt/xenoid serve --bind 127.0.0.1 --port 8765
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

If Docker access is provided through a group, retain only that required group
with `SupplementaryGroups=`. A reverse proxy can publish the loopback endpoint;
preserve a configured Host value and apply the OAuth/token rules above.

## Operational notes

- Default limits are 1 MiB/request (except bounded streaming upload routes),
  `--max-concurrency` `8` (or `16` with `--enable-web-ui` / `./xenoid console`),
  `--requests-per-minute` `120` per access name (or `600` with `--enable-web-ui`
  / `./xenoid console`), `--max-streams` `32` in an independent stream pool, and
  a 30-second socket timeout. Explicit CLI overrides always win. TLS handshakes
  and HTTP headers have a separate five-second deadline; every non-WebSocket
  response closes the connection. Connection and request admission also use
  bounded global, per-address (IPv6 `/64`), and active-connection limits.
- Remote work inherits one absolute budget: 60 seconds for reads, 900 seconds for ordinary mutations, and 7200 seconds for full `up`; shorter artifact/image/bootstrap/boot/proxy deadlines still win. Cancellation must terminate the owned local/remote process group, not merely drop the socket.
- A second mutation for the same instance fails fast with `instance_busy`/HTTP 503. Long `up` calls on different instances may proceed; shared artifact output, content-image publication, and engine-host protection locks serialize only their actual shared resource.
- Tokens, cookies, daemon/root credentials, proxy sources/keys, Keybox/SIM bytes, host/private paths, endpoint userinfo/query, stdout/stderr, raw commands/responses, captures, and assessment details are removed from network results.
- Token changes are visible immediately; restart is unnecessary.
- CLI, fixed-instance stdio MCP, and remote mutations share the same per-instance operation lock. Remote `xenoid_up` executes directly while holding it; there is no child CLI or recursive suite whose lifetime can escape the service lock.
- Content/image/artifact/protection digests and stable safe error codes may remain visible because they carry no secret input bytes. Successful phases retain no raw child tail; failure diagnostics share a deterministic bounded sanitized budget.
- Stop the service before moving the project or changing the operator user/HOME.

Run the runtime-free service contracts after changes:

```bash
python3 scripts/test-remote-service.py
python3 scripts/test-web-console.py
python3 scripts/test-mcp-contract.py
```
