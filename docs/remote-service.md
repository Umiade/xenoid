# Remote Service & Xenoid Workbench

Xenoid runs one authenticated HTTP/WebSocket server (`./xenoid console` or `./xenoid service serve`) providing:

1. **Standard MCP Streamable HTTP (`POST /mcp`)** — protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05` (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`). Compatible directly with standard MCP clients and SDKs using `Authorization: Bearer <token>`, `Content-Type: application/json`, and `Accept: application/json` (no proprietary routing headers required).
2. **Xenoid Workbench (`GET /`)** — zero-dependency, strict-CSP interactive SPA with live H.264/Opus WebCodecs streaming, Fleet overview, single-device Workbench, Debug (`read`: UI Hierarchy + Logcat), and Inspect (`inspect`: Frida + PCAP + System CA + Stealth Tainted banner).
3. **Slim `/v1/` binary, streaming, and secret routes** (all standard JSON CRUD/control operations go through `POST /mcp`).

## Local Workbench Quick Start

```bash
./xenoid console --instance default
```

- Listens on loopback (`127.0.0.1:8765`), mints an in-memory ephemeral session token (never written to disk or placed in URLs), copies it to the clipboard via `stdin` (`pbcopy`/`wl-copy`/`xclip`), and opens the browser directly to `#instance=default` (non-secret navigation fragment).
- Default local scopes: `read,control,inspect,admin` (`root` remains opt-in via `--allow-root`).
- Click **Paste & Sign In** in the browser auth gate.

## Headless / Remote Service & Token Management

```bash
./xenoid service token create --name agent-bot --instance phone-a --scope read --scope control
./xenoid service token list
./xenoid service token revoke --name agent-bot

# Loopback MCP-only service
./xenoid service serve --bind 127.0.0.1 --port 8765

# Remote TLS service with Workbench UI enabled
./xenoid service serve --bind 0.0.0.0 --port 8443 \
  --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem \
  --allow-host xenoid.example.internal --enable-web-ui
```

## Slim `/v1/` HTTP & WebSocket Routes

| Method & Path | Scope | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Liveness check |
| `GET /`, `/app.js`, `/styles.css` | Public (when `--enable-web-ui`) | Static Xenoid Workbench assets with strict CSP |
| `GET /v1/instances` | `read` | Authorized instance inventory + rate/stream limits |
| `POST /v1/instances` | `admin` | Create or clone instance (`archetype`, `allowIsaMismatch`, `country`, `noGoogleServices`, `overrides`) |
| `DELETE /v1/instances/<name>` | `admin` | Delete instance and owned runtime resources |
| `GET /v1/fleet/status` | `read` | Batched telemetry across authorized instances |
| `GET /v1/instances/<name>/stream` (WS) | `read` (`control` for input) | Authenticated RFC 6455 WebSocket (`xenoid.v1` + `xenoid.token.<secret>`) carrying XNDS H.264/Opus frames & low-latency input |
| `GET /v1/instances/<name>/screenshot` | `read` | Binary PNG/JPEG screenshot |
| `GET /v1/instances/<name>/capture/download` | `inspect` | **Strictly read-only** PCAP download after `xenoid_capture(op="stop")` (returns `409 capture_still_running` while capture is active) |
| `POST /v1/instances/<name>/apk` | `control` | Bounded streaming APK upload & install |
| `POST /v1/instances/<name>/camera/<photo\|video>` | `control` | Bounded streaming virtual camera media upload |
| `POST /v1/instances/<name>/proxy-source` | `control` | Secret proxy source upload (`source`, `ipv6Allowed`, `udpAllowed`, `allowInsecureHttp`, `enable`) |

## Security Invariants

- Non-loopback binds fail closed without TLS (`--tls-cert` + `--tls-key`, mode `0600`) and explicit `--allow-host`.
- `Host` and `Origin` allowlists, bearer token SHA-256 constant-time lookup, per-principal rate limiting, HTTP concurrency bounds, and live WebSocket revocation checks remain enforced on every connection.
- Private host paths and credentials are stripped/redacted from all responses.
