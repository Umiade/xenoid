# MCP Tools Reference

Xenoid exposes one unified, compact **24 + 1 domain tool catalog** over both:

- **Local stdio MCP**: `./xenoid mcp serve` (thin alias: `./xenoid-mcp`)
- **Remote Streamable HTTP MCP**: `./xenoid service serve` / `./xenoid console` (`POST /mcp`)

Both transports speak standard MCP (`2025-06-18`, `2025-03-26`, `2024-11-05`) with `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.

## Local Stdio Setup

Generate ready-to-paste client configuration (includes absolute executable path and `XENOID_PROJECT`; pass `--portable` for generic docs):

```bash
./xenoid mcp config
```

Local stdio resolves instances lazily on `tools/call`, so `initialize`, `tools/list`, and `xenoid_instances(op="list"|"create")` work even before `default` is initialized. Every instance-scoped tool accepts an optional `instance` parameter (defaulting to `XENOID_INSTANCE` or `"default"`).

## Unified 24 + 1 Domain Tools

| # | Tool | Operations / Key Parameters | Min Remote Scope | Notes |
| --- | --- | --- | --- | --- |
| 1 | `xenoid_instances` | `op`: `list` (`read`), `create\|clone\|delete` (`admin`); `name`, `archetype`, `allowIsaMismatch`, `source`, `snapshot`, `country`, `noGoogleServices`, `cpus`, `memoryMb`, `gpuMode`, `dryRun` | `read` / `admin` | Project-scoped |
| 2 | `xenoid_up` | `skipBuild`, `dryRun` | `control` (`read` for `dryRun`) | Sole production convergence |
| 3 | `xenoid_stop` | — | `control` | Stop and retain container |
| 4 | `xenoid_status` | — | `read` | Observational status & drift |
| 5 | `xenoid_doctor` | `full`, `requireRuntime` | `read` | Observational health checks |
| 6 | `xenoid_screenshot` | `maxSize`, `format`, `quality` | `read` | Returns native MCP `image` content block (<= 4 MiB) |
| 7 | `xenoid_ui_dump` | — | `read` | On-demand UI hierarchy without AccessibilityService |
| 8 | `xenoid_logcat` | `package`, `tag`, `level`, `lines` | `read` | Bounded read (<= 2000 lines), redacted |
| 9 | `xenoid_ui_action` | `op`: `find\|exists\|waitFor` (`read`), `tap\|longPress\|inputText\|scroll` (`control`); `selector`, `text`, `timeoutMs` | `read` / `control` | Selector-based interaction |
| 10 | `xenoid_input` | `op`: `tap\|swipe\|longpress\|pinch\|key\|text` | `control` | Kernel uinput injection |
| 11 | `xenoid_automation_job` | `op`: `list\|status` (`read`), `start\|cancel` (`control`); `jobId`, `name`, `script`, `timeoutMs` | `read` / `control` | Restricted async JS jobs |
| 12 | `xenoid_app_query` | `op`: `list\|info`; `scope` (`third-party\|system\|all`), `package` | `read` | Excludes control daemon |
| 13 | `xenoid_app_control` | `op`: `install` (local stdio only), `uninstall\|launch\|stop\|clear\|grant\|revoke` | `control` | Remote APK upload uses `POST /v1/instances/<name>/apk` |
| 14 | `xenoid_device` | `op`: `archetypes\|collect` (`read`), `set\|regenerate` (`control`), `apply` (local stdio only) | `read` / `control` | Keybox stays local CLI-only |
| 15 | `xenoid_location` | `op`: `list\|status` (`read`), `set_country\|set_coords` (`control`); `country`, `stage`, `check`, `latitude`, `longitude` | `read` / `control` | `set_country` converges via `ConvergenceExecutor` |
| 16 | `xenoid_proxy` | `op`: `status\|list` (`read`), `on\|off\|select\|clear` (`control`); `check`, `node`, `discardUnreadableState` | `read` / `control` | Proxy secrets never enter MCP (`POST /v1/instances/<name>/proxy-source`) |
| 17 | `xenoid_camera` | `op`: `status` (`read`), `mode\|clear\|self_test` (`control`) | `read` / `control` | Media upload uses `POST /v1/instances/<name>/camera/<photo\|video>` |
| 18 | `xenoid_snapshot` | `op`: `list` (`read`), `create\|restore\|delete` (`control`); `name`, `description` | `read` / `control` | Crash-safe `/data` + identity checkpoints |
| 19 | `xenoid_fleet` | `op`: `status` (`read`), `up\|stop\|location\|run\|snapshot` (`control`) | `read` / `control` | Project-scoped bounded multi-instance ops |
| 20 | `xenoid_network_shaping` | `op`: `status` (`read`), `profile\|clear` (`control`) | `read` / `control` | Host-side `tc netem` (zero guest footprint) |
| 21 | `xenoid_google_services` | `op`: `status` (`read`), `enable\|disable\|rollback_store` (`control`) | `read` / `control` | Pinned microG runtime control |
| 22 | `xenoid_inspect` | `op`: `status\|ca_list` (`read`), `cleanup\|ca_install\|ca_clear` (`inspect`); `certPem` (public PEM only) | `read` / `inspect` | Reversible System CA & verified full cleanup |
| 23 | `xenoid_frida` | `op`: `status` (`read`), `start\|stop` (`inspect`), `load_script` (local stdio only) | `read` / `inspect` | Explicit opt-in inspection session |
| 24 | `xenoid_capture` | `op`: `status` (`read`), `start\|stop\|purge` (`inspect`); `bpf`, `durationSec`, `maxMb` | `read` / `inspect` | PCAP download uses read-only `GET /v1/instances/<name>/capture/download` |
| 25 | `xenoid_root_exec` | `command` | `root` | Token-gated rootd shell (omitted unless `root` scope granted) |

## Security Boundaries

- **Dynamic scope pruning**: Remote `tools/list` trims each tool's `op` enum to only operations permitted by the caller's bearer token scopes.
- **No secret material in MCP**: KeyMint keybox operations stay local CLI-only; proxy source credentials never traverse MCP schemas or responses.
- **No host paths over network**: Remote policies strip host filesystem path arguments (`path`, `profilePath`, `certPath`, `scriptPath`, `outPath`) and redact private host paths and bearer tokens from every response.
