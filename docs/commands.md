# Command Reference

Single entrypoint: `./xenoid [GLOBAL_FLAGS] <command> ...`

## Global Flags

- `--instance NAME` — target immutable instance (default: `XENOID_INSTANCE` or `default`)
- `--json` — force canonical machine-readable JSON output even on an interactive TTY
- `--format {auto,human,json}` — output mode (`auto` renders compact human tables/cards on TTY and JSON on pipes/scripts; override with `XENOID_OUTPUT=json|human`)
- `--version` — print package version

## Everyday Operator Commands

| Group | Subcommands / Key Flags | Purpose |
| --- | --- | --- |
| `setup` (`install-runtime`) | `[--runtime-only \| --with-build-tools] [--dry-run]` | Install host dependencies (macOS Colima/Docker/ADB/scrcpy or Linux binderfs) with live TTY progress |
| `init` | `[--archetype ID] [--allow-isa-mismatch] [--country ISO] [--no-google-services] [--cpus N] [--memory-mb N] [--gpu-mode auto\|drm\|guest] [--config FILE]` | Initialize selected instance (auto-detects host OS backend and archetype Android 13/15/16 base image; run `device archetypes` to list all 14 Pixel & Qualcomm profiles) |
| `up` | `[--skip-build] [--dry-run]` | Sole production convergence entrypoint |
| `stop` | — | Stop and retain owned container |
| `delete` | `[--dry-run]` | Delete selected instance and release its owned resources |
| `status` | — | Strictly observational runtime state, drift, and recommended action |
| `doctor` | `[--full] [--require-runtime] [--out FILE]` | Strictly observational host and live runtime health checks |
| `view` | — | Open native desktop `scrcpy` viewer |
| `console` | `[--instance NAME] [--bind HOST] [--port PORT] [--no-open-browser] [--scopes LIST] [--allow-root] [--no-copy-token]` | Launch authenticated **Xenoid Workbench** on loopback (default scopes: `read,control,inspect,admin`; copies ephemeral token via stdin) |
| `instance` | `list` · `create NAME [--archetype ID] [--allow-isa-mismatch] [--country ISO] [--no-google-services] ...` · `clone SRC DST [--snapshot S] [--country ISO] [--keep-device-identity]` · `delete NAME [--dry-run]` | Multi-instance lifecycle management |
| `config` | `show` · `set [--cpus] [--memory-mb] [--gpu-mode] [--display-refresh-hz] [--network-dns-server] ...` | Inspect or modify instance operational config |
| `snapshot` | `list` · `create NAME [--description TEXT]` · `restore NAME` · `delete NAME` | Crash-safe Android `/data` + device/location/Google checkpoints |
| `fleet` | `status \| up \| stop \| install \| location \| run \| snapshot` (`--instances A,B` or `--all`, `--concurrency N`) | Bounded concurrent operations across multiple instances |
| `device` | `archetypes` · `collect [--out FILE]` · `apply PROFILE [--keep-unique \| --instance-identity]` · `set FIELD VALUE` · `regenerate [--dry-run] [--google-identity-mode]` · `keybox status\|set\|clear` | Multi-device archetypes, identity rotation, and trusted-local KeyMint keybox |
| `location` | `list` · `status [--check] [--verbose]` · `set COUNTRY [--stage]` · `set-coords LAT LON [--altitude] [--accuracy]` | Country/SIM/carrier/LTE cell/locale/timezone (converges via `ConvergenceExecutor`) and GNSS coordinates |
| `proxy` | `status [--check]` · `set [FILE \| --source-file FILE \| --stdin \| --prompt] [--kind ...] [--no-ipv6] [--no-udp] [--allow-insecure-http] [--no-enable]` · `on` · `off` · `list` · `select NAME` · `clear` · `export --out FILE` | Fail-closed global transparent proxy (credentials never in argv) |
| `camera` | `status [--check]` · `set photo\|video FILE` · `mode naturalized\|faithful` · `clear photo\|video\|all` | Virtual camera media replay and Camera2 self-test |
| `google-services` | `status [--require-runtime]` · `enable [--release]` · `disable` · `releases` · `rollback-store` · `import-microg` · `import-mindthegapps` | Pinned Google Mobile Services (microG default) |
| `app` | `list [--third-party \| --system]` · `info PKG` · `install PATH [--split APK]` · `uninstall PKG [--keep-data]` · `launch TARGET [--wait] [--debug]` · `stop PKG` · `clear PKG` · `grant PKG PERM` · `revoke PKG PERM` | Application management (blocks control daemon package) |
| `screenshot` | `--out FILE [--max-size N] [--format png\|jpeg] [--quality N]` | Atomic private (`0600`) screenshot capture |
| `ui` | `dump` · `find` · `tap` · `text TEXT` · `wait [--timeout-ms N]` (with `--text`, `--text-contains`, `--id`, `--desc`, `--class-name`, `--index`) | Selector UI inspection & interaction without persistent AccessibilityService |
| `input` | `tap X Y` · `swipe X1 Y1 X2 Y2 [MS]` · `longpress X Y [MS]` · `pinch CX CY R1 R2 [MS]` · `key KEY` · `text TEXT` | Kernel uinput gesture/key/text injection |
| `automation` | `start SCRIPT [--name] [--timeout-ms]` · `list` · `status JOB_ID` · `cancel JOB_ID` | Bounded asynchronous on-device JS automation jobs |
| `inspect` | `status` · `ca-install CERT.pem [--no-propagate]` · `ca-list` · `ca-clear [--cert ID] [--restart]` · `cleanup` | Reversible system CA overlay and verified full inspection cleanup |
| `frida` | `install [--from-file PATH]` · `start [--port N \| --random-port] [--no-forward]` · `stop [--restart]` · `status` · `load-script PKG SCRIPT [--spawn] [--oneshot]` | Explicit opt-in Frida inspection lifecycle |
| `capture` | `start [--bpf EXPR] [--duration-sec N] [--max-mb N]` · `stop [--out FILE.pcap] [--purge]` · `status` · `purge` | Zero-guest-footprint host-side PCAP capture |
| `logcat` | `[--package PKG] [--tag TAG] [--level V\|D\|I\|W\|E\|F] [--lines N] [--follow] [--json]` | Bounded logcat read or streaming follow |
| `net-shape` (`network`) | `profile NAME` · `status` · `clear` · `reconcile` | Zero-guest-footprint host `tc netem` network conditioning |
| `port` | `forward LOCAL REMOTE` · `reverse GUEST HOST` · `remove DIR PORT` · `list` · `clear` · `reconcile` | Persistent instance-scoped ADB port forwards/reverses |
| `jdwp` | `list` · `set PKG` · `clear` · `attach TARGET --local-port PORT` · `detach` | Local JDWP debugger configuration and attach/detach |
| `root` | `status` · `exec COMMAND...` | Token-gated root helper status and shell execution |
| `adb` | `[-i \| --interactive] ARGS...` | Instance-scoped ADB (interactive TTY passthrough for `adb shell` / `adb logcat`) |
| `logs` | `[--out-dir DIR]` | Collect Docker/ADB runtime logs |
| `bugreport` | `[--out FILE] [--no-doctor] [--logcat-lines N] [--docker-log-lines N]` | Create an atomic mode-`0600` redacted diagnostic ZIP bundle for issue triage |
| `gc` | `[--dry-run] [--keep-images N] [--include-fstrim] [--prune-backups]` | Reclaim build objects, old derived images, stale temp dirs, and retained backups |
| `mcp` | `serve` · `config [--portable]` | Local stdio MCP server and client configuration |
| `service` | `serve ...` · `token create\|list\|revoke ...` | Remote Streamable HTTP MCP / Workbench service and bearer token management |

## Internal Maintenance & Contributor Plumbing (`./xenoid maint`)

Low-level build, release, and internal plumbing commands live under `./xenoid maint`:

- `maint build list | all [--force] | <target>` — dynamically exposes all 25 build targets from `artifacts.ALL_TARGETS` (camelCase and kebab-case aliases, including `drmHal` / `drm-hal`)
- `maint start`, `maint daemon health|ensure|install`
- `maint runtime-build-image`, `maint runtime-context`, `maint make-rootfs`, `maint linux-binderfs`
- `maint profile status|env|dump|deploy-helper`, `maint hide status|apply|deploy|overlay-status|cleanup-overlay`
- `maint netctl status|set-mac|deploy`, `maint ebpf build|load|status|smoke|unload`
- `maint package-release`, `maint verify-release`
- `maint proxy-reconcile`, `maint proxy-prepare`, `maint camera-apply`, `maint location-apply`, `maint input-deploy`, `maint storage-prune-backups`
