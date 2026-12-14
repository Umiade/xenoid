# Xenoid

**One command. Persistent, coherent ARM64 Android instances for testing, automation, and AI agents.**
Native `arm64-v8a` on Apple Silicon macOS and Linux ARM64 · No x86 translation · Zero-dependency Web Workbench & MCP.

[Chinese Version](README_CN.md) · [Quick Start](#quick-start) · [Known Issues](KNOWN-ISSUES.md) · [Engineering Notes](docs/notes/README.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

---

```bash
./xenoid setup && ./xenoid init --country US && ./xenoid up && ./xenoid console
```

`./xenoid up` is the single production convergence command. A successful return means the container runtime, control daemon, device/location profile, kernel protection, storage, and configured services are all live and verified. Partial readiness is treated as failure; unsupported hosts, ambiguous ownership, and stale artifacts fail closed instead of guessing.

## At a glance

| Surface | What Xenoid provides |
| --- | --- |
| **Runtime & Devices** | Persistent Android 13 (default), 15, and 16 (`64only`) across **14 hardware archetypes** (Pixel 6–9, Nothing Phone 1, Fairphone 5, Xperia 10 VI) |
| **Convergence & Fleet** | Content-addressed artifacts & images, crash-safe snapshots, single-command clones, and bounded multi-instance fleet orchestration |
| **Streaming & Workbench** | On-device H.264/Opus streaming (~3 ms cached keyframe reconnect), real-time WebSocket touch/keyboard, and selector UI automation without a persistent `AccessibilityService` |
| **Identity & HAL Coherency** | Independent country/SIM/carrier/APN/LTE-cell profiles, in-place `device regenerate` (no container recreate), dynamic SoC telemetry (`google_gs` / `qcom_sm`), touch-coupled IMU, Camera2, Audio, GNSS, Fingerprint, Widevine DRM, and KeyMint v4 AIDL HALs |
| **Networking & Inspection** | Fail-closed global transparent proxy (SOCKS5/HTTP(S)/Clash/subscriptions), zero-footprint host PCAP & `tc netem` shaping, reversible system CA, and opt-in Frida with verified cleanup |
| **AI Agent & Control Plane** | Standard MCP (`stdio` + Streamable HTTP `2025-06-18` / `2025-03-26`, 24+1 domain tools), token-gated loopback `rootd` (no app-visible `su`, zero in-guest UI), and default image-bound microG |

Frida is an explicit inspection capability and never enters normal startup. Credentials, proxy sources, keyboxes, imported Google binaries, captures, and runtime state stay local and untracked.

## Security limits

KeyMint runs in software; it does not provide hardware-backed key custody, Play Integrity, or Google device certification. Its current wrapping root is not an instance-specific secret. Do not rely on it to protect sensitive application keys. Cold-start key recovery and boot-lifetime authorization across configuration changes require further validation. Successful `up` and `doctor` results establish runtime readiness, not these security guarantees.

The archetype catalog describes configured profiles, not acceptance evidence for every host. Unsupported ISA and runtime prerequisites must remain failures rather than being bypassed for a successful test result.

## Requirements

### Apple Silicon macOS

- Apple Silicon Mac
- macOS with Homebrew
- Python 3.9 or newer
- At least 8 GiB allocatable memory

### Linux ARM64

- Ubuntu 22.04 or 24.04 ARM64
- Docker Engine
- Root or sudo access
- A kernel with `binder_linux`/binderfs support

Xenoid supports one production architecture: an ARM64 host running 64-bit Android 13, 15, or 16 (`64only`). ARMv8.2 archetypes run natively on Apple Silicon and Linux ARM64; ARMv9 archetypes require an SVE2-capable Linux ARM64 host unless `--allow-isa-mismatch` is explicitly opted into. x86 and 32-bit Android are not compatibility targets.

## Quick Start

`./xenoid init` auto-detects macOS (`colima-docker`) vs Linux ARM64 (`linux-docker`), and `./xenoid setup` installs runtime dependencies with live terminal progress (pass `--with-build-tools` when compiling from source):

```bash
./xenoid setup
./xenoid init --country US
./xenoid up
./xenoid console
```

Interactive terminals display compact human-readable tables, status cards, and live phase progress; pipes, CI scripts, and `--json` always emit canonical machine-readable JSON.

Run `init` once per instance. Later calls to `up` reuse healthy artifacts, images, storage, and containers.

## Common Operations

This section covers the everyday subset. The [command reference](docs/commands.md) lists every command and subcommand.

### Runtime

```bash
./xenoid up
./xenoid up --dry-run
./xenoid up --skip-build
./xenoid status
./xenoid doctor --require-runtime
./xenoid logs
./xenoid bugreport --out /tmp/xenoid-bugreport.zip
./xenoid view
./xenoid stop
./xenoid adb shell getprop ro.product.model
```

`--dry-run` is observational. `--skip-build` still validates source, tools, artifact records, outputs, and image identity; stale or missing work fails instead of compiling.

### Instances

```bash
./xenoid instance list
./xenoid device archetypes
./xenoid instance create phone-a --archetype pixel-7-pro-a15 --country US
./xenoid instance create phone-qcom --archetype nothing-phone-1 --country GB --no-google-services
./xenoid instance clone phone-a phone-b --snapshot clean-baseline
./xenoid --instance phone-a up
./xenoid instance delete phone-a --dry-run
./xenoid instance delete phone-a
```

Without `--instance`, Xenoid selects `default`. `delete` irreversibly
destroys the instance's Android user data and releases its container, data
volume, Docker network, ports, and registry lease; shared runtime images and
engine-host protection are retained. `--dry-run` reports the plan without
deleting.

### Device and Location Identity

```bash
./xenoid location list
./xenoid location set US
./xenoid location status --check

./xenoid device collect --out /tmp/device-profile.json
./xenoid device apply examples/fingerprints/pixel-raven-android13.json
./xenoid device regenerate
```

`device regenerate` rotates device, SIM, boot, storage, Google, and application identity in place — one soft reboot, no container recreation — while preserving user data and installed applications. Default `offline-seeded` mode disables microG check-in (`cloudMessaging=unsupported`); pass `--google-identity-mode online-checkin` to obtain a fresh server-assigned GSF ID and retain active FCM.

### Global Proxy

```bash
./xenoid proxy set --prompt
./xenoid proxy on
./xenoid proxy status --check
./xenoid proxy off

chmod 600 /path/to/proxy-source
./xenoid proxy set /path/to/proxy-source --no-ipv6
```

Secrets do not belong in command arguments. Proxy failure retains quarantine instead of silently exposing direct egress.

### Xenoid Workbench, Snapshots, Fleet, and Debugging

```bash
# Launch Xenoid Workbench (opens browser, copies ephemeral session token to clipboard via stdin)
./xenoid console --instance default

# Fast screenshots, selector UI automation, snapshots, and data-bearing clones
./xenoid screenshot --out /tmp/screen.png
./xenoid ui dump
./xenoid snapshot create clean-baseline
./xenoid instance clone default phone-b --snapshot clean-baseline
./xenoid fleet status --all --concurrency 4

# Developer debugging and zero-footprint host network shaping
./xenoid app list --third-party
./xenoid logcat --package com.example.app --lines 200
./xenoid net-shape profile lte-poor

# Zero-footprint host PCAP, reversible system CA, and opt-in Frida
./xenoid capture start --bpf "tcp port 443"
./xenoid capture stop --out /tmp/trace.pcap
./xenoid inspect ca-install /path/to/ca.pem
./xenoid frida install && ./xenoid frida start --random-port
./xenoid inspect cleanup
```

### Root, Applications, and Camera

```bash
./xenoid root status
./xenoid root exec id

./xenoid app install /path/to/app.apk
./xenoid app launch com.example.app/.MainActivity
./xenoid input tap 540 1800

./xenoid camera set photo /path/to/image.png
./xenoid camera status --check
```

### Google Services

New instances default to `microg` release `microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0`; use `init --no-google-services` to disable it explicitly. The first `up` securely acquires and verifies the pinned assets; details and manual fallback commands are in [operations](docs/operations.md#google-play-services-default).


### Standard MCP, Remote Service, Build, and Verification

```bash
./xenoid mcp config
./xenoid mcp serve
./xenoid service token create --name agent --all-instances --scope read --scope control
./xenoid service serve --bind 127.0.0.1 --port 8765

./xenoid maint build all
./scripts/verify.sh --fresh
./xenoid maint package-release --version 0.9.6
./xenoid maint verify-release dist/release/xenoid-0.9.6.tar.gz
```

## Documentation & Governance

| Document | Contents |
| --- | --- |
| [KNOWN-ISSUES.md](KNOWN-ISSUES.md) | Hardware/ISA/kernel matrix, Android 16 & KeyMint limits, Phonesky rollback, and bug-report steps |
| [docs/commands.md](docs/commands.md) | Complete CLI command and `maint` reference |
| [docs/architecture.md](docs/architecture.md) | System layers, convergence journals, daemon API, HALs, proxy, and hiding contracts |
| [docs/operations.md](docs/operations.md) | macOS Colima / Linux ARM setup, storage growth, compaction, GMS, and remote Docker engines |
| [docs/build.md](docs/build.md) | 25 build targets, content-addressed images, validation DAG, and deterministic release chain |
| [docs/notes/README.md](docs/notes/README.md) | Root-cause analysis notes on BuildKit caching, Android 16 `memfd`, property alignment, and image identity |
| [docs/mcp-tools.md](docs/mcp-tools.md) & [docs/remote-service.md](docs/remote-service.md) | Standard MCP tool schemas, Streamable HTTP auth, scopes, and Workbench deployment |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [TRADEMARKS.md](TRADEMARKS.md) | DCO sign-off, SPDX licensing, vulnerability disclosure, and brand/package-name policy |

Use each command's `--help` output as the authoritative parameter reference. Before filing a bug, check [KNOWN-ISSUES.md](KNOWN-ISSUES.md) and attach a redacted diagnostic archive from `./xenoid bugreport`.

## License

Xenoid original source is licensed under `GPL-3.0-or-later`. More-specific and third-party terms are listed in [NOTICE](NOTICE) and remain controlling for their covered material. Trademark and package-name terms under GPL-3.0 §7(e) are defined in [TRADEMARKS.md](TRADEMARKS.md).

## Acknowledgments

Xenoid stands on upstream work. Credit belongs where it was earned:

- [Android Open Source Project](https://source.android.com/)
- [redroid](https://github.com/remote-android/redroid-doc)
- [microG](https://microg.org/)
- [LineageOS for microG](https://github.com/lineageos4microg)
- [MindTheGapps](https://gitlab.com/MindTheGapps/vendor_gapps)
- [TEESimulator](https://github.com/JingMatrix/TEESimulator)
- [Frida](https://frida.re/)

Third-party components remain under their respective licenses.
