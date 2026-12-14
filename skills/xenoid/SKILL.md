---
name: xenoid
description: Operate Xenoid local Android 13, 15, and 16 ARM64 runtimes across 14 Pixel and Qualcomm archetypes on Apple Silicon macOS and Linux ARM64. Covers setup, init, convergence (`up`), health (`doctor`), instances, snapshots, fleet, location, proxy, camera, Google services, Xenoid Workbench, standard MCP, and opt-in security inspection.
---

# Xenoid Operator Workflow

## Core Rules

1. Always work from the repository root (`./xenoid`).
2. `./xenoid up` is the single production convergence command. Never replace `up` with ad-hoc `maint start` or manual helper deployments.
3. Interactive terminals render compact human cards/tables and live stderr progress; pass `--json` (or pipe stdout) when parsing output programmatically.
4. Frida and System CA overlays are opt-in inspection capabilities. Always run `./xenoid inspect cleanup` and verify `inspectionClean == true` before production acceptance.
5. Never pass proxy secrets or keybox contents in CLI argv; use `--prompt`, `--stdin`, or an owner-only mode-`0600` file.

## Day-1 Setup & Boot

```bash
./xenoid setup                       # installs runtime deps with live progress (add --with-build-tools for source builds)
./xenoid init --country US           # auto-detects macOS vs Linux ARM64; stages initial country before first boot
./xenoid up
./xenoid doctor --require-runtime
./xenoid console                     # opens Xenoid Workbench + copies ephemeral token to clipboard
```

## Multi-Instance, Snapshots & Fleet

```bash
./xenoid instance list
./xenoid device archetypes
./xenoid instance create agent-1 --archetype pixel-7-pro-a15 --country US --no-google-services
./xenoid instance clone default agent-2 --snapshot clean-baseline
./xenoid instance delete agent-1 --dry-run
./xenoid instance delete agent-1

./xenoid snapshot create clean-baseline --description "Logged-in clean state"
./xenoid snapshot list
./xenoid snapshot restore clean-baseline

./xenoid fleet status --all --concurrency 4
./xenoid fleet up --instances default,agent-2 --skip-build
```

## Identity, Location, Proxy & Camera

```bash
./xenoid location list
./xenoid location set GB             # converges directly via ConvergenceExecutor (use --stage to batch changes before up)
./xenoid location status --check --verbose
./xenoid location set-coords 51.5074 -0.1278

./xenoid device regenerate           # in-place identity rotation (soft reboot, preserves apps/data)
./xenoid device keybox status --check

chmod 600 /path/to/proxy.conf
./xenoid proxy set /path/to/proxy.conf --no-ipv6
./xenoid proxy status --check
./xenoid proxy off

./xenoid camera set photo /path/to/photo.png
./xenoid camera status --check
```

## Interactive Debugging, Agent MCP & Security Inspection

```bash
./xenoid adb shell                   # interactive TTY passthrough (no 15s kill timeout)
./xenoid app list --third-party
./xenoid logcat --package com.example.app --lines 200
./xenoid net-shape profile lte-poor
./xenoid net-shape clear

./xenoid mcp config                  # ready-to-paste standard stdio MCP config (24+1 domain tools)
./xenoid service serve --bind 127.0.0.1 --port 8765

# Opt-in inspection & mandatory clean rollback
./xenoid capture start --bpf "tcp port 443"
./xenoid capture stop --out /tmp/trace.pcap
./xenoid inspect ca-install /path/to/ca.pem
./xenoid frida install && ./xenoid frida start --random-port
./xenoid inspect cleanup
```

## Internal Contributor / Maintenance Plumbing

Build targets (all 24), release packaging, and low-level helper diagnostics live under `./xenoid maint`:

```bash
./xenoid maint build list
./xenoid maint build all
./xenoid maint ebpf status
./xenoid maint package-release
./xenoid maint verify-release dist/xenoid-*.tar.gz
```
