# Agent Instructions

Concise entry point for coding agents working in Xenoid. Read this file first; load deeper docs under `docs/` and `skills/` only when your task touches those areas.

## Product invariants

- One production architecture: Apple Silicon macOS (`colima-docker`) or Linux ARM64 (`linux-docker`) running 64-bit Android 13, 15, or 16 (`64only`). x86 and 32-bit Android are out of scope.
- `./xenoid up` is the sole production convergence owner (`ConvergencePlanner` / `ConvergenceExecutor`). Partial readiness is failure; `status` and `doctor` are strictly read-only.
- Privileged Android operations stay behind the authenticated daemon and token-gated loopback `rootd`. Never add an application-visible `su` path or in-guest settings UI.
- Frida and System CA overlays are explicit opt-in inspection capabilities, never part of normal startup; run `./xenoid inspect cleanup` and restart before production acceptance.
- Device identity must agree across framework APIs, properties, files, services, HALs, procfs, sysfs, and raw syscall-visible surfaces. Fix the layer that owns the data; never add detector-specific return-value patches.
- Python host code must stay Python 3.9+ standard-library only (no third-party runtime deps, no `@dataclass(slots=...)` or `kw_only=...`).

## Repository map

| Path | Role |
| --- | --- |
| `src/xenoid/` | Host CLI, convergence, artifact/image builders, GateRunner, LiveAcceptance, MCP, remote service, Web Workbench |
| `daemon/` | Android control daemon APK (`dev.xenoid.daemon`, listener-first bootstrap, encrypted proxy state, component managers) |
| `native/` | 25 ARM64 native targets: KeyMint v4, AIDL Radio v1 / RIL, Camera/Sensors/Audio/GNSS/DRM/Biometrics HALs, gralloc, zygote/svcman shims, kmod, eBPF, rootd, streamer |
| `runtime/` | Redroid runtime recipes, hardware-feature XML, host engine helpers, and binary/framework patchers |
| `data/` | Pinned archetypes (`data/archetypes/`), cellular country/carrier tables (`data/cellular/`), and Google release metadata (`data/google-services/`) |
| `tests/` | Contract tests, smoke suites, runtime probe APKs, and differential oracle harness (`tests/oracle/`) |
| `scripts/` | Build, verification (`verify.sh`, `ci.sh`), release, audit, and triage entrypoints |
| `docs/` | Architecture, operations, build, commands, MCP/remote service specs, and RCA technical notes (`docs/notes/`) |
| `skills/` | Operator (`skills/xenoid/SKILL.md`) and engineering (`skills/xenoid-development/SKILL.md`) playbooks |

## Quick commands

```bash
./scripts/verify.sh --fresh                  # full static GateRunner DAG (no prior cache reuse)
./scripts/ci.sh                              # CI static profile (--runtime / --full for live gates)
python3 scripts/audit-sensitive-data.py      # mandatory pre-commit privacy & English-only gate
./xenoid doctor --require-runtime            # read-only host + live runtime verification
./xenoid bugreport --out /tmp/bugreport.zip  # redacted diagnostic bundle for issue triage
```

## Gotchas (things that cost time)

- **BuildKit local-context staleness:** Same-size, content-only payload edits can be served stale by BuildKit `source.local` cache even when image labels show the new digest. `RuntimeImageBuilder` replays exported `image.tar` layers against `context-manifest.json`; never bypass this check (`docs/notes/buildkit-local-cache-staleness.md`).
- **NDK version ceiling (`27.2.12479018`):** NDK 28+ removed `android/binder_enums.h`, breaking camera, sensors, and radio stable-AIDL HAL builds. Keep `XENOID_NDK_VERSION` pinned to `27.2.12479018`.
- **Android 16 without `/dev/ashmem`:** Setting `sys.use_memfd=true` alone still fails `ApplicationSharedMemory.create()` on Linux 6.8+ kernels unless `xenoid_kmod` answers `ASHMEM_GET_SIZE` (`do_vfs_ioctl` with ARM64 32-bit sign-extension) on `SB_KERNMOUNT` `memfd` descriptors (`docs/notes/android16-memfd-ashmem-compat.md`).
- **VINTF manifest permissions:** Every VINTF fragment under `/vendor/etc/vintf/manifest/` must be mode `0644`; an unreadable fragment fails `libvintf`'s whole-manifest parse in unprivileged readers like `keystore2`.
- **Phonesky self-update drift:** Play Store may self-update past pinned seed `30.4.17` with a newer signer lineage, causing `google_services_runtime_not_ready` on the next `up`. Recover with `./xenoid google-services rollback-store` (or `./xenoid adb shell pm uninstall com.android.vending`).
- **Two image digests (`inputSha256` vs `bootInputSha256`):** Daemon-only APK updates preserve `bootInputSha256` and deploy in place; always resolve via `RuntimeImageBuilder.lookup_boot_compatible()` instead of comparing `inputSha256` directly (`docs/notes/split-brain-image-identity.md`).
- **English-only tracked tree:** `scripts/audit-sensitive-data.py` rejects CJK characters in every tracked file except `README_CN.md` and `CHANGELOG_CN.md`, and rejects personal paths, credentials, and banned internal analysis phrases.
- **Release allowlist:** `scripts/package-release.sh` enforces an explicit `allowed_files` / `allowed_prefixes` list; adding a new root-level tracked file requires updating it and checking `scripts/verify-release.py`.
- **macOS Bash 3.2:** Host shell scripts run under `/bin/bash` (3.2) on macOS; avoid Bash 4+ syntax (`mapfile`, associative arrays, `${var,,}`).

## Progressive disclosure (read only what your task needs)

| When your task involves... | Read |
| --- | --- |
| Everyday operator CLI & workflows | `skills/xenoid/SKILL.md`, `docs/commands.md` |
| Deep engineering contracts, Google/KeyMint/kernel safety, handoff rules | `skills/xenoid-development/SKILL.md` |
| System layers, convergence journals, daemon routes, HAL/proxy/hiding ownership | `docs/architecture.md` |
| Host setup (Colima/Linux), storage growth, compaction, GMS/proxy/location ops | `docs/operations.md` |
| 25 build targets, `ArtifactBuilder`, `RuntimeImageBuilder`, OTA & release chain | `docs/build.md` |
| Known limits, hardware/ISA/kernel matrix, Phonesky/KeyMint caveats | `KNOWN-ISSUES.md` |
| MCP schemas or remote HTTP/Workbench service & token scopes | `docs/mcp-tools.md`, `docs/remote-service.md` |
| Past root-cause analyses & non-obvious invariants | `docs/notes/README.md` |
| Licensing, SPDX headers, DCO sign-off, clean-room & contribution rules | `CONTRIBUTING.md`, `NOTICE`, `TRADEMARKS.md` |

## Engineering, privacy, and git rules

- Scope affected layers and call sites before editing; keep implementations boring and remove obsolete paths rather than adding shims.
- Validate the narrowest real path first, then run static gates (`./scripts/verify.sh --fresh`). Runtime or protection edits require `./xenoid doctor --require-runtime` and unprivileged + raw-syscall checks where applicable.
- Keep runtime state, captures, third-party samples, and local notes in ignored dot-directories. Run `python3 scripts/audit-sensitive-data.py` before every commit.
- Commit headers use lowercase English Angular format (`type(scope): subject`) enforced by `.githooks/commit-msg` (`git config core.hooksPath .githooks`), with DCO sign-off (`git commit -s`). Prefer small, single-contract commits over multi-feature mega-commits. Do not bypass hooks or rewrite published history.
