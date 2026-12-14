# Changelog

[Chinese Version](CHANGELOG_CN.md)

All notable changes to Xenoid are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); releases are tagged
`xenoid-<version>` and the daemon `versionCode` is
`major * 10000 + minor * 100 + patch`.

## [0.9.6] - 2026-12-14

### Changed

- Unified runtime-image resolution across `up`, `start`, rootfs actions, and
  Google status via `RuntimeImageBuilder.lookup_boot_compatible()`, removing
  split-brain failures between `inputSha256` and `bootInputSha256` on version
  bumps and daemon-only upgrades.
- Replaced `object.__new__(ArtifactBuilder)` and
  `object.__new__(RuntimeImageBuilder)` observation shortcuts in `backend.py`
  with explicit `read_only=True` constructors, and removed transient
  session/Docker selection variables (`TMPDIR`, `DOCKER_HOST`,
  `DOCKER_CONTEXT`, `COLIMA_PROFILE`, `XENOID_DOCKER_CONTEXT`) from artifact
  identity digests.
- Stabilized runtime-image tool/builder inputs and static gate identities
  against routine host OS/Docker/Python patch updates, added stat-keyed file
  digest caching in `GateRunner`, and removed redundant post-ensure image
  re-scans, duplicate `SharedProtectionManager.ensure()` `inputs()` checks,
  double `observe_convergence()` calls after artifact resolution, and dead
  helpers.

### Fixed

- Passed preobserved `desired_runtime` from `google_services_status()` into
  `_container_effective_image_identity()`, preventing `google_binding_not_ready`
  live-acceptance failures after in-place daemon version upgrades.
- Kept `observe_convergence()` strictly read-only for `location-identity.json`,
  allowed fresh Google binding recovery after interrupted first-boot runs when
  `storage.source == "fresh"`, cleared obsolete non-locked convergence journals
  when artifact caches are rebuilt, and lazily evicted stale unreferenced cached
  location profiles on dataset version updates.

## [0.9.5] - 2026-12-14

### Added

- Android 13, 15, and 16 (`64only`) multi-version runtime support and 14
  built-in multi-OEM hardware archetypes: Google Pixel 6/6 Pro/7/7 Pro across
  Android 13/15/16, Qualcomm Snapdragon light-AOSP profiles (`nothing-phone-1`,
  `fairphone-5`, `xperia-10-vi`), and host-SVE2-gated ARMv9 flagships
  (`pixel-8-pro-a15`, `pixel-9-pro-a16`, with explicit `--allow-isa-mismatch`
  override). Includes per-scope eBPF `uname` shaping, standalone Widevine DRM
  AIDL HAL (`drmHal`), KeyMint v4 AIDL across API 33–36, AIDL Radio v1 HAL
  (`xenoid-radio-config`) for API 34+, 16 KiB ELF segment alignment, symbol-
  and structure-verified A13/A15/A16 binary/framework patchers, dynamic
  `DisplayControl` / `ScreenCapture` streaming bridges, and per-namespace
  `google_gs` / `qcom_sm` kernel telemetry, UFS mount-source, and sysfs/property
  isolation.
- Web Console responsiveness and status UX overhaul:
  - Bounded `StreamHub` latest-keyframe + GOP caching (reducing static-screen
    reconnect/open time to ~3 ms), low-latency `MediaCodec` hints, expanded
    daemon `streamPool` (6 workers), and `TCP_NODELAY` across daemon and
    WebSocket stream/input sockets.
  - Real-time `scrcpy`-style WebSocket `pointerDown`/`pointerMove`/`pointerUp`
    touch/drag streaming, smooth wheel scrolling, right-click Back, middle-click
    Home, focused keyboard/paste input, and letterbox-aware physical touchscreen
    coordinate mapping via `/v1/instances` display geometry.
  - Unified stage loading/connecting/reconnecting/converging/stopped/error
    overlays, immediate stream attach without blocking on `xenoid_status`,
    instant initial preview, dark-mode native selects, and consistent loading
    indicators across Fleet and Workbench tabs.

### Changed

- Streamlined CLI command surface (`maint` grouping, TTY human-readable default
  with `--json` / `--format`, zero-config `init`/`up`), consolidated MCP v1.0
  tool schema (`xenoid_device`, `xenoid_app`, `xenoid_input`, `xenoid_network`,
  `xenoid_inspect`, `xenoid_snapshot`), hardened daemon stealth (zero in-device
  UI surface), and uncapped CPU/SoC/GPU/sensor/display/storage profile
  coherence across archetypes.

### Fixed

- Aligned synthetic `prop_info` records and interposed `__system_property_read`
  in `xenoid-zygote`, resolving crashes in apps (including TikTok) that read
  synthetic property records directly.
- Multi-instance ownership checks read Docker inventory in bounded groups. Large
  inspect responses no longer turn healthy siblings into an ambiguous inventory;
  missing containers or duplicate owners still fail the check.
- Human-readable `doctor` distinguishes incomplete evidence and skipped checks
  from a complete pass. JSON results and exit status are unchanged.
- Shared graphics and framework buffers run cleanly without `/dev/ashmem`:
  gralloc uses size-sealed, writable `memfd` storage, Android 16 enables
  `sys.use_memfd=true` on `post-fs-data`, and `xenoid_kmod` answers
  `ASHMEM_GET_SIZE` (`do_vfs_ioctl` with ARM64 32-bit sign-extension) for
  kernel-mounted `SB_KERNMOUNT` `memfd` descriptors so `ApplicationSharedMemory`
  initialization succeeds on Linux 6.8+ hosts.
- Android 15/16 radio services (`xenoid-radio-config` AIDL Radio v1) keep modem
  power, UICC applications, registration, and data-call state consistent, publish
  profile and link-restoration notifications, return explicit errors for
  unsupported SIM-lock and capability requests, and preserve stock
  `telephony-common.jar` / on-disk `boot.oat` integrity on API 34+.
- KeyMint HAL (`xenoid-keymint`) isolates wrapped key blobs per instance with a
  persisted `0600` 128-bit random root KEK seed (`.km_seed`, with hidepid-safe
  `/proc/self` in-place compatibility for pre-existing `persistent.sqlite`
  stores), persists verified-boot and patchlevel state (`.km_boot`) so cold
  restarts decrypt both post-daemon and first-boot early-boot keys before daemon
  startup, latches `earlyBootEnded` and `MODULE_HASH` across profile pushes, and
  enforces `MAX_USES_PER_BOOT` process-wide across TA reloads and key upgrades.
- UI hierarchy capture initializes the main Looper required by newer Android
  accessibility APIs instead of crashing its one-shot helper.
- Android 16 netd retains the stock service configuration with only the additional
  `BPF` capability required by its startup map check. Host-wide unprivileged BPF
  remains disabled.

## [0.9.4] - 2026-12-12

### Added

- First-class `gpu_mode`, DRM render-node, 60/120 Hz, CPU, memory, shared-memory,
  and PID-limit configuration. Linux DRM uses the redroid host renderer and
  fails closed when the requested device is absent; macOS retains the guest
  renderer. Application GLES/Vulkan queries expose coherent Mali-G78 identity
  without replacing the owning renderer or its feature capabilities.
- Dynamic Tensor interrupt/memory/battery/thermal telemetry, touch-coupled IMU,
  Raven audio/GNSS/fingerprint HALs, Camera2 autofocus/FULL metadata, and the
  matching hardware-feature declarations. These components now share the same
  content-addressed artifact and runtime-image publication path.

- On-device H.264/Opus DEX streaming with authenticated screenshots, bounded XNDS
  fan-out, and a zero-dependency browser console. The console terminates RFC 6455
  in the existing remote service, enforces read/control/admin scopes, and supports
  fleet views, touch/key/text input, selector automation, and bounded uploads.
  Authenticated WebSocket streams run in an independent stream pool (default 32
  streams) with passive ping/pong keepalive, Web UI defaults (`16` HTTP
  concurrency / `600 req/min` vs MCP-only `8` / `120`), server-advertised rate
  limits, batched `/v1/fleet/status` telemetry, and in-place tile/stream reuse
  across refreshes and mid-handshake density/search changes.
- Control-plane anti-detection hardening: `dev.xenoid.daemon` package-visibility
  filtering for `appId >= 10000` (`AppsFilterImpl`/`ComputerEngine`), `specialUse`
  foreground service without launcher discovery, neutral init/vendor/staging
  names (`init.gs101.rc`, `libril-gs101.so`, `/mnt/vendor/persist_staging`),
  kernel `filldir64` raw `getdents64` filtering, complete `dev.xenoid.hide/v1`
  enforcement, pre-seeded single-boot fresh convergence, Phonesky v3 lineage
  support with `rollback-store`, and `--google-identity-mode online-checkin`.
- Crash-safe instance snapshots, data-bearing clones with authenticated proxy-state
  adoption and fixed-operation-ID identity regeneration, bounded fleet orchestration,
  and transactional signed OTA with backup, LiveAcceptance, rollback, and recovery
  retention.

- Developer and researcher workflows: structured app management, bounded/streaming
  logcat, forward/reverse ADB and JDWP sessions, host network conditioning,
  deterministic CI instrumentation with JUnit/failure artifacts, engine-host PCAP,
  reversible system CA overlays, and opt-in Frida sessions with durable cleanup,
  complete runtime restart, and host-state reconciliation.

- `proxy set|import|subscribe --no-ipv6`: operator-selected IPv4-only proxy
  mode for exits without IPv6 egress. The desired state persists an
  `ipv6Allowed` flag end to end (host CLI, daemon state store, agent,
  engine); the engine publishes no IPv6 listeners, meters device IPv6 and
  then drops it before any redirect or uplink path, and the data-plane
  proof requires IPv6 to be blocked rather than functional, mirroring the
  existing `--no-udp` semantics. Dual-stack remains the default; existing
  persisted sources decode with IPv6 allowed.

### Fixed

- Multiple local Colima engines no longer cross-route runtime, snapshot,
  protection, proxy, storage, or preflight host operations through the currently
  selected profile. The configured Docker context now pins the matching Colima
  profile, and initialized `build all` uses the same engine context as `up`.
- The zygote seccomp boundary closes the `setpriority(PRIO_USER, …)` active-UID
  oracle alongside `getpriority`, returning `ESRCH` in ordinary and isolated
  apps while preserving process and process-group priority operations.
- Automation waits for task completion and propagates action/script failures.
  The daemon no longer replays failed scripts through a regex fallback, bounds
  execution to 30 seconds, and releases its WebView. Host execution authenticates
  through secret stdin and rejects missing Node.js instead of reporting a plan
  as execution. JSON responses preserve control characters and structured results.
- Removed source-string, AST-wiring, documentation-wording, and duplicate
  implementation checks from existing test scripts and gate registrations;
  retained behavioral, protocol, artifact, persistence, and live checks.
- macOS installation now supplies and registers Homebrew Buildx independently
  of Docker Desktop, validates plugin availability, and pins installer engine
  operations to Colima. Preflight distinguishes an unavailable binderfs probe
  from a proven missing kernel module.
- Gradle daemon builds and runtime-image APK verification use the existing SDK
  resolvers, so an installed SDK is available without shell-only environment
  setup. Missing image observations fail closed rather than creating an
  unbound reuse plan; resolved or changed image inputs trigger guarded replanning.
- Retained convergence plans revalidate reboot-lost runtime, control-plane,
  and shared-protection readiness before resuming. Safe replanning adopts
  committed boot-seed filesystem identities; unproven targets still fail
  closed. Low-level `start` refuses to bypass a pending convergence journal.
- Successful rootfs builds remove their invocation-owned extraction workspace
  before disabling the failure cleanup trap, preventing stale extracted trees
  from accumulating after ordinary builds. Disk-maintenance guidance now
  distinguishes logical capacity from allocation and avoids unbounded zero-fill
  and unverified disk replacement.
- Proxy reboot recovery accepts the engine's supported 1 MiB ownership ledger
  instead of truncating its read at 64 KiB. Structural hook identity is stable
  across configuration generations, preventing duplicate rules and rollback
  records; writer and reader size/resource bounds agree without dropping records.

- The instance `network_dns_servers` configuration now actually reaches the
  Android data plane. The cellular profile's `dataCall.dnses` carries the
  configured list, the daemon publishes it through `net.dns1`/`net.dns2` and
  re-establishes the data call on every boot, and location verification
  reads back the effective `LinkProperties` DNS. Previously the value only
  fed Docker's `--dns`, which never surfaces inside the Android mount
  namespace, so the vendor RIL always fell back to `1.1.1.1`/`8.8.8.8`.
  Host observation opens a pending location transaction when the cached
  profile's DNS list drifts from the configuration, so existing instances
  converge (one container recreate) on the next `./xenoid up`.
- Full-stack performance, stability, and storage reclamation: parallelized host
  convergence/LiveAcceptance/Google Services observation with persistent
  artifact digest caching and HTTP keep-alive daemon transport; added explicit
  fail-closed `./xenoid gc`; optimized eBPF/kmod hot paths and raised
  kretprobe `maxactive`; eliminated daemon JDWP idle CPU spin and ART `Os.open`
  FD leaks; sleep-gated idle `xenoid-sensorshal`; and hardened streamer backpressure
  and native HAL locking without weakening stealth invariants.

## [0.9.3] - 2026-10-12

Reliability hardening across convergence, recovery paths, and the engine
host, plus host Python 3.9 compatibility.

### Added

- `xenoid --instance <name> delete`: irreversibly deletes the
  selected instance and frees its owned engine resources. The command
  quiesces and removes the owned container, removes the owned data volume
  and Docker network, runs proxy cleanup, then drops the private control
  state, instance config, and operator registry lease (slot, host ports,
  subnets, route tables). It fails closed when any engine resource's
  ownership labels do not match the lease, always retains shared runtime
  images and engine-host protection, is idempotent across interruptions,
  and supports `--dry-run` to report the plan without mutating.

### Fixed

- All host entrypoints import and run on the stock Python 3.9
  interpreter again; a new contract gate pins the declared floor.
- `xenoid up` self-heals the control plane after an out-of-band
  container restart (root helper, adbd port, daemon bootstrap, proxy
  epoch) instead of failing acceptance; `xenoid status` reports
  `control_plane_restart_required` in that state.
- Read-only commands and MCP/remote read tools no longer restart the
  root helper or run bootstrap; recovery is an explicit `xenoid up`.
- `xenoid delete` fails closed when the engine is unreachable instead of
  orphaning the data volume.
- Regeneration resume no longer risks a second SSAID-wiping reboot on a
  transient receipt read, and an active-location read-back failure
  reopens a real restore transaction instead of retrying to failure.
- Proxy desired-state recovers from crash-orphaned temporary and empty
  control files (previously wedged until manual cleanup), and the daemon
  settings "Clear proxy" button works again.
- Camera HAL flush/close lock-order deadlock removed.
- The engine-host kernel module no longer probes the
  `security_getprocattr` dispatcher: on 6.8 kernels a container process
  reading `/proc/self/attr/apparmor/*` could panic the host. SELinux
  label synthesis is unchanged. The module now refuses to build on
  kernels older than 5.12.
- Convergence journals are preserved when the protection deployment is
  only momentarily unobservable, and the bounded child-process runner
  honors its deadline for stdin-heavy and orphaned-grandchild cases.
- The device-wide `android_id` is applied through SettingsProvider with
  fail-closed read-back.

### Removed

- The `xenoid-ssaid` helper: it rewrote the secure settings store as
  text, which is binary XML on Android 13. SettingsProvider is the single
  writer, and the runtime smoke now verifies the app-scoped SSAID store
  is preserved.

## [0.9.2] - 2026-09-18

In-place runtime device regeneration. `xenoid device regenerate` no longer
recreates the container: it commits fixed identity targets against the live
runtime, runs one host-driven soft reboot, then rotates the Google identity
in place through microG once the replacement daemon is healthy, and verifies
every factor by fail-closed read-back. The container, data volume, user
data, installed apps, keystore state, and location country/carrier are all
preserved.

### Added

- Runtime-image payload verification: after `buildx` exports `image.tar`,
  the builder replays the exported layers and hashes every payload
  destination produced by the Dockerfile `COPY` rules against the digests in
  `context-manifest.json`, failing with `runtime_image_payload_mismatch` on
  any divergence. A stale BuildKit local-context/blob cache hit can no longer
  publish an image whose payload bytes disagree with its records (observed
  with same-size, content-only payload changes).
  The replay also hashes each compressed layer blob against its OCI
  descriptor, accepts legal `./` root records, retires descendants when a
  wanted ancestor is replaced by a non-directory, and enforces layer,
  member, and decompression budgets with deadline/cancellation checks. The
  verification contract is mixed into `inputSha256`, so content labels
  minted before a contract change are never reused.
- In-process Widevine DRM identity: the `xenoid-zygote` preload serves a
  synthetic `IDrm` factory (`android::DrmUtils::MakeDrm` is an exported,
  interposable cross-DSO symbol in `libmediadrm.so`), so both Java `MediaDrm`
  and NDK `AMediaDrm_*` callers in every app process resolve the same
  implementation. It reports vendor `Google`, description `Widevine CDM`,
  algorithms, `securityLevel=L1`, and a `deviceUniqueId` read per call from
  the dedicated staged system property (mirrored to the profile file), so
  DRM identity can rotate without a userspace restart. This is an identity
  surface only: DRM playback and provisioning remain unsupported and the
  `drm` capability stays `unsupported`. `persist.xenoid.drm.id` has no
  explicit `property_contexts` mapping and inherits the base policy's
  default property label. The `ci-full` DRM gate transiently builds, installs,
  and removes an untracked ordinary-app probe that asserts Java/NDK agreement
  and per-call rotation, then restores the original property.

### Changed

- `xenoid device regenerate` is runtime-only. It publishes each fixed journal
  target once (GAID is the explicit postcondition exception described below)
  in a strict `dev.xenoid.device-regenerate/v3` journal (`prepared`, `staged`,
  `props_committed`, `settings_committed`, `radio_committed`,
  `storage_identity_committed`, `soft_rebooted`, `google_reset`, `verified`,
  `committed`), keeps its command name and backward-compatible nested
  `regeneration` object, and uses the same canonical top-level v3 result for
  direct success and crash-resume cleanup. It reports `runtimeOnly=true` /
  `containerRecreated=false`. Rotated factors:
  device-wide `ANDROID_ID`; per-app SSAID (the `settings_ssaid.xml` store is
  deleted and Android recreates it); `Build.SERIAL` / `ro.serialno` /
  `ro.boot.serialno`; `boot_id`; IMEI/IMEISV; SIM identity (IMSI, ICCID,
  MSISDN, LTE cell) via SIM-epoch rotation; `/data` `statfs` `f_fsid`;
  Bluetooth address; device name and network hostname; GAID and GSF Android
  ID (rotated through microG without clearing any Google package or running
  network check-in); and the DRM `deviceUniqueId`. Model, fingerprint, and
  build properties are unchanged.
- Google identity rotation runs entirely against the live microG runtime.
  One positive decimal GSF Android ID is deterministically derived from the
  regeneration transaction and committed Google binding. While GmsCore is
  force-stopped, microG check-in is disabled atomically
  (`com.google.android.gms_preferences.xml` `checkin_enable_service=false`),
  the exact target is published to `shared_prefs/checkin.xml`, the local
  `gservices.db` v3 schema (`main`/`overrides`/`saved_system`/`saved_secure`
  plus the `android_id` row), and the staged profile. `CheckinService` is
  never started and no network check-in is initiated or awaited. This
  `googleIdentityMode=offline-seeded` policy means regenerated instances do
  not support FCM registration or delivery; Google status reports
  `cloudMessaging=unsupported` with `offline-checkin-disabled` evidence and
  removes it from that instance's required runtime capabilities.
  GAID is deliberately not a fixed journal target. The daemon calls
  `IAdvertisingIdService.resetAdvertisingId` (Binder transaction 3) and
  disables global ad-tracking-limited (transaction 4), then accepts only a
  nonzero app-facing GAID different from its pre-transaction observation.
  The returned SHA-256 digest is observation evidence, not a target. Because
  the pinned microG `MemoryAdvertisingIdConfiguration` has no setter, later
  microG service/process recreation may rekey GAID again. Fail-closed
  verification requires both identifiers to differ from before and the GSF
  digest to equal its fixed target. Provider `none` skips the step; a
  configured non-microG provider fails unsupported. This phase runs after the
  soft reboot because the in-memory advertising-ID state is recreated by the
  zygote/GmsCore restart.
- The soft reboot is host-driven through the token-gated rootd path: `rild`
  and `zygote` restart first, and `keystore2` restarts only after the
  replacement `system_server`/PackageManager is live, so it never retains a
  stale binder handle and key-attestation binding is preserved. Readiness is
  observed as a genuine `sys.boot_completed` clear-to-set transition plus
  daemon health.
- The journal pins the original container ID/epoch. `up` resumes a stopped
  `--restart=no` runtime only by starting that exact container, and every
  final read-back rejects replacement. A rootd receipt, written only after
  SSAID deletion and RIL/zygote restart dispatch, distinguishes the requested
  reboot from unrelated `system_server` or container restarts.
- Bluetooth identity now uses Android 13's user-0 `Settings.Secure`
  `bluetooth_address` plus `bluetooth_addr_valid`. The generated hostname is
  staged privately and replayed with display runtime state after each ordinary
  container restart.
- `/data` `f_fsid` is now a runtime input: writable kernel-module parameters
  feed the `vfs_statfs` shaping and the same value is mirrored into the
  shim/zygote staging file, so kmod, shim, zygote, and raw `statfs` syscalls
  all agree. The on-disk ext4 UUID is no longer app-visible.
- Legacy v1/v2 regeneration journals are still detected but are no longer
  resumable: they fail with `device_regeneration_legacy_pending`, and
  recovery is to delete the recorded legacy journal files and rerun
  `device regenerate`.
- The daemon builds as `versionName 0.9.2` / `versionCode 902`.

### Removed

- `/proc/sys/kernel/random/uuid` overlay faking (a fixed kernel entropy
  source is itself an anomaly); `randomUuid` is gone from the identity model.
- Offline ext4 UUID rotation: `scripts/rotate-storage-identity.sh`, the
  storage-rotation backend path, and the `rotationTargetUuid` /
  `rotationTargetRootfsUuid` state fields. The instance-storage schema v5
  upgrade transparently drops empty legacy fields from ordinary v3/v4 records,
  but preserves crash-window evidence: any valid non-empty legacy rotation
  target fails closed with `storage_legacy_rotation_pending` and leaves the
  original state file byte-for-byte untouched.
- The container-recreate regeneration path and the
  `device regenerate --restart-legacy-transaction` escape.
- `device regenerate --skip-build`; regeneration now performs a mandatory
  runtime-only convergence preflight against existing validated artifacts.
  `up --skip-build` remains supported.

### Fixed

- The microG live gate now probes the pinned GmsCore release's actual
  `com.google.android.gms` process in both provider-managed and offline-seeded
  modes; it no longer waits for a nonexistent `:persistent` process after a
  userspace reboot.
- Google signature-policy verification now validates the image actually
  backing the running owned container (its immutable image ID plus the
  pinned Google labels) instead of the runtime image selected for the
  current full source tree, so a live-deployable daemon-only update no
  longer fails `google_services_runtime_not_ready` merely because unrelated
  current runtime-image inputs have no newly built image.
- Ordinary `up` crash-resume after `container_created` now starts the exact
  journaled container while validating both recorded runtime-image digest
  labels; it no longer requires an image-ID field that convergence journals
  do not store.
- The native DRM bridge clears byte-vector outputs before repeated Widevine
  identity reads and delegates stock non-Widevine key and crypto operations,
  preserving ClearKey behavior while the synthetic identity remains stable
  within one transaction.
- Overlay apply, cleanup, and revert now detach the retired
  `/proc/sys/kernel/random/uuid` bind mount left by older deployments.
- First-time `up` of a freshly initialized instance no longer fails with
  `storage_identity_mismatch`: fresh storage pending records now carry the
  convergence journal's pinned data UUID (and the rootfs pin is enforced at
  the initialize action), so the boot-seed target, the committed record, and
  the resume validator all agree. Previously the fresh image got a silently
  generated divergent UUID and every resume failed closed.
- Regeneration resume is engine-reboot safe: it restores the exact
  journal-pinned shared-protection deployment (recorded in the journal's
  before-state) while no runtime is active, re-runs bootstrap/rootd
  provisioning and the single-user guard before rehydrating, and a checkout
  change mid-transaction fails closed as inputs-changed. Radio rotation on
  resume now verifies the journaled profile digest before any
  LocationStateStore write, including the already-rotated retry path.
- `f_fsid` republish after a container start now waits for the ext4 `/data`
  pivot mount before classifying the staged leaf, so a fast `docker exec`
  can no longer read the pre-pivot outer `/data` and leave the kernel
  parameter at zero. The netns exclusivity proof enumerates every engine
  container, not only labeled ones.
- A journaled soft-reboot completion that later userspace-restarts (zygote
  crash) no longer triggers a second destructive zygote restart with SSAID
  re-wipe; the recorded receipt plus completion epoch prove exactly-once.
- `up --dry-run` holds the instance operation lock across the journal
  decision, unrelated mutators get the canonical v3 envelope for
  legacy/malformed journals instead of a bare identity error, and
  `xenoid_up` (MCP/remote) starts a cold engine host before the executor
  while `xenoid_up_plan` routes a pending regeneration journal to the same
  canonical v3 dry-run envelope as the real run.
- Fresh instances now seed a persistent synthetic Widevine `deviceUniqueId`
  during ordinary identity convergence instead of reporting Widevine
  unsupported until the first regeneration.
- The Google identity healer no longer retries forever when GMS is absent
  (provider `none` or the package removed): that surface is terminal, while
  transient rootd/service loss keeps bounded deduplicated backoff.
- Native DRM bridge correctness against the real Android 13 IDrm ABI: the
  real-factory bridge accepts the partial-backend `-ENODEV` initCheck the
  stock factory accepts (ClearKey delegation works on this HIDL-only guest);
  `requiresSecureDecoder` reads the mime as `const char*` (verified against
  the guest `DrmHal` signatures) instead of crashing; HDCP and security
  levels use the 1-based framework enums (`HDCP_V2_2=5`,
  `HW_SECURE_ALL=5`); and the `getKeyRequest` delegate trampoline forwards
  the ninth argument passed on the stack per AAPCS, so ClearKey key
  requests return correctly instead of `unknown key request type`.
  ClearKey assertions in the DRM smoke now match the platform's actual
  contract: enumeration and key flow work through the delegate, while the
  lazy HAL's timing-dependent static support query, unimplemented
  `removeKeys`, vendor/description property read, and direct CryptoSession
  algorithm setup (rejected `ERROR_DRM_CANNOT_HANDLE` by design) are
  tolerated exactly as stock behaves.

### Known issues

- Phonesky self-update: the Play Store may self-update the pinned Phonesky
  seed (30.4.17 to a newer release) on its own schedule, independently of
  regeneration — `device regenerate` neither clears nor launches Phonesky and
  does not initiate the update. The update is signed by a different Google
  certificate than the pinned seed's lineage, so component verification
  rejects it and `up` fails with `google_services_runtime_not_ready`.
  Recovery: `pm uninstall com.android.vending` rolls the Store back to the
  verified factory seed.

## [0.9.1] - 2026-09-18

First versioned record of the runtime as shipped today. No behaviour change
beyond the version plumbing itself.

Baseline: one production entrypoint, `./xenoid up`, converges the redroid
`64only` Android 13 ARM64 runtime, the token-gated daemon, the Raven
(Pixel 6 Pro) device profile, the protection layers (property area, overlay
mounts, kernel module, eBPF, servicemanager interposition, zygote preload),
storage, and the configured services. Device identity stays coherent across
framework APIs, properties, files, services, HALs, procfs, sysfs, and raw
syscalls. `xenoid device regenerate` rotates identity by recreating the
container. Google services run on the bundled microG; DRM playback and
provisioning are not supported. Frida remains an explicit, opt-in inspection
capability and is never part of normal production startup.

### Added

- Version plumbing: `./xenoid --version` prints the shared package version;
  the daemon builds as `versionName 0.9.1` / `versionCode 901`.
- `version-contract` CI gate keeping the four version strings, the
  formula-derived version code, and both changelogs in lockstep.
- This bilingual changelog, linked from both READMEs.

### Changed

- `xenoid-service` reports the shared package version instead of a
  hard-coded string.
