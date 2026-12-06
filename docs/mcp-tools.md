# Xenoid MCP tool contract

The `xenoid-mcp` stdio server exposes the catalog below to a trusted local agent for one fixed `XENOID_INSTANCE`. The catalog is generated from code; this document intentionally does not hard-code a count. Every call accepts exactly the documented camelCase properties and returns one JSON object with `ok`.

Runtime-dependent tools share the listener-first authenticated bootstrap path. The daemon credential is app-private and may be held only in a container-ID-bound host memory buffer; neither MCP adapter persists or returns it. Component tools require their own component readiness, while aggregate daemon health is final acceptance rather than a bootstrap prerequisite.

`xenoid-service` derives a smaller, scope-filtered network catalog from this local catalog. It adds required `instance` to every instance tool, supports `xenoid_instances_list`, keeps reads observational, and excludes unrestricted host paths/code, builds, packaging, deployment, binderfs, and host protection changes. See [`remote-service.md`](remote-service.md).

Both adapters redact credentials, proxy sources/keys, Keybox/SIM bytes, private paths/endpoints, raw commands/responses, and child streams. `xenoid_up` calls the shared executor directly and returns safe phase summaries in one final result; it never spawns/parses another CLI.


## Runtime lifecycle

### `xenoid_doctor`
Observe host dependencies, selected digest-bound GateRunner records, and an already-running runtime.
  - `full` (boolean): select the broader doctor-safe static record set
  - `requireRuntime` (boolean): fail when fresh `LiveAcceptance` cannot observe a ready runtime

Doctor is non-converging even with `full`: it never calls `up`, ensures daemon/rootd, builds/packages, runs mutating gates, or recursively invokes a suite. Runtime absence can be `ok=true, complete=false` unless `requireRuntime` is true.

### `xenoid_install_runtime_plan`
Dry-run macOS runtime dependency install plan
_No parameters._

### `xenoid_up_plan`
Return the exact read-only initial or resumable convergence plan.
_No parameters._

### `xenoid_up`
Run the canonical full Xenoid production convergence path.
  - `skipBuild` (boolean): validate required artifact records/objects and fail on stale or missing inputs instead of compiling

Reuse is automatic; no runtime-reuse field exists. With no pending regeneration, the executor chooses no-op, resume, start, create, or recreate and returns `schema=dev.xenoid.convergence/v1` with `plan`, `resumed`, safe `phases`, immutable `before`/`after`, and `nextActions`. CLI callers additionally receive pre-hash `dev.xenoid.progress/v1` JSONL and five-second heartbeats on stderr; MCP receives only the final bounded result.

When a validated regeneration is pending, `xenoid_up` resumes its recorded fixed targets and returns the canonical top-level `schema=dev.xenoid.device-regenerate/v3` result instead of wrapping it as convergence. Successful v3 results include `runtimeOnly=true`, `containerRecreated=false`, and the backward-compatible nested `regeneration` mirror. Regeneration is runtime-only and never recreates the container. A completed microG regeneration enters `googleIdentityMode=offline-seeded`; FCM registration/delivery are unavailable and Google status reports `cloudMessaging=unsupported` with `offline-checkin-disabled`. A legacy v1/v2 journal remains blocked (`device_regeneration_legacy_pending`); the delete-and-rerun recovery is trusted-local CLI only and is not an MCP tool.

### `xenoid_start`
Start the low-level Android runtime without full state convergence or acceptance.
  - `dryRun` (boolean)
  - `startColima` (boolean)
  - `installDaemonApk` (string)
  - `adbRoot` (boolean)
  - `recreate` (boolean)

`recreate` selects an already verified runtime image; it never builds artifacts/images. Normal operators should use `xenoid_up`.

### `xenoid_stop`
Quarantine, sync, and stop the owned Android runtime while retaining its immutable container ID and data volume.
_No parameters._

### `xenoid_status`
Observe runtime/cache/image/protection state. Important fields include `recommendedAction`, `driftReasons`, `pendingJournalPhase`, and content digests. A valid stopped container is not an error; status never mutates.
_No parameters._

### `xenoid_logs`
Collect Docker/ADB runtime logs
  - `outDir` (string)

### `xenoid_screenshot`
Capture the current Android display through the authenticated on-device streamer and return an MCP `image` content block, bounded to 4 MiB.
  - `maxSize` (integer): output long-edge size, 64–3120; default `1080`
  - `format` (string): `png` or `jpeg`; default `png`
  - `quality` (integer): JPEG quality, 1–100; default `85`

This is the headless replacement for interactive scrcpy. It never starts a blocking viewer or a Frida session.

### `xenoid_runtime_context`
Create a canonical custom redroid context from validated artifact/object records.
  - `image` (string)

### `xenoid_runtime_build_image`
Ensure or inspect the configured content-addressed runtime image.
  - `image` (string)
  - `dryRun` (boolean)

The configured runtime tag is only a repository namespace; no per-call tag field exists. The effective tag is derived from the full input SHA-256 and publication verifies full/boot/base identity labels.

### `xenoid_linux_binderfs`
Run/dry-run Linux binderfs setup
  - `dryRun` (boolean)

### `xenoid_config_show`
Show Xenoid config
_No parameters._

## Google services

New instances already select the production microG release. The first ordinary `up` automatically acquires and deeply verifies the pinned third-party assets; trusted-local `google-services import-mindthegapps <zip> <pem>` and `google-services import-microg <gmscore.apk> <gsfproxy.apk>` remain as manual/offline fallback. MCP exposes status plus fresh-instance enable/disable transitions, but intentionally accepts no host import paths or proprietary bytes.

### `xenoid_google_services_status`
Show provider/release configuration, immutable binding, image/rootfs identity, exact factory/effective components, minimal live checks, and capability state. Status schema v2 includes `implementation` (`microg`), `signatureModel` (`restricted-spoofing`), and `storeImplementation` (`google-play`) for the production provider.
  - `requireRuntime` (boolean): fail unless the configured runtime is running and ready

An observed retired MindTheGapps configuration reports `google_services_release_retired`; MCP does not migrate its data or make that release selectable.

### `xenoid_google_services_enable`
Enable the production composite release on a fresh instance that was explicitly created without Google services.
  - `release` (string): optional; defaults to and accepts only `microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0`

### `xenoid_google_services_disable`
Disable Google services on the fixed fresh instance. Provider/release/policy/signer transitions require new instance data.
_No parameters._

## Daemon & root

### `xenoid_daemon_health`
Observe aggregate Android daemon health. It does not start or repair bootstrap.
_No parameters._

### `xenoid_daemon_ensure`
Join the shared listener-first transport/root/component reconciliation path.
_No parameters._

This tool never uses aggregate health as an early bootstrap prerequisite and never creates a host credential cache.

### `xenoid_daemon_install`
Install and start daemon APK
  - `apk` (string) **(required)**

## Global proxy

MCP intentionally exposes redacted lifecycle operations only. Configure or import credential-bearing sources through the Android Xenoid settings screen or the CLI's private stdin/file inputs.

### `xenoid_proxy_status`
Show redacted desired state, generation, selected node, capabilities, and packet counters for the fixed instance.
_No parameters._

### `xenoid_proxy_check`
Request and wait for a fresh check bound to the fixed instance, current generation, and runtime epoch.
_No parameters._

### `xenoid_proxy_on`
Enable and converge the configured source.
_No parameters._

### `xenoid_proxy_off`
Disable proxying while preserving the configured source.
_No parameters._

### `xenoid_proxy_clear`
Disable proxying and erase the configured source.
  - `discardUnreadableState` (boolean): explicit evidence-preserving quarantine and cryptographic clear when daemon state is unreadable

Ordinary clear (`false` or omitted) never silently discards unreadable bytes or releases quarantine. Authenticated import through trusted-local CLI is the other recovery path; source-bearing import remains absent from MCP.

### `xenoid_proxy_select`
Select one node already present in the redacted agent observation.
  - `name` (string) **(required)**


## Location identity

Location tools manage the explicit, proxy-independent device identity (country, locale, timezone, USIM, carrier, LTE cell). Results never include raw IMSI/ICCID/MSISDN — only masked values.

### `xenoid_location_list`
List supported location countries without contacting the runtime.
_No parameters._

### `xenoid_location_status`
Show masked host and Android location identity state.
  - `check` (boolean): require active host/Android digests to match in the current runtime epoch

### `xenoid_location_set`
Select the device location country and converge SIM, carrier, LTE cell, locale, and timezone. A country change recreates the owned container exactly once; selecting the current country is a no-op.
  - `countryCode` (string) **(required)**: ISO 3166-1 alpha-2 code from `xenoid_location_list`

### `xenoid_location_set_coords`
Persist and publish GNSS coordinates without changing the selected country profile.
  - `latitude` (number) **(required)**: `-90..90`
  - `longitude` (number) **(required)**: `-180..180`
  - `altitudeM` (number)
  - `accuracyM` (number): `1..500`


### `xenoid_root_status`
Check the authenticated loopback root helper status.
_No parameters._

### `xenoid_root_exec`
Run a bounded command through the daemon/rootd boundary.
  - `command` (string) **(required)**

The helper exposes no application-visible `su`, host token file/cache, or credential-bearing argv/result.


## Device fingerprint & profile

### `xenoid_device_collect`
Collect Android device fingerprint through daemon
_No parameters._

### `xenoid_device_apply`
Apply device fingerprint profile through daemon
  - `profilePath` (string) **(required)**
  - `regenerateUnique` (boolean)

### `xenoid_device_set`
Set one fingerprint field through daemon
  - `field` (string) **(required)**
  - `value` (any) **(required)**

### `xenoid_device_regenerate`
Rotate every per-device uniqueness factor (IDs, SIM, boot, storage, DRM `deviceUniqueId`, per-app SSAID, GAID/GSF, Bluetooth address) in place across one soft reboot without recreating the container.
  - `googleIdentityMode` (string): `offline-seeded` (default) or `online-checkin`

### `xenoid_device_generate_frida`
Generate Frida profile spoof script from fingerprint profile
  - `profilePath` (string) **(required)**
  - `out` (string)
  - `keepUnique` (boolean)

### `xenoid_device_generate_service_frida`
Generate service/system Frida spoof script from fingerprint profile
  - `profilePath` (string) **(required)**
  - `out` (string)
  - `keepUnique` (boolean)

### `xenoid_profile_deploy_helper`
Deploy native xenoid-profile helper
  - `path` (string) **(required)**
  - `remotePath` (string)

### `xenoid_profile_helper_status`
Query native profile helper status through daemon
_No parameters._

### `xenoid_profile_helper_env`
Query native profile helper env summary through daemon
_No parameters._

### `xenoid_profile_helper_dump`
Dump staged effective profile through daemon
_No parameters._

## Camera

### `xenoid_camera_status`
Show the virtual camera source and self-test status.
_No parameters._

### `xenoid_camera_settings`
Select the virtual camera rendering mode.
  - `mode` (string) **(required)**: `naturalized` or `faithful`

### `xenoid_camera_self_test_start`
Start a fresh ordinary-app Camera2 capture self-test.
_No parameters._

### `xenoid_camera_clear`
Clear a stored camera source.
  - `kind` (string) **(required)**: `photo`, `video`, or `all`


## Frida

### `xenoid_frida_install`
Download and deploy frida-server
  - `version` (string)
  - `arch` (string)
  - `outDir` (string)
  - `remotePath` (string)

### `xenoid_frida_fetch`
Download frida-server release asset
  - `version` (string)
  - `arch` (string)
  - `outDir` (string)

### `xenoid_frida_deploy`
Deploy frida-server to Android
  - `path` (string) **(required)**
  - `remotePath` (string)

### `xenoid_frida_deploy_scripts`
Deploy Xenoid Frida JS scripts to Android
  - `scriptsDir` (string)
  - `remoteDir` (string)

### `xenoid_frida_load_script`
Load a Frida JS script into a package/process
  - `package` (string) **(required)**
  - `script` (string) **(required)**
  - `spawn` (boolean)

### `xenoid_frida_start`
Start frida-server through daemon
  - `port` (integer)

### `xenoid_frida_stop`
Stop frida-server through daemon
_No parameters._

### `xenoid_frida_status`
Check frida-server status through daemon
_No parameters._


## Input & automation

### `xenoid_input_deploy`
Deploy native /dev/uinput helper
  - `path` (string) **(required)**
  - `remotePath` (string)

### `xenoid_input_tap`
Tap using daemon low-level input API
  - `x` (integer) **(required)**
  - `y` (integer) **(required)**

### `xenoid_input_swipe`
Swipe using daemon low-level input API
  - `x1` (integer) **(required)**
  - `y1` (integer) **(required)**
  - `x2` (integer) **(required)**
  - `y2` (integer) **(required)**
  - `durationMs` (integer)

### `xenoid_input_longpress`
Inject a sustained touch through the native input driver.
  - `x` (integer) **(required)**
  - `y` (integer) **(required)**
  - `durationMs` (integer)

### `xenoid_input_pinch`
Inject a two-contact pinch through the native input driver.
  - `cx`, `cy`, `startRadius`, `endRadius` (integer) **(required)**
  - `durationMs` (integer)

### `xenoid_input_key`
Inject a Linux input keycode through the profile-matched key device.
  - `keyCode` (integer) **(required)**

### `xenoid_input_text`
Inject Unicode text through the UID-1000 `InputManager` bridge; no Android shell `input` process is spawned.
  - `text` (string) **(required)**

### `xenoid_ui_dump`
Return a bounded `dev.xenoid.ui-hierarchy/v1` snapshot, including rotation-correct bounds and selector fields. Password-node text and descriptions are redacted.
_No parameters._

### `xenoid_ui_action`
Resolve and perform a selector/device action against the live hierarchy.
  - `op` (string) **(required)**: `find`, `waitFor`, `exists`, `tap`, `longPress`, `inputText`, `scroll`, `key`, `back`, or `home`
  - `selector` (object): `text`, `textContains`, `id`, `desc`, `className`, or `index`
  - Additional action-specific `text`, `timeoutMs`, `durationMs`, `direction`, or `keyCode` fields

### `xenoid_automation_jobs`
List bounded asynchronous automation job summaries without retaining source or secret output.
_No parameters._

### `xenoid_automation_job_start`
Start an asynchronous JavaScript automation job.
  - `name` (string) **(required)**
  - `script` (string) **(required)**
  - `timeoutMs` (integer): 1000–1800000

### `xenoid_automation_job_status`
Read one asynchronous job summary.
  - `jobId` (string): 32 lowercase hexadecimal characters **(required)**

### `xenoid_automation_job_cancel`
Cancel one active asynchronous job.
  - `jobId` (string): 32 lowercase hexadecimal characters **(required)**

### `xenoid_automation_plan`
Parse Xenoid JS automation task into ordered calls
  - `scriptPath` (string) **(required)**

### `xenoid_automation_run_host`
Run/plan Xenoid JS automation task with host JS runner
  - `scriptPath` (string) **(required)**
  - `execute` (boolean)

### `xenoid_automation_run`
Run Xenoid JS automation task
  - `scriptPath` (string) **(required)**


## Fleet, snapshots & clones

### `xenoid_fleet_status`
Report converged runtime state for authorized instances with bounded per-instance failure isolation.
  - `instances` (array of strings): optional instance names/UUIDs; stdio is always restricted to the fixed instance
  - `allInstances` (boolean): expand only instances allowed by the caller's grant

### `xenoid_fleet_run`
Execute a bounded lifecycle, install, location, snapshot-create, or restricted asynchronous automation action across authorized instances.
  - `action` (string) **(required)**: `up`, `stop`, `install`, `location`, `run`, or `snapshot`
  - `instances` (array of strings): up to 32 authorized targets
  - `allInstances` (boolean)
  - `concurrency` (integer): 1–8
  - Action-specific `name`, `country`, `operation`, `description`, `script`, `timeoutMs`, or guest APK path fields

Remote automation uses restricted asynchronous jobs, never the privileged synchronous automation endpoint. Memory pressure and per-instance failures do not abort healthy siblings.

### `xenoid_snapshot_list`
List committed data-bearing snapshots for the fixed instance.
_No parameters._

### `xenoid_snapshot_create`
Quiesce Android, copy the owned data image with crash journaling, and resume the runtime before committing metadata.
  - `name` (string) **(required)**: `[a-z0-9][a-z0-9._-]{0,62}`
  - `description` (string): optional, bounded

### `xenoid_snapshot_restore`
Restore a verified snapshot with a retained rollback image and full convergence acceptance. This operation is destructive.
  - `name` (string) **(required)**

### `xenoid_snapshot_delete`
Delete an owned snapshot image and its metadata. This operation is destructive.
  - `name` (string) **(required)**

### `xenoid_storage_prune_backups`
Reclaim the verified legacy migration backup after committed-state verification.
_No parameters._

Data-bearing clones are created with `xenoid init --from SOURCE --clone-data`; their first `xenoid_up` performs authenticated proxy-state adoption and fixed-operation-ID identity regeneration rather than reusing source GSF/SSAID/device credentials.


## Hide / overlay / network identity

### `xenoid_hide_deploy`
Deploy native xenoid-hide helper
  - `path` (string) **(required)**
  - `remotePath` (string)

### `xenoid_hide_status`
Inspect environment hiding policy through daemon
_No parameters._

### `xenoid_hide_apply`
Apply environment hiding policy through daemon
  - `policyPath` (string)

### `xenoid_hide_overlay_status`
Inspect Xenoid overlay helper status-json
_No parameters._

### `xenoid_hide_cleanup_overlay`
Cleanup Xenoid overlay bind mounts
_No parameters._

### `xenoid_netctl_deploy`
Deploy low-level rtnetlink network identity helper
  - `path` (string) **(required)**
  - `remotePath` (string)

### `xenoid_netctl_status`
Inspect ioctl/rtnetlink MAC identity through xenoid-netctl
  - `ifname` (string)

### `xenoid_netctl_set_mac`
Set interface MAC through xenoid-netctl RTM_SETLINK path
  - `mac` (string) **(required)**
  - `ifname` (string)


## Shared engine-host protection

The tools below address one digest-bound kmod/eBPF deployment shared by every Xenoid runtime on the selected Docker engine host. They are local stdio tools and are excluded from the remote network catalog.

### `xenoid_ebpf_build`
Build and validate shared protection replacement artifacts without replacing the active deployment.
_No parameters._

### `xenoid_ebpf_load`
Converge shared engine-host kmod/eBPF protection, reusing a matching deployment.
_No parameters._

### `xenoid_ebpf_status`
Return safe shared-protection scope, hashed engine identity, expected/current digests, inventory, and replacement/maintenance state.
_No parameters._

### `xenoid_ebpf_unload`
Maintenance-only eBPF unload; zero active owned runtimes is required.
  - `maintenance` (boolean) **(required)**: must be `true`

Normal `stop` never unloads protection. If a sibling runtime is active, replacement/unload fails closed and retains the verified deployment.


## Apps & OTA & release

### `xenoid_app_install`
Install APK by Android-side path through daemon
  - `path` (string) **(required)**

### `xenoid_app_uninstall`
Uninstall package through daemon
  - `package` (string) **(required)**

### `xenoid_app_launch`
Launch component through daemon
  - `component` (string) **(required)**

### `xenoid_app_list`
List installed Android packages (excluding the control daemon) with UID and version metadata.
  - `filter` (string): optional substring filter
  - `thirdParty` (boolean)
  - `system` (boolean)

### `xenoid_app_info`
Inspect package metadata, permissions, activities, data directory, and signing certificate SHA-256.
  - `package` (string) **(required)**

### `xenoid_app_stop`
Force-stop an installed package.
  - `package` (string) **(required)**

### `xenoid_app_clear`
Clear an application's data without changing device identity.
  - `package` (string) **(required)**

### `xenoid_app_grant`
Grant a runtime permission to an application package.
  - `package` (string) **(required)**
  - `permission` (string) **(required)**

### `xenoid_app_revoke`
Revoke a runtime permission from an application package.
  - `package` (string) **(required)**
  - `permission` (string) **(required)**

## Debugging, network conditioning, and inspection

### `xenoid_logcat`
Read bounded redacted Android logcat entries (up to 2000 lines).
  - `package` (string)
  - `tag` (string)
  - `level` (string): `V`, `D`, `I`, `W`, `E`, or `F`
  - `lines` (integer): up to 2000

### `xenoid_port_list`
List persisted and live ADB port forward and reverse rules.
_No parameters._

### `xenoid_port_forward`
Create and persist an instance-scoped ADB port forward.
  - `localPort` (integer) **(required)**
  - `remote` (string) **(required)**
  - `rebind` (boolean)

### `xenoid_port_reverse`
Create and persist an instance-scoped ADB reverse forward.
  - `guestPort` (integer) **(required)**
  - `hostPort` (integer) **(required)**
  - `rebind` (boolean)

### `xenoid_port_remove`
Remove one persisted ADB port forward or reverse rule.
  - `direction` (string) **(required)**: `forward` or `reverse`
  - `port` (integer) **(required)**

### `xenoid_port_clear`
Clear user-managed ADB port forward and reverse rules.
  - `includeReverse` (boolean)

### `xenoid_port_reconcile`
Re-apply persisted ADB port forward and reverse desired state.
_No parameters._

### `xenoid_jdwp_list`
List debuggable JDWP processes (excluding the control daemon) and active sessions.
_No parameters._

### `xenoid_jdwp_set`
Configure Android debug-app settings for a target package.
  - `package` (string) **(required)**
  - `wait` (boolean)
  - `persistent` (boolean)

### `xenoid_jdwp_clear`
Clear Android debug-app configuration.
_No parameters._

### `xenoid_jdwp_attach`
Attach a local TCP port to a debuggable JDWP package or PID.
  - `target` (string) **(required)**
  - `localPort` (integer) **(required)**
  - `waitForDebugger` (boolean)

### `xenoid_jdwp_detach`
Detach one or all active JDWP forwarding sessions.
  - `sessionId` (string)
  - `localPort` (integer)
  - `clearDebugApp` (boolean)

### `xenoid_network_status`
Inspect host-side network shaping status for this instance.
  - `interface` (string)

### `xenoid_network_profile`
Apply a host-side `tc netem` network conditioning profile on the engine host interface (zero guest footprint).
  - `profile` (string) **(required)**: `normal`, `5g`, `lte`, `lte-poor`, `3g`, `lossy`, `offline`, or `custom`
  - `delayMs`, `jitterMs`, `lossPct`, `rateKbps` (number)
  - `offline` (boolean)
  - `interface` (string)

### `xenoid_network_clear`
Clear host-side network shaping back to `normal`.
  - `interface` (string)

### `xenoid_capture_status`
Inspect zero-footprint host-side packet capture status.
_No parameters._

### `xenoid_capture_start`
Start bounded host-side PCAP capture on the instance host interface.
  - `filter` / `bpf` (string)
  - `durationSec` (integer)
  - `maxMb` (integer)
  - `interface` (string)

### `xenoid_capture_stop`
Stop host-side PCAP capture and finalize verified capture metadata.
  - `captureId` (string)
  - `purge` (boolean)

### `xenoid_inspect_status`
Inspect reversible Frida, system CA overlay, `restartRequired`, and `inspectionClean` status.
_No parameters._

### `xenoid_inspect_cleanup`
Stop Frida, remove artifacts and CA overlays, restart the runtime if required, and verify `inspectionClean`.
_No parameters._

### `xenoid_ota_make`
Create local Xenoid OTA bundle
  - `version` (string)

### `xenoid_ota_install_bundle`
Install local Xenoid OTA bundle
  - `bundle` (string) **(required)**

### `xenoid_ota_check`
Check daemon OTA status
_No parameters._

### `xenoid_ota_apply`
Apply daemon OTA channel
  - `channel` (string)

### `xenoid_package_release`
Package transferable Xenoid release bundle
  - `version` (string)

### `xenoid_verify_release`
Verify a Xenoid release bundle
  - `archive` (string) **(required)**

Release packaging consumes fresh non-recursive gate evidence and validated artifact snapshots, emits canonical archives, and mandates verification before publication. Its packaged doctor evidence is explicitly offline (`complete=false`). Release results and archives exclude credentials, private paths/endpoints, proxy/Keybox material, imported proprietary payloads, runtime captures, and assessment details.
