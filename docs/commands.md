# Xenoid Command Reference

Every `./xenoid` command, grouped by function. Task-oriented walkthroughs live in [operations](operations.md); this document is the flat inventory.

Global options, valid before any command:

```bash
./xenoid --instance NAME <command>   # select an instance (default: $XENOID_INSTANCE, then "default")
./xenoid <command> --help            # authoritative flag reference for that command
```

Commands marked *(internal)* run as part of `up` convergence and are not everyday operator entrypoints.

## Host setup and lifecycle

- `./xenoid install-runtime [--dry-run]` — install macOS runtime and native build dependencies (Docker/Colima, ADB, JDK, Android SDK/NDK/CMake, Rust with cargo-ndk) via Homebrew, sdkmanager, and rustup, and start Colima.
- `./xenoid linux-binderfs [--dry-run]` — set up Linux binderfs devices for redroid.
- `./xenoid init [--image IMAGE] [--backend BACKEND] [--config CONFIG] [--from FROM_INSTANCE] [--no-google-services] [--clone-data] [--from-snapshot NAME] [--keep-device-identity]` — initialize the selected immutable instance. `--clone-data` preserves applications/assets but schedules fresh identity adoption and regeneration on first `up`; `--keep-device-identity` is the explicit correlation-preserving exception.
- `./xenoid up [--dry-run] [--skip-build]` — converge the complete Xenoid production runtime. `--skip-build` remains supported and validates existing artifact records without compiling. The final result is `dev.xenoid.convergence/v1` normally, or the canonical top-level `dev.xenoid.device-regenerate/v3` result when `up` resumes a pending regeneration.
- `./xenoid start [--dry-run] [--no-wait] [--start-colima] [--install-daemon APK] [--no-adb-root] [--skip-preflight] [--recreate]` — start the low-level Android runtime without full Xenoid state convergence.
- `./xenoid stop` — stop and retain the owned Android runtime container.
- `./xenoid status` — observe runtime state and report the recommended convergence action.
- `./xenoid logs [--out-dir DIR]` — collect Docker/ADB runtime logs.
- `./xenoid view [--web] [--bind 127.0.0.1] [--port 8765]` — open scrcpy with H.264/audio at 1440 px, or launch the browser console with `--web`.
- `./xenoid screenshot --out PATH [--max-size 1080] [--format png|jpeg] [--quality 85]` — capture an atomic PNG/JPEG through the authenticated on-device streamer and return its size and SHA-256.
- `./xenoid adb ...` — run adb against the Xenoid target.
- `./xenoid doctor [--full] [--require-runtime] [--out PATH]` — check installation, host dependencies, and the live runtime.

## Instances and configuration

- `./xenoid instance list` — list initialized instances.
- `./xenoid config show` — print the selected instance context and config as JSON.
- `./xenoid config set [--backend B] [--image I] [--runtime-image-tag T] [--docker-context C] [--network-dns-server ADDR] [--auto-build-runtime-image | --no-auto-build-runtime-image] [--gpu-mode auto|drm|guest] [--gpu-render-node /dev/dri/renderD<N>] [--display-refresh-hz 60|120] [--memory-mb N] [--cpus N] [--shm-size-mb N] [--pids-limit N]` — update selected fields of the instance config. `--network-dns-server` may repeat; the list feeds both the container resolver and the Android cellular data-call DNS (carried in the location profile and applied by the daemon on every boot), so changing it recreates the owned container once. GPU, display, and cgroup changes also recreate the container. `drm` maps to redroid host rendering and fails closed if the requested render node is unavailable; `guest` uses software rendering.

## Runtime image and rootfs

- `./xenoid runtime-build-image [--image IMAGE] [--dry-run]` — build the custom redroid Docker image with Xenoid payloads.
- `./xenoid runtime-context [--image IMAGE]` — create the custom redroid Docker build context with Xenoid payloads.
- `./xenoid make-rootfs` — build/refresh the ext4 rootfs+data loop images for the pivot entrypoint.

## Build and release

- `./xenoid build daemon|screenStreamer|keymint|input|hide|profile|rootd|netctl|overlay|zygote|svcman|audioHal|sensorsHal|gnssHal|gralloc|hwcomposer|biometricsHal|cameraProvider|ril|radioConfig|shimArm64|pivot|propArea|proxySandbox` — build one of the 24 content-addressed artifact targets.
- `./xenoid build all [--force]` — build every artifact; `--force` rebuilds and verifies deterministic output.
- `./xenoid package-release [--version VERSION]` — package a transferable Xenoid release bundle.
- `./xenoid verify-release ARCHIVE` — verify a Xenoid release bundle manifest and required artifacts.

## Google services

- `./xenoid google-services releases` — list the pinned Google services release registry.
- `./xenoid google-services status [--require-runtime]` — show configured, bound, image, rootfs, and live runtime state.
- `./xenoid google-services enable [--release RELEASE]` — enable the pinned release before first Android data creation.
- `./xenoid google-services disable` — disable Google services before first Android data creation.
- `./xenoid google-services import-mindthegapps ARCHIVE CERTIFICATE` — verify and import the pinned official MindTheGapps source release.
- `./xenoid google-services import-microg GMSCORE GSFPROXY` — verify and import the pinned official microG GmsCore and GsfProxy APKs.
- `./xenoid google-services rollback-store` — remove a corrupted `/data/app` Play Store overlay (`pm uninstall com.android.vending`) to restore the factory Phonesky `30.4.17` seed.

## Daemon

- `./xenoid daemon health` — check the daemon API health endpoint.
- `./xenoid daemon install APK` — install the daemon APK and reconcile bootstrap state.
- `./xenoid daemon start` — reconcile daemon bootstrap and the persisted proxy desired state.
- `./xenoid daemon ensure` — ensure daemon bootstrap is converged (bootstrap plus proxy desired state).

## Location and cellular identity

- `./xenoid location list` — list supported countries without contacting the runtime.
- `./xenoid location set COUNTRY` — select a country (ISO 3166-1 alpha-2) and converge SIM, carrier, LTE cell, locale, and timezone.
- `./xenoid location set-coords LAT LON [--altitude METERS] [--accuracy METERS]` — persist and publish explicit GNSS coordinates without changing the selected country profile. Latitude must be within ±90°, longitude within ±180°, and accuracy within 1–500 m.
- `./xenoid location status [--check]` — show masked host and Android location identity state; `--check` requires matching active digests in the current runtime epoch.
- `./xenoid location apply [--default COUNTRY]` *(internal)* — converge the persisted location identity.
- `./xenoid cellular status` — low-level cellular radio smoke view: masked location state and radio properties.

## Global proxy

- `./xenoid proxy status [--check]` — show redacted proxy status; `--check` runs a fresh data-plane proof.
- `./xenoid proxy set (--stdin | --prompt | --source-file FILE) [--kind endpoint|uri_list|clash|subscription] [--name NAME] [--udp | --no-udp] [--ipv6 | --no-ipv6] [--allow-insecure-http] [--enable | --no-enable]` — set a source from stdin or a current-user-owned mode-0600 file.
- `./xenoid proxy subscribe (--stdin | --prompt | --source-file FILE) [--name NAME] [--udp | --no-udp] [--ipv6 | --no-ipv6] [--allow-insecure-http] [--enable | --no-enable]` — set an online configuration URL from stdin or a private file.
- `./xenoid proxy import [--kind KIND] [--name NAME] [--udp | --no-udp] [--ipv6 | --no-ipv6] [--allow-insecure-http] [--enable | --no-enable] FILE` — import a regular, non-symlink, current-user-owned mode-0600 file.

`--no-ipv6` selects IPv4-only operation for exits without IPv6 egress: the
engine publishes no IPv6 listeners, device IPv6 traffic is metered and then
dropped (never leaked direct), and the data-plane proof requires IPv6 to be
blocked instead of working. It is persisted in the desired state like
`--no-udp` and can only change through a new set/import/subscribe.
- `./xenoid proxy on` — enable the configured source.
- `./xenoid proxy off` — disable proxying while preserving the configured source.
- `./xenoid proxy clear [--discard-unreadable-state]` — disable and clear the configured source.
- `./xenoid proxy list` — list only nodes present in redacted agent status observations.
- `./xenoid proxy select NAME` — select an observed node.
- `./xenoid proxy export --out FILE` — atomically export source bytes to a private mode-0600 file.
- `./xenoid proxy prepare [--asset FILE]` — prepare the digest-pinned proxy engine asset on the Docker engine host.
- `./xenoid proxy reconcile` *(internal)* — converge the persisted proxy desired state.

## Device identity and KeyMint keybox

- `./xenoid device collect [--out PATH]` — collect the live device fingerprint through the daemon.
- `./xenoid device apply [--keep-unique | --instance-identity] [--generate-frida] [--frida-out PATH] PROFILE` — apply a fingerprint profile and re-converge the runtime.
- `./xenoid device set FIELD VALUE` — set a single fingerprint field.
- `./xenoid device generate-frida [--out PATH] [--keep-unique] PROFILE` — generate a Frida script for a profile without applying it.
- `./xenoid device generate-service-frida [--out PATH] [--keep-unique] PROFILE` — generate the service-side Frida script for a profile.
- `./xenoid device keybox set FILE` — import a trusted-local KeyMint keybox.
- `./xenoid device keybox status [--check]` — show KeyMint keybox state; `--check` performs a fresh bounded configuration ACK using only the persisted desired state, without exporting, clearing, or replacing credentials.
- `./xenoid device keybox clear` — clear the configured keybox.
- `./xenoid device regenerate [--dry-run] [--google-identity-mode offline-seeded|online-checkin]` — first fail-closed checks that the current checkout and live runtime already converge without mutation, then rotates every per-device uniqueness factor (IDs, SIM, boot, storage, DRM `deviceUniqueId`, per-app SSAID, GAID/GSF, Bluetooth address) in place across one soft reboot; the container is never recreated. Default `offline-seeded` derives a fresh GSF ID offline with microG check-in disabled (`cloudMessaging=unsupported`); `online-checkin` triggers a fresh server-assigned GSF ID over the configured network/proxy and keeps `googleIdentityMode=provider-managed` with FCM active. Run `./xenoid up` first when preflight reports `device_regeneration_runtime_not_converged`.

## Camera

- `./xenoid camera status [--check]` — show camera source and activation status; `--check` runs a fresh ordinary-app capture self-test.
- `./xenoid camera set photo|video FILE` — validate, persist, and publish a camera source.
- `./xenoid camera mode naturalized|faithful` — set the camera rendering mode.
- `./xenoid camera clear photo|video|all` — clear configured camera sources.
- `./xenoid camera apply` — reconcile persisted camera state.

## Root control

- `./xenoid root status` — show token-gated root helper status.
- `./xenoid root exec COMMAND...` — run a command through the token-gated root helper.

## Frida (explicit inspection only)

- `./xenoid frida fetch [--version V] [--arch A] [--out-dir DIR]` — download a frida-server build without deploying it.
- `./xenoid frida install [--version V] [--arch A] [--out-dir DIR] [--remote-path PATH]` — download and deploy frida-server.
- `./xenoid frida deploy PATH [--remote-path PATH]` — deploy a local frida-server binary.
- `./xenoid frida deploy-scripts [--scripts-dir DIR] [--remote-dir DIR]` — push the Frida script directory to the device.
- `./xenoid frida load-script [--spawn] [--oneshot] PACKAGE SCRIPT` — load a script into a target application.
- `./xenoid frida start [--port PORT | --random-port]` — start frida-server (default port 27042, or an ephemeral loopback port in `20000..45000` with managed host forwarding).
- `./xenoid frida stop [--restart]` — stop frida-server and purge deployed payloads; pass `--restart` to complete runtime restart immediately.
- `./xenoid frida status` — show frida-server state.

Frida is never part of normal production startup. After any instrumentation session, stop instrumentation and restart the complete runtime before production acceptance.

## Profile helper

- `./xenoid profile deploy-helper PATH [--remote-path PATH]` — deploy the native profile helper.
- `./xenoid profile status` — show profile helper status.
- `./xenoid profile env` — show the helper-observed environment.
- `./xenoid profile dump` — dump the helper profile data.

## Applications, input, and automation

- `./xenoid app list [--third-party | --system]` — list installed Android packages (excluding the control daemon) with UID and version metadata.
- `./xenoid app info PACKAGE` — inspect permissions, activities, data directory, targetSdk, and signing certificate SHA-256.
- `./xenoid app install PATH [--split PATH ...] [--no-replace] [--grant-permissions]` — install one APK, or atomically install a base APK with its API-compatible, same-signer splits, through the daemon. Inputs are staged privately and cleaned up in `finally`; commit recovery verifies the complete installed member set.
- `./xenoid app uninstall PACKAGE [--keep-data]` — uninstall an application.
- `./xenoid app launch COMPONENT [--wait] [--debug]` — launch an activity component (for example `com.example.app/.MainActivity`).
- `./xenoid app start PACKAGE` — resolve and launch the default launcher activity of a package.
- `./xenoid app stop PACKAGE` — force-stop an application (`am force-stop`).
- `./xenoid app clear PACKAGE` — clear application state (`pm clear --user 0`) without altering device identity.
- `./xenoid app grant|revoke PACKAGE PERMISSION` — grant or revoke a runtime permission.
- `./xenoid input deploy PATH [--remote-path PATH]` — deploy the input injection helper.
- `./xenoid input tap X Y` — inject a tap.
- `./xenoid input swipe X1 Y1 X2 Y2 [DURATION_MS]` — inject a swipe.
- `./xenoid input longpress X Y DURATION_MS` — inject a sustained touch.
- `./xenoid input pinch CX CY START_RADIUS END_RADIUS DURATION_MS` — inject a two-contact pinch.
- `./xenoid input key KEYCODE` — inject a Linux input keycode through the profile-matched key device.
- `./xenoid input text TEXT` — inject Unicode text through the UID-1000 `InputManager` bridge without spawning Android's shell `input` command.
- `./xenoid ui dump` — return a bounded, rotation-correct UI hierarchy; password-node text/descriptions are redacted.
- `./xenoid ui find [--text TEXT] [--text-contains TEXT] [--id ID] [--desc DESC] [--class-name CLASS] [--index N]` — resolve a selector without mutating the UI.
- `./xenoid ui tap [SELECTOR_FLAGS]` / `./xenoid ui text TEXT [SELECTOR_FLAGS]` — resolve and act on a UI node.
- `./xenoid ui wait [--timeout-ms N] [SELECTOR_FLAGS]` — wait for a matching node without mutating the UI.
- `./xenoid automation job start SCRIPT [--name NAME] [--timeout-ms N]` — start an asynchronous automation job; `list`, `status JOB_ID`, and `cancel JOB_ID` inspect or cancel jobs.
- `./xenoid automation plan SCRIPT` — evaluate JavaScript control flow with the real Node.js runner and emit its ordered action plan without executing device actions.
- `./xenoid automation run-host SCRIPT [--execute]` — evaluate with Node.js and planned actions; `--execute` uses the authenticated daemon API. Requires Node.js; failures are not converted to plans.
- `./xenoid automation run SCRIPT` — execute a JavaScript task on-device; await completion, fail on action/script errors, and stop after 30 seconds without replay.

## Fleet, snapshots, and clones

- `./xenoid fleet status|up|stop|install|location|run|snapshot [--instances a,b,c | --all] [--concurrency N]` — operate on up to 8 instances concurrently with per-instance failure isolation and an engine-memory guard. `run` starts restricted asynchronous automation jobs.
- `./xenoid snapshot create NAME [--description TEXT]` — quiesce Android and create a crash-safe data checkpoint.
- `./xenoid snapshot list` — list committed checkpoints.
- `./xenoid snapshot restore NAME` — restore with retained rollback state and full convergence acceptance.
- `./xenoid snapshot delete NAME` — delete an owned checkpoint.
- `./xenoid storage prune-backups` — reclaim verified legacy migration backup data.
- `./xenoid gc [--dry-run] [--keep-images N] [--include-fstrim]` — reclaim unreferenced build artifact objects, stale temp directories, unused derived runtime images/records, and superseded shared-protection artifacts; optionally run engine-host `fstrim`.
- `./xenoid --instance NEW init --from SOURCE --clone-data [--from-snapshot NAME] [--keep-device-identity]` — clone applications/data; first `up` rebinds proxy state and regenerates device/SIM/Google identity unless explicitly retained.

## Environment hiding

- `./xenoid hide deploy PATH [--remote-path PATH]` — deploy the environment-hiding helper.
- `./xenoid hide status` — show hiding policy status.
- `./xenoid hide apply [POLICY]` — apply a hiding policy JSON (or the persisted policy).
- `./xenoid hide deploy-overlay [PATH] [--remote-path PATH]` — deploy the overlay helper.
- `./xenoid hide overlay-status` — show overlay helper status.
- `./xenoid hide cleanup-overlay` — remove overlay state.

## Shared engine-host protection (kmod/eBPF)

- `./xenoid ebpf build` — build and validate shared protection replacements without loading.
- `./xenoid ebpf load` — converge shared engine-host protection.
- `./xenoid ebpf status` — show safe shared protection status.
- `./xenoid ebpf smoke` — run fresh target-engine host and Android UID protection proofs.
- `./xenoid ebpf unload [--maintenance]` — maintenance-only eBPF unload with no active Xenoid runtimes.

## Network identity helper

- `./xenoid netctl deploy [PATH] [--remote-path PATH]` — deploy the rtnetlink network identity helper.
- `./xenoid netctl status [--ifname IFNAME]` — show interface identity state (default `rmnet_data0`).
- `./xenoid netctl set-mac MAC [--ifname IFNAME]` — set the interface MAC address.

## OTA

- `./xenoid ota make [--version VERSION] [--channel CHANNEL] [--min-runtime-schema N] [--signing-key-file PATH]` — build a deterministic signed OTA bundle; the version defaults to the Xenoid package version.
- `./xenoid ota install-bundle BUNDLE [--pubkey KEY] [--require-signature]` — verify and install a local OTA bundle transactionally with backup, LiveAcceptance, and rollback.
- `./xenoid ota check` — check for OTA updates through the daemon.
- `./xenoid ota apply [--channel CHANNEL]` — apply an OTA update from a channel (default `stable`).

## Developer debugging, network conditioning, and CI instrumentation

- `./xenoid logcat [--package PKG] [--tag TAG] [--level V|D|I|W|E|F] [--lines N] [--follow] [--json]` — read bounded redacted Android logs or follow live output (`--package` resolves current PID).
- `./xenoid port forward LOCAL_PORT REMOTE [--rebind]` — create and persist an instance-scoped ADB port forward (reconciled automatically on `up`; refuses collisions with ADB/daemon ports).
- `./xenoid port reverse GUEST_PORT HOST_PORT [--rebind]` — create and persist an instance-scoped ADB reverse forward.
- `./xenoid port remove forward|reverse PORT` / `./xenoid port list` / `./xenoid port clear [--forwards-only | --reverse-only]` / `./xenoid port reconcile` — inspect, remove, clear, or reapply persisted port rules.
- `./xenoid jdwp list` — list debuggable processes (excluding the control daemon) and active JDWP forwarding sessions.
- `./xenoid jdwp set PACKAGE [--no-wait] [--persistent]` / `./xenoid jdwp clear` — configure or clear Android debug-app state.
- `./xenoid jdwp attach TARGET --local-port PORT [--wait]` / `./xenoid jdwp detach [--local-port PORT] [--keep-debug-app]` — attach or detach a local TCP debugger forward.
- `./xenoid network profile normal|5g|lte|lte-poor|3g|lossy|offline|custom [--delay-ms N] [--jitter-ms N] [--loss-pct P] [--rate-kbps K]` — apply host-side `tc netem` conditioning on the instance `host_veth` with zero guest footprint.
- `./xenoid network status` / `./xenoid network clear` / `./xenoid network reconcile` — inspect, reset, or reapply persisted network conditioning.
- `./xenoid test instrument APP_APK TEST_APK [--runner COMPONENT] [--arg K=V ...] [--snapshot NAME] [--junit-out PATH] [--artifacts-dir DIR]` — optionally restore a snapshot, install app + test APKs, run `am instrument`, emit `dev.xenoid.instrumentation/v1` JSON + JUnit XML, and capture failure screenshot/logcat.

## Zero-footprint PCAP capture and reversible inspection

- `./xenoid capture start [--bpf FILTER] [--duration-sec N] [--max-mb N]` — start bounded `tcpdump` capture on the Docker engine host `host_veth` (zero sockets, processes, or files inside Android).
- `./xenoid capture stop [--out FILE.pcap]` — stop capture, pull the PCAP atomically when `--out` is given, and remove engine-side capture state.
- `./xenoid capture status` / `./xenoid capture purge` — inspect active capture state or purge engine-side capture files.
- `./xenoid inspect status` — inspect active Frida, system CA overlay, artifact presence, `restartRequired`, and `inspectionClean` state.
- `./xenoid inspect ca-install CERT.pem` / `./xenoid inspect ca-list` / `./xenoid inspect ca-clear [--restart]` — install, list, or remove reversible tmpfs system CA overlays in Android's trust store.
- `./xenoid inspect cleanup` — stop Frida, remove inspection artifacts and CA overlays, restart the runtime if needed, and verify `inspectionClean=true`.

## MCP and remote service

- `./xenoid mcp-config` — print the MCP server config.
- `./xenoid-mcp` — run the MCP server entrypoint; tools are documented in [mcp-tools](mcp-tools.md).
- `./xenoid console [--bind 127.0.0.1] [--port 8765] [--open-browser]` — start the authenticated loopback Web Console with fleet streams, input, uploads, snapshots, and inspection controls. Session tokens stay out of URLs and persistent storage.
- `./xenoid-service` — run the remote service entrypoint; see [remote-service](remote-service.md).
