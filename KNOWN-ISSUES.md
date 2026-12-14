# Known issues

## Read this before reporting

Check the support matrix and known failures below. On the affected instance, run the read-only health check and collect a redacted diagnostic archive:

```sh
./xenoid doctor --require-runtime
./xenoid bugreport --out /tmp/xenoid-bugreport.zip
```

Collect the archive even if `doctor` fails. To select a non-default instance, put `--instance NAME` before each subcommand. Review the archive before attaching it. Include the Xenoid version, host and engine kernel, archetype and Android version, reproduction steps, and the failing command's exit status or error code. Do not post raw logs, credentials, keyboxes, proxy sources, or private paths. Follow the [security policy](SECURITY.md) for suspected vulnerabilities.

We do not triage bugs on unsupported hosts, ISAs, or kernels, or reports without a `./xenoid bugreport` archive. An ISA override does not make the configuration supported.

## Host, ISA, and kernel support

| Host and backend | Supported archetype ISA | Docker engine kernel requirements |
| --- | --- | --- |
| Apple Silicon macOS with Colima (`colima-docker`) | ARMv8.2 | ARM64 Linux VM with `binder_linux`/binderfs, BPF LSM and BTF, and the required protection hooks |
| Ubuntu 22.04 or 24.04 ARM64 with Docker Engine (`linux-docker`) | ARMv8.2; ARMv9 only with SVE2 | ARM64 Linux with `binder_linux`/binderfs, BPF LSM and BTF, and the required protection hooks |
| x86 hosts or 32-bit Android guests | Unsupported | Not a compatibility target |

The production guests are Android 13 (API 33), 15 (API 35), and 16 (API 36), using the archetype-matched ARM64 (`arm64-v8a`) redroid `64only` base. See [Operations](docs/operations.md) for host prerequisites. On macOS the relevant kernel is Colima's Linux kernel; with a remote Docker context it is the remote engine's kernel.

The ARMv9 archetypes, `pixel-8-pro-a15` and `pixel-9-pro-a16`, require a Linux ARM64 host with SVE2. Without it, archetype selection fails with `archetype_isa_mismatch`. `--allow-isa-mismatch` on `init` or `instance create` bypasses that check; it does not add SVE2 or establish compatibility. Use an ARMv8.2 archetype instead. Run `./xenoid device archetypes` to inspect the catalog. A listed profile is not proof of live acceptance on a given host.

## Android 16 shared memory

On ashmem-free Linux 6.8+ kernels, `sys.use_memfd=true` is necessary but not sufficient. The engine kernel must let `xenoid_kmod` answer `ASHMEM_GET_SIZE` for kernel-mounted anonymous `memfd` descriptors in the owned Android runtime. Without that compatibility, the Android shared-memory check fails and there is no `/dev/ashmem` fallback. `ApplicationSharedMemory.create()` then fails and `system_server` cannot finish booting. A successful image build or a running container does not prove Android booted; check `./xenoid up` and `./xenoid doctor --require-runtime` on the target engine.

## Software KeyMint

KeyMint runs in software. Reported TEE metadata does not provide hardware-backed key custody, Play Integrity, or Google device certification. Do not use this implementation to protect sensitive keys. Cold-start key recovery depends on intact persistent keystore state; do not assume keys remain recoverable or boot-lifetime authorizations remain valid across configuration changes. `up` and `doctor` establish runtime readiness, not these guarantees.

## Google services and microG

- **FCM unavailable after offline regeneration.** The default `offline-seeded` mode of `device regenerate` disables microG check-in. FCM registration and delivery are unavailable; status reports `cloudMessaging=unsupported` with `offline-checkin-disabled` evidence. When active FCM is required and network or proxy egress is ready, choose `--google-identity-mode online-checkin` on `./xenoid device regenerate`.
- **Phonesky self-update rejected.** The Play Store can update the pinned `30.4.17` seed independently of regeneration. Xenoid rejects an update whose signer lineage does not match the pinned lineage. If `up` fails with `google_services_runtime_not_ready` for this reason, run `./xenoid google-services rollback-store` on the running instance. Alternatively, `./xenoid adb shell pm uninstall com.android.vending` removes the update and restores the factory seed. Run `./xenoid up` again to verify recovery.
- **MindTheGapps runtime retired.** A retired selection fails with `google_services_release_retired`. Xenoid can still verify the retired upstream source for the composite microG release, but it cannot boot it as a Google services provider. Create a new instance with the default provider rather than modifying or wiping the old instance's Android data.

## Android NDK 28 and newer

NDK 28 and newer no longer ship `android/binder_enums.h`, which the camera, sensors, and radio stable-AIDL HAL builds require. Keep the source-build NDK pinned to `27.2.12479018`. See [Build Xenoid Components](docs/build.md#native-low-level-input-helper).

## macOS Colima disk space

Colima's VM disks are sparse. Logical capacity, guest filesystem usage, and host allocation are different; exhausting the host backing store can cause Android writes to fail with `ENOSPC`. Measure both host and guest headroom before reclaiming space. Compaction is offline maintenance, must preserve logical capacity and data, and is not part of `up`. Do not prune owned data volumes or shrink the committed Android backing image. Follow [Reclaiming host disk space](docs/operations.md#reclaiming-host-disk-space-macos-colima) for the checks and compaction procedure.
