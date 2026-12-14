# Xenoid Engineering Notes

Root-cause analyses of kernel, ABI, build-system, and runtime-identity defects encountered in Xenoid. Each note records the observable symptom, exact mechanism, fix invariants, ruled-out alternatives, and regression checks.

| Note | Subsystem | Failure Mode / Error Code | Guarding Checks |
| --- | --- | --- | --- |
| [`buildkit-local-cache-staleness.md`](buildkit-local-cache-staleness.md) | `runtime_image`, BuildKit | Stale same-size context payloads under `mtime=0` (`runtime_image_payload_mismatch`) | `tests/contracts/test-runtime-image.py` |
| [`android16-memfd-ashmem-compat.md`](android16-memfd-ashmem-compat.md) | `xenoid-kmod`, `xenoid-gralloc` | Android 16 `ASHMEM_GET_SIZE` `-ENOTTY` on `memfd` and ARM64 `do_vfs_ioctl` 32-bit sign-extension | `tests/contracts/test-shared-protection.py`, `tests/contracts/test-build-contract.py`, `tests/smoke/smoke-runtime.sh` |
| [`prop-info-alignment-and-direct-readers.md`](prop-info-alignment-and-direct-readers.md) | `xenoid-zygote`, `xenoid-shim` | ARM64 `SIGBUS`/`BUS_ADRALN` on `LDAR` and un-interposed `__system_property_read` over synthetic `prop_info` records | `tests/contracts/test-stealth-coherence.py` |
| [`split-brain-image-identity.md`](split-brain-image-identity.md) | `runtime_image`, `backend`, `artifacts`, `gates` | `runtime_image_required` / `google_binding_not_ready` after daemon-only updates and host/env identity drift | `tests/contracts/test-runtime-image.py`, `tests/contracts/test-google-services.py`, `tests/contracts/test-build-contract.py`, `tests/contracts/test-archetypes.py` |
