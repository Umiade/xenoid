# Eliminating Split-Brain Runtime Image Identity and Environment-Hash Drift

Reference commits: `3e54019`, `03b41f1`, `53c272d` (`src/xenoid/runtime_image.py`, `src/xenoid/backend.py`, `src/xenoid/artifacts.py`, `src/xenoid/live_observe.py`, `src/xenoid/gates.py`, `src/xenoid/convergence.py`).

## Symptom

1. **Split-brain image resolution after daemon-only updates**:
   - After a daemon APK update or version bump (which changes `inputSha256` while preserving `bootInputSha256`), `ConvergencePlanner` reused the running boot-compatible container and live-installed the daemon without building a new runtime image for the bumped `inputSha256`.
   - Subsequent commands failed with split-brain errors:
     - `RuntimeManager.selected_runtime_image()` raised `InstanceError("runtime_image_required")`, wedging `start`, rootfs actions (`make-rootfs-image.sh` callers), `effective_image()`, and `google_services_status()`.
     - `LiveAcceptance` failed with `google_binding_not_ready` or `runtime_image_identity_mismatch` because `google_services_status()` re-queried `selected_runtime_image()` inside `_container_effective_image_identity()`, exact `imageId` matches omitted `containerInputSha256` / `containerBootInputSha256`, and `LiveAcceptance` checked literal `expectedImageInput` alongside stale match names (`"daemon-live-compatible"`, `"boot-compatible"`).

2. **Spurious identity churn and fragile read-only observers**:
   - Switching shells, IDE sandboxes, or Docker/Colima contexts (`TMPDIR`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `COLIMA_PROFILE`, `XENOID_DOCKER_CONTEXT`) or applying minor host OS/Python/Java/Docker/Buildx patch upgrades invalidated artifact, runtime-image, and gate caches with no source or contract change.
   - Read-only observation paths in `src/xenoid/backend.py` bypassed constructors via `object.__new__(ArtifactBuilder)` and `object.__new__(RuntimeImageBuilder)` to avoid creating `.xenoid/` directories, duplicating private field initialization and inviting attribute drift.

## Root Cause

1. **Divergent standards for `inputSha256` vs `bootInputSha256`**:
   - `compute_input_record()` in `src/xenoid/runtime_image.py` projects two content-addressed identities:
     - `inputSha256`: full image identity covering exact `daemon` artifact bytes.
     - `bootInputSha256`: boot-compatibility projection replacing the `daemon` artifact tuple with `daemonSeedContractSha256` (`packageName`, `sharedUserId`, `systemDestination`, `signingLineageSha256`, `privilegedAllowlistSha256`, `privilegedPermissions`, `contractSha256`).
   - `ConvergencePlanner` (`src/xenoid/convergence.py`) and `_container_effective_image_identity()` (`src/xenoid/backend.py`) intentionally permitted `daemon-only` live updates when `bootInputSha256` matched, without minting a `.xenoid/cache/runtime-images/<newInputSha256>.json` record.
   - However, `RuntimeImageBuilder` exposed only exact `lookup(input_sha256)`, so `RuntimeManager.selected_runtime_image()` failed whenever no exact record existed for the bumped `inputSha256`.
   - In `google_services_status()`, even when `_preobserved_runtime_image` was supplied, `_container_effective_image_identity(container)` was invoked without `desired_runtime`, re-entering `selected_runtime_image()` and failing with `runtime_image_required`. On exact `container_id == desired_id` matches, `_container_effective_image_identity()` returned `{"ok": True, "match": "exact"}` without populating `containerInputSha256` or `containerBootInputSha256`.

2. **Over-broad host/environment inputs and constructor bypasses**:
   - `src/xenoid/artifacts.py` excluded only `SSH_AUTH_SOCK` in `_NON_IDENTITY_ENV`, hashing transient session/engine selectors into target identities.
   - `RuntimeImageBuilder` hashed full `platform.python_version()`, `zlib.ZLIB_VERSION`, `zlib.ZLIB_RUNTIME_VERSION`, raw `java -version` output, and raw `docker`/`buildx` version text; `GateRunner` hashed full `sys.version`, `platform.platform()`, and all `_ENVIRONMENT_KEYS` for every gate.
   - `ArtifactBuilder.__init__` and `RuntimeImageBuilder.__init__` unconditionally created `.xenoid/cache/...` and `.xenoid/locks/...` trees, forcing read-only observation paths in `backend.py` to hand-assemble instances via `object.__new__`.

## Fix & Invariants

1. **Centralized boot-compatible lookup and unified callers (`3e54019`, `03b41f1`)**:
   - Added `RuntimeImageBuilder.lookup_boot_compatible(boot_input_sha256, *, base_image_id=None)` in `src/xenoid/runtime_image.py`: iterates `<sha256>.json` records under `_cache_root`, validates every candidate via `self.lookup(stem)`, requires `record["bootInputSha256"] == boot_sha` and matching `baseImageId` when supplied, and picks the newest candidate deterministically by `(mtime_ns, inputSha256)`.
   - Updated `RuntimeManager.selected_runtime_image()` in `src/xenoid/backend.py` to try exact `builder.lookup(input_sha256)` first and fall back to `builder.lookup_boot_compatible(boot_input_sha256, base_image_id=base_image_id or None)`. Exact hits verify `("inputSha256", "bootInputSha256", "derivedTag", "baseImageId")`; boot-compatible hits verify `("bootInputSha256", "baseImageId")` and still verify the Docker image ID, ARM64 architecture, and all four `dev.xenoid.runtime_*` labels against the selected record.
   - Passed `desired_runtime` from `google_services_status()` into `_container_effective_image_identity(container, *, desired_runtime=None)` and populated `containerInputSha256` and `containerBootInputSha256` on exact `imageId` hits (`3e54019`).
   - Updated `LiveAcceptance` (`src/xenoid/live_observe.py`) so image identity passes when `expectedImageInput` holds OR (`expectedImageBootInput is True and imageIdentity is True`), and aligned fallback match values to the emitted set `{"exact", "daemon-only", "live-image"}`.
   - Removed the redundant post-`ensure` `selected_runtime_image(refresh=True)` re-scan in `ensure_runtime_image()`.

2. **Read-only builder constructors (`03b41f1`, `53c272d`)**:
   - Added `read_only: bool = False` to `ArtifactBuilder.__init__()` (skipping `_initialize_private_trees()`) and `RuntimeImageBuilder.__init__()` (skipping `_ensure_private_directory()`).
   - Replaced both `object.__new__` shortcuts in `src/xenoid/backend.py` with `ArtifactBuilder(..., read_only=True)` and `RuntimeImageBuilder(..., archetype=..., read_only=True)`, referencing `builder._record_root` and `builder._object_root` directly in `_observe_artifact_records()` (`53c272d`).

3. **Environment and host-tool identity stabilization (`03b41f1`)**:
   - Expanded `_NON_IDENTITY_ENV` in `src/xenoid/artifacts.py` to `{"SSH_AUTH_SOCK", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "COLIMA_PROFILE", "XENOID_DOCKER_CONTEXT"}` so transient session and Docker selection variables are forwarded to build subprocesses without drifting artifact digests.
   - Stabilized `RuntimeImageBuilder` tool/builder identity to Python `implementation` + `majorMinor`, Java `javaMajor`, pinned `apktoolSha256`, and `"buildxFloor": "0.10"` (while still enforcing Buildx `>= 0.10.0`).
   - Scoped `GateRunner` environment hashing via `_relevant_environment_keys(spec)`, stabilized Python identity to `majorMinor` + `implementation` + `system` + `machine`, and added stat-keyed `_file_digest_cache` reuse.

**Invariants:**

- `lookup_boot_compatible()` must validate every candidate through `self.lookup()` and must reject candidates whose `baseImageId` differs from the requested base image.
- Boot-compatible fallback must never cross a `bootInputSha256` boundary; changes to the base image, non-daemon artifacts, Google inputs, daemon seed contract, or `_PAYLOAD_VERIFICATION_CONTRACT` still require an image build.
- `read_only=True` builders must never create `.xenoid` directories on disk and must compute identical identities to read-write builders.
- `src/xenoid/backend.py` must not reintroduce `object.__new__(ArtifactBuilder)` or `object.__new__(RuntimeImageBuilder)`.
- Transient environment variables in `_NON_IDENTITY_ENV` must remain forwarded to subprocesses and excluded from artifact identity digests.

## Ruled-Out Alternatives

- **Force a full runtime-image rebuild on every daemon-only bump:** Nullifies `bootInputSha256` and live daemon deployment, turning every daemon APK update into a full ARM64 image build and container recreate.
- **Write a synthetic alias record `<newInputSha256>.json` pointing to the prior image:** Breaks content-addressed label integrity because `validate_record()` and `selected_runtime_image()` require the image's immutable `dev.xenoid.runtime_input_sha256` label to equal the record's `inputSha256`.
- **Strip `TMPDIR` and `DOCKER_*` from build subprocess environments:** Breaks Colima/Docker context discovery and sandboxed temporary directories during builds; excluding them only from identity hashing preserves execution while stabilizing digests.
- **Retain `object.__new__` fast paths with extra attribute assertions:** Duplicates constructor state in two places and breaks whenever a private field is added; `read_only=True` keeps one constructor authoritative.

## Verification

- `python3 tests/contracts/test-runtime-image.py` (`runtime-image-contract`): `lookupBootCompatibleResolvesAfterDaemonOnlyVersionBump` verifies a daemon-only bump changes `inputSha256` while preserving `bootInputSha256`, `lookup()` returns `None`, `lookup_boot_compatible()` returns the verified prior image, and a mismatched `base_image_id` returns `None`.
- `python3 tests/contracts/test-google-services.py` (`google-services-contract`): `test_container_effective_image_identity_uses_preobserved_desired` verifies `_container_effective_image_identity(container, desired_runtime=desired)` resolves `match == "exact"` and populates `containerInputSha256` / `containerBootInputSha256` even when `selected_runtime_image()` raises `runtime_image_required`.
- `python3 tests/contracts/test-build-contract.py` (`build-graph-contract`): `transientEnvAndReadOnlyBuilderPreserveIdentity` verifies `read_only=True` creates no `.xenoid` directory and that varying `TMPDIR`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `COLIMA_PROFILE`, and `XENOID_DOCKER_CONTEXT` yields identical `_identity(target)` digests.
- `python3 tests/contracts/test-archetypes.py`: `test_runtime_image_context_hash_distinct_per_archetype` asserts `src/xenoid/backend/` passes `archetype=` to `RuntimeImageBuilder(..., read_only=True)` and contains no `object.__new__(RuntimeImageBuilder)` or `object.__new__(ArtifactBuilder)` calls.
