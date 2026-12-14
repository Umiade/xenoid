# BuildKit Local-Source Cache Staleness Under Fixed Timestamps

Reference commit: `1c9670e` (`src/xenoid/runtime_image.py`, `tests/contracts/test-runtime-image.py`).

## Symptom

During `RuntimeImageBuilder.ensure()`, `docker buildx build --no-cache` succeeds against a freshly generated runtime context, yet the exported `image.tar` contains bytes from a previous build for a payload file whose relative context path and byte length did not change (for example, a constant-only edit to a native shared library or a same-size version bump in an APK).

With post-export payload verification enabled, `ensure()` refuses to load or publish the archive and fails closed with:

- `RuntimeImageError("runtime_image_payload_mismatch", payload_destination=<dest>)`
- surfaced by `RuntimeManager.ensure_runtime_image()` as `error="runtime_image_payload_mismatch"` with `payloadDestination`.

Without layer-replay verification before `docker image load`, the stale bytes would be silently loaded and published under the new `inputSha256` content tag.

## Root Cause

Xenoid enforces canonical, reproducible runtime build contexts:

- `scripts/make-runtime-context.sh` normalizes every regular file, directory, and `context-manifest.json` in the generated context to `mtime = 0` (`os.utime(..., ns=(0, 0))`) and fixed POSIX modes (`0644` or `0755`), and writes each file's exact `(path, type, mode, size, sha256)` into `context-manifest.json`.
- `RuntimeImageBuilder._verify_context()` rejects any context entry with `st_mtime_ns != 0` (`runtime_context_manifest_invalid`).
- `RuntimeImageBuilder.ensure()` invokes `buildx build` with `--no-cache`, `--build-arg SOURCE_DATE_EPOCH=0`, and `--output type=docker,dest=image.tar,rewrite-timestamp=true`.

Docker BuildKit's local-source transfer (`type=source.local`, backed by `fsutil`) caches previously ingested local context files using the metadata tuple `(path, mode, size, mtime)`. Because Xenoid fixes `mtime=0` and canonical modes across builds, any content-only edit that preserves the relative path and byte size presents an identical stat signature. BuildKit's `source.local` cache hits and substitutes the prior build's bytes during context ingestion. Passing `--no-cache` disables Dockerfile build-step caching, not BuildKit's `source.local` stat cache.

## Fix & Invariants

`src/xenoid/runtime_image.py` pairs proactive cache pruning with fail-closed OCI/Docker tar-layer replay verification before `docker image load`:

1. **Targeted `source.local` prune and bounded single retry (`RuntimeImageBuilder.ensure`, `_prune_buildx_local_source_cache`)**:
   - `_prune_buildx_local_source_cache()` runs `docker ... buildx prune --force --filter type=source.local`.
   - When executing against a real Docker runner (`_is_real_runner()`), `ensure()` prunes unused `source.local` entries before starting the build loop.
   - Inside a two-attempt loop (`for attempt in range(2):`), `ensure()` builds `image.tar`, validates archive metadata (`_validate_image_archive`), and verifies payload bytes (`_verify_archive_payload`).
   - If `_verify_archive_payload()` raises `runtime_image_payload_mismatch` on `attempt == 0` (possible when a concurrent build held a stale `source.local` entry pinned during the initial prune), `ensure()` unlinks `image.tar`, prunes `type=source.local` again, and retries once. A second mismatch fails closed without calling `docker image load` or publishing the content tag.

2. **Tar-layer replay verification (`_verify_archive_payload`, `_archive_copy_map`, `_archive_layer_descriptors`, `_archive_layer_contents`)**:
   - `_archive_copy_map()` parses every two-argument `COPY` directive in the generated `Dockerfile` and rejects ambiguous syntax (`ADD`, `--from=`, `*`/`?`/`[` globs, absolute sources, or `..` traversals) with `runtime_image_payload_manifest_invalid`.
   - Joins every `COPY` rule against `context-manifest.json` to derive the exact expected `(sha256, size)` map for every destination path.
   - Opens `image.tar` with `_BoundedOuterTarFile` and `_BoundedTarInfo` (enforcing member, metadata, and decompression budgets through `_LayerBlobReader` and `_LayerDecompressedReader`), validates OCI `index.json` -> manifest -> layer blob digests/sizes, and replays all layers in order while handling `./` normalization, `.wh.<name>` whiteouts, `.wh..wh..opq` opaque directories, non-directory ancestor replacements, and symlink aliases.
   - Compares every expected destination's final replayed SHA-256 against `context-manifest.json`, raising `runtime_image_payload_mismatch` with `payload_destination` on any divergence or omission.

3. **Verifier contract bound into image identity (`_PAYLOAD_VERIFICATION_CONTRACT = "layer-replay/v5"`)**:
   - `compute_input_record()` mixes `_PAYLOAD_VERIFICATION_CONTRACT` into both `full_payload` (`inputSha256`) and `boot_payload` (`bootInputSha256`). Any verifier strengthening rotates both digests so images minted under weaker proof cannot be reused.

**Invariants:**

- Generated runtime context entries and `context-manifest.json` must keep `st_mtime_ns == 0`.
- `_verify_archive_payload()` must execute on `image.tar` before `docker image load` and before content-tag publication.
- Recovery retries on `runtime_image_payload_mismatch` are strictly bounded to one retry (two total build attempts) after unlinking the stale archive and pruning `type=source.local`.
- Cache pruning must remain scoped to `--filter type=source.local`.

## Ruled-Out Alternatives

- **Stop normalizing context `mtime` to `0`:** Breaks deterministic context verification (`_verify_context()` requires `st_mtime_ns == 0`) and reintroduces wall-clock timestamp variance into build inputs.
- **Rely on `buildx build --no-cache` alone:** `--no-cache` bypasses LLB step caches, not BuildKit's `fsutil` local-source stat cache, so same-size `mtime=0` updates still collide.
- **Run `docker buildx prune --all` before every build:** Evicts unrelated builder state on the shared engine host and still cannot prove payload integrity if a concurrent build pins a stale cache entry.
- **Load the image first and verify payloads inside a throwaway container:** Pollutes the Docker daemon's image store with an unverified image, requires ARM64 container execution on the engine host, and depends on the loader rather than independently replaying OCI layers.

## Verification

Gate: `runtime-image-contract` (`python3 tests/contracts/test-runtime-image.py`).

- `staleLocalSourceCacheRecoversOnceAndFailsClosedOtherwise`: simulates 1 stale build (asserts 2 `buildx build` calls, 1 `buildx prune --force --filter type=source.local`, and fresh publication) and 2 consecutive stale builds (asserts fail-closed `runtime_image_payload_mismatch` after 2 build attempts and 1 prune).
- `archivePayloadVerificationDetectsStaleContent`: asserts same-size content replacement (`PAYLOAD_CONTENT_A` vs `PAYLOAD_CONTENT_B`), stale directory members, and omitted files each raise `runtime_image_payload_mismatch`.
- `archivePayloadVerificationHardensLayerReplay`: covers OCI descriptor validation, root `./` records, whiteouts, opaque directories, symlink targets, and bounded metadata/decompression limits.
- `payloadVerificationContractRotatesFullAndBootIdentity`: confirms changing `_PAYLOAD_VERIFICATION_CONTRACT` rotates both `inputSha256` and `bootInputSha256`.
