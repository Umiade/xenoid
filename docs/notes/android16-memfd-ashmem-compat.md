# Android 16 memfd and ASHMEM_GET_SIZE Compatibility on Ashmem-Free Kernels

Reference commits: `e6a404c` (`native/xenoid-kmod/xenoid_kmod.c`, `native/xenoid-gralloc/gralloc.cpp`) and `118fa96` (`scripts/make-runtime-context.sh`, `runtime/patchers/patch-runtime-props.py`).

## Symptom

On Linux ARM64 host kernels >= 5.18 where `/dev/ashmem` no longer exists, Android 16 (API 36) `system_server` (`ApplicationSharedMemory`) and `libcutils` ashmem callers fail when compatibility probes issue `ioctl(fd, ASHMEM_GET_SIZE /* 0x7704 */, 0)` against a `memfd_create()`-backed shared buffer and receive `-ENOTTY`.

Two secondary failure modes surfaced while bringing up the compatibility path:

1. **ARM64 `do_vfs_ioctl` return-value mismatch**: hooking `do_vfs_ioctl` via a `kretprobe` and comparing the raw 64-bit `regs_return_value(regs)` against `-ENOIOCTLCMD` or `-ENOTTY` never matched, allowing `-ENOTTY` to escape to userspace unmodified.
2. **Gralloc dependency on `libcutils` ashmem probing**: `native/xenoid-gralloc/gralloc.cpp` allocated shared buffers through `ashmem_create_region()`, routing gralloc buffer creation through `libcutils` ashmem probing even though `native/xenoid-gralloc/mapper.cpp` only calls `mmap()`.

## Root Cause

1. **No `/dev/ashmem` and `sys.use_memfd` reset ordering**:
   - Mainline Linux removed the staging `ashmem` driver in 5.18. Android 15/16 containers therefore run with `androidboot.use_memfd=true` and `sys.use_memfd=true`.
   - On Android 16, AOSP's `init.rc` resets `sys.use_memfd` to `false` during `post-fs-data`. Unless vendor init overrides it afterward (before `zygote` and `system_server` start), `libcutils` falls back to `/dev/ashmem`.
   - Even with `sys.use_memfd=true`, Android 16 `libcutils` can still probe `ASHMEM_GET_SIZE` (`0x7704`) on `memfd`-backed descriptors. Kernel `memfd` inodes reside on the internal tmpfs superblock (`shm_mnt`, `TMPFS_MAGIC`), whose `file_operations` do not implement `0x7704`; `do_vfs_ioctl()` returns `-ENOIOCTLCMD`, which the VFS ioctl wrapper translates to `-ENOTTY`.

2. **ARM64 32-bit `int` zero-extension in `do_vfs_ioctl`**:
   - `do_vfs_ioctl(struct file *filp, unsigned int fd, unsigned int cmd, unsigned long arg)` returns 32-bit `int` in `w0`. On ARM64, writing a 32-bit value to `w0` zero-extends into 64-bit `x0`.
   - Consequently, `regs_return_value(regs)` returns `0x00000000fffffdfd` (`(u32)-515`, `-ENOIOCTLCMD`) or `0x00000000ffffffe7` (`(u32)-25`, `-ENOTTY`) rather than a 64-bit sign-extended negative `long`. Comparing that value without casting to `(int)` evaluates false.

3. **Linux 6.x `memfd` dentry hierarchy**:
   - `memfd_create()` allocates anonymous inodes on the kernel's internal `shm_mnt` superblock (`s_magic == TMPFS_MAGIC` and `s_flags & SB_KERNMOUNT`).
   - On Linux 6.x, `memfd` dentries are children of `shm_mnt`'s root dentry (`d_parent == s_root`, not `dentry == s_root`) with names prefixed `"memfd:"`. Matching only `TMPFS_MAGIC` would falsely intercept ordinary regular files on `/dev` or `/mnt` tmpfs mounts, whereas requiring `dentry == s_root` would miss Linux 6.x `memfd` descriptors entirely.

## Fix & Invariants

1. **Scoped `do_vfs_ioctl` kretprobe in `native/xenoid-kmod/xenoid_kmod.c` (`e6a404c`)**:
   - Added `ashmem_ioctl_kp` (`do_vfs_ioctl`, `maxactive = 256`) to `seclabel_rprobes[]` (mandatory during `xenoid_kmod_init()`, unregistered in `unregister_protection()`).
   - `ashmem_ioctl_pre()` keeps all non-matching ioctls on a single register-compare fast path:
     - Checks `(u32)regs->regs[2] == XENOID_ASHMEM_GET_SIZE` (`0x7704U`); returns `1` immediately otherwise.
     - Checks `current_net_is_xenoid_android_runtime()`, confining interception strictly to registered Xenoid runtime network namespaces (excluding host `init_net` and unrelated containers).
     - Inspects `filp = (struct file *)regs->regs[0]` and verifies `inode->i_sb->s_magic == TMPFS_MAGIC`, `inode->i_sb->s_flags & SB_KERNMOUNT`, and `strncmp(filp->f_path.dentry->d_name.name, "memfd:", 6) == 0`.
     - Reads `sz = i_size_read(inode)` and rejects `sz < 0 || sz > INT_MAX`; stashes `(long)sz` in `struct ashmem_ioctl_ctx` inside `ri->data`.
   - `ashmem_ioctl_post()` explicitly sign-extends the ARM64 32-bit return value via `int ret = (int)regs_return_value(regs);` and calls `regs_set_return_value(regs, ctx->size)` only when `ret == -ENOIOCTLCMD || ret == -ENOTTY`.

2. **Direct sealed `memfd_create` in `native/xenoid-gralloc/gralloc.cpp` (`e6a404c`)**:
   - Replaced `ashmem_create_region("gralloc-buffer", requestedSize)` in `allocateSharedMemory()` with `syscall(SYS_memfd_create, "gralloc-buffer", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, `ftruncate(fd, (off_t)requestedSize)`, and `fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK)` (closing `fd` and returning `-errno` on error).
   - `native/xenoid-gralloc/mapper.cpp` maps the FD directly with `mmap()`, avoiding `libcutils` ashmem ioctl probing altogether for graphics buffers.

3. **Android 15/16 `sys.use_memfd=true` ordering (`118fa96`)**:
   - `runtime/patchers/patch-runtime-props.py` emits `sys.use_memfd=true` in `system_build.prop` for `sdk_int >= 35`.
   - `scripts/make-runtime-context.sh` appends `on post-fs-data` / `setprop sys.use_memfd true` to `init.gs101.rc` for `ARCH_API >= 36` so vendor init restores `sys.use_memfd=true` after AOSP `init.rc`'s `post-fs-data` trigger and before `zygote`/`system_server` launch.

**Invariants:**

- `ashmem_ioctl_pre()` must remain gated by `(u32)regs->regs[2] == 0x7704U`, `current_net_is_xenoid_android_runtime()`, `TMPFS_MAGIC`, `SB_KERNMOUNT`, `"memfd:"` dentry prefix, and `0 <= sz <= INT_MAX`.
- `ashmem_ioctl_post()` must sign-extend `regs_return_value(regs)` through `(int)` before comparing against `-ENOIOCTLCMD` / `-ENOTTY`, and must never overwrite valid non-error returns or unrelated kernel errors.
- `xenoid-gralloc` allocations must always set `MFD_CLOEXEC | MFD_ALLOW_SEALING` and apply `F_SEAL_GROW | F_SEAL_SHRINK` before returning the descriptor.

## Ruled-Out Alternatives

- **Port an out-of-tree `/dev/ashmem` staging kernel module:** Reintroduces removed upstream staging code across divergent host kernels (Colima VM and Linux ARM64 engines) and diverges from Android 15/16's native `memfd` path.
- **Binary-patch `libcutils.so` per Android release:** Requires maintaining fragile per-API binary patches, breaks system library checksums, and fails to cover any caller issuing `ASHMEM_GET_SIZE` directly via syscall or a statically linked copy.
- **Interpose `ioctl()` in userspace (`xenoid_shim.c` / `xenoid_zygote.c`):** Misses early `system_server` callers and direct `svc #0` syscalls, and violates Xenoid's separation between kernel compatibility (`xenoid_kmod`) and userspace process shims.
- **Check only `TMPFS_MAGIC` (or `dentry == s_root`) in `ashmem_ioctl_pre()`:** Checking `TMPFS_MAGIC` alone would falsely intercept regular files on `/dev` or `/mnt` tmpfs mounts; checking `dentry == s_root` fails on Linux 6.x where `memfd` dentries are children of `shm_mnt`'s root dentry.

## Verification

- `python3 tests/contracts/test-shared-protection.py` (gate `shared-protection-contract`): validates `SharedProtectionManager` host deployment contracts and multi-instance engine inventory checks.
- `python3 tests/contracts/test-build-contract.py` (gate `build-graph-contract`): validates the `gralloc` build target (`native/xenoid-gralloc/gralloc.redroid.so`).
- Live engine/runtime check: `xenoid_kmod_init()` fails closed if `register_kretprobe(&ashmem_ioctl_kp)` on `do_vfs_ioctl` fails; `tests/smoke/smoke-runtime.sh` verifies kernel device tables and live Android boot on the target runtime.
