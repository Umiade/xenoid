# Synthetic prop_info ABI Alignment and Direct __system_property_read Interposition

Reference commit: `98b9bff` (`native/xenoid-zygote/xenoid_zygote.c`, `native/xenoid-shim/xenoid_shim.c`, `tests/contracts/test-stealth-coherence.py`).

## Symptom

Native processes and applications inside the Android container that look up a synthetic property with `__system_property_find()` and read the returned `const prop_info *` directly via `__system_property_read()`, `__system_property_serial()`, `__system_property_wait()`, or direct memory offsets crashed on ARM64 with `SIGBUS` (`BUS_ADRALN`).

Even where a synthetic address happened to be 4-byte aligned, two additional defects occurred:

1. Callers using `__system_property_read()` or `__system_property_serial()` bypassed `libxenoid_zygote.so` (which previously interposed only `_get`, `_find`, `_read_callback`, and `_foreach`), causing real Bionic to read past a 1-byte sentinel or return un-masked values for hidden backing properties.
2. Callers enumerating properties with `__system_property_find_nth()` could still obtain handles to hidden backing properties, and calling `__system_property_read()` on a property whose name exceeds `PROP_NAME_MAX - 1` (31 bytes, such as `ro.hardware.biometrics.fingerprint`) risked overflowing a legacy `char name[32]` caller buffer.

## Root Cause

`native/xenoid-zygote/xenoid_zygote.c` synthesizes `prop_info` tokens for four properties whose real records must remain absent from privileged processes (`service.adb.tls.port`, `persist.adb.tls_server.enable`, and app-UID-only `ro.crypto.state` / `ro.crypto.type`). Prior to `98b9bff`, those tokens were declared as four 1-byte static sentinels:

```c
static const char xenoid_prop_token_tls;
static const char xenoid_prop_token_tls_enable;
static const char xenoid_prop_token_crypto_state;
static const char xenoid_prop_token_crypto_type;
```

These sentinels had 1-byte alignment, occupied a single byte each, and did not match Bionic's `struct prop_info` ABI layout:

- Offset `+0`: 4-byte-aligned atomic `uint32_t serial`, encoding `strlen(value)` in bits `[31:24]`, dirty bit in bit `0`, long-property bit in bit `16`, and an even version counter in bits `[15:1]`.
- Offset `+4`: `char value[92]` (`PROP_VALUE_MAX = 92`).
- Offset `+96`: NUL-terminated `char name[]`.

Bionic's `__system_property_read`, `__system_property_serial`, and `__system_property_wait` load `serial` with ARM64 acquire-load instructions (`LDAR` / `LDAXR`) on `uint32_t`, which require 4-byte alignment and raise `SIGBUS`/`BUS_ADRALN` on unaligned pointers before reading `value[92]` at `+4` and `name` at `+96`. Because `libxenoid_zygote.so` is loaded as `app_process64`'s leading `DT_NEEDED` dependency, any native code that called `__system_property_find()` (resolved through `libxenoid_zygote.so`) and then invoked `__system_property_read()`, resolved `libc.so` directly, or dereferenced `prop_info` offsets directly faulted or read stray memory.

Separately, lazy `dlsym(RTLD_NEXT, ...)` calls in `xenoid_zygote.c` were unsynchronized across threads, and `__system_property_get()` in both `xenoid_zygote.c` and `xenoid_shim.c` lacked `NULL` and 92-byte bounds guards.

## Fix & Invariants

Commit `98b9bff` aligned synthetic records to the exact Bionic ABI and completed property API interposition:

1. **Bionic-ABI `struct xenoid_prop_record` in writable `.data` (`native/xenoid-zygote/xenoid_zygote.c`)**:
   - Defined `struct xenoid_prop_record` with `__attribute__((aligned(4)))`:
     - `uint32_t serial` at offset `0`
     - `char value[XENOID_PROP_VALUE_MAX]` (`92`) at offset `4`
     - `char name[64]` at offset `96`
   - Enforced layout at compile time via `_Static_assert` on `offsetof(..., serial) == 0`, `offsetof(..., value) == 4`, `offsetof(..., name) == 96`, and `_Alignof(struct xenoid_prop_record) >= 4`.
   - Defined `XENOID_PROP_SERIAL(val_len, ver)` as `((((uint32_t)(val_len)) << 24) | ((uint32_t)(ver) & 0x0000fffeu))`, guaranteeing bit `0` (dirty) and bit `16` (long) are clear and bits `[31:24]` equal `strlen(value)`.
   - Replaced all four 1-byte sentinels with initialized `static struct xenoid_prop_record` objects looked up through `lookup_synthetic_record(pi)`. Even a caller that bypasses interposition and resolves real `libc.so` readers or reads struct offsets directly gets an aligned `LDAR` target and valid `(serial, value, name)` bytes.

2. **Full Bionic property interposition and bounded copies**:
   - Interposed `__system_property_read(pi, name, value)`: serves synthetic records directly, masks hidden backing properties (`name[0] = '\0'`, `value[0] = '\0'`, returns `0`), substitutes spoofed values for app UIDs (`getuid() >= 10000`), and enforces `copy_bounded()` with `XENOID_PROP_NAME_MAX = 32u` and `XENOID_PROP_VALUE_MAX = 92u` while tolerating `NULL` `name` or `value`.
   - Interposed `__system_property_serial(pi)` and updated `rcb_wrap_cb()` to emit Bionic-consistent serials via `make_spoof_serial()` (length in bits `[31:24]`, version `0` for `ro.*`, even non-zero version otherwise, `0` for hidden properties).
   - Interposed `__system_property_wait(pi, old_serial, new_serial_ptr, relative_timeout)`: returns immediately with `rec->serial` when `old_serial` differs on a synthetic record and forwards all other waits to `real_wait`.
   - Interposed `__system_property_find_nth(n)` over filtered `__system_property_foreach()` so indexed enumeration skips hidden entries.
   - Serialized one-time `dlsym(RTLD_NEXT, ...)` resolution of all seven backing symbols with `pthread_once(&prop_symbols_once, resolve_prop_symbols_once)`.
   - Added `NULL` and 92-byte bounds checks to `__system_property_get()` in both `native/xenoid-zygote/xenoid_zygote.c` and `native/xenoid-shim/xenoid_shim.c`.

**Invariants:**

- Every synthetic pointer returned by `__system_property_find()` must be a 4-byte-aligned `struct xenoid_prop_record` satisfying the compile-time Bionic offset assertions (`0`, `4`, `96`), clear dirty/long bits, and `(serial >> 24) == strlen(value)`.
- Every Bionic property entry point (`_get`, `_find`, `_read`, `_read_callback`, `_serial`, `_wait`, `_foreach`, `_find_nth`) must apply the same hiding and spoofing policy for app UIDs.
- `__system_property_read()` must never write beyond 32 bytes into `name` or 92 bytes into `value`, and must safely accept `NULL` for either output pointer.
- Lazy `RTLD_NEXT` symbol resolution must remain guarded by `pthread_once`.

## Ruled-Out Alternatives

- **Keep 1-byte sentinels and interpose only `__system_property_read()`:** Fails whenever native code resolves `libc.so` symbols directly via `dlopen`/`dlsym` or reads `prop_info` offsets directly; an unaligned sentinel still faults with `SIGBUS`/`BUS_ADRALN` on ARM64 `LDAR`.
- **Write synthetic properties into the real `/dev/__properties__` shared memory area:** `ro.crypto.state` and `ro.crypto.type` must remain absent from privileged processes and appear only after a forked child enters an app UID (`>= 10000`); publishing them globally breaks privileged Android boot services.
- **Copy full property names unconditionally in `__system_property_read()`:** Legacy callers allocate `char name[PROP_NAME_MAX]` (`32` bytes), while modern property names routinely exceed 31 characters; unbounded copies corrupt the caller's stack.
- **Store synthetic records in `const` `.rodata`:** Writable `.data` avoids section-merging quirks and matches memory-protection assumptions of direct readers and waiters.

## Verification

Gate: `stealth-coherence-contract` (`python3 tests/contracts/test-stealth-coherence.py`, `check_property_hiding_host_probe()`).

Compiles `native/xenoid-zygote/xenoid_zygote.c` into a host probe wired to fake backing Bionic functions (`fake_get`, `fake_find`, `fake_read`, `fake_rcb`, `fake_foreach`, `fake_serial`) and asserts:

- All four synthetic tokens (`ro.crypto.state`, `ro.crypto.type`, `service.adb.tls.port`, `persist.adb.tls_server.enable`) are 4-byte aligned, have bit `0` and bit `16` clear, encode `strlen(value)` in `serial >> 24`, expose matching raw `value`/`name` fields and `__system_property_serial(pi)`, and succeed with both `name == NULL` and `char name32[32]`.
- Reading the 34-character spoofed property `ro.hardware.biometrics.fingerprint` into a canary-guarded `struct { char name[32]; uint64_t guard; }` truncates `name` to 31 bytes without touching `guard` (`0xdeadbeefcafebabeULL`), returns `"raven"`, and reports `(serial >> 24) == 5u`.
- Passing a hidden backing `prop_info` (`persist.xenoid.drm.id`) directly to `__system_property_read()` or `__system_property_serial()` returns `0` / empty value for app UIDs, and `__system_property_find_nth()` enumerates only the 14 non-hidden entries.
