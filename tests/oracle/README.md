# Differential Oracle Harness

`tests/oracle/` verifies that Xenoid device archetypes and live runtime probe captures match physical reference hardware contracts, with every intentional runtime deviation tracked explicitly in one audited table.

## Layout

- `oracle.py` — record parser/serializer, archetype and probe JSON normalizers, two-way deviation comparator, and CLI (`check`, `compare`, `record`).
- `expected/<profile>.txt` — reference physical hardware contracts (`pixel-6-pro-a13`, `nothing-phone-1-a15`, `pixel-6-pro-a16`).
- `deviations.txt` — intentional differences between physical reference hardware and Xenoid's runtime architecture.

## Record Format

Every record file contains sorted single-line entries terminated by a sentinel:

```text
# Comments start with '#'
@ android.api: 33
@ arch.isa_tier: armv8.2
@ __end__: ok
```

Rules enforced by `parse_record_text`:

1. Keys are unique per profile, sorted lexicographically, and must not contain `": "`.
2. Values are single-line strings without raw newlines.
3. Every file ends with `@ __end__: ok`; records after the sentinel or missing the sentinel fail parsing.

## Writing Deterministic Relation Keys

Never record per-instance or run-to-run volatile values:

- No UUIDs, `android_id`, `boot_id`, serials, IMEIs, Widevine `deviceUniqueId`, or `/data` `f_fsid` values.
- No UIDs, PIDs, wall-clock timestamps, `boottimeNs`, free-memory samples, sector counters, or durations.
- No kernel commit hashes or build dates (normalize `uname -r` to `major.minor`).

Instead, emit structural invariants and relational parity keys:

- `probe.uid.isolated_distinct: true` instead of raw UIDs.
- `probe.fs.data_fsid_parity: match` instead of raw `f_fsid` hex strings.
- `probe.fs.data_libc_raw_parity: match` and `probe.fs.data_isolated_parity: match`.
- `probe.props.isolated_parity: match` and `probe.props.java_native_parity: match`.

## Capturing and Comparing Records

Validate all committed expected records, `deviations.txt`, and archetype coherence:

```bash
python3 tests/oracle/oracle.py check
```

Record a normalized archetype snapshot (or a live runtime probe capture from `tests/stealth-runtime-probe` or `tests/filesystem-runtime-probe`):

```bash
python3 tests/oracle/oracle.py record --archetype pixel-6-pro --out /tmp/actual.txt
python3 tests/oracle/oracle.py record --probe-json /tmp/probe-result.json --out /tmp/probe.txt
```

Diff a captured record (or raw probe/archetype JSON) against a reference file:

```bash
python3 tests/oracle/oracle.py compare \
  --profile pixel-6-pro-a13 \
  --expected tests/oracle/expected/pixel-6-pro-a13.txt \
  --actual /tmp/actual.txt \
  --deviations tests/oracle/deviations.txt
```

Add `--json` to `check` or `compare` for machine-readable output.

## Managing `deviations.txt`

Each non-comment line uses four pipe-delimited fields:

```text
profile | key | xenoid_value | reason
```

Use `*` in `profile` for deviations that apply to every profile, or an exact profile name (such as `pixel-6-pro-a13`) for device-specific differences.

`compare_records` enforces a **two-way** contract:

- **Exact match** (not in `deviations.txt`, `actual == expected`): PASS.
- **Accepted deviation** (in `deviations.txt`, `actual == xenoid_value`): PASS (`accepted_deviation`).
- **Stale deviation** (in `deviations.txt`, `actual == expected`): **FAIL (`stale_deviation`)**. Remove the entry once Xenoid reaches hardware parity.
- **Drifted deviation** (in `deviations.txt`, `actual` matches neither `expected` nor `xenoid_value`): **FAIL (`deviation_drifted`)**.
- **Unrecorded mismatch / missing key / extra key**: **FAIL**.
