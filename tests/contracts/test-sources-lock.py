#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Contract tests for sources.lock, verify-patch-series.py, and check-spdx.py."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[2]
VERIFY_SCRIPT = ROOT / "scripts/verify-patch-series.py"
SPDX_SCRIPT = ROOT / "scripts/check-spdx.py"
SOURCES_LOCK = ROOT / "sources.lock"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def run_json(script: Path, args: Sequence[str], *, cwd: Path = ROOT) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(script), *args, "--json"],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    stdout = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"{script.name} returned non-JSON (rc={proc.returncode}): {exc}\n"
            f"stdout={stdout!r}\nstderr={stderr!r}"
        ) from exc
    return proc.returncode, data


def test_canonical_sources_lock_and_real_repo_verification() -> None:
    raw = SOURCES_LOCK.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    canonical = json.dumps(parsed, indent=2, sort_keys=True) + "\n"
    require(raw == canonical, "sources.lock is not canonical sorted 2-space JSON")
    require(parsed.get("schema") == "dev.xenoid.sources-lock/v1", "unexpected sources.lock schema")

    rc, report = run_json(VERIFY_SCRIPT, [])
    require(rc == 0, f"verify-patch-series.py failed on real repo: {json.dumps(report, indent=2)}")
    require(report.get("schema") == "dev.xenoid.patch-series-verification/v1", "unexpected report schema")
    require(report.get("ok") is True, f"expected ok=True, got {report}")
    require(report["lockCheck"]["ok"] is True, f"lockCheck failed: {report['lockCheck']}")
    require(report["patchCheck"]["ok"] is True, f"patchCheck failed: {report['patchCheck']}")
    require(len(report["patchCheck"]["patches"]) == 4, "expected 4 KeyMint patches")
    require(report["applyCheck"]["ok"] is True, f"applyCheck failed: {report['applyCheck']}")
    require(
        report["applyCheck"]["status"] in {"applied", "skipped"},
        f"unexpected apply status: {report['applyCheck']}",
    )


def test_lock_drift_detection() -> None:
    base_lock = json.loads(SOURCES_LOCK.read_text(encoding="utf-8"))
    mutations = [
        ("git.keymint.rev", lambda d: d["git"]["keymint"].__setitem__("rev", "0" * 40)),
        ("containers.redroid_a13.imageId", lambda d: d["containers"]["redroid_a13"].__setitem__("imageId", "sha256:" + "1" * 64)),
        ("assets.mihomo.binarySha256", lambda d: d["assets"]["mihomo"].__setitem__("binarySha256", "2" * 64)),
        ("assets.apktool.sha256", lambda d: d["assets"]["apktool"].__setitem__("sha256", "3" * 64)),
        (
            "assets.microg.components.gmscore.sha256",
            lambda d: d["assets"]["microg"]["components"]["gmscore"].__setitem__("sha256", "4" * 64),
        ),
        ("toolchains.android_ndk.version", lambda d: d["toolchains"]["android_ndk"].__setitem__("version", "26.0.0")),
        (
            "git.android_vendor_partner_gms.rev",
            lambda d: d["git"]["android_vendor_partner_gms"].__setitem__("rev", "a" * 40),
        ),
        (
            "git.lineageos_signature_spoofing.referenceCommits.base",
            lambda d: d["git"]["lineageos_signature_spoofing"]["referenceCommits"].__setitem__("base", "b" * 40),
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="xenoid-lock-drift-") as tmp:
        tmp_dir = Path(tmp)
        for expected_field, mutator in mutations:
            mutated = copy.deepcopy(base_lock)
            mutator(mutated)
            lock_file = tmp_dir / "sources.lock"
            lock_file.write_text(json.dumps(mutated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            rc, report = run_json(
                VERIFY_SCRIPT,
                ["--lock", str(lock_file), "--no-check-patches", "--no-apply-if-present"],
            )
            require(rc != 0 and report["ok"] is False, f"drift not detected for {expected_field}")
            drift_fields = {item["field"] for item in report["lockCheck"]["drifts"]}
            require(
                expected_field in drift_fields,
                f"expected drift field {expected_field!r} not in {drift_fields}",
            )


def test_proxy_engine_assets_runtime_engine_location() -> None:
    """Ensure verify-patch-series.py resolves proxy-engine-assets.json under runtime/engine/."""
    with tempfile.TemporaryDirectory(prefix="xenoid-engine-loc-") as tmp:
        fake_root = Path(tmp)
        # Copy the authoritative files needed for --check-lock, moving proxy-engine-assets.json
        # from scripts/ to runtime/engine/ to simulate post-cleanup repository layout.
        for rel in (
            "sources.lock",
            "scripts/fetch-keymint-deps.sh",
            "runtime/engine/xenoid-proxy-engine.py",
            "scripts/xenoid_archive.py",
            "scripts/android-sdk-root.sh",
            "scripts/install-macos-runtime.sh",
            "src/xenoid/config.py",
            "src/xenoid/archetypes.py",
            "src/xenoid/google_services.py",
            "data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json",
            "data/google-services/mindthegapps-13.0.0-arm64-20231025_200931.json",
            "runtime/redroid/microg-policy/upstream/NOTICE.md",
            "runtime/redroid/microg-policy/upstream/default-permissions-com.google.android.gms.xml",
            "runtime/redroid/microg-policy/upstream/microg.xml",
            "runtime/redroid/microg-policy/upstream/privapp-permissions-com.google.android.gms.xml",
            "runtime/redroid/microg-policy/upstream/sysconfig-com.google.android.gms.xml",
        ):
            dst = fake_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, dst)

        moved = fake_root / "runtime/engine/proxy-engine-assets.json"
        moved.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "runtime/engine/proxy-engine-assets.json", moved)

        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-patches", "--no-apply-if-present"],
        )
        require(rc == 0 and report["ok"] is True, f"runtime/engine fallback failed: {report}")
        require(
            "runtime/engine/proxy-engine-assets.json" in report["lockCheck"]["checkedSources"],
            f"expected runtime/engine/proxy-engine-assets.json in checkedSources: {report['lockCheck']}",
        )

        # Mutate moved asset file and verify drift is detected.
        data = json.loads(moved.read_text(encoding="utf-8"))
        data["mihomo"]["version"] = "v1.0.0"
        moved.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        rc2, report2 = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-patches", "--no-apply-if-present"],
        )
        require(rc2 != 0 and report2["ok"] is False, "drift in runtime/engine/proxy-engine-assets.json not caught")


def _write_minimal_patch_workspace(root: Path, patch_files: dict[str, bytes]) -> Path:
    lock_data = json.loads(SOURCES_LOCK.read_text(encoding="utf-8"))
    patch_dir = root / "native/xenoid-keymint/rust/patches"
    patch_dir.mkdir(parents=True, exist_ok=True)
    series = []
    for name in sorted(patch_files):
        (patch_dir / name).write_bytes(patch_files[name])
        series.append(
            {
                "file": f"native/xenoid-keymint/rust/patches/{name}",
                "strip": 1,
                "target": "keymint",
            }
        )
    lock_data["patchSeries"] = series
    lock_path = root / "sources.lock"
    lock_path.write_text(json.dumps(lock_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock_path


def test_patch_validation_failures() -> None:
    valid_patch = (
        "diff --git a/ta/src/lib.rs b/ta/src/lib.rs\n"
        "--- a/ta/src/lib.rs\n"
        "+++ b/ta/src/lib.rs\n"
        "@@ -1,3 +1,3 @@\n"
        " line1\n"
        "-line2\n"
        "+line2_patched\n"
        " line3\n"
    ).encode("utf-8")

    # 1. Unlisted .patch file sitting in patchesDir.
    with tempfile.TemporaryDirectory(prefix="xenoid-patch-unlisted-") as tmp:
        fake_root = Path(tmp)
        _write_minimal_patch_workspace(fake_root, {"01-good.patch": valid_patch})
        (fake_root / "native/xenoid-keymint/rust/patches/99-orphan.patch").write_bytes(valid_patch)
        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--no-apply-if-present"],
        )
        require(rc != 0 and report["ok"] is False, "unlisted patch was not rejected")
        require(
            any("unlisted patch" in err for err in report["patchCheck"]["errors"]),
            f"expected unlisted patch error, got {report['patchCheck']['errors']}",
        )

    # 2. Malformed unified diff hunk counts.
    bad_count_patch = (
        "--- a/ta/src/lib.rs\n"
        "+++ b/ta/src/lib.rs\n"
        "@@ -1,5 +1,5 @@\n"
        " line1\n"
        "-line2\n"
        "+line2_patched\n"
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="xenoid-patch-badcount-") as tmp:
        fake_root = Path(tmp)
        _write_minimal_patch_workspace(fake_root, {"01-bad.patch": bad_count_patch})
        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--no-apply-if-present"],
        )
        require(rc != 0 and report["ok"] is False, "bad hunk line count was not rejected")
        require(
            any("hunk line count mismatch" in err for err in report["patchCheck"]["errors"]),
            f"expected hunk count mismatch error, got {report['patchCheck']['errors']}",
        )

    # 3. Conflict markers in patch.
    conflict_patch = (
        "--- a/ta/src/lib.rs\n"
        "+++ b/ta/src/lib.rs\n"
        "@@ -1,2 +1,3 @@\n"
        " line1\n"
        "+<<<<<<< HEAD\n"
        " line2\n"
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="xenoid-patch-conflict-") as tmp:
        fake_root = Path(tmp)
        _write_minimal_patch_workspace(fake_root, {"01-conflict.patch": conflict_patch})
        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--no-apply-if-present"],
        )
        require(rc != 0 and report["ok"] is False, "conflict marker was not rejected")
        require(
            any("conflict marker" in err for err in report["patchCheck"]["errors"]),
            f"expected conflict marker error, got {report['patchCheck']['errors']}",
        )

    # 4. Absolute path in diff header.
    abs_path_patch = (
        "--- /opt/work/ta/src/lib.rs\n"
        "+++ /opt/work/ta/src/lib.rs\n"
        "@@ -1,2 +1,2 @@\n"
        "-old\n"
        "+new\n"
        " ctx\n"
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="xenoid-patch-abspath-") as tmp:
        fake_root = Path(tmp)
        _write_minimal_patch_workspace(fake_root, {"01-abs.patch": abs_path_patch})
        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--no-apply-if-present"],
        )
        require(rc != 0 and report["ok"] is False, "absolute path in diff header was not rejected")
        require(
            any("absolute path" in err for err in report["patchCheck"]["errors"]),
            f"expected absolute path error, got {report['patchCheck']['errors']}",
        )

    # 5. Missing .deps with --require-apply fails, without --require-apply skips cleanly.
    with tempfile.TemporaryDirectory(prefix="xenoid-patch-reqapply-") as tmp:
        fake_root = Path(tmp)
        _write_minimal_patch_workspace(fake_root, {"01-good.patch": valid_patch})
        rc_skip, report_skip = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--apply-if-present"],
        )
        require(
            rc_skip == 0 and report_skip["applyCheck"]["status"] == "skipped",
            f"expected skipped apply when .deps absent: {report_skip}",
        )
        rc_req, report_req = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--require-apply"],
        )
        require(
            rc_req != 0 and report_req["ok"] is False,
            f"expected failure for --require-apply when .deps absent: {report_req}",
        )


def test_apply_series_against_temp_git_checkout() -> None:
    """Verify ordered git apply --check works even when .deps already has patches applied."""
    with tempfile.TemporaryDirectory(prefix="xenoid-apply-git-") as tmp:
        fake_root = Path(tmp)
        checkout = fake_root / "native/xenoid-keymint/.deps/keymint"
        checkout.mkdir(parents=True, exist_ok=True)
        git_env = os.environ.copy()
        git_env["GIT_AUTHOR_NAME"] = "Xenoid Test"
        git_env["GIT_AUTHOR_EMAIL"] = "test@xenoid.invalid"
        git_env["GIT_COMMITTER_NAME"] = "Xenoid Test"
        git_env["GIT_COMMITTER_EMAIL"] = "test@xenoid.invalid"

        subprocess.run(["git", "-C", str(checkout), "init", "-q"], env=git_env, check=True)
        target_file = checkout / "ta/src/lib.rs"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(checkout), "add", "ta/src/lib.rs"], env=git_env, check=True)
        subprocess.run(["git", "-C", str(checkout), "commit", "-q", "-m", "init"], env=git_env, check=True)
        rev = subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"], env=git_env
        ).decode().strip()

        patch1 = (
            "--- a/ta/src/lib.rs\n"
            "+++ b/ta/src/lib.rs\n"
            "@@ -1,3 +1,3 @@\n"
            " alpha\n"
            "-beta\n"
            "+beta_one\n"
            " gamma\n"
        ).encode("utf-8")
        patch2 = (
            "--- a/ta/src/lib.rs\n"
            "+++ b/ta/src/lib.rs\n"
            "@@ -1,3 +1,3 @@\n"
            " alpha\n"
            "-beta_one\n"
            "+beta_two\n"
            " gamma\n"
        ).encode("utf-8")

        lock_path = _write_minimal_patch_workspace(
            fake_root,
            {"01-first.patch": patch1, "02-second.patch": patch2},
        )
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        lock_data["git"]["keymint"]["rev"] = rev
        lock_path.write_text(json.dumps(lock_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # Pre-apply patches to checkout index/worktree just like fetch-keymint-deps.sh does.
        for p in ("01-first.patch", "02-second.patch"):
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(checkout),
                    "apply",
                    "--index",
                    "-p1",
                    str(fake_root / "native/xenoid-keymint/rust/patches" / p),
                ],
                env=git_env,
                check=True,
            )

        rc, report = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--require-apply"],
        )
        require(rc == 0 and report["ok"] is True, f"sequential apply failed: {report}")
        require(report["applyCheck"]["status"] == "applied", f"expected applied: {report['applyCheck']}")

        # Break patch2 so it cannot apply cleanly.
        broken_patch2 = (
            "--- a/ta/src/lib.rs\n"
            "+++ b/ta/src/lib.rs\n"
            "@@ -1,3 +1,3 @@\n"
            " alpha\n"
            "-nonexistent_context\n"
            "+beta_two\n"
            " gamma\n"
        ).encode("utf-8")
        (fake_root / "native/xenoid-keymint/rust/patches/02-second.patch").write_bytes(broken_patch2)
        rc_fail, report_fail = run_json(
            VERIFY_SCRIPT,
            ["--root", str(fake_root), "--no-check-lock", "--require-apply"],
        )
        require(rc_fail != 0 and report_fail["ok"] is False, "broken patch apply was not caught")


def test_check_spdx_real_files_and_rules() -> None:
    # 1. Known SPDX-tagged real repo files pass.
    rc, report = run_json(
        SPDX_SCRIPT,
        [
            "--files",
            "scripts/verify-patch-series.py",
            "scripts/check-spdx.py",
            "tests/contracts/test-sources-lock.py",
            "native/xenoid-kmod/xenoid_kmod.c",
            "native/xenoid-ebpf/xenoid_pathhide.bpf.c",
            "native/xenoid-gnsshal/gnss_service.cpp",
        ],
    )
    require(rc == 0 and report["ok"] is True, f"check-spdx failed on real files: {report}")
    require(report["checkedCount"] == 6, f"expected 6 checked files: {report}")

    # 2. Temp workspace unit tests for valid, missing, misplaced, unapproved, and path rules.
    with tempfile.TemporaryDirectory(prefix="xenoid-spdx-test-") as tmp:
        fake_root = Path(tmp)

        files = {
            "ok_shebang.py": "#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-3.0-or-later\nprint('ok')\n",
            "ok_c.c": "// SPDX-License-Identifier: Apache-2.0\nint main(void) { return 0; }\n",
            "missing.py": "#!/usr/bin/env python3\nprint('no header')\n",
            "misplaced.py": "#!/usr/bin/env python3\n# comment\n# SPDX-License-Identifier: MIT\n",
            "unapproved.py": "# SPDX-License-Identifier: WTFPL\nprint('bad')\n",
            "native/xenoid-kmod/xenoid_kmod.c": "// SPDX-License-Identifier: GPL-3.0-or-later\n",
            "native/xenoid-ebpf/xenoid_pathhide.bpf.c": "// SPDX-License-Identifier: MIT\n",
            "native/xenoid-keymint/rust/teesim-km/src/new.rs": "// SPDX-License-Identifier: Apache-2.0\n",
        }
        for rel, content in files.items():
            path = fake_root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        rc_ok, rep_ok = run_json(
            SPDX_SCRIPT,
            ["--root", str(fake_root), "--files", "ok_shebang.py", "ok_c.c"],
        )
        require(rc_ok == 0 and rep_ok["ok"] is True, f"valid SPDX files failed: {rep_ok}")

        expected_codes = {
            "missing.py": "spdx_missing",
            "misplaced.py": "spdx_misplaced",
            "unapproved.py": "spdx_unapproved",
            "native/xenoid-kmod/xenoid_kmod.c": "spdx_path_rule_violation",
            "native/xenoid-ebpf/xenoid_pathhide.bpf.c": "spdx_path_rule_violation",
            "native/xenoid-keymint/rust/teesim-km/src/new.rs": "spdx_path_rule_violation",
        }
        rc_bad, rep_bad = run_json(
            SPDX_SCRIPT,
            ["--root", str(fake_root), "--files", *expected_codes.keys()],
        )
        require(rc_bad != 0 and rep_bad["ok"] is False, "invalid SPDX files did not fail")
        actual_codes = {item["path"]: item["code"] for item in rep_bad["violations"]}
        require(
            actual_codes == expected_codes,
            f"unexpected SPDX violation codes: {actual_codes} != {expected_codes}",
        )

        # Fix kernel files to GPL-2.0-only and teesim-km to GPL-3.0-or-later -> must pass.
        (fake_root / "native/xenoid-kmod/xenoid_kmod.c").write_text(
            "// SPDX-License-Identifier: GPL-2.0-only\n", encoding="utf-8"
        )
        (fake_root / "native/xenoid-ebpf/xenoid_pathhide.bpf.c").write_text(
            "// SPDX-License-Identifier: GPL-2.0-only\n", encoding="utf-8"
        )
        (fake_root / "native/xenoid-keymint/rust/teesim-km/src/new.rs").write_text(
            "// SPDX-License-Identifier: GPL-3.0-or-later\n", encoding="utf-8"
        )
        rc_fixed, rep_fixed = run_json(
            SPDX_SCRIPT,
            [
                "--root",
                str(fake_root),
                "--files",
                "native/xenoid-kmod/xenoid_kmod.c",
                "native/xenoid-ebpf/xenoid_pathhide.bpf.c",
                "native/xenoid-keymint/rust/teesim-km/src/new.rs",
            ],
        )
        require(rc_fixed == 0 and rep_fixed["ok"] is True, f"fixed path-rule files failed: {rep_fixed}")

    # 3. --changed-since mode in a temp git repo: legacy untouched/modified files allowed,
    # newly added files without SPDX rejected, tampered kernel license rejected.
    with tempfile.TemporaryDirectory(prefix="xenoid-spdx-git-") as tmp:
        repo = Path(tmp)
        git_env = os.environ.copy()
        git_env["GIT_AUTHOR_NAME"] = "Xenoid Test"
        git_env["GIT_AUTHOR_EMAIL"] = "test@xenoid.invalid"
        git_env["GIT_COMMITTER_NAME"] = "Xenoid Test"
        git_env["GIT_COMMITTER_EMAIL"] = "test@xenoid.invalid"

        subprocess.run(["git", "-C", str(repo), "init", "-q"], env=git_env, check=True)
        (repo / "legacy.py").write_text("print('legacy')\n", encoding="utf-8")
        kmod = repo / "native/xenoid-kmod/xenoid_kmod.c"
        kmod.parent.mkdir(parents=True, exist_ok=True)
        kmod.write_text("// SPDX-License-Identifier: GPL-2.0-only\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "."], env=git_env, check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], env=git_env, check=True)
        base_ref = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], env=git_env
        ).decode().strip()

        # Modify legacy file (no SPDX) + add new compliant file -> should PASS.
        (repo / "legacy.py").write_text("print('legacy updated')\n", encoding="utf-8")
        (repo / "new_ok.py").write_text("# SPDX-License-Identifier: GPL-3.0-or-later\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "."], env=git_env, check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "pr-ok"], env=git_env, check=True)

        rc_pr_ok, rep_pr_ok = run_json(
            SPDX_SCRIPT, ["--root", str(repo), "--changed-since", base_ref]
        )
        require(rc_pr_ok == 0 and rep_pr_ok["ok"] is True, f"valid PR failed changed-since: {rep_pr_ok}")

        # Add new file missing SPDX + tamper kmod license -> must FAIL both.
        (repo / "new_missing.py").write_text("print('oops')\n", encoding="utf-8")
        kmod.write_text("// SPDX-License-Identifier: MIT\n", encoding="utf-8")
        rc_pr_bad, rep_pr_bad = run_json(
            SPDX_SCRIPT, ["--root", str(repo), "--changed-since", base_ref]
        )
        require(rc_pr_bad != 0 and rep_pr_bad["ok"] is False, "bad PR passed changed-since")
        bad_map = {item["path"]: item["code"] for item in rep_pr_bad["violations"]}
        require(
            bad_map.get("new_missing.py") == "spdx_missing"
            and bad_map.get("native/xenoid-kmod/xenoid_kmod.c") == "spdx_path_rule_violation",
            f"unexpected changed-since violations: {bad_map}",
        )


def main() -> int:
    tests = (
        test_canonical_sources_lock_and_real_repo_verification,
        test_lock_drift_detection,
        test_proxy_engine_assets_runtime_engine_location,
        test_patch_validation_failures,
        test_apply_series_against_temp_git_checkout,
        test_check_spdx_real_files_and_rules,
    )
    for fn in tests:
        fn()
    print(f"OK: {len(tests)} sources.lock / patch-series / SPDX contract tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
