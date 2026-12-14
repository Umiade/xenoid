#!/usr/bin/env python3
"""KeyMint dependency migration, HAT, and control proof contracts."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FETCH_SCRIPT = ROOT / "scripts/fetch-keymint-deps.sh"
PATCH_DIR = ROOT / "native/xenoid-keymint/rust/patches"
CONTROL_CPP = ROOT / "native/xenoid-keymint/src/control.cpp"
JSON_CPP = ROOT / "native/xenoid-keymint/src/json.cpp"
KEYMINT_SRC = ROOT / "native/xenoid-keymint/src"
TEESIM_INC = ROOT / "native/xenoid-keymint/rust/teesim-km/include"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR",
        "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
        "GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS",
    ):
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["LC_ALL"] = "C"
    if extra:
        env.update(extra)
    return env


def run_git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env=clean_git_env(),
    ).stdout


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_worktree_digest(repo: Path) -> str:
    raw = run_git(
        repo,
        "-c", "diff.algorithm=myers",
        "-c", "diff.context=3",
        "-c", "core.autocrlf=false",
        "-c", "core.quotePath=true",
        "diff", "--name-only", "-z", "--no-renames", "--",
    )
    names = sorted(name.decode("utf-8", "surrogateescape") for name in raw.split(b"\0") if name)
    entries = []
    for rel in names:
        target = repo / rel
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            entries.append([rel, "deleted", None, None])
            continue
        if stat.S_ISLNK(st.st_mode):
            entries.append([rel, "symlink", None, sha256_hex(os.readlink(target).encode("utf-8"))])
        elif stat.S_ISREG(st.st_mode):
            file_mode = "100755" if (st.st_mode & 0o111) else "100644"
            entries.append([rel, "file", file_mode, sha256_hex(target.read_bytes())])
        else:
            entries.append([rel, "other", None, None])
    return sha256_hex(json.dumps(entries, separators=(",", ":")).encode("utf-8"))


def run_fetch(
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(FETCH_SCRIPT), *args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=30,
    )


def test_hat_patch_fail_closed() -> dict[str, object]:
    patch_text = (PATCH_DIR / "kmr-ta-authtoken.patch").read_text(encoding="utf-8")
    require("device HMAC key unavailable; rejecting auth_token" in patch_text,
            "kmr-ta-authtoken.patch missing fail-closed error branch")
    require("Err(_) =>" in patch_text and "KeyUserNotAuthenticated" in patch_text,
            "kmr-ta-authtoken.patch must reject missing HMAC key with KeyUserNotAuthenticated")
    require("accepting auth_token on presence" not in patch_text,
            "legacy permissive HAT acceptance text still present in kmr-ta-authtoken.patch")
    require("get_hmac_key().is_some()" not in patch_text,
            "legacy get_hmac_key skip branch still present in kmr-ta-authtoken.patch")
    return {"ok": True}


def test_synthetic_dependency_migration() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="xenoid-keymint-mig-") as tmp:
        base = Path(tmp)
        upstream = base / "upstream"
        upstream.mkdir()
        run_git(upstream, "init", "-q")
        run_git(upstream, "config", "user.email", "test@example.com")
        run_git(upstream, "config", "user.name", "Test")
        run_git(upstream, "config", "uploadpack.allowFilter", "true")
        run_git(upstream, "config", "uploadpack.allowAnySHA1InWant", "true")

        (upstream / "ta/src").mkdir(parents=True)
        (upstream / "boringssl/src").mkdir(parents=True)
        orig_lib = "pub fn version() -> u32 { 1 }\n"
        orig_op = (
            "pub fn check_auth(has_key: bool, mac_ok: bool) -> Result<(), &'static str> {\n"
            "    if !mac_ok {\n"
            "        return Err(\"failed\");\n"
            "    }\n"
            "    let _ = has_key;\n"
            "    Ok(())\n"
            "}\n"
        )
        orig_bssl = "pub const MODE: &str = \"upstream\";\n"
        (upstream / "ta/src/lib.rs").write_text(orig_lib, encoding="utf-8")
        (upstream / "ta/src/operation.rs").write_text(orig_op, encoding="utf-8")
        (upstream / "boringssl/src/lib.rs").write_text(orig_bssl, encoding="utf-8")
        run_git(upstream, "add", ".")
        run_git(upstream, "commit", "-q", "-m", "initial")
        pin = run_git(upstream, "rev-parse", "HEAD").decode().strip()

        # Generate exact v1 (legacy permissive HAT) and v2 (fail-closed HAT) patches + shared patch.
        def make_patch(rel_path: str, new_text: str) -> bytes:
            scratch = base / "patchgen"
            if scratch.exists():
                shutil.rmtree(scratch)
            shutil.copytree(upstream, scratch)
            (scratch / rel_path).write_text(new_text, encoding="utf-8")
            diff = run_git(scratch, "diff", "--no-color", "--")
            shutil.rmtree(scratch)
            return diff

        v1_op = (
            "pub fn check_auth(has_key: bool, mac_ok: bool) -> Result<(), &'static str> {\n"
            "    if has_key && !mac_ok {\n"
            "        return Err(\"failed\");\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        v2_op = (
            "pub fn check_auth(has_key: bool, mac_ok: bool) -> Result<(), &'static str> {\n"
            "    if !has_key || !mac_ok {\n"
            "        return Err(\"KeyUserNotAuthenticated\");\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        shared_bssl = "pub const MODE: &str = \"boringssl-cargo\";\n"

        patch_bssl = make_patch("boringssl/src/lib.rs", shared_bssl)
        patch_v1 = make_patch("ta/src/operation.rs", v1_op)
        patch_v2 = make_patch("ta/src/operation.rs", v2_op)

        patches_v1 = base / "patches-v1"
        patches_v2 = base / "patches-v2"
        patches_v1.mkdir()
        patches_v2.mkdir()
        (patches_v1 / "01-boring.patch").write_bytes(patch_bssl)
        (patches_v1 / "02-authtoken.patch").write_bytes(patch_v1)
        (patches_v2 / "01-boring.patch").write_bytes(patch_bssl)
        (patches_v2 / "02-authtoken.patch").write_bytes(patch_v2)

        # Compute exact legacy v1 worktree digest on pin.
        legacy_ref = base / "legacy-ref"
        shutil.copytree(upstream, legacy_ref)
        run_git(legacy_ref, "apply", "-p1", "-", data=patch_bssl)
        run_git(legacy_ref, "apply", "-p1", "-", data=patch_v1)
        v1_wt_digest = canonical_worktree_digest(legacy_ref)
        shutil.rmtree(legacy_ref)

        spec_path = base / "spec.json"
        spec = {
            "pins": [{
                "name": "keymint",
                "url": upstream.resolve().as_uri(),
                "pin": pin,
                "sparse": ["boringssl", "ta"],
            }],
            "required": {"keymint": "ta/src/lib.rs"},
            "priorWorktrees": [{
                "name": "keymint",
                "pin": pin,
                "digests": [v1_wt_digest],
            }],
        }
        spec_path.write_text(json.dumps(spec), encoding="utf-8")

        def make_legacy_checkout(dest_deps: Path, apply_patches: list[bytes]) -> Path:
            if dest_deps.exists():
                shutil.rmtree(dest_deps)
            dest_deps.mkdir(mode=0o700)
            co = dest_deps / "keymint"
            shutil.copytree(upstream, co)
            run_git(co, "remote", "add", "origin", upstream.resolve().as_uri())
            run_git(co, "checkout", "-q", "--detach", pin)
            for p in apply_patches:
                run_git(co, "apply", "-p1", "-", data=p)
            return co

        # 1. Fresh checkout with v1 patches -> marked, no backup left.
        deps_fresh = base / "deps-fresh"
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v1), "--spec", str(spec_path))
        require(r.returncode == 0, f"fresh fetch failed: {r.stderr}")
        km = deps_fresh / "keymint"
        state1 = json.loads((km / ".xenoid-managed-state.json").read_text(encoding="utf-8"))
        require(state1["pin"] == pin and len(state1["patchSha256"]) == 64, "bad fresh state")
        require((km / "ta/src/operation.rs").read_text(encoding="utf-8") == v1_op, "v1 not applied")
        require(not list(deps_fresh.glob("keymint-backup.*")), "unexpected backup on fresh fetch")

        # 2. Warm marked reuse with unchanged v1 patches -> no-op, same dir inode.
        ino_before = os.stat(km).st_ino
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v1), "--spec", str(spec_path))
        require(r.returncode == 0, f"warm reuse failed: {r.stderr}")
        require(os.stat(km).st_ino == ino_before, "warm reuse replaced unchanged checkout")
        require(not list(deps_fresh.glob("keymint-backup.*")), "warm reuse created backup")

        # 3. Warm marked upgrade v1 -> v2 -> atomic exchange, backup retained, v2 present.
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode == 0, f"warm upgrade failed: {r.stderr}")
        state2 = json.loads((km / ".xenoid-managed-state.json").read_text(encoding="utf-8"))
        require(state2["patchSha256"] != state1["patchSha256"], "patchSha256 did not advance")
        require((km / "ta/src/operation.rs").read_text(encoding="utf-8") == v2_op, "v2 not applied")
        backups = list(deps_fresh.glob("keymint-backup.*"))
        require(len(backups) == 1, f"expected 1 backup after warm upgrade, got {backups}")
        require((backups[0] / "keymint/ta/src/operation.rs").read_text(encoding="utf-8") == v1_op,
                "backup does not preserve prior v1 tree")

        # 4. Warm marked with unmanaged worktree edit -> rejected, untouched.
        (km / "ta/src/lib.rs").write_text(orig_lib + "// local user edit\n", encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr,
                f"expected rejection for worktree edit: {r.returncode} {r.stderr}")
        require("// local user edit" in (km / "ta/src/lib.rs").read_text(encoding="utf-8"),
                "user worktree edit was overwritten")
        require(len(list(deps_fresh.glob("keymint-backup.*"))) == 1, "failed run left stray backup")

        # 5. Warm marked with staged edit -> rejected.
        run_git(km, "add", "ta/src/lib.rs")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "staged edit not rejected")

        # 6. Warm marked with untracked file -> rejected.
        run_git(km, "checkout", "-q", "HEAD", "--", "ta/src/lib.rs")
        (km / "ta/src/scratch.rs").write_text("// scratch\n", encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_fresh),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "untracked file not rejected")

        # 7. Legacy unmarked clean checkout -> adopted, v2 applied, marked, backup retained.
        deps_clean = base / "deps-legacy-clean"
        make_legacy_checkout(deps_clean, [])
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_clean),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode == 0, f"legacy clean adoption failed: {r.stderr}")
        require((deps_clean / "keymint/.xenoid-managed-state.json").is_file(), "marker missing")
        require((deps_clean / "keymint/ta/src/operation.rs").read_text(encoding="utf-8") == v2_op,
                "legacy clean did not receive v2")
        require(len(list(deps_clean.glob("keymint-backup.*"))) == 1, "legacy clean missing backup")

        # 8. Legacy unmarked checkout with CURRENT v2 patches in worktree -> adopted & marked.
        deps_curr = base / "deps-legacy-current"
        make_legacy_checkout(deps_curr, [patch_bssl, patch_v2])
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_curr),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode == 0, f"legacy current-patch adoption failed: {r.stderr}")
        require((deps_curr / "keymint/.xenoid-managed-state.json").is_file(), "marker missing")
        require((deps_curr / "keymint/ta/src/operation.rs").read_text(encoding="utf-8") == v2_op,
                "legacy current did not preserve v2")

        # 9. Legacy unmarked checkout with PRIOR builder-owned v1 patches -> migrated to v2 & marked!
        deps_prior = base / "deps-legacy-prior"
        make_legacy_checkout(deps_prior, [patch_bssl, patch_v1])
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_prior),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode == 0, f"legacy prior-patch migration failed: {r.stderr}")
        km_prior = deps_prior / "keymint"
        require((km_prior / ".xenoid-managed-state.json").is_file(), "marker missing after migration")
        require((km_prior / "ta/src/operation.rs").read_text(encoding="utf-8") == v2_op,
                "legacy prior checkout was not upgraded to v2")
        prior_backups = list(deps_prior.glob("keymint-backup.*"))
        require(len(prior_backups) == 1, "legacy prior migration missing backup")
        require((prior_backups[0] / "keymint/ta/src/operation.rs").read_text(encoding="utf-8") == v1_op,
                "legacy prior backup did not retain v1 content")

        # 10. Legacy unmarked with PRIOR v1 patches + 1-line user edit -> REJECTED untouched!
        deps_tweak = base / "deps-legacy-tweak"
        co_tweak = make_legacy_checkout(deps_tweak, [patch_bssl, patch_v1])
        tweaked = v1_op + "// user tweak\n"
        (co_tweak / "ta/src/operation.rs").write_text(tweaked, encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_tweak),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr,
                f"user tweak on top of prior patch was wrongly adopted: {r.returncode} {r.stderr}")
        require(not (co_tweak / ".xenoid-managed-state.json").exists(), "rejected tree got marked")
        require((co_tweak / "ta/src/operation.rs").read_text(encoding="utf-8") == tweaked,
                "rejected tree content changed")
        require(not list(deps_tweak.glob("keymint-backup.*")), "rejected run left stray backup")

        # 11. Legacy unmarked with arbitrary user edit on clean tree -> REJECTED untouched!
        deps_arb = base / "deps-legacy-arb"
        co_arb = make_legacy_checkout(deps_arb, [])
        (co_arb / "ta/src/lib.rs").write_text("pub fn version() -> u32 { 99 }\n", encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_arb),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "arbitrary edit was wrongly adopted")
        require("99" in (co_arb / "ta/src/lib.rs").read_text(encoding="utf-8"),
                "arbitrary edit was overwritten")

        # 12. Legacy unmarked with staged index change -> REJECTED!
        deps_idx = base / "deps-legacy-staged"
        co_idx = make_legacy_checkout(deps_idx, [patch_bssl, patch_v1])
        run_git(co_idx, "add", "ta/src/operation.rs")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_idx),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "legacy staged index was wrongly adopted")

        # 13. Legacy unmarked with untracked file alongside prior v1 -> REJECTED!
        deps_untr = base / "deps-legacy-untracked"
        co_untr = make_legacy_checkout(deps_untr, [patch_bssl, patch_v1])
        (co_untr / "notes.txt").write_text("user notes\n", encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_untr),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "legacy untracked file not rejected")

        # 14. Legacy unmarked with file mode change alongside prior v1 -> REJECTED!
        deps_mode = base / "deps-legacy-mode"
        co_mode = make_legacy_checkout(deps_mode, [patch_bssl, patch_v1])
        os.chmod(co_mode / "ta/src/operation.rs", 0o755)
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_mode),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "legacy mode change not rejected")

        # 15. Legacy unmarked with foreign local commit -> REJECTED!
        deps_commit = base / "deps-legacy-commit"
        co_commit = make_legacy_checkout(deps_commit, [])
        run_git(co_commit, "config", "user.email", "test@example.com")
        run_git(co_commit, "config", "user.name", "Test")
        (co_commit / "ta/src/lib.rs").write_text("pub fn version() -> u32 { 2 }\n", encoding="utf-8")
        run_git(co_commit, "add", "ta/src/lib.rs")
        run_git(co_commit, "commit", "-q", "-m", "local user commit")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_commit),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path))
        require(r.returncode != 0 and "unmanaged" in r.stderr, "foreign local commit not rejected")

        # 16. Exclusive lock held during `--keymint-only -- <cmd>` and exit code propagated.
        lock_probe = (
            "import subprocess, sys; "
            "r = subprocess.run(['bash', sys.argv[1], '--keymint-only', "
            "'--deps-dir', sys.argv[2], '--patches-dir', sys.argv[3], '--spec', sys.argv[4]], "
            "stdout=subprocess.PIPE, stderr=subprocess.PIPE); "
            "raise SystemExit(0 if r.returncode != 0 else 99)"
        )
        r = run_fetch(
            "--keymint-only", "--deps-dir", str(deps_prior),
            "--patches-dir", str(patches_v2), "--spec", str(spec_path),
            "--", sys.executable, "-c", lock_probe,
            str(FETCH_SCRIPT), str(deps_prior), str(patches_v2), str(spec_path),
        )
        require(r.returncode == 0, f"exclusive lock was not held during command: {r.returncode} {r.stderr}")
        r = run_fetch(
            "--keymint-only", "--deps-dir", str(deps_prior),
            "--patches-dir", str(patches_v2), "--spec", str(spec_path),
            "--", sys.executable, "-c", "raise SystemExit(17)",
        )
        require(r.returncode == 17, f"child exit code not propagated: {r.returncode}")

        # 17. Hostile user gitconfig does not break prior-patch adoption or warm marked reuse.
        hostile_cfg = base / "hostile.gitconfig"
        hostile_cfg.write_text(
            "[diff]\n\tcontext = 7\n\talgorithm = histogram\n\tnoprefix = true\n",
            encoding="utf-8",
        )
        hostile_env = os.environ.copy()
        hostile_env["GIT_CONFIG_GLOBAL"] = str(hostile_cfg)
        deps_cfg = base / "deps-hostile-cfg"
        make_legacy_checkout(deps_cfg, [patch_bssl, patch_v1])
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_cfg),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path),
                      env=hostile_env)
        require(r.returncode == 0, f"hostile gitconfig broke legacy migration: {r.stderr}")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_cfg),
                      "--patches-dir", str(patches_v2), "--spec", str(spec_path),
                      env=hostile_env)
        require(r.returncode == 0, f"hostile gitconfig broke warm reuse: {r.stderr}")

    return {"ok": True, "cases": 17}


def test_real_pin_legacy_migration() -> dict[str, object]:
    src_git = ROOT / "native/xenoid-keymint/.deps/keymint/.git"
    has_commit = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", "125678a:native/xenoid-keymint/rust/patches/kmr-ta-authtoken.patch"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0
    if not src_git.is_dir() or not has_commit:
        return {"ok": True, "skipped": "local_deps_or_history_unavailable"}

    pin = "cfeefc94bf8c4f19d19dca193d376a1fc05e8e3e"
    sparse = ("boringssl", "common", "derive", "ta", "tests", "wire")
    old_patches = []
    for p in sorted(PATCH_DIR.glob("*.patch")):
        rel = p.relative_to(ROOT).as_posix()
        data = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"125678a:{rel}"],
            stdout=subprocess.PIPE, check=True,
        ).stdout
        old_patches.append(data)

    def stage_125678a(dest_deps: Path) -> Path:
        dest_deps.mkdir(mode=0o700)
        co = dest_deps / "keymint"
        co.mkdir()
        shutil.copytree(src_git, co / ".git", symlinks=True,
                        ignore=shutil.ignore_patterns("index", "index.lock"))
        run_git(co, "update-ref", "--no-deref", "HEAD", pin)
        run_git(co, "sparse-checkout", "set", "--cone", *sparse)
        run_git(co, "read-tree", "--reset", "-u", pin)
        for patch in old_patches:
            run_git(co, "apply", "-p1", "-", data=patch)
        return co

    with tempfile.TemporaryDirectory(prefix="xenoid-keymint-real-") as tmp:
        base = Path(tmp)
        # Positive: real 125678a legacy unmarked checkout -> migrated by built-in provenance!
        deps_ok = base / "deps-ok"
        co_ok = stage_125678a(deps_ok)
        require("accepting auth_token on presence" in (co_ok / "ta/src/operation.rs").read_text(encoding="utf-8"),
                "125678a fixture did not contain legacy permissive HAT code")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_ok))
        require(r.returncode == 0, f"real 125678a migration failed: {r.stderr}")
        op_after = (deps_ok / "keymint/ta/src/operation.rs").read_text(encoding="utf-8")
        require("device HMAC key unavailable; rejecting auth_token" in op_after,
                "real migration did not install fail-closed HAT patch")
        require("accepting auth_token on presence" not in op_after,
                "real migration left legacy permissive HAT code")
        state = json.loads((deps_ok / "keymint/.xenoid-managed-state.json").read_text(encoding="utf-8"))
        require(state["pin"] == pin and len(state["patchSha256"]) == 64 and len(state["worktreeSha256"]) == 64,
                "real migration wrote invalid managed state")
        require(len(list(deps_ok.glob("keymint-backup.*"))) == 1, "real migration missing backup")

        # Negative: real 125678a + 1-line user comment -> REJECTED untouched!
        deps_bad = base / "deps-bad"
        co_bad = stage_125678a(deps_bad)
        orig_text = (co_bad / "ta/src/operation.rs").read_text(encoding="utf-8")
        edited = orig_text + "// local user modification\n"
        (co_bad / "ta/src/operation.rs").write_text(edited, encoding="utf-8")
        r = run_fetch("--keymint-only", "--deps-dir", str(deps_bad))
        require(r.returncode != 0 and "unmanaged" in r.stderr,
                f"real 125678a with user edit was wrongly adopted: {r.returncode} {r.stderr}")
        require((co_bad / "ta/src/operation.rs").read_text(encoding="utf-8") == edited,
                "rejected real checkout was modified")
        require(not (co_bad / ".xenoid-managed-state.json").exists(),
                "rejected real checkout got marked")

    return {"ok": True, "verifiedReal125678a": True}


CONTROL_HARNESS = r'''
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "control.h"

extern "C" {
void teesim_control_test_set_deadline_ms(int64_t ms);
void teesim_control_test_set_allow_peer(bool allow);
void teesim_control_test_handle_connection(int fd);
}

namespace {

std::string g_usage_json = "[]";
uint64_t g_last_epoch = 0;
int g_profiles_added = 0;
uint32_t g_last_os_version = 0;
const char *g_mock_sdk = "33";

int64_t nowMs() {
  struct timespec ts{};
  assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

void sleepMs(int ms) {
  struct timespec ts{};
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (ms % 1000) * 1000000L;
  nanosleep(&ts, nullptr);
}

bool peerReadFull(int fd, void *buf, size_t len, int timeoutMs) {
  const int64_t deadline = nowMs() + timeoutMs;
  auto *dst = static_cast<uint8_t *>(buf);
  size_t got = 0;
  while (got < len) {
    int64_t rem = deadline - nowMs();
    if (rem <= 0) return false;
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int rc = poll(&pfd, 1, static_cast<int>(rem));
    if (rc <= 0) return false;
    ssize_t n = recv(fd, dst + got, len - got, 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

bool peerWriteFull(int fd, const void *buf, size_t len, int timeoutMs) {
  const int64_t deadline = nowMs() + timeoutMs;
  const auto *src = static_cast<const uint8_t *>(buf);
  size_t sent = 0;
  while (sent < len) {
    int64_t rem = deadline - nowMs();
    if (rem <= 0) return false;
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    int rc = poll(&pfd, 1, static_cast<int>(rem));
    if (rc <= 0) return false;
    ssize_t n = send(fd, src + sent, len - sent, 0);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

bool peerReadFrame(int fd, std::string &out, int timeoutMs) {
  uint8_t hdr[4] = {};
  if (!peerReadFull(fd, hdr, 4, timeoutMs)) return false;
  uint32_t len = (uint32_t(hdr[0]) << 24) | (uint32_t(hdr[1]) << 16) |
                 (uint32_t(hdr[2]) << 8) | uint32_t(hdr[3]);
  out.resize(len);
  return peerReadFull(fd, out.data(), len, timeoutMs);
}

bool peerWriteFrame(int fd, const std::string &payload, int timeoutMs) {
  uint32_t len = static_cast<uint32_t>(payload.size());
  uint8_t hdr[4] = {uint8_t(len >> 24), uint8_t(len >> 16), uint8_t(len >> 8), uint8_t(len)};
  return peerWriteFull(fd, hdr, 4, timeoutMs) &&
         peerWriteFull(fd, payload.data(), payload.size(), timeoutMs);
}

void makeSocketPair(int fds[2]) {
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  // Deliberately leave both ends blocking (just like accept() on macOS/legacy)
  // to prove HandleConnection itself enforces non-blocking I/O.
  int fl = fcntl(fds[0], F_GETFL, 0);
  assert(fl >= 0 && (fl & O_NONBLOCK) == 0);
}

void testBlockedReaderLargeOutgoingFrame() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(250);
  // 1 MiB JSON array -- far larger than AF_UNIX socket buffer, forcing partial write + EAGAIN.
  std::string big = "[\"";
  big.append(1024u * 1024u, 'A');
  big += "\"]";
  g_usage_json = big;

  int fds[2];
  makeSocketPair(fds);
  int64_t serverDoneMs = 0;
  std::thread srv([&]() {
    teesim_control_test_handle_connection(fds[0]);
    serverDoneMs = nowMs();
  });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  assert(hello.find("\"type\":\"hello\"") != std::string::npos);

  const int64_t startMs = nowMs();
  assert(peerWriteFrame(fds[1], "{\"type\":\"getUsage\"}", 1000));
  // Do NOT read the 1 MiB reply: the server must hit EAGAIN after filling the
  // socket buffer, abort at the 250ms monotonic deadline, and close fds[0]
  // without blocking in send() or waiting a second deadline in ReadFrame().
  srv.join();
  const int64_t elapsed = serverDoneMs - startMs;
  assert(elapsed >= 200 && elapsed <= 1000);

  // Confirm peer sees partial bytes followed by EOF (server closed immediately).
  size_t drained = 0;
  uint8_t tmp[4096];
  for (;;) {
    ssize_t n = recv(fds[1], tmp, sizeof(tmp), 0);
    if (n <= 0) break;
    drained += static_cast<size_t>(n);
  }
  assert(drained >= 4 && drained < big.size());
  close(fds[1]);
}

void testDripFeedSlowReader() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(250);
  std::string big = "[\"";
  big.append(512u * 1024u, 'B');
  big += "\"]";
  g_usage_json = big;

  int fds[2];
  makeSocketPair(fds);
  int64_t serverDoneMs = 0;
  std::thread srv([&]() {
    teesim_control_test_handle_connection(fds[0]);
    serverDoneMs = nowMs();
  });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  const int64_t startMs = nowMs();
  assert(peerWriteFrame(fds[1], "{\"type\":\"getUsage\"}", 1000));

  // Slowly drain 64 bytes every 40ms to keep POLLOUT firing; the single
  // whole-frame monotonic deadline must still terminate the write around 250ms.
  uint8_t chunk[64];
  size_t drained = 0;
  while (nowMs() - startMs < 1500) {
    struct pollfd pfd{};
    pfd.fd = fds[1];
    pfd.events = POLLIN;
    int rc = poll(&pfd, 1, 50);
    if (rc > 0) {
      ssize_t n = recv(fds[1], chunk, sizeof(chunk), 0);
      if (n <= 0) break;
      drained += static_cast<size_t>(n);
    }
    sleepMs(40);
  }
  srv.join();
  const int64_t elapsed = serverDoneMs - startMs;
  assert(elapsed >= 200 && elapsed <= 1000);
  assert(drained > 0 && drained < big.size());
  close(fds[1]);
}

void testBlockedWriterPartialHeader() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(250);

  int fds[2];
  makeSocketPair(fds);
  int64_t serverDoneMs = 0;
  std::thread srv([&]() {
    teesim_control_test_handle_connection(fds[0]);
    serverDoneMs = nowMs();
  });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  const int64_t startMs = nowMs();
  const uint8_t partial[2] = {0x00, 0x00};
  assert(peerWriteFull(fds[1], partial, 2, 1000));
  srv.join();
  const int64_t elapsed = serverDoneMs - startMs;
  assert(elapsed >= 200 && elapsed <= 1000);
  close(fds[1]);
}

void testDripFeedSlowWriter() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(250);

  int fds[2];
  makeSocketPair(fds);
  int64_t serverDoneMs = 0;
  std::thread srv([&]() {
    teesim_control_test_handle_connection(fds[0]);
    serverDoneMs = nowMs();
  });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  const int64_t startMs = nowMs();
  const uint8_t hdr[4] = {0x00, 0x00, 0x04, 0x00};  // 1024-byte body
  assert(peerWriteFull(fds[1], hdr, 4, 1000));
  const uint8_t drip[10] = {'{', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '};
  for (int i = 0; i < 40; ++i) {
    sleepMs(40);
    ssize_t w = send(fds[1], drip, sizeof(drip), 0);
    if (w <= 0) break;
    if (nowMs() - startMs > 1200) break;
  }
  srv.join();
  const int64_t elapsed = serverDoneMs - startMs;
  assert(elapsed >= 200 && elapsed <= 1000);
  close(fds[1]);
}

void testLargeValidOutgoingFrameAndPing() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(2000);
  std::string big = "[\"";
  big.append(2u * 1024u * 1024u, 'C');
  big += "\"]";
  g_usage_json = big;

  int fds[2];
  makeSocketPair(fds);
  std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  assert(peerWriteFrame(fds[1], "{\"type\":\"getUsage\"}", 1000));

  std::string reply;
  assert(peerReadFrame(fds[1], reply, 2000));
  std::string expected = "{\"type\":\"usage\",\"apps\":" + big + "}";
  assert(reply == expected);

  // Framing must stay synchronized after a multi-write large response.
  assert(peerWriteFrame(fds[1], "{\"type\":\"ping\",\"epoch\":42}", 1000));
  std::string pong;
  assert(peerReadFrame(fds[1], pong, 1000));
  assert(pong == "{\"type\":\"pong\",\"epoch\":42}");

  close(fds[1]);
  srv.join();
}

void testProtocolRoundTrip() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(1000);
  g_last_epoch = 0;
  g_profiles_added = 0;

  int fds[2];
  makeSocketPair(fds);
  std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });

  std::string hello;
  assert(peerReadFrame(fds[1], hello, 1000));
  assert(hello.find("\"type\":\"hello\"") != std::string::npos);
  assert(hello.find("\"role\":\"lib\"") != std::string::npos);
  assert(hello.find("\"protocol\":1") != std::string::npos);
  assert(hello.find("\"androidApi\":33") != std::string::npos);

  // Client hello is accepted/ignored forward-compatibly (matches TeesimControlClient.java).
  assert(peerWriteFrame(fds[1], "{\"type\":\"hello\",\"role\":\"daemon\",\"protocol\":1}", 1000));
  assert(peerWriteFrame(
      fds[1],
      "{\"type\":\"config\",\"epoch\":7,\"profiles\":[{\"id\":\"default\",\"keyboxB64\":\"AQID\"}]}",
      1000));
  std::string ack;
  assert(peerReadFrame(fds[1], ack, 1000));
  assert(ack == "{\"type\":\"ack\",\"epoch\":7,\"ok\":true,\"profilesApplied\":1,\"profilesFailed\":0}");
  assert(g_last_epoch == 7 && g_profiles_added == 1);

  assert(peerWriteFrame(
      fds[1], "{\"type\":\"resign\",\"profile\":\"default\",\"leafB64\":\"AQID\"}", 1000));
  std::string resigned;
  assert(peerReadFrame(fds[1], resigned, 1000));
  assert(resigned == "{\"type\":\"resigned\",\"ok\":true,\"chainB64\":[\"AQID\"]}");

  close(fds[1]);
  srv.join();

  // Verify Android 15 (API 35 / osVersion 150000) and Android 16 (API 36 / osVersion 160000) handshakes.
  struct ApiCase { const char *sdk; uint32_t os_ver; };
  for (const ApiCase &ac : {ApiCase{"35", 150000u}, ApiCase{"36", 160000u}}) {
    g_mock_sdk = ac.sdk;
    g_last_os_version = 0;
    int afds[2];
    makeSocketPair(afds);
    std::thread asrv([&]() { teesim_control_test_handle_connection(afds[0]); });
    std::string ahello;
    assert(peerReadFrame(afds[1], ahello, 1000));
    std::string expectedApi = std::string("\"androidApi\":") + ac.sdk;
    assert(ahello.find(expectedApi) != std::string::npos);
    assert(peerWriteFrame(afds[1], "{\"type\":\"hello\",\"role\":\"daemon\",\"protocol\":1}", 1000));
    std::string cfg = std::string("{\"type\":\"config\",\"epoch\":101,\"profiles\":[{\"id\":\"default\",\"keyboxB64\":\"AQID\",\"osVersion\":")
        + std::to_string(ac.os_ver) + "}]}";
    assert(peerWriteFrame(afds[1], cfg, 1000));
    std::string aack;
    assert(peerReadFrame(afds[1], aack, 1000));
    assert(aack == "{\"type\":\"ack\",\"epoch\":101,\"ok\":true,\"profilesApplied\":1,\"profilesFailed\":0}");
    assert(g_last_os_version == ac.os_ver);
    close(afds[1]);
    asrv.join();
  }
  g_mock_sdk = "33";
}

void testAuthAndInvalidFrameRejections() {
  teesim_control_test_set_deadline_ms(500);

  // 1. Unauthorized peer rejected immediately with 0 bytes written.
  {
    teesim_control_test_set_allow_peer(false);
    int fds[2];
    makeSocketPair(fds);
    std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });
    uint8_t b = 0;
    assert(recv(fds[1], &b, 1, 0) == 0);
    srv.join();
    close(fds[1]);
  }

  teesim_control_test_set_allow_peer(true);

  // 2. Zero-length frame closes connection immediately.
  {
    int fds[2];
    makeSocketPair(fds);
    std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });
    std::string hello;
    assert(peerReadFrame(fds[1], hello, 500));
    const uint8_t zero[4] = {0, 0, 0, 0};
    assert(peerWriteFull(fds[1], zero, 4, 500));
    uint8_t b = 0;
    assert(recv(fds[1], &b, 1, 0) == 0);
    srv.join();
    close(fds[1]);
  }

  // 3. Oversized frame (> 8 MiB) closes connection immediately.
  {
    int fds[2];
    makeSocketPair(fds);
    std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });
    std::string hello;
    assert(peerReadFrame(fds[1], hello, 500));
    const uint32_t over = 8u * 1024u * 1024u + 1u;
    const uint8_t hdr[4] = {uint8_t(over >> 24), uint8_t(over >> 16),
                            uint8_t(over >> 8), uint8_t(over)};
    assert(peerWriteFull(fds[1], hdr, 4, 500));
    uint8_t b = 0;
    assert(recv(fds[1], &b, 1, 0) == 0);
    srv.join();
    close(fds[1]);
  }

  // 4. Malformed JSON closes connection immediately (must not stay open).
  {
    int fds[2];
    makeSocketPair(fds);
    std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });
    std::string hello;
    assert(peerReadFrame(fds[1], hello, 500));
    assert(peerWriteFrame(fds[1], "{broken json", 500));
    uint8_t b = 0;
    assert(recv(fds[1], &b, 1, 0) == 0);
    srv.join();
    close(fds[1]);
  }

  // 5. Non-object JSON closes connection immediately.
  {
    int fds[2];
    makeSocketPair(fds);
    std::thread srv([&]() { teesim_control_test_handle_connection(fds[0]); });
    std::string hello;
    assert(peerReadFrame(fds[1], hello, 500));
    assert(peerWriteFrame(fds[1], "[1,2,3]", 500));
    uint8_t b = 0;
    assert(recv(fds[1], &b, 1, 0) == 0);
    srv.join();
    close(fds[1]);
  }
}

void testRecoveryAfterSlowPeer() {
  teesim_control_test_set_allow_peer(true);
  teesim_control_test_set_deadline_ms(250);
  std::string big = "[\"";
  big.append(1024u * 1024u, 'Z');
  big += "\"]";
  g_usage_json = big;

  int slowFds[2];
  int goodFds[2];
  makeSocketPair(slowFds);
  makeSocketPair(goodFds);

  // Single serial server thread handling slow peer then healthy peer.
  std::thread srv([&]() {
    teesim_control_test_handle_connection(slowFds[0]);
    teesim_control_test_handle_connection(goodFds[0]);
  });

  std::string hello1;
  assert(peerReadFrame(slowFds[1], hello1, 1000));
  const int64_t startMs = nowMs();
  assert(peerWriteFrame(slowFds[1], "{\"type\":\"getUsage\"}", 1000));
  // Never read from slowFds[1]; wait for healthy peer to be served right after deadline.
  std::string hello2;
  assert(peerReadFrame(goodFds[1], hello2, 1500));
  const int64_t recoveryMs = nowMs() - startMs;
  assert(recoveryMs >= 200 && recoveryMs <= 1200);
  // Recovery proves a new configuration transaction, not merely socket liveness.
  assert(peerWriteFrame(goodFds[1],
      "{\"type\":\"hello\",\"role\":\"daemon\",\"protocol\":1}", 1000));
  assert(peerWriteFrame(goodFds[1],
      "{\"type\":\"config\",\"epoch\":99,\"profiles\":[{\"id\":\"default\",\"keyboxB64\":\"AQID\"}]}", 1000));
  std::string ack;
  assert(peerReadFrame(goodFds[1], ack, 1000));
  assert(ack == "{\"type\":\"ack\",\"epoch\":99,\"ok\":true,\"profilesApplied\":1,\"profilesFailed\":0}");

  close(slowFds[1]);
  close(goodFds[1]);
  srv.join();
}

}  // namespace

extern "C" {

int __system_property_get(const char *name, char *value) {
  if (std::strcmp(name, "ro.build.version.sdk") == 0) {
    std::strcpy(value, g_mock_sdk);
    return static_cast<int>(std::strlen(g_mock_sdk));
  }
  value[0] = '\0';
  return 0;
}

void teesim_cfg_begin(const TsBootInfo *) {
  g_profiles_added = 0;
}

bool teesim_cfg_add_profile(const TsProfile *p) {
  if (p) g_last_os_version = p->os_version;
  ++g_profiles_added;
  return true;
}

int teesim_cfg_commit(uint64_t epoch, char *, size_t) {
  g_last_epoch = epoch;
  return g_profiles_added;
}

bool teesim_cfg_resign(const char *, const uint8_t *leaf, size_t leaf_len,
                       TsCertSink sink, void *ctx) {
  if (!leaf || leaf_len == 0 || !sink) return false;
  sink(ctx, leaf, leaf_len);
  return true;
}

const char *teesim_hook_name(void) { return "keymint"; }

char *teesim_usage_json_alloc(void) {
  char *copy = static_cast<char *>(std::malloc(g_usage_json.size() + 1));
  assert(copy != nullptr);
  std::memcpy(copy, g_usage_json.c_str(), g_usage_json.size() + 1);
  return copy;
}

}  // extern "C"

int main() {
  signal(SIGPIPE, SIG_IGN);
  testBlockedReaderLargeOutgoingFrame();
  testDripFeedSlowReader();
  testBlockedWriterPartialHeader();
  testDripFeedSlowWriter();
  testLargeValidOutgoingFrameAndPing();
  testProtocolRoundTrip();
  testAuthAndInvalidFrameRejections();
  testRecoveryAfterSlowPeer();
  return 0;
}
'''


def test_control_cpp_deadlines_and_protocol() -> dict[str, object]:
    compiler = os.environ.get("CXX") or shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")

    with tempfile.TemporaryDirectory(prefix="xenoid-keymint-control-") as tmp:
        work = Path(tmp)
        stubs = work / "stubs"
        (stubs / "android").mkdir(parents=True)
        (stubs / "sys").mkdir(parents=True)
        (stubs / "android/log.h").write_text("#pragma once\n", encoding="ascii")
        (stubs / "sys/system_properties.h").write_text(
            "#pragma once\n"
            "#ifndef PROP_VALUE_MAX\n#define PROP_VALUE_MAX 92\n#endif\n"
            "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
            "int __system_property_get(const char *name, char *value);\n"
            "#ifdef __cplusplus\n}\n#endif\n",
            encoding="ascii",
        )
        harness = work / "harness.cpp"
        harness.write_text(CONTROL_HARNESS, encoding="ascii")
        binary = work / "control_probe"
        subprocess.run(
            [
                compiler,
                "-std=c++20",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pthread",
                "-DLOG_DISABLED",
                "-DXENOID_KEYMINT_CONTROL_HOST_TEST",
                "-I", str(stubs),
                "-I", str(KEYMINT_SRC),
                "-I", str(TEESIM_INC),
                str(CONTROL_CPP),
                str(JSON_CPP),
                str(harness),
                "-o", str(binary),
            ],
            check=True,
            timeout=30,
        )
        subprocess.run([str(binary)], check=True, timeout=15)

    return {
        "ok": True,
        "blockedReaderLargeFrame": True,
        "dripFeedSlowReader": True,
        "blockedWriterPartialHeader": True,
        "dripFeedSlowWriter": True,
        "largeValidFrameAndSync": True,
        "protocolRoundTrip": True,
        "authAndInvalidFrameRejections": True,
        "recoveryAfterSlowPeer": True,
    }


def test_keybox_status_check() -> dict[str, object]:
    from contextlib import redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    sys.path.insert(0, str(ROOT / "src"))
    from xenoid import cli
    from xenoid.daemon_client import DaemonClient, KEYBOX_STATUS_TIMEOUT_SECONDS

    parser = cli.build_parser()
    status_args = ["device", "keybox", "status"]
    checked = parser.parse_args([*status_args, "--check"])
    observed = parser.parse_args(status_args)
    client = object.__new__(DaemonClient)

    def run(args, response, expected, method):
        output = StringIO()
        with patch.object(client, "request", return_value=response) as request, patch.object(
            cli, "daemon", return_value=client
        ), patch.object(
            cli, "_keybox_mutation_client",
            side_effect=AssertionError("a check must not reconcile bootstrap") if args.check else None,
            return_value=(None, client, None),
        ), redirect_stdout(output):
            exit_code = args.func(args)
        require(exit_code == (0 if expected["ok"] else 1), "unexpected keybox status exit")
        require(json.loads(output.getvalue()) == expected, "unexpected public keybox status")
        request.assert_called_once_with(method, "/keybox/status", timeout=KEYBOX_STATUS_TIMEOUT_SECONDS)

    def status(configured):
        count = 2 if configured else 0
        return {
            "ok": True, "ready": True, "configured": configured, "active": configured,
            "algorithms": {"rsa": configured, "ecdsa": configured, "rsaChainCount": count,
                           "ecdsaChainCount": count},
        }

    for configured in (False, True):
        value = status(configured)
        proof = {**value, "checked": True}
        run(checked, proof, proof, "POST")
        run(observed, {**value, "untrusted": "generated dummy data"}, value, "GET")

    value = status(True)
    invalid = {"ok": False, "error": "daemon_response_invalid"}
    for response in (
        value,
        {**value, "checked": False},
        {**value, "checked": 1},
        {**value, "checked": True, "ready": False},
        {**value, "checked": True, "active": False},
        {**value, "checked": True, "configured": "true"},
        {**value, "checked": True, "algorithms": status(False)["algorithms"]},
        {**value, "checked": True, "untrusted": "generated dummy data"},
    ):
        run(checked, response, invalid, "POST")
    failure = {"ok": False, "error": "native_rejected"}
    run(checked, {**failure, "checked": True}, failure, "POST")
    return {"ok": True, "configured": True, "unconfigured": True, "failureCases": 9,
            "legacyStatusUnchanged": True}


PERSISTENCE_HARNESS = r'''
#include "keymint_persistence.h"

#include <assert.h>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

namespace {

bool FailingRng(uint8_t*, size_t) { return false; }

bool AllZeroRng(uint8_t* out, size_t len) {
  memset(out, 0, len);
  return true;
}

void WriteFile(const std::string& path, const void* data, size_t len, mode_t mode) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  assert(fd >= 0);
  assert(fchmod(fd, mode) == 0);
  assert(km_persist::WriteFull(fd, static_cast<const uint8_t*>(data), len));
  assert(close(fd) == 0);
}

void TestSeedIsolationAndLegacyUpgrade(const std::string& base) {
  const std::string init_marker = base + "/proc1_marker";
  WriteFile(init_marker, "1", 1, 0600);

  // 1. Fresh instance A probed before post-fs-data creates keystore dir, then
  //    initialized after post-fs-data -> random non-zero 16-byte seed.
  const std::string dir_a = base + "/inst_a";
  bool saw_missing_a = false;
  bool ready_a = false;
  std::array<uint8_t, 16> seed_a{};
  assert(!km_persist::EnsureSeedInDir(dir_a.c_str(), init_marker.c_str(),
                                      /*early_probe=*/true, &saw_missing_a, &ready_a, &seed_a));
  assert(saw_missing_a && !ready_a);

  assert(mkdir(dir_a.c_str(), 0700) == 0);
  // Even if persistent.sqlite appears with an old mtime afterwards, early_probe
  // already observed the fresh /data state.
  const std::string db_a = dir_a + "/persistent.sqlite";
  WriteFile(db_a, "sqlite", 6, 0600);
  struct timeval old_tv[2] = {{1000000, 0}, {1000000, 0}};
  assert(utimes(db_a.c_str(), old_tv) == 0);

  assert(km_persist::EnsureSeedInDir(dir_a.c_str(), init_marker.c_str(),
                                     /*early_probe=*/false, &saw_missing_a, &ready_a, &seed_a));
  assert(ready_a && !km_persist::IsAllZeroSeed(seed_a));

  // Reboot of instance A reloads exact persisted seed even with FailingRng.
  bool saw_reboot_a = false;
  bool ready_reboot_a = false;
  std::array<uint8_t, 16> seed_reboot_a{};
  assert(km_persist::EnsureSeedInDir(dir_a.c_str(), init_marker.c_str(),
                                     /*early_probe=*/true, &saw_reboot_a, &ready_reboot_a,
                                     &seed_reboot_a, &FailingRng));
  assert(ready_reboot_a && seed_reboot_a == seed_a);

  // 2. Fresh instance B gets a distinct non-zero 128-bit seed.
  const std::string dir_b = base + "/inst_b";
  assert(mkdir(dir_b.c_str(), 0700) == 0);
  bool saw_b = false;
  bool ready_b = false;
  std::array<uint8_t, 16> seed_b{};
  assert(km_persist::EnsureSeedInDir(dir_b.c_str(), init_marker.c_str(),
                                     /*early_probe=*/true, &saw_b, &ready_b, &seed_b));
  assert(ready_b && !km_persist::IsAllZeroSeed(seed_b));
  assert(seed_a != seed_b);

  // Degenerate all-zero RNG output is clamped away from legacy [0; 16].
  const std::string dir_clamp = base + "/inst_clamp";
  assert(mkdir(dir_clamp.c_str(), 0700) == 0);
  bool saw_c = false;
  bool ready_c = false;
  std::array<uint8_t, 16> seed_c{};
  assert(km_persist::EnsureSeedInDir(dir_clamp.c_str(), init_marker.c_str(),
                                     /*early_probe=*/false, &saw_c, &ready_c, &seed_c,
                                     &AllZeroRng));
  assert(ready_c && !km_persist::IsAllZeroSeed(seed_c) && seed_c[0] == 1);

  // 3. First-boot race without early_probe: persistent.sqlite created AFTER
  //    init_marker -> classified as fresh (non-zero seed), NOT legacy.
  const std::string dir_race = base + "/inst_race";
  assert(mkdir(dir_race.c_str(), 0700) == 0);
  const std::string init_old = base + "/proc1_early";
  WriteFile(init_old, "1", 1, 0600);
  usleep(20000);
  WriteFile(dir_race + "/persistent.sqlite", "sqlite", 6, 0600);
  bool saw_race = false;
  bool ready_race = false;
  std::array<uint8_t, 16> seed_race{};
  assert(km_persist::EnsureSeedInDir(dir_race.c_str(), init_old.c_str(),
                                     /*early_probe=*/false, &saw_race, &ready_race, &seed_race));
  assert(ready_race && !km_persist::IsAllZeroSeed(seed_race));

  // 4. Legacy upgraded instance: persistent.sqlite mtime strictly precedes
  //    init_marker ctime -> preserves legacy [0; 16] KEK compatibility.
  const std::string dir_leg = base + "/inst_legacy";
  assert(mkdir(dir_leg.c_str(), 0700) == 0);
  const std::string db_leg = dir_leg + "/persistent.sqlite";
  WriteFile(db_leg, "legacy-sqlite", 13, 0600);
  assert(utimes(db_leg.c_str(), old_tv) == 0);
  const std::string init_new = base + "/proc1_newboot";
  WriteFile(init_new, "1", 1, 0600);

  bool saw_leg = false;
  bool ready_leg = false;
  std::array<uint8_t, 16> seed_leg{};
  seed_leg.fill(0xff);
  assert(km_persist::EnsureSeedInDir(dir_leg.c_str(), init_new.c_str(),
                                     /*early_probe=*/true, &saw_leg, &ready_leg, &seed_leg));
  assert(ready_leg && km_persist::IsAllZeroSeed(seed_leg));

  // 5. Fail-closed checks: RNG failure, wrong permissions, truncated seed, symlink.
  const std::string dir_fail = base + "/inst_fail";
  assert(mkdir(dir_fail.c_str(), 0700) == 0);
  bool saw_f = false;
  bool ready_f = false;
  std::array<uint8_t, 16> seed_f{};
  assert(!km_persist::EnsureSeedInDir(dir_fail.c_str(), init_new.c_str(),
                                      /*early_probe=*/false, &saw_f, &ready_f, &seed_f,
                                      &FailingRng));
  assert(!ready_f);

  // Wrong mode (0644) on .km_seed fails closed.
  assert(chmod((dir_a + "/.km_seed").c_str(), 0644) == 0);
  bool ready_bad_mode = false;
  assert(!km_persist::EnsureSeedInDir(dir_a.c_str(), init_new.c_str(),
                                      /*early_probe=*/false, &saw_f, &ready_bad_mode, &seed_f));
  assert(!ready_bad_mode);
  assert(chmod((dir_a + "/.km_seed").c_str(), 0600) == 0);

  // Truncated .km_seed fails closed and is NOT overwritten.
  const std::string dir_trunc = base + "/inst_trunc";
  assert(mkdir(dir_trunc.c_str(), 0700) == 0);
  WriteFile(dir_trunc + "/.km_seed", "short", 5, 0600);
  bool ready_trunc = false;
  assert(!km_persist::EnsureSeedInDir(dir_trunc.c_str(), init_new.c_str(),
                                      /*early_probe=*/false, &saw_f, &ready_trunc, &seed_f));
  assert(!ready_trunc);

  // Symlink .km_seed fails closed.
  const std::string dir_sym = base + "/inst_sym";
  assert(mkdir(dir_sym.c_str(), 0700) == 0);
  assert(symlink((dir_a + "/.km_seed").c_str(), (dir_sym + "/.km_seed").c_str()) == 0);
  bool ready_sym = false;
  assert(!km_persist::EnsureSeedInDir(dir_sym.c_str(), init_new.c_str(),
                                      /*early_probe=*/false, &saw_f, &ready_sym, &seed_f));
  assert(!ready_sym);
}

void TestBootConfigPersistenceAndSplitBrain(const std::string& base) {
  // Verify build property derivation across Android 13, 15, and 16.
  auto c13 = km_persist::DeriveBuildBootConfig("13", "2022-10-05", "33");
  assert(c13.os_version == 130000u && c13.os_patchlevel == 202210u &&
         c13.vendor_patchlevel == 20221005u && c13.boot_patchlevel == 20221005u &&
         c13.attest_version_tee == 200);
  auto c15 = km_persist::DeriveBuildBootConfig("15", "2024-12-05", "35");
  assert(c15.os_version == 150000u && c15.os_patchlevel == 202412u &&
         c15.vendor_patchlevel == 20241205u && c15.boot_patchlevel == 20241205u &&
         c15.attest_version_tee == 300);
  auto c16 = km_persist::DeriveBuildBootConfig("16.0.1", "2026-07-05", "36");
  assert(c16.os_version == 160001u && c16.os_patchlevel == 202607u &&
         c16.vendor_patchlevel == 20260705u && c16.boot_patchlevel == 20260705u &&
         c16.attest_version_tee == 400);

  const std::string dir = base + "/boot_persist";
  assert(mkdir(dir.c_str(), 0700) == 0);

  // Boot #1 pre-daemon: .km_boot is absent (not corrupt).
  km_persist::PersistedBootConfig loaded;
  bool corrupt = true;
  assert(!km_persist::LoadBootConfigChecked(dir.c_str(), &loaded, &corrupt));
  assert(!corrupt);

  // Daemon commits non-zero VerifiedBootKey + Android 15 patchlevels on Boot #1.
  km_persist::PersistedBootConfig daemon_cfg = c15;
  daemon_cfg.vb_key.assign(32, 0x5a);
  daemon_cfg.vb_hash.assign(32, 0xa5);
  daemon_cfg.device_locked = true;
  daemon_cfg.verified_boot_state = 0;
  assert(km_persist::SaveBootConfigAtomic(dir.c_str(), daemon_cfg));

  // Boot #2 pre-daemon: cold boot loads exact daemon BootInfo BEFORE daemon starts.
  km_persist::PersistedBootConfig boot2_cfg;
  corrupt = true;
  assert(km_persist::LoadBootConfigChecked(dir.c_str(), &boot2_cfg, &corrupt));
  assert(!corrupt);
  assert(boot2_cfg == daemon_cfg);

  // Simulate KEK derivation on Boot #2 pre-daemon: both post-daemon keys from
  // Boot #1 (minted under daemon_cfg) and pre-daemon SP keys from Boot #1
  // (minted under c15 zero-VBK) match in [boot2_cfg, c15], while foreign-seed
  // blobs are rejected.
  struct FakeBlob {
    std::array<uint8_t, 16> seed;
    std::vector<uint8_t> vb_key;
    uint32_t os_version;
    uint32_t boot_patchlevel;
  };
  std::array<uint8_t, 16> inst_seed{};
  inst_seed[0] = 0x77;
  std::array<uint8_t, 16> other_seed{};
  other_seed[0] = 0x88;

  auto canDecrypt = [](const std::array<uint8_t, 16>& ta_seed,
                       const km_persist::PersistedBootConfig& ta_cfg,
                       const FakeBlob& blob) -> int32_t {
    if (ta_seed != blob.seed || ta_cfg.vb_key != blob.vb_key) return -33;
    if (blob.os_version != ta_cfg.os_version || blob.boot_patchlevel != ta_cfg.boot_patchlevel) {
      return (blob.boot_patchlevel < ta_cfg.boot_patchlevel) ? -62 : -33;
    }
    return 0;
  };
  auto tryBoot2PreDaemon = [&](const FakeBlob& b) -> int32_t {
    int32_t rc = canDecrypt(inst_seed, boot2_cfg, b);
    if (rc == -33) rc = canDecrypt(inst_seed, c15, b);
    return rc;
  };

  FakeBlob sp_boot1{inst_seed, c15.vb_key, c15.os_version, c15.boot_patchlevel};
  FakeBlob app_boot1{inst_seed, daemon_cfg.vb_key, daemon_cfg.os_version, daemon_cfg.boot_patchlevel};
  FakeBlob foreign_app{other_seed, daemon_cfg.vb_key, daemon_cfg.os_version, daemon_cfg.boot_patchlevel};
  assert(tryBoot2PreDaemon(app_boot1) == 0);
  assert(tryBoot2PreDaemon(sp_boot1) == 0);
  assert(tryBoot2PreDaemon(foreign_app) == -33);

  // Tampered permissions or magic on .km_boot fail closed with corrupt=true.
  assert(chmod((dir + "/.km_boot").c_str(), 0644) == 0);
  assert(!km_persist::LoadBootConfigChecked(dir.c_str(), &boot2_cfg, &corrupt));
  assert(corrupt);
  assert(chmod((dir + "/.km_boot").c_str(), 0600) == 0);

  WriteFile(dir + "/.km_boot", "BAD!xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 44, 0600);
  corrupt = false;
  assert(!km_persist::LoadBootConfigChecked(dir.c_str(), &boot2_cfg, &corrupt));
  assert(corrupt);
}

void TestConfigSignatureSensitivity() {
  auto makeSig = [](const char* keybox, int32_t user_id, uint8_t vbk_byte) {
    std::vector<uint8_t> sig;
    std::vector<uint8_t> vbk(32, vbk_byte);
    km_persist::AppendBytesSig(&sig, vbk.data(), vbk.size());
    km_persist::AppendStrSig(&sig, "default");
    km_persist::AppendStrSig(&sig, keybox);
    km_persist::PutLe32(&sig, static_cast<uint32_t>(user_id));
    return sig;
  };
  assert(makeSig("KB_A", 0, 0x11) == makeSig("KB_A", 0, 0x11));
  assert(makeSig("KB_A", 0, 0x11) != makeSig("KB_B", 0, 0x11));
  assert(makeSig("KB_A", 0, 0x11) != makeSig("KB_A", 10, 0x11));
  assert(makeSig("KB_A", 0, 0x11) != makeSig("KB_A", 0, 0x22));
}

}  // namespace

int main(int argc, char** argv) {
  assert(argc == 2);
  const std::string base(argv[1]);
  TestSeedIsolationAndLegacyUpgrade(base);
  TestBootConfigPersistenceAndSplitBrain(base);
  TestConfigSignatureSensitivity();
  return 0;
}
'''


def test_security_lifecycle_contracts() -> dict[str, object]:
    compiler = os.environ.get("CXX") or shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")

    # Verify Rust TA K1/K3 source contracts stay wired (instance root_kek + process-wide
    # MAX_USES_PER_BOOT ledger + router early_boot_ended latching & config dedup).
    device_rs = (ROOT / "native/xenoid-keymint/rust/teesim-km/src/device.rs").read_text(encoding="utf-8")
    ops_rs = (ROOT / "native/xenoid-keymint/rust/teesim-km/src/ops.rs").read_text(encoding="utf-8")
    router_cpp = (ROOT / "native/xenoid-keymint/src/keymint_router.cpp").read_text(encoding="utf-8")
    require("pub root_kek: [u8; 16]" in device_rs, "device.rs must carry instance-scoped root_kek")
    require("BOOT_USE_COUNTS" in ops_rs and "KeyMaxOpsExceeded" in ops_rs,
            "ops.rs must enforce process-wide MAX_USES_PER_BOOT across TA rebuilds")
    require("g_early_boot_ended" in router_cpp and "g_saved_boot" in router_cpp
            and "g_active_cfg_sig" in router_cpp,
            "keymint_router.cpp must latch earlyBootEnded, saved boot RoT, and config signature")

    with tempfile.TemporaryDirectory(prefix="keymint-lifecycle-") as tmp:
        work = Path(tmp)
        harness = work / "persistence_harness.cpp"
        harness.write_text(PERSISTENCE_HARNESS, encoding="ascii")
        binary = work / "persistence_probe"
        state_root = work / "state"
        state_root.mkdir()
        subprocess.run(
            [
                compiler,
                "-std=c++20",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I", str(KEYMINT_SRC),
                str(harness),
                "-o", str(binary),
            ],
            check=True,
            timeout=30,
        )
        subprocess.run([str(binary), str(state_root)], check=True, timeout=15)

    return {
        "ok": True,
        "instanceSeedIsolation": True,
        "legacyZeroSeedMigration": True,
        "firstBootSqliteRaceProtected": True,
        "corruptSeedAndBootFailClosed": True,
        "coldBootSavedRoTRecovery": True,
        "earlyBootLifecycleAndMaxUsesWired": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--real-pin", action="store_true", help="also check legacy provenance using local KeyMint objects and history")
    parser.add_argument("--case", choices=("status-check", "control-channel", "security-lifecycle"),
                        help="run only one control proof contract")
    args = parser.parse_args()
    if args.case == "status-check":
        print(json.dumps(test_keybox_status_check(), sort_keys=True))
        return 0
    if args.case == "control-channel":
        print(json.dumps(test_control_cpp_deadlines_and_protocol(), sort_keys=True))
        return 0
    if args.case == "security-lifecycle":
        print(json.dumps(test_security_lifecycle_contracts(), sort_keys=True))
        return 0
    report = {
        "ok": True,
        "hatPatchFailClosed": test_hat_patch_fail_closed(),
        "syntheticDependencyMigration": test_synthetic_dependency_migration(),
        "controlChannelProbe": test_control_cpp_deadlines_and_protocol(),
        "keyboxStatusProof": test_keybox_status_check(),
        "securityLifecycleContracts": test_security_lifecycle_contracts(),
    }
    if args.real_pin:
        report["realPinLegacyMigration"] = test_real_pin_legacy_migration()
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
