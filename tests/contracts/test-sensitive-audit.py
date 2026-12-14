#!/usr/bin/env python3
"""Contract tests for scripts/audit-sensitive-data.py index + worktree scanning."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
AUDIT = ROOT / "scripts/audit-sensitive-data.py"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_git(repo: Path, *args: str, stdin: str | None = None) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        input=stdin,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def run_audit(repo: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(AUDIT), "--root", str(repo), *extra],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


def init_repo(repo: Path) -> None:
    run_git(repo, "init", "-q")
    run_git(repo, "config", "user.email", "test@example.com")
    run_git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
    (repo / "README_CN.md").write_text("# \u4e2d\u6587\u8bf4\u660e\n", encoding="utf-8")
    run_git(repo, "add", "README.md", "README_CN.md")


def check_index_stages(repo: Path) -> None:
    oid = run_git(repo, "rev-parse", ":README.md").strip()
    # A single nonzero stage has no duplicate name in a cached/worktree listing.
    for stages in ((2,), (1, 2, 3)):
        run_git(repo, "update-index", "--index-info", stdin="".join(
            f"100644 {oid} {stage}\tconflict.txt\n" for stage in stages
        ))
        index_before = run_git(repo, "ls-files", "--stage", "-z")
        for mode in ((), ("--inventory-digest",)):
            conflict = run_audit(repo, *mode)
            require(
                conflict.returncode == 1 and "sensitive_index_unmerged" in conflict.stdout + conflict.stderr,
                f"unmerged index was not explicitly rejected: {conflict.stdout}{conflict.stderr}",
            )
        require(run_git(repo, "ls-files", "--stage", "-z") == index_before, "audit changed conflict stages")
        run_git(repo, "update-index", "--force-remove", "conflict.txt")


def check_private_target_inventory(repo: Path) -> None:
    package = ".".join(("org", "example", "auditfixture"))
    domain = ".".join(("fixture-audit", "example", "invalid"))
    apk_digest = hashlib.sha256(b"synthetic fixture apk").hexdigest()
    selector = "android:id/audit_fixture_unique_button"
    record = {
        "name": "Shop",
        "packageName": package,
        "domains": [domain],
        "apks": [{"sha256": apk_digest}],
        "selectors": [selector],
    }
    (repo / ".git/info/exclude").write_text("/.xenoid/\n", encoding="utf-8")
    directory = repo / ".xenoid/compat"
    directory.mkdir(mode=0o700, parents=True)
    inventory = directory / "targets.json"
    inventory.write_text(json.dumps({"targets": [record]}), encoding="utf-8")
    inventory.chmod(0o600)

    (repo / "similar.txt").write_text(
        f"Shop {package}Extra {domain}x {apk_digest}a fixture_unique_button\n", encoding="utf-8",
    )
    clean = run_audit(repo)
    require(clean.returncode == 0, f"similar or short values were treated as targets: {clean.stdout}")

    for name, value in (("package", package), ("domain", domain.upper()), ("apk", apk_digest), ("selector", selector)):
        staged = repo / f"staged-{name}.txt"
        staged.write_text(f"reference: {value}\n", encoding="utf-8")
        run_git(repo, "add", staged.name)
        staged.write_text("clean worktree copy\n", encoding="utf-8")
        (repo / f"worktree-{name}.txt").write_text(f"reference: {value}\n", encoding="utf-8")
    (repo / f"{package}.txt").write_text("clean bytes\n", encoding="utf-8")
    index_before = run_git(repo, "ls-files", "--stage", "-z")
    leaks = run_audit(repo)
    require(leaks.returncode == 1, "private inventory leaks passed")
    for name in ("package", "domain", "apk", "selector"):
        require(
            f"index:staged-{name}.txt: private assessment target inventory match" in leaks.stdout
            and f"worktree-{name}.txt: private assessment target inventory match" in leaks.stdout,
            f"an origin was not checked for {name}: {leaks.stdout}",
        )
    require("<redacted-path>: private assessment target inventory match" in leaks.stdout, "target path was missed")
    require(all(value not in leaks.stdout.lower() for value in (package, domain, apk_digest, selector)), "target inventory data leaked to diagnostics")
    require(run_git(repo, "ls-files", "--stage", "-z") == index_before, "audit changed the index")

    inventory.write_text(json.dumps({"targets": [{**record, "apks": [{"sha256": "short"}]}]}), encoding="utf-8")
    malformed = run_audit(repo)
    require(
        malformed.returncode == 1 and "sensitive_target_inventory_invalid" in malformed.stdout,
        "malformed private inventory was ignored",
    )
    inventory.unlink()
    inventory.symlink_to(repo / "similar.txt")
    unsafe = run_audit(repo)
    require(
        unsafe.returncode == 1 and "sensitive_target_inventory_invalid" in unsafe.stdout,
        "symlinked private inventory was followed or ignored",
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="xenoid-sensitive-audit-") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        init_repo(repo)

        # 1. Clean repo with exempt README_CN.md passes
        clean = run_audit(repo)
        require(clean.returncode == 0, f"clean repo failed: {clean.stdout}\n{clean.stderr}")
        d1 = json.loads(run_audit(repo, "--inventory-digest").stdout)
        require(d1["count"] == 2 and d1["stagedCount"] == 2, f"unexpected digest: {d1}")

        # 2. Secret staged in index, then scrubbed in worktree WITHOUT re-staging -> MUST FAIL
        secret_file = repo / "config.txt"
        secret_token = "gh" + "p_" + ("A" * 36)
        secret_file.write_text(f"token = {secret_token}\n", encoding="utf-8")
        run_git(repo, "add", "config.txt")
        # Clean the worktree copy while leaving the secret in the Git index!
        secret_file.write_text("token = placeholder\n", encoding="utf-8")
        idx_secret = run_audit(repo)
        require(
            idx_secret.returncode != 0 and "index:config.txt" in idx_secret.stdout,
            f"staged secret hidden behind clean worktree was missed: {idx_secret.stdout}",
        )

        # 3. Secret staged in index, then deleted from worktree WITHOUT re-staging -> MUST FAIL
        secret_file.unlink()
        idx_deleted = run_audit(repo)
        require(
            idx_deleted.returncode != 0 and "index:config.txt" in idx_deleted.stdout,
            f"staged secret hidden behind deleted worktree file was missed: {idx_deleted.stdout}",
        )
        secret_oid = run_git(repo, "rev-parse", ":config.txt").strip()
        clean_oid = run_git(repo, "hash-object", "-w", "--stdin", stdin="token = placeholder\n").strip()
        index_before = run_git(repo, "ls-files", "--stage", "-z")
        run_git(repo, "replace", secret_oid, clean_oid)
        try:
            replaced = run_audit(repo)
            require(
                replaced.returncode != 0 and "index:config.txt" in replaced.stdout,
                "Git replacement refs substituted unaudited bytes for a staged blob",
            )
        finally:
            run_git(repo, "replace", "-d", secret_oid)
        require(run_git(repo, "ls-files", "--stage", "-z") == index_before, "replacement test changed the index")

        # Clean up index entry and verify digest changes
        run_git(repo, "rm", "-f", "--cached", "config.txt")
        require(run_audit(repo).returncode == 0, "repo should pass after removing staged secret")
        d2 = json.loads(run_audit(repo, "--inventory-digest").stdout)
        require(d2["sha256"] == d1["sha256"], "digest did not return to clean baseline")

        # 4. Untracked worktree secret -> MUST FAIL
        untracked = repo / "leak.txt"
        untracked.write_text("path=" + "/" + "Users/alice/secret\n", encoding="utf-8")
        wt_fail = run_audit(repo)
        require(wt_fail.returncode != 0 and "leak.txt" in wt_fail.stdout, f"untracked secret missed: {wt_fail.stdout}")
        untracked.unlink()

        # 5. Forbidden APK/PEM archive staged -> MUST FAIL
        bad_apk = repo / "sample.apk"
        bad_apk.write_bytes(b"PK\x03\x04")
        run_git(repo, "add", "sample.apk")
        bad_apk.unlink()
        apk_fail = run_audit(repo)
        require(apk_fail.returncode != 0 and "index:sample.apk" in apk_fail.stdout, f"staged APK missed: {apk_fail.stdout}")
        run_git(repo, "rm", "-f", "--cached", "sample.apk")

        # 6. Non-English text in non-exempt file -> MUST FAIL
        non_en = repo / "notes.md"
        non_en.write_text("hello \u4e16\u754c\n", encoding="utf-8")
        cjk_fail = run_audit(repo)
        require(cjk_fail.returncode != 0 and "non-English public text" in cjk_fail.stdout, f"CJK check missed: {cjk_fail.stdout}")
        non_en.unlink()

        check_index_stages(repo)
        check_private_target_inventory(repo)

        # The repository passes with its own ignored inventory, when present.
        real = subprocess.run(
            [sys.executable, str(AUDIT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        require(real.returncode == 0, f"real repo sensitive audit failed: {real.stdout}\n{real.stderr}")

    print(json.dumps({"ok": True, "schema": "dev.xenoid.sensitive-audit-contract/v1"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
