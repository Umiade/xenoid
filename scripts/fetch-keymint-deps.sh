#!/usr/bin/env bash
# Fetch pinned KeyMint inputs without replacing unmanaged local changes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS="$ROOT/native/xenoid-keymint/.deps"
PATCHES="$ROOT/native/xenoid-keymint/rust/patches"
SPEC=""

# Rust builds use the same owner and hold its lock while Cargo reads the tree.
MODE=all
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keymint-only)
      MODE=keymint
      shift
      ;;
    --deps-dir)
      [[ $# -ge 2 ]] || { echo "invalid dependency fetch arguments" >&2; exit 2; }
      DEPS="$2"
      shift 2
      ;;
    --patches-dir)
      [[ $# -ge 2 ]] || { echo "invalid dependency fetch arguments" >&2; exit 2; }
      PATCHES="$2"
      shift 2
      ;;
    --spec)
      [[ $# -ge 2 ]] || { echo "invalid dependency fetch arguments" >&2; exit 2; }
      SPEC="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "invalid dependency fetch arguments" >&2
      exit 2
      ;;
  esac
done
[[ "$MODE" == keymint || $# -eq 0 ]] || { echo "invalid dependency fetch arguments" >&2; exit 2; }
python3 - "$DEPS" "$PATCHES" "$MODE" "$SPEC" "$@" <<'PY'
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

deps, patch_dir = map(Path, sys.argv[1:3])
mode = sys.argv[3]
spec_arg = sys.argv[4]
cmd_args = sys.argv[5:]
marker = ".xenoid-managed-state.json"

DEFAULT_PINS = (
    ("keymint", "https://android.googlesource.com/platform/system/keymint",
     "cfeefc94bf8c4f19d19dca193d376a1fc05e8e3e", ("boringssl", "common", "derive", "ta", "tests", "wire")),
    ("interfaces", "https://android.googlesource.com/platform/hardware/interfaces",
     "0162af698935100a590b7359581ac8b1b80693e5", ("security/keymint/aidl", "security/secureclock/aidl", "security/sharedsecret/aidl")),
    ("frameworks-native", "https://android.googlesource.com/platform/frameworks/native",
     "ae266dcb706d083868578cfedce381ef44488a07", ("libs/binder/ndk/include_cpp", "libs/binder/ndk/include_ndk", "libs/binder/ndk/include_platform")),
    ("boringssl", "https://boringssl.googlesource.com/boringssl",
     "423b1aa3b1dc62f01e46bbd51affee5f5e021db0", ("include",)),
)
DEFAULT_REQUIRED = {
    "keymint": "ta/src/lib.rs",
    "interfaces": "security/keymint/aidl/android/hardware/security/keymint/IKeyMintDevice.aidl",
    "frameworks-native": "libs/binder/ndk/include_ndk/android/binder_ibinder.h",
    "boringssl": "include/openssl/base.h",
}
# Exact canonical worktree_digest() values for historical builder-owned
# unmarked checkouts (index empty, no untracked files, HEAD == pin).
# Only exact matches may be adopted and migrated to the current patch set;
# any arbitrary local modification is rejected untouched.
DEFAULT_PRIOR_WORKTREES = {
    ("keymint", "cfeefc94bf8c4f19d19dca193d376a1fc05e8e3e"): frozenset({
        # Commit 125678a builder patch set (prior kmr-ta-authtoken.patch +
        # unchanged boringssl/seclevel patches applied worktree-only).
        "bed12d64fe1bf9f5706f1e3763a88cc963f124b0854d85d83ad589f108cf691b",
    }),
}
DEFAULT_PRIOR_PINS = {name: frozenset({pin}) for name, _, pin, _ in DEFAULT_PINS}

STRIP_GIT_ENV_COMMON = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
)
STRIP_GIT_ENV_LOCAL = (
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)
CANONICAL_DIFF_CFG = (
    "-c", "diff.algorithm=myers",
    "-c", "diff.context=3",
    "-c", "diff.interHunkContext=0",
    "-c", "diff.suppressBlankEmpty=false",
    "-c", "core.autocrlf=false",
    "-c", "core.quotePath=true",
)


def load_spec(path_str):
    if not path_str:
        return DEFAULT_PINS, DEFAULT_REQUIRED, DEFAULT_PRIOR_WORKTREES, DEFAULT_PRIOR_PINS
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("invalid spec")
    pins = tuple(
        (str(item["name"]), str(item["url"]), str(item["pin"]), tuple(str(s) for s in item["sparse"]))
        for item in raw["pins"]
    )
    required = {str(k): str(v) for k, v in raw["required"].items()}
    prior_worktrees = {}
    for item in raw.get("priorWorktrees", []):
        key = (str(item["name"]), str(item["pin"]))
        digests = set(prior_worktrees.get(key, ()))
        for value in item["digests"]:
            text = str(value)
            if not re.fullmatch(r"[0-9a-f]{64}", text):
                raise ValueError("invalid prior worktree digest")
            digests.add(text)
        prior_worktrees[key] = frozenset(digests)
    prior_pins = {name: set({pin}) for name, _, pin, _ in pins}
    for name, values in raw.get("priorPins", {}).items():
        prior_pins.setdefault(str(name), set()).update(str(v) for v in values)
    for name, pin in prior_worktrees:
        prior_pins.setdefault(name, set()).add(pin)
    return pins, required, prior_worktrees, {k: frozenset(v) for k, v in prior_pins.items()}


def git_env(isolate=True):
    env = os.environ.copy()
    for key in STRIP_GIT_ENV_COMMON:
        env.pop(key, None)
    if isolate:
        for key in STRIP_GIT_ENV_LOCAL:
            env.pop(key, None)
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        env["LC_ALL"] = "C"
    return env


def git(path, *args, data=None, isolate=True):
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(path),
         "--git-dir=.git", "--work-tree=.", *args],
        input=data, stdout=subprocess.PIPE, check=True, env=git_env(isolate=isolate),
    ).stdout


def delta(path, *args):
    return git(path, *CANONICAL_DIFF_CFG,
               "diff", "--binary", "--full-index", "--no-ext-diff",
               "--no-textconv", "--no-renames", "--no-color",
               "--src-prefix=a/", "--dst-prefix=b/", *args, "--")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def worktree_digest(path, cached=False):
    args = [*CANONICAL_DIFF_CFG, "diff", "--name-only", "-z", "--no-renames"]
    if cached:
        args.extend(["--cached", "HEAD"])
    raw = git(path, *args, "--")
    names = sorted(
        name.decode("utf-8", "surrogateescape")
        for name in raw.split(b"\0")
        if name
    )
    entries = []
    for rel in names:
        target = path / rel
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            entries.append([rel, "deleted", None, None])
            continue
        if stat.S_ISLNK(st.st_mode):
            link = os.readlink(target).encode("utf-8", "surrogateescape")
            entries.append([rel, "symlink", None, sha(link)])
        elif stat.S_ISREG(st.st_mode):
            file_mode = "100755" if (st.st_mode & 0o111) else "100644"
            entries.append([rel, "file", file_mode, sha(target.read_bytes())])
        else:
            entries.append([rel, "other", None, None])
    return sha(json.dumps(entries, separators=(",", ":")).encode("utf-8"))


def snapshot(path):
    if git(path, "ls-files", "--others", "-z", f"--exclude=/{marker}"):
        raise SystemExit("KeyMint dependency contains unmanaged files; leaving it untouched")
    return delta(path, "--cached", "HEAD"), delta(path)


def exchange(source, destination):
    # Same atomic directory exchange as the runtime-context publisher.
    library = ctypes.CDLL(None, use_errno=True)
    left, right = os.fsencode(source), os.fsencode(destination)
    if sys.platform == "darwin":
        result = library.renamex_np(left, right, 2)  # RENAME_SWAP
    elif sys.platform.startswith("linux"):
        result = library.renameat2(-100, left, -100, right, 2)  # AT_FDCWD, RENAME_EXCHANGE
    else:
        raise SystemExit("KeyMint dependency requires atomic directory exchange")
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def prepare(name, url, pin, sparse, required, prior_worktrees, prior_pins):
    checkout = deps / name
    patches = [(path.relative_to(patch_dir).as_posix(), path.read_bytes())
               for path in sorted(patch_dir.rglob("*.patch"))] if name == "keymint" else []
    digest = sha(json.dumps([pin, [(path, sha(data)) for path, data in patches]],
                            separators=(",", ":")).encode())
    existing = checkout.exists()
    if checkout.is_symlink():
        raise SystemExit("Invalid KeyMint dependency directory")
    index = worktree = b""
    old_pin = None
    marked = False
    old_marker_bytes = None
    legacy_wt_digest = None
    recognized_prior = False
    if existing:
        if not (checkout / ".git").is_dir() or (checkout / ".git").is_symlink():
            raise SystemExit("Invalid KeyMint dependency checkout")
        old_pin = git(checkout, "rev-parse", "HEAD").decode().strip()
        index, worktree = snapshot(checkout)
        state_path = checkout / marker
        if state_path.is_symlink() or (state_path.exists() and not state_path.is_file()):
            raise SystemExit("Invalid KeyMint managed state")
        if state_path.exists():
            marked = True
            old_marker_bytes = state_path.read_bytes()
            state = json.loads(old_marker_bytes.decode("utf-8"))
            if (not isinstance(state, dict) or state.get("pin") != old_pin
                    or worktree or state.get("indexSha256") != sha(index)
                    or not re.fullmatch(r"[0-9a-f]{64}", str(state.get("patchSha256")))):
                raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")
            if "worktreeSha256" in state and state.get("worktreeSha256") != worktree_digest(checkout, cached=True):
                raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")
            if old_pin == pin and state["patchSha256"] == digest:
                if not (checkout / required[name]).is_file():
                    raise SystemExit("KeyMint dependency is incomplete")
                return
        else:
            allowed_old_pins = {pin} | set(prior_pins.get(name, ()))
            if index or old_pin not in allowed_old_pins:
                raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")
            if worktree:
                legacy_wt_digest = worktree_digest(checkout, cached=False)
                recognized_prior = legacy_wt_digest in prior_worktrees.get((name, old_pin), ())
                if not recognized_prior and old_pin != pin:
                    raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")

    backup = Path(tempfile.mkdtemp(prefix=f"{name}-backup.", dir=deps))
    staged = backup / name
    try:
        staged.mkdir(mode=0o700)
        if existing:
            # Reuse only the pinned object cache and sparse rules, never dirty
            # worktree bytes. The original directory survives until publication.
            shutil.copytree(checkout / ".git", staged / ".git", symlinks=True,
                            ignore=shutil.ignore_patterns("index", "index.lock"))
            try:
                git(staged, "remote", "set-url", "origin", url)
            except subprocess.CalledProcessError:
                git(staged, "remote", "add", "origin", url)
        else:
            git(staged, "init", "-q")
            git(staged, "remote", "add", "origin", url)
        known = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(staged),
             "--git-dir=.git", "cat-file", "-e", pin + "^{commit}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=git_env(isolate=True),
        ).returncode == 0
        if not known:
            git(staged, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", pin, isolate=False)
        git(staged, "update-ref", "--no-deref", "HEAD", pin)
        git(staged, "sparse-checkout", "set", "--cone", *sparse)
        git(staged, "read-tree", "--reset", "-u", pin)
        for _, patch in patches:
            git(staged, "apply", "--index", "-p1", "-", data=patch)
        applied, unstaged = snapshot(staged)
        staged_digest = worktree_digest(staged, cached=True)
        if unstaged:
            raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")
        # A legacy unmarked dirty tree is adoptable only when its exact worktree
        # matches a known prior builder-owned patch set or the current patch set
        # on the same pin.
        if existing and not marked and worktree and not recognized_prior:
            if old_pin != pin or legacy_wt_digest != staged_digest or worktree != applied:
                raise SystemExit("KeyMint dependency contains unmanaged changes; leaving it untouched")
        if not (staged / required[name]).is_file():
            raise SystemExit("KeyMint dependency is incomplete")
        record = {
            "pin": pin,
            "patchSha256": digest,
            "indexSha256": sha(applied),
            "worktreeSha256": staged_digest,
        }
        with (staged / marker).open("w", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if existing:
            cur_state_path = checkout / marker
            if (snapshot(checkout) != (index, worktree)
                    or git(checkout, "rev-parse", "HEAD").decode().strip() != old_pin
                    or cur_state_path.exists() != marked
                    or (marked and cur_state_path.read_bytes() != old_marker_bytes)):
                raise SystemExit("KeyMint dependency changed during staging; leaving it untouched")
            exchange(staged, checkout)
        else:
            os.rename(staged, checkout)
    except BaseException:
        shutil.rmtree(backup)
        raise
    parent = os.open(deps, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    if existing:
        print(f"KeyMint dependency backup retained in .deps/{backup.name}/{name}", file=sys.stderr)
    else:
        backup.rmdir()


try:
    pins, required, prior_worktrees, prior_pins = load_spec(spec_arg)
    if deps.is_symlink():
        raise SystemExit("Invalid KeyMint dependency directory")
    deps.mkdir(mode=0o700, exist_ok=True)
    with os.fdopen(os.open(deps / ".keymint-build.lock",
                           os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for entry in pins[:1] if mode == "keymint" else pins:
            prepare(*entry, required, prior_worktrees, prior_pins)
        if cmd_args:
            raise SystemExit(subprocess.run(cmd_args, stdin=subprocess.DEVNULL).returncode)
except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
    raise SystemExit("Failed to prepare the pinned KeyMint dependency") from None
PY
