#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify sources.lock pins and KeyMint patch series integrity."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Optional, Sequence

SOURCES_LOCK_SCHEMA = "dev.xenoid.sources-lock/v1"
REPORT_SCHEMA = "dev.xenoid.patch-series-verification/v1"

ROOT = Path(__file__).resolve().parents[1]

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HUNK_HEADER_RE = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_CONFLICT_MARKER_RE = re.compile(r"^[+ -]?(?:<{7}|>{7})(?:\s|$)")


def _joined(*parts: str) -> str:
    return "".join(parts)


_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("macOS user home path", re.compile(re.escape(_joined("/", "Us", "ers", "/")))),
    ("Linux user home path", re.compile(re.escape(_joined("/", "ho", "me", "/")))),
    ("mounted host volume path", re.compile(re.escape(_joined("/", "Vol", "umes", "/")))),
    ("host temporary path", re.compile(re.escape(_joined("/", "private/var/", "folders", "/")))),
    ("Windows user home path", re.compile(r"[A-Za-z]:\\" + _joined("Us", "ers") + r"\\")),
)

_STRIP_GIT_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)


def _isolated_git_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in _STRIP_GIT_ENV:
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["LC_ALL"] = "C"
    return env


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _eval_ast_expr(node: ast.AST, env: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise ValueError(f"unresolved identifier: {node.id}")
    if isinstance(node, ast.Tuple):
        return tuple(_eval_ast_expr(elt, env) for elt in node.elts)
    if isinstance(node, ast.List):
        return [_eval_ast_expr(elt, env) for elt in node.elts]
    if isinstance(node, ast.Set):
        return {_eval_ast_expr(elt, env) for elt in node.elts}
    if isinstance(node, ast.Dict):
        result: dict[Any, Any] = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                raise ValueError("unsupported dict unpacking")
            result[_eval_ast_expr(key, env)] = _eval_ast_expr(value, env)
        return result
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                parts.append(str(_eval_ast_expr(value.value, env)))
            else:
                raise ValueError("unsupported f-string component")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _eval_ast_expr(node.left, env) + _eval_ast_expr(node.right, env)
    raise ValueError(f"unsupported expression node: {type(node).__name__}")


def _extract_python_constants(
    source_text: str, wanted: Sequence[str]
) -> dict[str, Any]:
    tree = ast.parse(source_text)
    env: dict[str, Any] = {}
    wanted_set = set(wanted)
    found: dict[str, Any] = {}
    for stmt in tree.body:
        targets: list[str] = []
        value_node: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    targets.append(target.id)
            value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            targets.append(stmt.target.id)
            value_node = stmt.value
        if not targets or value_node is None:
            continue
        try:
            evaluated = _eval_ast_expr(value_node, env)
        except ValueError:
            continue
        for name in targets:
            env[name] = evaluated
            if name in wanted_set:
                found[name] = evaluated
    return found


def _extract_heredoc_python(script_text: str, marker: str = "PY") -> str:
    pattern = re.compile(
        rf"<<['\"]?{re.escape(marker)}['\"]?\r?\n(.*?)\r?\n{re.escape(marker)}(?:\r?\n|$)",
        re.DOTALL,
    )
    match = pattern.search(script_text)
    if not match:
        raise ValueError(f"heredoc marker {marker!r} not found")
    return match.group(1)


def _compare(
    drifts: list[dict[str, Any]],
    *,
    source: str,
    field: str,
    lock_value: Any,
    actual_value: Any,
) -> None:
    if lock_value != actual_value:
        drifts.append(
            {
                "source": source,
                "field": field,
                "lock": lock_value,
                "actual": actual_value,
            }
        )


def _locate_candidate_files(root: Path, candidates: Sequence[str]) -> list[Path]:
    return [root / rel for rel in candidates if (root / rel).is_file()]


def load_sources_lock(lock_path: Path) -> tuple[Optional[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if not lock_path.is_file():
        return None, [f"lock file not found: {lock_path}"]
    try:
        raw_text = lock_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"failed to read lock file {lock_path}: {exc}"]
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return None, [f"invalid JSON in {lock_path}: {exc}"]
    if not isinstance(data, dict):
        return None, ["sources.lock root must be a JSON object"]
    if data.get("schema") != SOURCES_LOCK_SCHEMA:
        errors.append(
            f"unexpected schema: {data.get('schema')!r} (expected {SOURCES_LOCK_SCHEMA!r})"
        )
    for section in ("git", "containers", "assets", "toolchains", "patchSeries"):
        if section not in data:
            errors.append(f"missing required top-level section: {section}")
    return data, errors


def check_lock(root: Path, lock: Mapping[str, Any]) -> dict[str, Any]:
    drifts: list[dict[str, Any]] = []
    errors: list[str] = []
    checked_sources: list[str] = []

    git_section = lock.get("git")
    containers_section = lock.get("containers")
    assets_section = lock.get("assets")
    toolchains_section = lock.get("toolchains")

    if not all(
        isinstance(section, Mapping)
        for section in (git_section, containers_section, assets_section, toolchains_section)
    ):
        return {
            "ok": False,
            "checkedSources": [],
            "drifts": [],
            "errors": ["lock sections git/containers/assets/toolchains must be objects"],
        }

    assert isinstance(git_section, Mapping)
    assert isinstance(containers_section, Mapping)
    assert isinstance(assets_section, Mapping)
    assert isinstance(toolchains_section, Mapping)

    # 1. scripts/fetch-keymint-deps.sh
    fetch_script = root / "scripts/fetch-keymint-deps.sh"
    if not fetch_script.is_file():
        errors.append("missing authoritative file: scripts/fetch-keymint-deps.sh")
    else:
        checked_sources.append("scripts/fetch-keymint-deps.sh")
        try:
            py_body = _extract_heredoc_python(fetch_script.read_text(encoding="utf-8"), "PY")
            consts = _extract_python_constants(py_body, ("DEFAULT_PINS", "DEFAULT_REQUIRED"))
            pins = consts.get("DEFAULT_PINS")
            required = consts.get("DEFAULT_REQUIRED")
            if not isinstance(pins, (tuple, list)):
                errors.append("DEFAULT_PINS not found in scripts/fetch-keymint-deps.sh")
            else:
                for entry in pins:
                    if not isinstance(entry, (tuple, list)) or len(entry) != 4:
                        errors.append(f"malformed DEFAULT_PINS entry: {entry!r}")
                        continue
                    name, url, rev, sparse = entry
                    lock_repo = git_section.get(name)
                    if not isinstance(lock_repo, Mapping):
                        drifts.append(
                            {
                                "source": "scripts/fetch-keymint-deps.sh",
                                "field": f"git.{name}",
                                "lock": None,
                                "actual": {"url": url, "rev": rev, "sparsePaths": list(sparse)},
                            }
                        )
                        continue
                    _compare(
                        drifts,
                        source="scripts/fetch-keymint-deps.sh",
                        field=f"git.{name}.url",
                        lock_value=lock_repo.get("url"),
                        actual_value=url,
                    )
                    _compare(
                        drifts,
                        source="scripts/fetch-keymint-deps.sh",
                        field=f"git.{name}.rev",
                        lock_value=lock_repo.get("rev"),
                        actual_value=rev,
                    )
                    _compare(
                        drifts,
                        source="scripts/fetch-keymint-deps.sh",
                        field=f"git.{name}.sparsePaths",
                        lock_value=lock_repo.get("sparsePaths"),
                        actual_value=list(sparse),
                    )
                    if isinstance(required, Mapping) and name in required:
                        _compare(
                            drifts,
                            source="scripts/fetch-keymint-deps.sh",
                            field=f"git.{name}.requiredFile",
                            lock_value=lock_repo.get("requiredFile"),
                            actual_value=required[name],
                        )
        except (OSError, ValueError, SyntaxError) as exc:
            errors.append(f"failed to parse scripts/fetch-keymint-deps.sh: {exc}")

    # 2. proxy-engine-assets.json (runtime/engine/ or scripts/)
    proxy_asset_candidates = _locate_candidate_files(
        root,
        (
            "runtime/engine/proxy-engine-assets.json",
            "scripts/proxy-engine-assets.json",
        ),
    )
    mihomo_lock = assets_section.get("mihomo") if isinstance(assets_section.get("mihomo"), Mapping) else {}
    if not proxy_asset_candidates:
        errors.append(
            "missing authoritative file: runtime/engine/proxy-engine-assets.json or scripts/proxy-engine-assets.json"
        )
    else:
        for asset_path in proxy_asset_candidates:
            rel = asset_path.relative_to(root).as_posix()
            checked_sources.append(rel)
            try:
                raw_assets = json.loads(asset_path.read_text(encoding="utf-8"))
                mihomo = raw_assets.get("mihomo", {})
                for key in ("version", "os", "arch", "url", "compressedSha256", "binarySha256", "sourceUrl"):
                    _compare(
                        drifts,
                        source=rel,
                        field=f"assets.mihomo.{key}",
                        lock_value=mihomo_lock.get(key),
                        actual_value=mihomo.get(key),
                    )
                license_obj = mihomo.get("license", {})
                _compare(
                    drifts,
                    source=rel,
                    field="assets.mihomo.license",
                    lock_value=mihomo_lock.get("license"),
                    actual_value=license_obj.get("spdx") if isinstance(license_obj, Mapping) else None,
                )
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"failed to parse {rel}: {exc}")

    # 3. xenoid-proxy-engine.py (runtime/engine/ or scripts/)
    proxy_engine_candidates = _locate_candidate_files(
        root,
        (
            "runtime/engine/xenoid-proxy-engine.py",
            "scripts/xenoid-proxy-engine.py",
        ),
    )
    for engine_path in proxy_engine_candidates:
        rel = engine_path.relative_to(root).as_posix()
        checked_sources.append(rel)
        try:
            consts = _extract_python_constants(
                engine_path.read_text(encoding="utf-8"),
                ("ASSET_URL", "ASSET_SHA", "BINARY_SHA"),
            )
            _compare(
                drifts,
                source=rel,
                field="assets.mihomo.url",
                lock_value=mihomo_lock.get("url"),
                actual_value=consts.get("ASSET_URL"),
            )
            _compare(
                drifts,
                source=rel,
                field="assets.mihomo.compressedSha256",
                lock_value=mihomo_lock.get("compressedSha256"),
                actual_value=consts.get("ASSET_SHA"),
            )
            _compare(
                drifts,
                source=rel,
                field="assets.mihomo.binarySha256",
                lock_value=mihomo_lock.get("binarySha256"),
                actual_value=consts.get("BINARY_SHA"),
            )
        except (OSError, SyntaxError) as exc:
            errors.append(f"failed to parse {rel}: {exc}")

    # 4. scripts/xenoid_archive.py
    archive_script = root / "scripts/xenoid_archive.py"
    apktool_lock = assets_section.get("apktool") if isinstance(assets_section.get("apktool"), Mapping) else {}
    if not archive_script.is_file():
        errors.append("missing authoritative file: scripts/xenoid_archive.py")
    else:
        checked_sources.append("scripts/xenoid_archive.py")
        try:
            consts = _extract_python_constants(
                archive_script.read_text(encoding="utf-8"),
                ("APKTOOL_VERSION", "APKTOOL_URL", "APKTOOL_SHA256"),
            )
            _compare(
                drifts,
                source="scripts/xenoid_archive.py",
                field="assets.apktool.version",
                lock_value=apktool_lock.get("version"),
                actual_value=consts.get("APKTOOL_VERSION"),
            )
            _compare(
                drifts,
                source="scripts/xenoid_archive.py",
                field="assets.apktool.url",
                lock_value=apktool_lock.get("url"),
                actual_value=consts.get("APKTOOL_URL"),
            )
            _compare(
                drifts,
                source="scripts/xenoid_archive.py",
                field="assets.apktool.sha256",
                lock_value=apktool_lock.get("sha256"),
                actual_value=consts.get("APKTOOL_SHA256"),
            )
        except (OSError, SyntaxError) as exc:
            errors.append(f"failed to parse scripts/xenoid_archive.py: {exc}")

    # 5. scripts/android-sdk-root.sh
    sdk_script = root / "scripts/android-sdk-root.sh"
    if not sdk_script.is_file():
        errors.append("missing authoritative file: scripts/android-sdk-root.sh")
    else:
        checked_sources.append("scripts/android-sdk-root.sh")
        try:
            text = sdk_script.read_text(encoding="utf-8")
            match = re.search(r"\$\{XENOID_NDK_VERSION:-([^}]+)\}", text)
            ndk_actual = match.group(1) if match else None
            ndk_lock = toolchains_section.get("android_ndk")
            _compare(
                drifts,
                source="scripts/android-sdk-root.sh",
                field="toolchains.android_ndk.version",
                lock_value=ndk_lock.get("version") if isinstance(ndk_lock, Mapping) else None,
                actual_value=ndk_actual,
            )
        except OSError as exc:
            errors.append(f"failed to read scripts/android-sdk-root.sh: {exc}")

    # 6. scripts/install-macos-runtime.sh
    install_script = root / "scripts/install-macos-runtime.sh"
    if install_script.is_file():
        checked_sources.append("scripts/install-macos-runtime.sh")
        try:
            text = install_script.read_text(encoding="utf-8")
            cmake_match = re.search(r'^CMAKE_VERSION="([^"]+)"', text, flags=re.MULTILINE)
            platform_match = re.search(r'platforms;(android-[0-9]+)', text)
            build_tools_match = re.search(r'build-tools;([0-9]+(?:\.[0-9]+)*)', text)
            cmake_lock = toolchains_section.get("android_cmake")
            plat_lock = toolchains_section.get("android_sdk_platform")
            bt_lock = toolchains_section.get("android_build_tools")
            _compare(
                drifts,
                source="scripts/install-macos-runtime.sh",
                field="toolchains.android_cmake.version",
                lock_value=cmake_lock.get("version") if isinstance(cmake_lock, Mapping) else None,
                actual_value=cmake_match.group(1) if cmake_match else None,
            )
            _compare(
                drifts,
                source="scripts/install-macos-runtime.sh",
                field="toolchains.android_sdk_platform.version",
                lock_value=plat_lock.get("version") if isinstance(plat_lock, Mapping) else None,
                actual_value=platform_match.group(1) if platform_match else None,
            )
            _compare(
                drifts,
                source="scripts/install-macos-runtime.sh",
                field="toolchains.android_build_tools.version",
                lock_value=bt_lock.get("version") if isinstance(bt_lock, Mapping) else None,
                actual_value=build_tools_match.group(1) if build_tools_match else None,
            )
        except OSError as exc:
            errors.append(f"failed to read scripts/install-macos-runtime.sh: {exc}")

    # 7. src/xenoid/config.py
    config_py = root / "src/xenoid/config.py"
    a13_lock = containers_section.get("redroid_a13") if isinstance(containers_section.get("redroid_a13"), Mapping) else {}
    microg_lock = assets_section.get("microg") if isinstance(assets_section.get("microg"), Mapping) else {}
    if not config_py.is_file():
        errors.append("missing authoritative file: src/xenoid/config.py")
    else:
        checked_sources.append("src/xenoid/config.py")
        try:
            consts = _extract_python_constants(
                config_py.read_text(encoding="utf-8"),
                ("DEFAULT_IMAGE", "DEFAULT_IMAGE_ID", "MICROG_PLAY_RELEASE"),
            )
            _compare(
                drifts,
                source="src/xenoid/config.py",
                field="containers.redroid_a13.ref",
                lock_value=a13_lock.get("ref"),
                actual_value=consts.get("DEFAULT_IMAGE"),
            )
            _compare(
                drifts,
                source="src/xenoid/config.py",
                field="containers.redroid_a13.imageId",
                lock_value=a13_lock.get("imageId"),
                actual_value=consts.get("DEFAULT_IMAGE_ID"),
            )
            _compare(
                drifts,
                source="src/xenoid/config.py",
                field="assets.microg.release",
                lock_value=microg_lock.get("release"),
                actual_value=consts.get("MICROG_PLAY_RELEASE"),
            )
        except (OSError, SyntaxError) as exc:
            errors.append(f"failed to parse src/xenoid/config.py: {exc}")

    # 8. src/xenoid/archetypes.py (if present)
    archetypes_py = root / "src/xenoid/archetypes.py"
    if archetypes_py.is_file():
        checked_sources.append("src/xenoid/archetypes.py")
        try:
            consts = _extract_python_constants(
                archetypes_py.read_text(encoding="utf-8"),
                ("DEFAULT_BASE_IMAGES_BY_API",),
            )
            by_api = consts.get("DEFAULT_BASE_IMAGES_BY_API")
            if isinstance(by_api, Mapping):
                for cname, centry in containers_section.items():
                    if not isinstance(centry, Mapping):
                        continue
                    api_level = centry.get("api")
                    if isinstance(api_level, int) and api_level in by_api:
                        _compare(
                            drifts,
                            source="src/xenoid/archetypes.py",
                            field=f"containers.{cname}.ref",
                            lock_value=centry.get("ref"),
                            actual_value=by_api[api_level],
                        )
        except (OSError, SyntaxError) as exc:
            errors.append(f"failed to parse src/xenoid/archetypes.py: {exc}")

    # 9. src/xenoid/google_services.py
    google_py = root / "src/xenoid/google_services.py"
    comps_lock = microg_lock.get("components") if isinstance(microg_lock.get("components"), Mapping) else {}
    gmscore_lock = comps_lock.get("gmscore") if isinstance(comps_lock.get("gmscore"), Mapping) else {}
    gsfproxy_lock = comps_lock.get("gsfproxy") if isinstance(comps_lock.get("gsfproxy"), Mapping) else {}
    phonesky_lock = comps_lock.get("phonesky") if isinstance(comps_lock.get("phonesky"), Mapping) else {}
    partner_gms_lock = (
        git_section.get("android_vendor_partner_gms")
        if isinstance(git_section.get("android_vendor_partner_gms"), Mapping)
        else {}
    )
    spoof_lock = (
        git_section.get("lineageos_signature_spoofing")
        if isinstance(git_section.get("lineageos_signature_spoofing"), Mapping)
        else {}
    )
    spoof_commits_lock = (
        spoof_lock.get("referenceCommits")
        if isinstance(spoof_lock.get("referenceCommits"), Mapping)
        else {}
    )

    if not google_py.is_file():
        errors.append("missing authoritative file: src/xenoid/google_services.py")
    else:
        checked_sources.append("src/xenoid/google_services.py")
        try:
            consts = _extract_python_constants(
                google_py.read_text(encoding="utf-8"),
                (
                    "MICROG_PLAY_RELEASE",
                    "MINDTHEGAPPS_RELEASE",
                    "MICROG_REAL_CERT_SHA256",
                    "MICROG_FAKE_CERT_SHA256",
                    "PHONESKY_CERT_SHA256",
                    "MICROG_GMSCORE_DOWNLOAD_URL",
                    "MICROG_GSFPROXY_DOWNLOAD_URL",
                    "MICROG_GMSCORE_BASENAME",
                    "MICROG_GSFPROXY_BASENAME",
                    "PHONESKY_ARCHIVE_PATH",
                    "LINEAGE_SPOOFING_BASE_COMMIT",
                    "LINEAGE_SPOOFING_SIGNING_INFO_COMMIT",
                    "MICROG_POLICY_UPSTREAM_COMMIT",
                    "_RELEASE_REGISTRY",
                ),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.release",
                lock_value=microg_lock.get("release"),
                actual_value=consts.get("MICROG_PLAY_RELEASE"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.realSignerSha256",
                lock_value=microg_lock.get("realSignerSha256"),
                actual_value=consts.get("MICROG_REAL_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.fakeSignerSha256",
                lock_value=microg_lock.get("fakeSignerSha256"),
                actual_value=consts.get("MICROG_FAKE_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gmscore.url",
                lock_value=gmscore_lock.get("url"),
                actual_value=consts.get("MICROG_GMSCORE_DOWNLOAD_URL"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gmscore.basename",
                lock_value=gmscore_lock.get("basename"),
                actual_value=consts.get("MICROG_GMSCORE_BASENAME"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gmscore.signerSha256",
                lock_value=gmscore_lock.get("signerSha256"),
                actual_value=consts.get("MICROG_REAL_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gmscore.fakeSignerSha256",
                lock_value=gmscore_lock.get("fakeSignerSha256"),
                actual_value=consts.get("MICROG_FAKE_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gsfproxy.url",
                lock_value=gsfproxy_lock.get("url"),
                actual_value=consts.get("MICROG_GSFPROXY_DOWNLOAD_URL"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gsfproxy.basename",
                lock_value=gsfproxy_lock.get("basename"),
                actual_value=consts.get("MICROG_GSFPROXY_BASENAME"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.gsfproxy.signerSha256",
                lock_value=gsfproxy_lock.get("signerSha256"),
                actual_value=consts.get("MICROG_REAL_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.phonesky.signerSha256",
                lock_value=phonesky_lock.get("signerSha256"),
                actual_value=consts.get("PHONESKY_CERT_SHA256"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.phonesky.sourceArchivePath",
                lock_value=phonesky_lock.get("sourceArchivePath"),
                actual_value=consts.get("PHONESKY_ARCHIVE_PATH"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="assets.microg.components.phonesky.sourceRelease",
                lock_value=phonesky_lock.get("sourceRelease"),
                actual_value=consts.get("MINDTHEGAPPS_RELEASE"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="git.lineageos_signature_spoofing.referenceCommits.base",
                lock_value=spoof_commits_lock.get("base"),
                actual_value=consts.get("LINEAGE_SPOOFING_BASE_COMMIT"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="git.lineageos_signature_spoofing.referenceCommits.signingInfo",
                lock_value=spoof_commits_lock.get("signingInfo"),
                actual_value=consts.get("LINEAGE_SPOOFING_SIGNING_INFO_COMMIT"),
            )
            _compare(
                drifts,
                source="src/xenoid/google_services.py",
                field="git.android_vendor_partner_gms.rev",
                lock_value=partner_gms_lock.get("rev"),
                actual_value=consts.get("MICROG_POLICY_UPSTREAM_COMMIT"),
            )
            registry = consts.get("_RELEASE_REGISTRY")
            if isinstance(registry, Mapping):
                microg_reg = registry.get(consts.get("MICROG_PLAY_RELEASE"))
                if isinstance(microg_reg, Mapping):
                    _compare(
                        drifts,
                        source="src/xenoid/google_services.py",
                        field="assets.microg.metadataFile",
                        lock_value=microg_lock.get("metadataFile"),
                        actual_value=microg_reg.get("metadata"),
                    )
                    _compare(
                        drifts,
                        source="src/xenoid/google_services.py",
                        field="assets.microg.metadataSha256",
                        lock_value=microg_lock.get("metadataSha256"),
                        actual_value=microg_reg.get("metadataSha256"),
                    )
                mtg_reg = registry.get(consts.get("MINDTHEGAPPS_RELEASE"))
                if isinstance(mtg_reg, Mapping):
                    _compare(
                        drifts,
                        source="src/xenoid/google_services.py",
                        field="assets.microg.components.phonesky.sourceMetadataFile",
                        lock_value=phonesky_lock.get("sourceMetadataFile"),
                        actual_value=mtg_reg.get("metadata"),
                    )
                    _compare(
                        drifts,
                        source="src/xenoid/google_services.py",
                        field="assets.microg.components.phonesky.sourceMetadataSha256",
                        lock_value=phonesky_lock.get("sourceMetadataSha256"),
                        actual_value=mtg_reg.get("metadataSha256"),
                    )
        except (OSError, SyntaxError) as exc:
            errors.append(f"failed to parse src/xenoid/google_services.py: {exc}")

    # 10. data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json
    microg_meta_rel = "data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json"
    microg_meta_path = root / microg_meta_rel
    if not microg_meta_path.is_file():
        errors.append(f"missing authoritative file: {microg_meta_rel}")
    else:
        checked_sources.append(microg_meta_rel)
        try:
            actual_meta_sha = _sha256_file(microg_meta_path)
            _compare(
                drifts,
                source=microg_meta_rel,
                field="assets.microg.metadataSha256",
                lock_value=microg_lock.get("metadataSha256"),
                actual_value=actual_meta_sha,
            )
            meta = json.loads(microg_meta_path.read_text(encoding="utf-8"))
            _compare(
                drifts,
                source=microg_meta_rel,
                field="assets.microg.release",
                lock_value=microg_lock.get("release"),
                actual_value=meta.get("release"),
            )
            policy = meta.get("productPolicy", {})
            _compare(
                drifts,
                source=microg_meta_rel,
                field="git.android_vendor_partner_gms.rev",
                lock_value=partner_gms_lock.get("rev"),
                actual_value=policy.get("sourceCommit") if isinstance(policy, Mapping) else None,
            )
            sig = meta.get("signaturePolicy", {})
            if isinstance(sig, Mapping):
                _compare(
                    drifts,
                    source=microg_meta_rel,
                    field="assets.microg.realSignerSha256",
                    lock_value=microg_lock.get("realSignerSha256"),
                    actual_value=sig.get("realSignerSha256"),
                )
                _compare(
                    drifts,
                    source=microg_meta_rel,
                    field="assets.microg.fakeSignerSha256",
                    lock_value=microg_lock.get("fakeSignerSha256"),
                    actual_value=sig.get("fakeSignerSha256"),
                )
                expected_commits = [
                    spoof_commits_lock.get("base"),
                    spoof_commits_lock.get("signingInfo"),
                ]
                _compare(
                    drifts,
                    source=microg_meta_rel,
                    field="git.lineageos_signature_spoofing.referenceCommits",
                    lock_value=expected_commits,
                    actual_value=sig.get("sourceCommits"),
                )
            sources = meta.get("sources", {})
            if isinstance(sources, Mapping):
                microg_src = sources.get("microg", {})
                gsf_src = sources.get("gsfproxy", {})
                mtg_src = sources.get("mindthegapps", {})
                if isinstance(microg_src, Mapping):
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gmscore.version",
                        lock_value=gmscore_lock.get("version"),
                        actual_value=microg_src.get("tag"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gmscore.commit",
                        lock_value=gmscore_lock.get("commit"),
                        actual_value=microg_src.get("commit"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gmscore.releaseUrl",
                        lock_value=gmscore_lock.get("releaseUrl"),
                        actual_value=microg_src.get("releaseUrl"),
                    )
                if isinstance(gsf_src, Mapping):
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gsfproxy.version",
                        lock_value=gsfproxy_lock.get("version"),
                        actual_value=gsf_src.get("tag"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gsfproxy.commit",
                        lock_value=gsfproxy_lock.get("commit"),
                        actual_value=gsf_src.get("commit"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.gsfproxy.releaseUrl",
                        lock_value=gsfproxy_lock.get("releaseUrl"),
                        actual_value=gsf_src.get("releaseUrl"),
                    )
                if isinstance(mtg_src, Mapping):
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.phonesky.sourceRelease",
                        lock_value=phonesky_lock.get("sourceRelease"),
                        actual_value=mtg_src.get("release"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.phonesky.sourceMetadataFile",
                        lock_value=phonesky_lock.get("sourceMetadataFile"),
                        actual_value=mtg_src.get("metadata"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.phonesky.sourceMetadataSha256",
                        lock_value=phonesky_lock.get("sourceMetadataSha256"),
                        actual_value=mtg_src.get("metadataSha256"),
                    )
            by_id: dict[str, Mapping[str, Any]] = {}
            for item in meta.get("components", []):
                if isinstance(item, Mapping) and isinstance(item.get("id"), str):
                    by_id[item["id"]] = item
            for comp_name, comp_lock in (
                ("gmscore", gmscore_lock),
                ("gsfproxy", gsfproxy_lock),
                ("phonesky", phonesky_lock),
            ):
                comp_id = comp_lock.get("id")
                actual_comp = by_id.get(str(comp_id))
                if not actual_comp:
                    drifts.append(
                        {
                            "source": microg_meta_rel,
                            "field": f"assets.microg.components.{comp_name}",
                            "lock": comp_id,
                            "actual": None,
                        }
                    )
                    continue
                for key in ("basename", "package", "sha256", "size", "versionCode"):
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field=f"assets.microg.components.{comp_name}.{key}",
                        lock_value=comp_lock.get(key),
                        actual_value=actual_comp.get(key),
                    )
                signers = actual_comp.get("signingCertificateHistorySha256")
                actual_signer = signers[0] if isinstance(signers, list) and signers else None
                _compare(
                    drifts,
                    source=microg_meta_rel,
                    field=f"assets.microg.components.{comp_name}.signerSha256",
                    lock_value=comp_lock.get("signerSha256"),
                    actual_value=actual_signer,
                )
                if comp_name == "phonesky":
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.phonesky.sourceArchivePath",
                        lock_value=comp_lock.get("sourceArchivePath"),
                        actual_value=actual_comp.get("sourcePath"),
                    )
                    _compare(
                        drifts,
                        source=microg_meta_rel,
                        field="assets.microg.components.phonesky.versionName",
                        lock_value=comp_lock.get("versionName"),
                        actual_value=actual_comp.get("versionName"),
                    )
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"failed to parse {microg_meta_rel}: {exc}")

    # 11. MindTheGapps metadata hash & upstream NOTICE verification (if files present)
    mtg_meta_rel = phonesky_lock.get("sourceMetadataFile")
    if isinstance(mtg_meta_rel, str):
        mtg_meta_path = root / mtg_meta_rel
        if mtg_meta_path.is_file():
            checked_sources.append(mtg_meta_rel)
            try:
                _compare(
                    drifts,
                    source=mtg_meta_rel,
                    field="assets.microg.components.phonesky.sourceMetadataSha256",
                    lock_value=phonesky_lock.get("sourceMetadataSha256"),
                    actual_value=_sha256_file(mtg_meta_path),
                )
                mtg_meta = json.loads(mtg_meta_path.read_text(encoding="utf-8"))
                mtg_source = mtg_meta.get("source", {})
                if isinstance(mtg_source, Mapping):
                    _compare(
                        drifts,
                        source=mtg_meta_rel,
                        field="assets.microg.components.phonesky.sourceUrl",
                        lock_value=phonesky_lock.get("sourceUrl"),
                        actual_value=mtg_source.get("releaseUrl"),
                    )
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"failed to parse {mtg_meta_rel}: {exc}")

    notice_rel = partner_gms_lock.get("noticeFile")
    if isinstance(notice_rel, str):
        notice_path = root / notice_rel
        if notice_path.is_file():
            checked_sources.append(notice_rel)
            try:
                notice_text = notice_path.read_text(encoding="utf-8")
                expected_rev = str(partner_gms_lock.get("rev") or "")
                if expected_rev and expected_rev not in notice_text:
                    drifts.append(
                        {
                            "source": notice_rel,
                            "field": "git.android_vendor_partner_gms.rev",
                            "lock": expected_rev,
                            "actual": "not referenced in NOTICE.md",
                        }
                    )
            except OSError as exc:
                errors.append(f"failed to read {notice_rel}: {exc}")
        vendored = partner_gms_lock.get("vendoredFiles")
        if isinstance(vendored, list):
            for rel_file in vendored:
                if not isinstance(rel_file, str) or not (root / rel_file).is_file():
                    errors.append(f"missing vendored microG policy file: {rel_file}")

    # Basic digest / rev format checks on lock values themselves.
    for repo_name, repo_obj in git_section.items():
        if not isinstance(repo_obj, Mapping):
            continue
        if "rev" in repo_obj and not _HEX40_RE.fullmatch(str(repo_obj["rev"])):
            errors.append(f"git.{repo_name}.rev is not a 40-char lowercase git SHA")
        ref_commits = repo_obj.get("referenceCommits")
        if isinstance(ref_commits, Mapping):
            for ck, cv in ref_commits.items():
                if not _HEX40_RE.fullmatch(str(cv)):
                    errors.append(
                        f"git.{repo_name}.referenceCommits.{ck} is not a 40-char lowercase git SHA"
                    )
    a13_id = a13_lock.get("imageId")
    if not isinstance(a13_id, str) or not _IMAGE_DIGEST_RE.fullmatch(a13_id):
        errors.append("containers.redroid_a13.imageId must be sha256:<64 hex>")
    for field_name, value in (
        ("assets.mihomo.compressedSha256", mihomo_lock.get("compressedSha256")),
        ("assets.mihomo.binarySha256", mihomo_lock.get("binarySha256")),
        ("assets.apktool.sha256", apktool_lock.get("sha256")),
        ("assets.microg.metadataSha256", microg_lock.get("metadataSha256")),
        ("assets.microg.realSignerSha256", microg_lock.get("realSignerSha256")),
        ("assets.microg.fakeSignerSha256", microg_lock.get("fakeSignerSha256")),
        ("assets.microg.components.gmscore.sha256", gmscore_lock.get("sha256")),
        ("assets.microg.components.gsfproxy.sha256", gsfproxy_lock.get("sha256")),
        ("assets.microg.components.phonesky.sha256", phonesky_lock.get("sha256")),
    ):
        if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
            errors.append(f"{field_name} must be a 64-char lowercase hex SHA-256")

    return {
        "ok": not drifts and not errors,
        "checkedSources": sorted(set(checked_sources)),
        "drifts": drifts,
        "errors": errors,
    }


def _strip_header_path(raw: str, strip: int) -> tuple[Optional[str], Optional[str]]:
    path_part = raw.split("\t", 1)[0].strip()
    if path_part.startswith('"') and path_part.endswith('"') and len(path_part) >= 2:
        path_part = path_part[1:-1]
    if not path_part:
        return None, "empty diff header path"
    if path_part == "/dev/null":
        return None, None
    if path_part.startswith("/") or _WINDOWS_DRIVE_RE.match(path_part):
        return None, f"absolute path in diff header: {path_part!r}"
    for label, pattern in _HOST_PATH_PATTERNS:
        if pattern.search(path_part):
            return None, f"forbidden {label} in diff header: {path_part!r}"
    pure = PurePosixPath(path_part)
    if ".." in pure.parts:
        return None, f"parent traversal in diff header: {path_part!r}"
    if strip > 0:
        if len(pure.parts) <= strip:
            return None, f"diff header path {path_part!r} has too few segments for -p{strip}"
        stripped = PurePosixPath(*pure.parts[strip:]).as_posix()
    else:
        stripped = pure.as_posix()
    if stripped.startswith("/") or ".." in PurePosixPath(stripped).parts:
        return None, f"unsafe stripped diff path: {stripped!r}"
    return stripped, None


def validate_unified_diff(
    patch_path: Path, *, strip: int = 1
) -> tuple[list[str], list[str], int]:
    """Validate unified diff syntax, line counts, safety, and return touched files."""
    errors: list[str] = []
    touched: list[str] = []
    hunk_count = 0

    try:
        raw_bytes = patch_path.read_bytes()
    except OSError as exc:
        return [f"unreadable patch file: {exc}"], [], 0

    if not raw_bytes:
        return ["patch file is empty"], [], 0
    if b"\x00" in raw_bytes:
        return ["patch file contains NUL bytes"], [], 0
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"patch file is not valid UTF-8: {exc}"], [], 0

    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if _CONFLICT_MARKER_RE.match(line):
            errors.append(f"line {lineno}: conflict marker detected")
        for label, pattern in _HOST_PATH_PATTERNS:
            if pattern.search(line):
                errors.append(f"line {lineno}: forbidden {label} detected")

    index = 0
    total = len(lines)
    file_sections = 0

    while index < total:
        line = lines[index]
        if line.startswith("--- "):
            if index + 1 >= total or not lines[index + 1].startswith("+++ "):
                errors.append(f"line {index + 1}: '--- ' header is not followed by '+++ '")
                index += 1
                continue
            old_raw = line[4:]
            new_raw = lines[index + 1][4:]
            old_path, old_err = _strip_header_path(old_raw, strip)
            new_path, new_err = _strip_header_path(new_raw, strip)
            if old_err:
                errors.append(f"line {index + 1}: {old_err}")
            if new_err:
                errors.append(f"line {index + 2}: {new_err}")
            if old_path is None and new_path is None and not old_err and not new_err:
                errors.append(f"line {index + 1}: both diff paths are /dev/null")
            target_rel = old_path or new_path
            if target_rel and target_rel not in touched:
                touched.append(target_rel)
            file_sections += 1
            index += 2

            section_hunks = 0
            while index < total and lines[index].startswith("@@ "):
                hunk_line = index + 1
                match = _HUNK_HEADER_RE.match(lines[index])
                if not match:
                    errors.append(f"line {hunk_line}: malformed hunk header: {lines[index]!r}")
                    index += 1
                    break
                old_count = int(match.group(2)) if match.group(2) is not None else 1
                new_count = int(match.group(4)) if match.group(4) is not None else 1
                index += 1
                old_seen = 0
                new_seen = 0
                while index < total and (old_seen < old_count or new_seen < new_count):
                    body = lines[index]
                    if body.startswith(" "):
                        old_seen += 1
                        new_seen += 1
                    elif body.startswith("-"):
                        old_seen += 1
                    elif body.startswith("+"):
                        new_seen += 1
                    elif body == "\\ No newline at end of file":
                        pass
                    else:
                        errors.append(
                            f"line {index + 1}: unexpected line inside hunk started at line {hunk_line}"
                        )
                        break
                    index += 1
                # Trailing "\ No newline at end of file" may immediately follow the final body line.
                if index < total and lines[index] == "\\ No newline at end of file":
                    index += 1
                if old_seen != old_count or new_seen != new_count:
                    errors.append(
                        f"line {hunk_line}: hunk line count mismatch "
                        f"(expected -{old_count}/+{new_count}, got -{old_seen}/+{new_seen})"
                    )
                section_hunks += 1
                hunk_count += 1
            if section_hunks == 0:
                errors.append(f"line {index}: file section has no @@ hunks")
            continue
        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) >= 4:
                for token in (parts[2], parts[3]):
                    _, path_err = _strip_header_path(token, strip)
                    if path_err:
                        errors.append(f"line {index + 1}: {path_err}")
        index += 1

    if file_sections == 0:
        errors.append("patch contains no unified diff file headers ('--- ' / '+++ ')")
    if hunk_count == 0:
        errors.append("patch contains no unified diff hunks ('@@ ... @@')")

    return errors, touched, hunk_count


def _safe_relative_posix(path_str: str) -> Optional[str]:
    if not path_str or "\x00" in path_str or "\\" in path_str:
        return None
    pure = PurePosixPath(path_str)
    if pure.is_absolute() or ".." in pure.parts:
        return None
    normalized = pure.as_posix()
    return normalized if normalized == path_str else None


def check_patches(
    root: Path, lock: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    errors: list[str] = []
    patch_reports: list[dict[str, Any]] = []
    by_target: dict[str, list[dict[str, Any]]] = {}

    git_section = lock.get("git")
    series = lock.get("patchSeries")
    if not isinstance(git_section, Mapping):
        return {"ok": False, "patches": [], "errors": ["missing git section"]}, {}
    if not isinstance(series, list) or not series:
        return {"ok": False, "patches": [], "errors": ["patchSeries must be a non-empty list"]}, {}

    tracked_dirs: dict[str, str] = {}
    for target_name, repo_obj in git_section.items():
        if isinstance(repo_obj, Mapping) and isinstance(repo_obj.get("patchesDir"), str):
            norm_dir = _safe_relative_posix(repo_obj["patchesDir"])
            if norm_dir is None:
                errors.append(f"unsafe patchesDir for git.{target_name}: {repo_obj['patchesDir']!r}")
                continue
            tracked_dirs[target_name] = norm_dir

    seen_files: set[str] = set()
    listed_by_target: dict[str, list[str]] = {name: [] for name in tracked_dirs}

    for idx, entry in enumerate(series):
        if not isinstance(entry, Mapping):
            errors.append(f"patchSeries[{idx}] must be an object")
            continue
        file_rel = entry.get("file")
        target = entry.get("target")
        strip = entry.get("strip", 1)
        if not isinstance(file_rel, str) or _safe_relative_posix(file_rel) is None:
            errors.append(f"patchSeries[{idx}].file is invalid: {file_rel!r}")
            continue
        if not file_rel.endswith(".patch"):
            errors.append(f"patchSeries[{idx}].file must end with .patch: {file_rel!r}")
        if not isinstance(target, str) or target not in tracked_dirs:
            errors.append(f"patchSeries[{idx}].target {target!r} has no patchesDir in git section")
            continue
        if isinstance(strip, bool) or not isinstance(strip, int) or strip < 0 or strip > 4:
            errors.append(f"patchSeries[{idx}].strip must be an integer in 0..4")
            continue
        patches_dir_rel = tracked_dirs[target]
        if not file_rel.startswith(patches_dir_rel + "/"):
            errors.append(
                f"patchSeries[{idx}].file {file_rel!r} is outside patchesDir {patches_dir_rel!r}"
            )
            continue
        if file_rel in seen_files:
            errors.append(f"duplicate patch entry in patchSeries: {file_rel}")
            continue
        seen_files.add(file_rel)
        listed_by_target[target].append(file_rel)

        full_path = root / file_rel
        try:
            st = full_path.lstat()
        except FileNotFoundError:
            errors.append(f"listed patch does not exist: {file_rel}")
            patch_reports.append({"file": file_rel, "target": target, "ok": False, "errors": ["missing"]})
            continue
        except OSError as exc:
            errors.append(f"cannot stat patch {file_rel}: {exc}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            errors.append(f"patch must be a regular non-symlink file: {file_rel}")
            continue

        patch_errors, touched, hunks = validate_unified_diff(full_path, strip=strip)
        if patch_errors:
            for err in patch_errors:
                errors.append(f"{file_rel}: {err}")
        record = {
            "file": file_rel,
            "target": target,
            "strip": strip,
            "hunks": hunks,
            "touchedFiles": touched,
            "ok": not patch_errors,
            "errors": patch_errors,
        }
        patch_reports.append(record)
        by_target.setdefault(target, []).append(record)

    # Check every tracked patchesDir for unlisted/orphaned .patch files and lexicographical order.
    for target_name, patches_dir_rel in sorted(tracked_dirs.items()):
        patches_dir = root / patches_dir_rel
        if not patches_dir.is_dir():
            errors.append(f"patchesDir does not exist for git.{target_name}: {patches_dir_rel}")
            continue
        on_disk = sorted(
            path.relative_to(root).as_posix()
            for path in patches_dir.rglob("*.patch")
        )
        listed = listed_by_target.get(target_name, [])
        unlisted = sorted(set(on_disk) - set(listed))
        if unlisted:
            for item in unlisted:
                errors.append(f"unlisted patch file in {patches_dir_rel}: {item}")
        if listed and listed != sorted(listed):
            errors.append(
                f"patchSeries order for {target_name} does not match lexicographical order "
                f"applied by scripts/fetch-keymint-deps.sh: {listed} != {sorted(listed)}"
            )

    return {
        "ok": not errors,
        "patches": patch_reports,
        "errors": errors,
    }, by_target


def check_apply(
    root: Path,
    lock: Mapping[str, Any],
    by_target: Mapping[str, list[dict[str, Any]]],
    *,
    require_apply: bool,
) -> dict[str, Any]:
    git_section = lock.get("git")
    if not isinstance(git_section, Mapping):
        return {"ok": False, "status": "error", "errors": ["missing git section"], "targets": []}

    errors: list[str] = []
    target_results: list[dict[str, Any]] = []
    env = _isolated_git_env()

    for target_name, patches in sorted(by_target.items()):
        repo_obj = git_section.get(target_name)
        if not isinstance(repo_obj, Mapping):
            continue
        expected_rev = str(repo_obj.get("rev") or "")
        checkout_rel = f"native/xenoid-keymint/.deps/{target_name}"
        checkout = root / checkout_rel
        if not checkout.exists():
            if require_apply:
                errors.append(f"{target_name}: dependency checkout absent at {checkout_rel}")
                target_results.append(
                    {
                        "target": target_name,
                        "status": "missing",
                        "ok": False,
                        "note": "dependency checkout not fetched yet",
                    }
                )
            else:
                target_results.append(
                    {
                        "target": target_name,
                        "status": "skipped",
                        "ok": True,
                        "note": "dependency checkout not fetched yet",
                    }
                )
            continue

        if checkout.is_symlink() or not checkout.is_dir():
            errors.append(f"{target_name}: invalid dependency directory: {checkout_rel}")
            target_results.append({"target": target_name, "status": "error", "ok": False})
            continue

        touched_files: list[str] = []
        for item in patches:
            for rel in item.get("touchedFiles", []):
                if rel not in touched_files:
                    touched_files.append(rel)

        git_dir = checkout / ".git"
        is_git_repo = git_dir.is_dir() and not git_dir.is_symlink()

        if is_git_repo:
            rev_proc = subprocess.run(
                [
                    "git",
                    "--no-optional-locks",
                    "-C",
                    str(checkout),
                    "--git-dir=.git",
                    "rev-parse",
                    "HEAD",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                check=False,
            )
            if rev_proc.returncode != 0:
                msg = rev_proc.stderr.decode("utf-8", "replace").strip()
                errors.append(f"{target_name}: failed to read HEAD: {msg}")
                target_results.append({"target": target_name, "status": "error", "ok": False})
                continue
            actual_rev = rev_proc.stdout.decode("utf-8", "replace").strip()
            if expected_rev and actual_rev != expected_rev:
                errors.append(
                    f"{target_name}: checkout HEAD {actual_rev} != pinned rev {expected_rev}"
                )
                target_results.append(
                    {
                        "target": target_name,
                        "status": "rev_mismatch",
                        "ok": False,
                        "head": actual_rev,
                        "expected": expected_rev,
                    }
                )
                continue

        # Stage a clean scratch tree of touched files at the pinned revision so
        # we never mutate .deps/<target> (which already has patches applied by
        # fetch-keymint-deps.sh) and can verify sequential git apply --check.
        applied_files: list[str] = []
        target_errors: list[str] = []
        with tempfile.TemporaryDirectory(prefix=f"xenoid-patch-check-{target_name}-") as tmp:
            scratch = Path(tmp)
            for rel in touched_files:
                dest = scratch / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                if is_git_repo:
                    show_proc = subprocess.run(
                        [
                            "git",
                            "--no-optional-locks",
                            "--git-dir",
                            str(git_dir),
                            "show",
                            f"{expected_rev}:{rel}",
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                        check=False,
                    )
                    if show_proc.returncode != 0:
                        msg = show_proc.stderr.decode("utf-8", "replace").strip()
                        target_errors.append(
                            f"failed to extract {rel} at {expected_rev}: {msg}"
                        )
                        continue
                    dest.write_bytes(show_proc.stdout)
                else:
                    src = checkout / rel
                    if not src.is_file():
                        target_errors.append(f"missing clean target file: {rel}")
                        continue
                    shutil.copyfile(src, dest)

            if not target_errors:
                for item in patches:
                    patch_file = root / item["file"]
                    strip = int(item.get("strip", 1))
                    check_proc = subprocess.run(
                        [
                            "git",
                            "apply",
                            "--check",
                            f"-p{strip}",
                            str(patch_file),
                        ],
                        cwd=str(scratch),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                        check=False,
                    )
                    if check_proc.returncode != 0:
                        msg = check_proc.stderr.decode("utf-8", "replace").strip()
                        target_errors.append(
                            f"git apply --check failed for {item['file']}: {msg}"
                        )
                        break
                    apply_proc = subprocess.run(
                        [
                            "git",
                            "apply",
                            f"-p{strip}",
                            str(patch_file),
                        ],
                        cwd=str(scratch),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                        check=False,
                    )
                    if apply_proc.returncode != 0:
                        msg = apply_proc.stderr.decode("utf-8", "replace").strip()
                        target_errors.append(
                            f"git apply failed for {item['file']}: {msg}"
                        )
                        break
                    applied_files.append(item["file"])

        if target_errors:
            for err in target_errors:
                errors.append(f"{target_name}: {err}")
            target_results.append(
                {
                    "target": target_name,
                    "status": "failed",
                    "ok": False,
                    "applied": applied_files,
                    "errors": target_errors,
                }
            )
        else:
            target_results.append(
                {
                    "target": target_name,
                    "status": "applied",
                    "ok": True,
                    "rev": expected_rev,
                    "mode": "git-rev" if is_git_repo else "clean-copy",
                    "applied": applied_files,
                }
            )

    statuses = {item["status"] for item in target_results}
    if errors:
        overall_status = "failed"
    elif statuses == {"skipped"} or not target_results:
        overall_status = "skipped"
    elif "skipped" in statuses:
        overall_status = "partial"
    else:
        overall_status = "applied"

    return {
        "ok": not errors,
        "status": overall_status,
        "targets": target_results,
        "errors": errors,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify sources.lock pins and KeyMint patch series integrity."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (default: auto-detected).",
    )
    parser.add_argument(
        "--lock",
        type=Path,
        default=None,
        help="Path to sources.lock (default: <root>/sources.lock).",
    )
    parser.add_argument(
        "--check-lock",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Cross-check sources.lock against authoritative repo files (default: enabled).",
    )
    parser.add_argument(
        "--check-patches",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Verify patchSeries inventory and unified diff structure (default: enabled).",
    )
    parser.add_argument(
        "--apply-if-present",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Run git apply --check when .deps/<target> is present (default: enabled).",
    )
    parser.add_argument(
        "--require-apply",
        action="store_true",
        default=False,
        help="Fail if .deps/<target> is absent (implies --apply-if-present).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output.",
    )
    return parser


def _display_lock_path(root: Path, lock_path: Path) -> str:
    try:
        return lock_path.relative_to(root).as_posix()
    except ValueError:
        return lock_path.name


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = args.root.resolve()
    lock_path = (args.lock if args.lock is not None else root / "sources.lock").resolve()
    lock_label = _display_lock_path(root, lock_path)

    lock_data, load_errors = load_sources_lock(lock_path)
    if lock_data is None or load_errors:
        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "ok": False,
            "lockFile": lock_label,
            "errors": load_errors,
            "lockCheck": None,
            "patchCheck": None,
            "applyCheck": None,
        }
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            for err in load_errors:
                print(f"ERROR: {err}", file=sys.stderr)
        return 1

    lock_result: Optional[dict[str, Any]] = None
    if args.check_lock:
        lock_result = check_lock(root, lock_data)

    patch_result: Optional[dict[str, Any]] = None
    by_target: dict[str, list[dict[str, Any]]] = {}
    need_patches = args.check_patches or args.apply_if_present or args.require_apply
    if need_patches:
        patch_result, by_target = check_patches(root, lock_data)
        if not args.check_patches:
            patch_result = None

    apply_result: Optional[dict[str, Any]] = None
    if args.apply_if_present or args.require_apply:
        apply_result = check_apply(
            root,
            lock_data,
            by_target,
            require_apply=bool(args.require_apply),
        )

    ok = True
    if lock_result is not None and not lock_result["ok"]:
        ok = False
    if patch_result is not None and not patch_result["ok"]:
        ok = False
    if apply_result is not None and not apply_result["ok"]:
        ok = False

    report = {
        "schema": REPORT_SCHEMA,
        "ok": ok,
        "lockFile": lock_label,
        "errors": [],
        "lockCheck": lock_result,
        "patchCheck": patch_result,
        "applyCheck": apply_result,
    }

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        if ok:
            patch_count = len(patch_result["patches"]) if patch_result else 0
            apply_status = apply_result["status"] if apply_result else "disabled"
            print(
                f"OK: sources.lock verified (patches={patch_count}, apply={apply_status})"
            )
        else:
            if lock_result:
                for drift in lock_result["drifts"]:
                    print(
                        f"DRIFT [{drift['source']}] {drift['field']}: "
                        f"lock={drift['lock']!r} != actual={drift['actual']!r}",
                        file=sys.stderr,
                    )
                for err in lock_result["errors"]:
                    print(f"LOCK ERROR: {err}", file=sys.stderr)
            if patch_result:
                for err in patch_result["errors"]:
                    print(f"PATCH ERROR: {err}", file=sys.stderr)
            if apply_result:
                for err in apply_result["errors"]:
                    print(f"APPLY ERROR: {err}", file=sys.stderr)

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
