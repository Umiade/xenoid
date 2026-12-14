#!/usr/bin/env python3
"""Runtime-free contract tests for multi-device archetypes (Route A)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.archetypes import (
    BUILTIN_ARCHETYPE_IDS,
    DEFAULT_ARCHETYPE,
    ArchetypeError,
    host_isa_compatible,
    list_archetypes,
    load_archetype,
    normalize_archetype_id,
)
from xenoid.config import initialize_instance, resolve_instance
from xenoid.device_identity import DeviceIdentityStore, _valid_imei, generate_stable_target
from xenoid.runtime_image import RuntimeImageBuilder


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def test_builtin_catalog_and_aliases() -> None:
    items = list_archetypes(ROOT)
    ids = [item.archetype_id for item in items]
    require(tuple(ids[:len(BUILTIN_ARCHETYPE_IDS)]) == BUILTIN_ARCHETYPE_IDS, f"unexpected builtin order: {ids}")
    require(len(items) >= 14, f"expected 14 archetypes, got {len(items)}")
    require(normalize_archetype_id("spacewar") == "nothing-phone-1", "spacewar alias failed")
    require(normalize_archetype_id("fp5") == "fairphone-5", "fp5 alias failed")
    require(normalize_archetype_id("pdx246") == "xperia-10-vi", "pdx246 alias failed")
    require(normalize_archetype_id("husky") == "pixel-8-pro-a15", "husky alias failed")
    require(normalize_archetype_id("caiman") == "pixel-9-pro-a16", "caiman alias failed")
    require(normalize_archetype_id("raven") == "pixel-6-pro", "raven alias failed")
    require(normalize_archetype_id("oriole") == "pixel-6", "oriole alias failed")
    require(normalize_archetype_id("panther") == "pixel-7", "panther alias failed")
    require(normalize_archetype_id("cheetah") == "pixel-7-pro", "cheetah alias failed")
    require(normalize_archetype_id(None) == DEFAULT_ARCHETYPE, "None default failed")

    # Verify authentic Tensor G1 vs G2 physical distinctions
    p6p = load_archetype("pixel-6-pro", ROOT)
    p6 = load_archetype("pixel-6", ROOT)
    p7 = load_archetype("pixel-7", ROOT)
    p7p = load_archetype("pixel-7-pro", ROOT)

    require(p6p.platform == "gs101" and p6p.soc_model == "Tensor" and p6p.gpu_renderer == "Mali-G78", "p6p mismatch")
    require(p6.display_width == 1080 and p6.display_refresh_hz == 90 and p6.memory_gib == 8, "p6 mismatch")
    require(p7.platform == "gs201" and p7.soc_model == "GS201" and p7.gpu_renderer == "Mali-G710", "p7 mismatch")
    require(p7.first_api_level == 33 and p7.display_refresh_hz == 90 and p7.memory_gib == 8, "p7 specs mismatch")
    require(p7p.platform == "gs201" and p7p.soc_model == "GS201" and p7p.gpu_renderer == "Mali-G710", "p7p mismatch")
    require(p7p.display_width == 1440 and p7p.display_refresh_hz == 120 and p7p.memory_gib == 12, "p7p specs mismatch")
    require(len({p6p.imei_tac, p6.imei_tac, p7.imei_tac, p7p.imei_tac}) == 4, "TACs must be model-unique")
    require(len({p6p.bluetooth_oui, p6.bluetooth_oui, p7.bluetooth_oui, p7p.bluetooth_oui}) == 4, "OUIs must be model-unique")

    # Verify Vulkan driver IDs (Khronos spec: Qualcomm=8, ARM=9) & OS/SoC/ISA across all 14 archetypes
    for arch in items:
        gpu = arch.profile.get("gpu") or {}
        if arch.soc_family == "qcom_sm":
            require(gpu.get("vkDriverId") == "8", f"{arch.archetype_id} Qualcomm vkDriverId must be 8")
            require(gpu.get("vkVendorId") == "0x5143", f"{arch.archetype_id} Qualcomm vkVendorId must be 0x5143")
            require(arch.profile["storage"]["mountSource"].endswith("1d84000.ufshc/by-name/userdata"), f"{arch.archetype_id} bad qcom UFS path")
        else:
            require(gpu.get("vkDriverId") == "9", f"{arch.archetype_id} ARM vkDriverId must be 9")
            require(gpu.get("vkVendorId") == "0x13B5", f"{arch.archetype_id} ARM vkVendorId must be 0x13B5")

    p7p15 = load_archetype("pixel-7-pro-a15", ROOT)
    p7p16 = load_archetype("pixel-7-pro-a16", ROOT)
    np1 = load_archetype("nothing-phone-1", ROOT)
    xp10 = load_archetype("xperia-10-vi", ROOT)
    p8p = load_archetype("pixel-8-pro-a15", ROOT)
    p9p = load_archetype("pixel-9-pro-a16", ROOT)
    require(p7p15.api_level == 35 and p7p15.android_release == "15" and p7p15.first_api_level == 33, "p7p15 mismatch")
    require(p7p16.api_level == 36 and p7p16.android_release == "16" and p7p16.base_image.endswith("16.0.0_64only-latest"), "p7p16 mismatch")
    require(np1.soc_family == "qcom_sm" and np1.api_level == 35 and "Adreno" in np1.gpu_renderer, "np1 mismatch")
    require(xp10.soc_family == "qcom_sm" and xp10.api_level == 36 and xp10.display_refresh_hz == 60, "xp10 mismatch")
    require(p8p.isa_level == "armv9" and len(p8p.profile["cpu"]["cores"]) == 9, "p8p 9-core armv9 mismatch")
    require(p9p.isa_level == "armv9" and p9p.memory_gib == 16 and p9p.api_level == 36, "p9p mismatch")
    if sys.platform == "darwin":
        require(host_isa_compatible(p7p15) is True and host_isa_compatible(np1) is True, "armv8.2 must be compatible on macOS")
        require(host_isa_compatible(p8p) is False and host_isa_compatible(p9p) is False, "armv9 must fail-closed on macOS")

    # Verify cellular carriers.json has at least one compatible band for every country across ALL 14 archetypes
    carriers = json.loads((ROOT / "data/cellular/carriers.json").read_text(encoding="utf-8"))
    countries = carriers.get("countries") or {}
    for arch in items:
        bands = set(arch.lte_bands)
        for iso, entry in countries.items():
            for op in entry.get("operators") or []:
                op_bands = set(op.get("lteBands") or [])
                if op_bands:
                    require(bool(op_bands & bands), f"{arch.archetype_id} incompatible with {iso} {op.get('name')}")

    try:
        load_archetype("../evil", ROOT)
    except ArchetypeError:
        pass
    else:
        raise AssertionError("path traversal archetype accepted")


def test_instance_init_and_tac_isolation() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-arch-init-") as td:
        home = Path(td) / "home"
        state_home = home / ".xenoid"
        project = Path(td) / "proj"
        (project / "src" / "xenoid").mkdir(parents=True)
        (project / "data" / "archetypes").mkdir(parents=True)
        for arch_id in BUILTIN_ARCHETYPE_IDS:
            src = ROOT / "data" / "archetypes" / f"{arch_id}.json"
            (project / "data" / "archetypes" / f"{arch_id}.json").write_text(
                src.read_text(encoding="utf-8"), encoding="utf-8"
            )
        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(project)}):
            ctx_p7, cfg_p7, _ = initialize_instance(
                "phone-p7",
                project_root=project,
                state_home=state_home,
                overrides={"device_archetype": "pixel-7", "display_refresh_hz": 90},
            )
            require(cfg_p7.device_archetype == "pixel-7", "archetype not persisted")
            require(cfg_p7.display_refresh_hz == 90, "90Hz not persisted")
            id_state = DeviceIdentityStore(ctx_p7).load()
            require(id_state is not None, "identity missing")
            imei = id_state["stable"]["imei"]
            require(imei.startswith("35486178") and _valid_imei(imei), f"pixel-7 TAC mismatch: {imei}")

            rotated = generate_stable_target(id_state["stable"], imei_tac="35486178")
            require(rotated["imei"].startswith("35486178") and rotated["imei"] != imei, "rotated TAC mismatch")

            _, reloaded_cfg, _ = resolve_instance("phone-p7", project_root=project, state_home=state_home)
            require(reloaded_cfg.device_archetype == "pixel-7" and reloaded_cfg.display_refresh_hz == 90, "reload mismatch")


def test_patch_runtime_props_per_archetype() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-arch-props-") as td:
        stock = Path(td) / "stock"
        out = Path(td) / "out"
        for rel in (
            "system/build.prop",
            "vendor/build.prop",
            "system/product/etc/build.prop",
            "system/system_ext/etc/build.prop",
            "system/system_dlkm/etc/build.prop",
            "vendor/odm/etc/build.prop",
            "vendor/vendor_dlkm/etc/build.prop",
            "vendor/odm_dlkm/etc/build.prop",
        ):
            p = stock / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ro.sample=1\n", encoding="utf-8")

        subprocess.run(
            [
                sys.executable,
                str(ROOT / "runtime/patchers/patch-runtime-props.py"),
                str(stock),
                str(out),
                "--profile",
                str(ROOT / "data/archetypes/pixel-7.json"),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        sys_prop = (out / "system_build.prop").read_text(encoding="utf-8")
        ven_prop = (out / "vendor_build.prop").read_text(encoding="utf-8")
        require("ro.product.model=Pixel 7" in sys_prop, "missing Pixel 7 model")
        require("persist.sys.display.refresh=90" in sys_prop, "missing 90Hz refresh")
        require("ro.hardware=panther" in ven_prop, "missing panther hardware")
        require("ro.board.platform=gs201" in ven_prop, "missing gs201 platform")
        require("ro.soc.model=GS201" in ven_prop, "missing GS201 soc model")
        require("vendor.rild.libpath=/vendor/lib64/libril-gs201.so" in ven_prop, "missing gs201 rild path")
        require("ro.kernel.version=5.10.107-android13-4-00003-g777901393eee-ab8910922" in ven_prop, "missing panther kernel version")


def test_runtime_image_context_hash_distinct_per_archetype() -> None:
    b_p6p = RuntimeImageBuilder(ROOT, ["docker"], {}, archetype="pixel-6-pro")
    b_p6 = RuntimeImageBuilder(ROOT, ["docker"], {}, archetype="pixel-6")
    b_p7 = RuntimeImageBuilder(ROOT, ["docker"], {}, archetype="pixel-7")
    b_p7p = RuntimeImageBuilder(ROOT, ["docker"], {}, archetype="pixel-7-pro")
    digests = {
        json.dumps(b._context_inputs(), sort_keys=True)
        for b in (b_p6p, b_p6, b_p7, b_p7p)
    }
    require(len(digests) == 4, "runtime image context hashes must be distinct per archetype")

    # Ensure _observe_desired_runtime_image passes archetype via RuntimeImageBuilder(..., read_only=True)
    backend_src = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "src/xenoid/backend").glob("*.py"))
    )
    require("archetype=_runtime_archetype(self).archetype_id" in backend_src, "missing archetype on read-only RuntimeImageBuilder")
    require("object.__new__(RuntimeImageBuilder)" not in backend_src, "legacy object.__new__(RuntimeImageBuilder) should be removed")
    require("object.__new__(ArtifactBuilder)" not in backend_src, "legacy object.__new__(ArtifactBuilder) should be removed")

    # Ensure gzipped seed leaves stay tiny (< 4 KiB base64) so colima ssh argv never hits MAX_ARG_STRLEN
    import base64, io, tarfile
    doc = json.loads((ROOT / "data/archetypes/pixel-7-pro.json").read_text(encoding="utf-8"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        for k, v in doc["gpu"].items():
            raw = (str(v) + "\n").encode("utf-8")
            ti = tarfile.TarInfo(name=f"gpu_{k}")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
    require(len(base64.b64encode(buf.getvalue())) < 4096, "gzipped leaf seed unexpectedly large")


def test_armv9_isa_gating_across_cli_mcp_and_remote() -> None:
    from xenoid import cli, mcp_server, remote_service
    from xenoid.config import InstanceError

    with tempfile.TemporaryDirectory(prefix="xenoid-arch-isa-") as td:
        home = Path(td) / "home"
        state_home = home / ".xenoid"
        project = Path(td) / "proj"
        (project / "src" / "xenoid").mkdir(parents=True)
        (project / "data" / "archetypes").mkdir(parents=True)
        for arch_id in BUILTIN_ARCHETYPE_IDS:
            src = ROOT / "data" / "archetypes" / f"{arch_id}.json"
            (project / "data" / "archetypes" / f"{arch_id}.json").write_text(
                src.read_text(encoding="utf-8"), encoding="utf-8"
            )
        (project / "examples").mkdir(parents=True)
        (project / "examples" / "config-macos-colima.json").write_text(
            (ROOT / "examples" / "config-macos-colima.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(project)}), \
             mock.patch("xenoid.archetypes.host_isa_compatible", side_effect=lambda a: a.isa_level != "armv9"), \
             mock.patch("xenoid.cli.host_isa_compatible", side_effect=lambda a: a.isa_level != "armv9"), \
             mock.patch("xenoid.mcp_server.host_isa_compatible", side_effect=lambda a: a.isa_level != "armv9"):
            # 1. CLI init rejects ARMv9 without --allow-isa-mismatch, succeeds with --allow-isa-mismatch
            parser = cli.build_parser()
            bad_args = parser.parse_args(["--instance", "cli-p8p", "init", "--archetype", "pixel-8-pro-a15"])
            bad_args.project_root = project
            bad_args.instance_name = "cli-p8p"
            try:
                cli.cmd_init(bad_args)
            except InstanceError as exc:
                require(exc.code == "archetype_isa_mismatch", f"unexpected CLI error code: {exc.code}")
            else:
                raise AssertionError("CLI accepted ARMv9 archetype without --allow-isa-mismatch")

            ok_args = parser.parse_args([
                "--instance", "cli-p8p", "init", "--archetype", "pixel-8-pro-a15", "--allow-isa-mismatch",
            ])
            ok_args.project_root = project
            ok_args.instance_name = "cli-p8p"
            with io_suppress():
                rc = cli.cmd_init(ok_args)
            require(rc == 0, f"CLI init with --allow-isa-mismatch failed: {rc}")
            _, cfg_cli, _ = resolve_instance("cli-p8p", project_root=project, state_home=state_home)
            require(cfg_cli.device_archetype == "pixel-8-pro-a15", "CLI archetype mismatch")
            require(cfg_cli.allow_isa_mismatch is True, "CLI allow_isa_mismatch not persisted")
            require(cfg_cli.image == "redroid/redroid:15.0.0_64only-latest", f"CLI image mismatch: {cfg_cli.image}")

            # 2. MCP xenoid_instances rejects ARMv9 without allowIsaMismatch, succeeds with allowIsaMismatch=True
            try:
                mcp_server._call_instances_project_tool(
                    project, {"op": "create", "name": "mcp-p9p", "archetype": "pixel-9-pro-a16"}, state_home=state_home
                )
            except InstanceError as mexc:
                require(mexc.code == "archetype_isa_mismatch", f"unexpected MCP error: {mexc.code}")
            else:
                raise AssertionError("MCP accepted ARMv9 without allowIsaMismatch")

            res_mcp_ok = mcp_server._call_instances_project_tool(
                project,
                {"op": "create", "name": "mcp-p9p", "archetype": "pixel-9-pro-a16", "allowIsaMismatch": True},
                state_home=state_home,
            )
            require(res_mcp_ok.get("ok") is True, f"MCP allowIsaMismatch=True failed: {res_mcp_ok}")
            _, cfg_mcp, _ = resolve_instance("mcp-p9p", project_root=project, state_home=state_home)
            require(cfg_mcp.allow_isa_mismatch is True and cfg_mcp.image.endswith("16.0.0_64only-latest"),
                    "MCP persisted config mismatch")

            # 3. Remote Service rejects ARMv9 without allowIsaMismatch, succeeds with allowIsaMismatch=True
            svc = remote_service.ServiceApplication(project, state_home=state_home)
            grant = remote_service.AccessGrant(
                name="admin-test", scopes=frozenset({"read", "control", "admin"}),
                instance_bindings={"*": "*"}, created_at=1,
            )
            try:
                svc.create_or_clone_instance(grant, {"name": "svc-p8p", "archetype": "pixel-8-pro-a15"})
            except remote_service.ServiceError as sexc:
                require(sexc.code == "archetype_isa_mismatch", f"unexpected remote error: {sexc.code}")
            else:
                raise AssertionError("Remote service accepted ARMv9 without allowIsaMismatch")

            res_svc_ok = svc.create_or_clone_instance(
                grant, {"name": "svc-p8p", "archetype": "pixel-8-pro-a15", "allowIsaMismatch": True}
            )
            require(res_svc_ok.get("ok") is True, f"Remote service allowIsaMismatch=True failed: {res_svc_ok}")


class io_suppress:
    def __enter__(self):
        import io
        self._orig = sys.stdout
        sys.stdout = io.StringIO()
        return self

    def __exit__(self, *exc):
        sys.stdout = self._orig


def main() -> int:
    cases = [
        test_builtin_catalog_and_aliases,
        test_instance_init_and_tac_isolation,
        test_patch_runtime_props_per_archetype,
        test_runtime_image_context_hash_distinct_per_archetype,
        test_armv9_isa_gating_across_cli_mcp_and_remote,
    ]
    for fn in cases:
        fn()
    print(json.dumps({"ok": True, "suite": "test-archetypes", "cases": [c.__name__ for c in cases]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
