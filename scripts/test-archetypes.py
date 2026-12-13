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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.archetypes import (
    BUILTIN_ARCHETYPE_IDS,
    DEFAULT_ARCHETYPE,
    ArchetypeError,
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
    require(tuple(ids[:4]) == BUILTIN_ARCHETYPE_IDS, f"unexpected builtin order: {ids}")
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

    # Verify cellular carriers.json has at least one compatible band for every country across all 4 archetypes
    carriers = json.loads((ROOT / "data/cellular/carriers.json").read_text(encoding="utf-8"))
    countries = carriers.get("countries") or {}
    for arch in (p6p, p6, p7, p7p):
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
                str(ROOT / "scripts/patch-runtime-props.py"),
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

    # Ensure object.__new__ fast path in backend._observe_desired_runtime_image carries archetype
    backend_src = (ROOT / "src/xenoid/backend.py").read_text(encoding="utf-8")
    require("builder.archetype = _runtime_archetype(self).archetype_id" in backend_src, "missing archetype on fast-path builder")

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


def main() -> int:
    cases = [
        test_builtin_catalog_and_aliases,
        test_instance_init_and_tac_isolation,
        test_patch_runtime_props_per_archetype,
        test_runtime_image_context_hash_distinct_per_archetype,
    ]
    for fn in cases:
        fn()
    print(json.dumps({"ok": True, "suite": "test-archetypes", "cases": [c.__name__ for c in cases]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
