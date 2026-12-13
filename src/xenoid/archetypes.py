"""Authoritative multi-device archetype catalog and validators."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Mapping, Optional

DEFAULT_ARCHETYPE = "pixel-6-pro"
ARCHETYPE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_TAC_RE = re.compile(r"^[0-9]{8}$")
_OUI_RE = re.compile(r"^[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$")
_KERNEL_TEXT_RE = re.compile(r"^[A-Za-z0-9._+#:(),/@ -]{1,64}$")

ARCHETYPE_ALIASES: dict[str, str] = {
    "pixel-6-pro": "pixel-6-pro",
    "raven": "pixel-6-pro",
    "pixel-6": "pixel-6",
    "oriole": "pixel-6",
    "pixel-7": "pixel-7",
    "panther": "pixel-7",
    "pixel-7-pro": "pixel-7-pro",
    "cheetah": "pixel-7-pro",
}

BUILTIN_ARCHETYPE_IDS = (
    "pixel-6-pro",
    "pixel-6",
    "pixel-7",
    "pixel-7-pro",
)


class ArchetypeError(ValueError):
    """Stable error for invalid or unknown device archetypes."""

    def __init__(self, code: str, message: Optional[str] = None) -> None:
        self.code = code
        super().__init__(message or code)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": False, "error": self.code, "message": str(self)}


@dataclass(frozen=True)
class DeviceArchetype:
    archetype_id: str
    path: Path
    profile: dict[str, Any]
    model: str
    device: str
    hardware: str
    platform: str
    sku: str
    soc_model: str
    gpu_renderer: str
    kernel_release: str
    kernel_version: str
    imei_tac: str
    bluetooth_oui: str
    lte_bands: tuple[int, ...]
    display_width: int
    display_height: int
    display_dpi: int
    display_refresh_hz: int
    memory_gib: int
    first_api_level: int

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.archetype_id,
            "codename": self.device,
            "model": self.model,
            "hardware": self.hardware,
            "platform": self.platform,
            "sku": self.sku,
            "soc": self.soc_model,
            "gpu": self.gpu_renderer,
            "display": f"{self.display_width}x{self.display_height}@{self.display_refresh_hz}Hz ({self.display_dpi}dpi)",
            "memoryGiB": self.memory_gib,
            "firstApiLevel": self.first_api_level,
            "imeiTac": self.imei_tac,
            "bluetoothOui": self.bluetooth_oui,
            "kernelRelease": self.kernel_release,
            "fingerprint": self.profile["build"]["fingerprint"],
        }


def normalize_archetype_id(name: Optional[str]) -> str:
    if name is None or not str(name).strip():
        return DEFAULT_ARCHETYPE
    raw = str(name).strip().lower()
    if raw in ARCHETYPE_ALIASES:
        return ARCHETYPE_ALIASES[raw]
    if not ARCHETYPE_ID_RE.fullmatch(raw):
        raise ArchetypeError("archetype_invalid", f"invalid archetype identifier: {name}")
    return raw


def archetypes_dir(project_root: Path) -> Path:
    return project_root / "data" / "archetypes"


def resolve_archetype_path(name: Optional[str], project_root: Path) -> Path:
    archetype_id = normalize_archetype_id(name)
    candidate = archetypes_dir(project_root) / f"{archetype_id}.json"
    if candidate.is_file():
        return candidate
    if archetype_id == DEFAULT_ARCHETYPE:
        fallback = project_root / "examples" / "fingerprints" / "pixel-raven-android13.json"
        if fallback.is_file():
            return fallback
    raise ArchetypeError("archetype_not_found", f"unknown device archetype: {archetype_id}")


def validate_archetype_document(document: Mapping[str, Any], *, expected_id: Optional[str] = None) -> dict[str, Any]:
    if not isinstance(document, Mapping) or document.get("schema") != "dev.xenoid.fingerprint/v1":
        raise ArchetypeError("archetype_invalid", "archetype must use schema dev.xenoid.fingerprint/v1")
    archetype_id = str(document.get("archetype") or expected_id or DEFAULT_ARCHETYPE)
    if expected_id and archetype_id != expected_id:
        raise ArchetypeError("archetype_invalid", f"archetype id mismatch: {archetype_id} != {expected_id}")
    build = document.get("build")
    if not isinstance(build, Mapping):
        raise ArchetypeError("archetype_invalid", "build section required")
    for key in ("brand", "manufacturer", "model", "device", "product", "hardware", "platform", "sku", "fingerprint", "soc_model", "first_api_level"):
        val = build.get(key)
        if not isinstance(val, str) or not val:
            raise ArchetypeError("archetype_invalid", f"build.{key} required")
    kernel = document.get("kernel")
    if kernel is not None:
        if not isinstance(kernel, Mapping):
            raise ArchetypeError("archetype_invalid", "kernel section must be an object")
        for kfield in ("release", "version"):
            kval = kernel.get(kfield)
            if kval is not None and (not isinstance(kval, str) or not _KERNEL_TEXT_RE.fullmatch(kval)):
                raise ArchetypeError("archetype_invalid", f"invalid kernel.{kfield}")
    gpu = document.get("gpu")
    if gpu is not None and not isinstance(gpu, Mapping):
        raise ArchetypeError("archetype_invalid", "gpu section must be an object")
    radio = document.get("radio")
    if isinstance(radio, Mapping):
        tac = str(radio.get("imeiTac") or "")
        oui = str(radio.get("bluetoothOui") or "").upper()
        if not _TAC_RE.fullmatch(tac):
            raise ArchetypeError("archetype_invalid", f"invalid radio.imeiTac: {tac}")
        if not _OUI_RE.fullmatch(oui):
            raise ArchetypeError("archetype_invalid", f"invalid radio.bluetoothOui: {oui}")
        bands = radio.get("lteBands")
        if not isinstance(bands, list) or not bands or not all(isinstance(b, int) and b > 0 for b in bands):
            raise ArchetypeError("archetype_invalid", "radio.lteBands must be non-empty int list")
    display = document.get("display")
    if not isinstance(display, Mapping):
        raise ArchetypeError("archetype_invalid", "display section required")
    if int(display.get("defaultRefreshRateHz") or 0) not in (60, 90, 120):
        raise ArchetypeError("archetype_invalid", "unsupported display.defaultRefreshRateHz")
    memory = document.get("memory")
    if not isinstance(memory, Mapping) or int(memory.get("totalBytes") or 0) <= 0:
        raise ArchetypeError("archetype_invalid", "memory.totalBytes required")
    return dict(document)


def load_archetype(name: Optional[str], project_root: Path) -> DeviceArchetype:
    archetype_id = normalize_archetype_id(name)
    path = resolve_archetype_path(archetype_id, project_root)
    raw = json.loads(path.read_text(encoding="utf-8"))
    doc = validate_archetype_document(raw, expected_id=archetype_id if "archetype" in raw else None)
    build = doc["build"]
    kernel = doc.get("kernel") or {}
    gpu = doc.get("gpu") or {}
    radio = doc.get("radio") or {}
    display = doc["display"]
    memory = doc["memory"]
    return DeviceArchetype(
        archetype_id=archetype_id,
        path=path,
        profile=doc,
        model=str(build["model"]),
        device=str(build["device"]),
        hardware=str(build["hardware"]),
        platform=str(build["platform"]),
        sku=str(build["sku"]),
        soc_model=str(build["soc_model"]),
        gpu_renderer=str(gpu.get("renderer") or "Mali-G78"),
        kernel_release=str(kernel.get("release") or "5.10.107-android13-4-00001-g6f2c7c7f0f0e-ab9012097"),
        kernel_version=str(kernel.get("version") or "#1 SMP PREEMPT Wed Oct 5 04:00:00 UTC 2022"),
        imei_tac=str(radio.get("imeiTac") or "35180461"),
        bluetooth_oui=str(radio.get("bluetoothOui") or "F4:F5:E8").upper(),
        lte_bands=tuple(int(b) for b in (radio.get("lteBands") or (1, 2, 3, 4, 5, 7, 8, 12, 13, 14, 17, 18, 19, 20, 25, 26, 28, 29, 30, 32, 38, 39, 40, 41, 42, 46, 48, 66, 71))),
        display_width=int(display["width"]),
        display_height=int(display["height"]),
        display_dpi=int(display["densityDpi"]),
        display_refresh_hz=int(display["defaultRefreshRateHz"]),
        memory_gib=max(1, round(int(memory["totalBytes"]) / (1024 ** 3))),
        first_api_level=int(build["first_api_level"]),
    )


def list_archetypes(project_root: Path) -> list[DeviceArchetype]:
    directory = archetypes_dir(project_root)
    if not directory.is_dir():
        return [load_archetype(DEFAULT_ARCHETYPE, project_root)]
    seen: list[str] = []
    for builtin in BUILTIN_ARCHETYPE_IDS:
        if (directory / f"{builtin}.json").is_file():
            seen.append(builtin)
    for child in sorted(directory.glob("*.json")):
        if child.stem not in seen and ARCHETYPE_ID_RE.fullmatch(child.stem):
            seen.append(child.stem)
    return [load_archetype(item, project_root) for item in seen]
