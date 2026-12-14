#!/usr/bin/env python3
"""Patch the pinned Android 13 telephony-common legacy HIDL LTE conversion.

Legacy HIDL 1.0/1.1 cell identities carry EARFCN but omit bands and bandwidth,
and their card status has no physical slot mapping. Android 13 also allocates a
SET_DATA_PROFILE request before filtering non-persistent legacy profiles, then
leaks that request when the filtered list is empty. This pinned source-layer
bridge derives the standardized LTE band, supplies the canonical 10 MHz profile
bandwidth, initializes the one legacy slot mapping, and forwards empty legacy
profile lists so the modem can erase old profiles and complete the request.
Modern AIDL/V1_5 conversion is untouched.
"""
from __future__ import annotations

import hashlib
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from xenoid_archive import canonicalize_zip, publish_file_atomic, run_apktool

EXPECTED_JAR_SHA256 = "3751dc61bde64590638904407f03a95c9ebe7078ea964a0133d47137ac794a8e"
KNOWN_JAR_SHA256S = {
    "api33": EXPECTED_JAR_SHA256,
    "api35": "2735ba84ae644d282ddafb0bef4688d1c1a49e58d170e7c9e6b33c110b2818ea",
    "api36": "e70424d99c42904cf0d50d0f7f8e01ed86cf588b703e7fc185f640755d9c408c",
}

OLD_V10 = """    new-array v9, v3, [I

    const v10, 0x7fffffff
"""
OLD_V12 = """    new-array v9, v3, [I

    iget v10, v0, Landroid/hardware/radio/V1_2/CellIdentityLte;->bandwidth:I
"""
OLD_LEGACY_CARD_MAPPING = """    :cond_4
    if-eqz p0, :cond_7
"""
OLD_EMPTY_LEGACY_PROFILE_GUARD = """    :cond_8
    invoke-virtual {v0}, Ljava/util/ArrayList;->isEmpty()Z

    move-result p2

    if-nez p2, :cond_9

    .line 242
"""
EMPTY_LEGACY_PROFILE_CALL = """    :cond_8
    .line 242
"""
LEGACY_CARD_MAPPING = """    :cond_4
    if-nez p0, :xenoid_v15_card_status

    new-instance v1, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;

    invoke-direct {v1}, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;-><init>()V

    const/4 v5, -0x1

    iput v5, v1, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;->mPhysicalSlotIndex:I

    iput v3, v1, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;->mPortIndex:I

    iput-object v1, v0, Lcom/android/internal/telephony/uicc/IccCardStatus;->mSlotPortMapping:Lcom/android/internal/telephony/uicc/IccSlotPortMapping;

    goto :cond_7

    :xenoid_v15_card_status
"""
BRIDGE = """    const/4 v3, 0x1

    new-array v9, v3, [I

    invoke-static {v8}, Landroid/telephony/AccessNetworkUtils;->getOperatingBandForEarfcn(I)I

    move-result v3

    const/4 v4, 0x0

    aput v3, v9, v4

    const-string v4, "persist.xenoid.radio.lte_band"

    const/4 v10, -0x1

    invoke-static {v4, v10}, Landroid/os/SystemProperties;->getInt(Ljava/lang/String;I)I

    move-result v4

    if-ne v3, v4, :xenoid_lte_unavailable

    const-string v4, "persist.xenoid.radio.lte_bandwidth_khz"

    const v10, 0x7fffffff

    invoke-static {v4, v10}, Landroid/os/SystemProperties;->getInt(Ljava/lang/String;I)I

    move-result v10

    const/16 v4, 0x578

    if-eq v10, v4, :xenoid_lte_ready

    const/16 v4, 0xbb8

    if-eq v10, v4, :xenoid_lte_ready

    const/16 v4, 0x1388

    if-eq v10, v4, :xenoid_lte_ready

    const/16 v4, 0x2710

    if-eq v10, v4, :xenoid_lte_ready

    const/16 v4, 0x3a98

    if-eq v10, v4, :xenoid_lte_ready

    const/16 v4, 0x4e20

    if-eq v10, v4, :xenoid_lte_ready

    :xenoid_lte_unavailable
    const/4 v3, 0x0

    new-array v9, v3, [I

    const v10, 0x7fffffff

    :xenoid_lte_ready
"""
BRIDGE_V10 = BRIDGE.replace("xenoid_lte_unavailable", "xenoid_lte_v10_unavailable").replace(
    "xenoid_lte_ready", "xenoid_lte_v10_ready"
)
BRIDGE_V12 = BRIDGE.replace("xenoid_lte_unavailable", "xenoid_lte_v12_unavailable").replace(
    "xenoid_lte_ready", "xenoid_lte_v12_ready"
)


def _render_lte_bridge(
    earfcn_reg: str,
    bands_reg: str,
    bw_reg: str,
    tmp1: str,
    tmp2: str,
    tag: str,
) -> str:
    return f"""    const/4 {tmp1}, 0x1

    new-array {bands_reg}, {tmp1}, [I

    invoke-static {{{earfcn_reg}}}, Landroid/telephony/AccessNetworkUtils;->getOperatingBandForEarfcn(I)I

    move-result {tmp1}

    const/4 {tmp2}, 0x0

    aput {tmp1}, {bands_reg}, {tmp2}

    const-string {tmp2}, "persist.xenoid.radio.lte_band"

    const/4 {bw_reg}, -0x1

    invoke-static {{{tmp2}, {bw_reg}}}, Landroid/os/SystemProperties;->getInt(Ljava/lang/String;I)I

    move-result {tmp2}

    if-ne {tmp1}, {tmp2}, :xenoid_lte_{tag}_unavailable

    const-string {tmp2}, "persist.xenoid.radio.lte_bandwidth_khz"

    const {bw_reg}, 0x7fffffff

    invoke-static {{{tmp2}, {bw_reg}}}, Landroid/os/SystemProperties;->getInt(Ljava/lang/String;I)I

    move-result {bw_reg}

    const/16 {tmp2}, 0x578

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    const/16 {tmp2}, 0xbb8

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    const/16 {tmp2}, 0x1388

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    const/16 {tmp2}, 0x2710

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    const/16 {tmp2}, 0x3a98

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    const/16 {tmp2}, 0x4e20

    if-eq {bw_reg}, {tmp2}, :xenoid_lte_{tag}_ready

    :xenoid_lte_{tag}_unavailable
    const/4 {tmp1}, 0x0

    new-array {bands_reg}, {tmp1}, [I

    const {bw_reg}, 0x7fffffff

    :xenoid_lte_{tag}_ready
"""


# Android 15 (API 35): HIDL V1_0 CellIdentityLte branch was removed upstream;
# V1_2 CellIdentityLte uses earfcn=v5, bands=v6, bandwidth=v7 (v8, v9 free).
OLD_V12_API35 = """    iget v5, v1, Landroid/hardware/radio/V1_0/CellIdentityLte;->earfcn:I

    const/4 v6, 0x0

    new-array v6, v6, [I

    iget v7, p0, Landroid/hardware/radio/V1_2/CellIdentityLte;->bandwidth:I
"""
BRIDGE_V12_API35 = (
    "    iget v5, v1, Landroid/hardware/radio/V1_0/CellIdentityLte;->earfcn:I\n\n"
    + _render_lte_bridge("v5", "v6", "v7", "v8", "v9", "v12")
)

# Android 16 (API 36): V1_2 CellIdentityLte uses earfcn=v4, bands=v5, bandwidth=v6,
# with v7 receiving the V1_0 CellIdentityLte reference from v5 (v8, v9 free).
OLD_V12_API36 = """    iget v4, v5, Landroid/hardware/radio/V1_0/CellIdentityLte;->earfcn:I

    const/4 v6, 0x0

    new-array v6, v6, [I

    move-object v7, v5

    move-object v5, v6

    iget v6, p0, Landroid/hardware/radio/V1_2/CellIdentityLte;->bandwidth:I
"""
BRIDGE_V12_API36 = (
    "    iget v4, v5, Landroid/hardware/radio/V1_0/CellIdentityLte;->earfcn:I\n\n"
    "    move-object v7, v5\n\n"
    + _render_lte_bridge("v4", "v5", "v6", "v8", "v9", "v12")
)

# Android 15 & 16 convertHalCardStatus(Object): IccCardStatus lives in v1,
# port index 0 lives in v3, and v0/v5 are free scratch registers.
OLD_LEGACY_CARD_MAPPING_API35 = """    :cond_4
    if-eqz p0, :cond_7

    .line 4277
    new-instance v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;
"""
OLD_LEGACY_CARD_MAPPING_API36 = OLD_LEGACY_CARD_MAPPING_API35.replace(
    ".line 4277", ".line 4274"
)
LEGACY_CARD_MAPPING_API35_PREFIX = """    :cond_4
    if-nez p0, :xenoid_v15_card_status

    new-instance v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;

    invoke-direct {v0}, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;-><init>()V

    const/4 v5, -0x1

    iput v5, v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;->mPhysicalSlotIndex:I

    iput v3, v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;->mPortIndex:I

    iput-object v0, v1, Lcom/android/internal/telephony/uicc/IccCardStatus;->mSlotPortMapping:Lcom/android/internal/telephony/uicc/IccSlotPortMapping;

    goto :cond_7

    :xenoid_v15_card_status
"""
LEGACY_CARD_MAPPING_API35 = (
    LEGACY_CARD_MAPPING_API35_PREFIX
    + "\n    .line 4277\n    new-instance v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;\n"
)
LEGACY_CARD_MAPPING_API36 = (
    LEGACY_CARD_MAPPING_API35_PREFIX
    + "\n    .line 4274\n    new-instance v0, Lcom/android/internal/telephony/uicc/IccSlotPortMapping;\n"
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _dex_names(jar_path: Path) -> list[str]:
    with zipfile.ZipFile(jar_path) as archive:
        return sorted(
            name
            for name in archive.namelist()
            if name.startswith("classes") and name.endswith(".dex")
        )


def _patch_rilutils(smali: Path) -> str:
    text = smali.read_text()
    # Android 13 layout: V1_0 + V1_2 + A13 card mapping (IccCardStatus in v0).
    if (
        text.count(OLD_V10) == 1
        and text.count(OLD_V12) == 1
        and text.count(OLD_LEGACY_CARD_MAPPING) == 1
        and text.count(OLD_LEGACY_CARD_MAPPING_API35) == 0
        and text.count(OLD_LEGACY_CARD_MAPPING_API36) == 0
    ):
        patched = (
            text.replace(OLD_V10, BRIDGE_V10, 1)
            .replace(OLD_V12, BRIDGE_V12, 1)
            .replace(OLD_LEGACY_CARD_MAPPING, LEGACY_CARD_MAPPING, 1)
        )
        smali.write_text(patched)
        return "api33"

    # Android 15 layout
    if (
        text.count(OLD_V12_API35) == 1
        and text.count(OLD_LEGACY_CARD_MAPPING_API35) == 1
    ):
        patched = text.replace(OLD_V12_API35, BRIDGE_V12_API35, 1).replace(
            OLD_LEGACY_CARD_MAPPING_API35, LEGACY_CARD_MAPPING_API35, 1
        )
        smali.write_text(patched)
        return "api35"

    # Android 16 layout
    if (
        text.count(OLD_V12_API36) == 1
        and text.count(OLD_LEGACY_CARD_MAPPING_API36) == 1
    ):
        patched = text.replace(OLD_V12_API36, BRIDGE_V12_API36, 1).replace(
            OLD_LEGACY_CARD_MAPPING_API36, LEGACY_CARD_MAPPING_API36, 1
        )
        smali.write_text(patched)
        return "api36"

    raise RuntimeError("legacy_radio_conversion_mismatch")


def _patch_radio_data_proxy(profile_smali: Path, variant: str) -> None:
    profile_text = profile_smali.read_text()
    if variant == "api33":
        if profile_text.count(OLD_EMPTY_LEGACY_PROFILE_GUARD) != 1:
            raise RuntimeError("legacy_empty_profile_guard_mismatch")
        profile_smali.write_text(
            profile_text.replace(OLD_EMPTY_LEGACY_PROFILE_GUARD, EMPTY_LEGACY_PROFILE_CALL, 1)
        )
        return

    # Android 15+ removed HIDL Radio < 1.4 and already forwards setDataProfile_1_4
    # unconditionally without an isEmpty() guard. Verify that structural contract.
    if profile_text.count(OLD_EMPTY_LEGACY_PROFILE_GUARD) == 1:
        profile_smali.write_text(
            profile_text.replace(OLD_EMPTY_LEGACY_PROFILE_GUARD, EMPTY_LEGACY_PROFILE_CALL, 1)
        )
        return
    if (
        "Landroid/hardware/radio/V1_4/IRadio;->setDataProfile_1_4(" not in profile_text
        or "isPersistent()Z" in profile_text
    ):
        raise RuntimeError("legacy_empty_profile_guard_mismatch")


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {Path(sys.argv[0]).name} INPUT_JAR OUTPUT_JAR", file=sys.stderr)
        return 2
    source = Path(sys.argv[1]).resolve()
    destination = Path(sys.argv[2]).resolve()
    if not source.is_file():
        raise RuntimeError("telephony_common_missing_input")
    input_dex_names = _dex_names(source)
    if not input_dex_names:
        raise RuntimeError("telephony_common_dex_layout_mismatch")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="xenoid-telephony-") as directory:
        work = Path(directory)
        decoded = work / "decoded"
        staged = work / "telephony-common.apktool.jar"
        canonical = work / "telephony-common.canonical.jar"
        run_apktool(["d", "-f", "-o", str(decoded), str(source)])
        matches = list(decoded.glob("smali*/com/android/internal/telephony/RILUtils.smali"))
        if len(matches) != 1:
            raise RuntimeError("rilutils_smali_layout_mismatch")
        variant = _patch_rilutils(matches[0])

        profile_matches = list(
            decoded.glob("smali*/com/android/internal/telephony/RadioDataProxy.smali")
        )
        if len(profile_matches) != 1:
            raise RuntimeError("radio_data_proxy_smali_layout_mismatch")
        _patch_radio_data_proxy(profile_matches[0], variant)

        run_apktool(["b", "-f", "-o", str(staged), str(decoded)])
        canonicalize_zip(staged, canonical)
        with zipfile.ZipFile(canonical) as archive:
            output_dex_names = sorted(
                name
                for name in archive.namelist()
                if name.startswith("classes") and name.endswith(".dex")
            )
            if not output_dex_names or len(output_dex_names) < len(input_dex_names):
                raise RuntimeError("patched_telephony_dex_layout_mismatch")
            dex_blobs = [archive.read(name) for name in output_dex_names]
            dex = b"".join(dex_blobs)
        earfcn_count = sum(blob.count(b"getOperatingBandForEarfcn") for blob in dex_blobs)
        if (
            earfcn_count < 1
            or (len(dex_blobs) == 1 and earfcn_count != 1)
            or b"AccessNetworkUtils" not in dex
            or b"persist.xenoid.radio.lte_band" not in dex
            or b"persist.xenoid.radio.lte_bandwidth_khz" not in dex
        ):
            raise RuntimeError("patched_telephony_verification_failed")
        publish_file_atomic(canonical, destination)
    print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
