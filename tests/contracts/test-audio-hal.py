#!/usr/bin/env python3
"""Seconds-long legacy audio HAL consumer tests; never starts Android or Docker."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "runtime/redroid/audio_policy_configuration.xml"
CODECS = ROOT / "runtime/redroid/media_codecs_raven.xml"
INCLUDES = {
    "r_submix_audio_policy_configuration.xml",
    "audio_policy_volumes.xml",
    "default_volume_tables.xml",
    "surround_sound_configuration_5_0.xml",
}
EXPECTED_CODECS = {
    "c2.android.avc.encoder": ("Encoders", "video/avc"),
    "c2.android.avc.decoder": ("Decoders", "video/avc"),
    "c2.android.hevc.decoder": ("Decoders", "video/hevc"),
    "c2.android.vp9.decoder": ("Decoders", "video/x-vnd.on2.vp9"),
    "c2.android.aac.encoder": ("Encoders", "audio/mp4a-latm"),
    "c2.android.aac.decoder": ("Decoders", "audio/mp4a-latm"),
    "c2.android.opus.encoder": ("Encoders", "audio/opus"),
    "c2.android.opus.decoder": ("Decoders", "audio/opus"),
}


def xml_contract(base_root: Path | None) -> None:
    policy = ET.parse(POLICY).getroot()
    assert policy.tag == "audioPolicyConfiguration" and policy.attrib["version"] == "7.0"
    primary = policy.find("./modules/module")
    assert primary is not None and primary.attrib == {"name": "primary", "halVersion": "2.0"}
    mixes = {node.attrib["name"]: node for node in primary.findall("./mixPorts/mixPort")}
    devices = {node.attrib["tagName"]: node for node in primary.findall("./devicePorts/devicePort")}
    assert set(mixes) == {"primary output", "primary input"}
    assert set(devices) == {"Speaker", "Built-In Mic"}
    expected_profiles = {
        "primary output": ({48000}, {"AUDIO_CHANNEL_OUT_STEREO"}),
        "Speaker": ({48000}, {"AUDIO_CHANNEL_OUT_STEREO"}),
        "primary input": ({16000, 48000}, {"AUDIO_CHANNEL_IN_MONO", "AUDIO_CHANNEL_IN_STEREO"}),
        "Built-In Mic": ({16000, 48000}, {"AUDIO_CHANNEL_IN_MONO", "AUDIO_CHANNEL_IN_STEREO"}),
    }
    for name, node in {**mixes, **devices}.items():
        profile = node.find("profile")
        assert profile is not None and profile.attrib["format"] == "AUDIO_FORMAT_PCM_16_BIT"
        rates = {int(value) for value in profile.attrib["samplingRates"].split()}
        masks = set(profile.attrib["channelMasks"].split())
        assert (rates, masks) == expected_profiles[name]
    assert set(mixes["primary output"].attrib["flags"].split()) == {
        "AUDIO_OUTPUT_FLAG_PRIMARY", "AUDIO_OUTPUT_FLAG_FAST"
    }
    assert mixes["primary output"].attrib["maxOpenCount"] == "1"
    assert mixes["primary input"].attrib["maxOpenCount"] == "4"
    assert devices["Speaker"].attrib["type"] == "AUDIO_DEVICE_OUT_SPEAKER"
    assert devices["Built-In Mic"].attrib["type"] == "AUDIO_DEVICE_IN_BUILTIN_MIC"
    assert {node.attrib["sink"]: node.attrib["sources"] for node in primary.findall("./routes/route")} == {
        "Speaker": "primary output", "primary input": "Built-In Mic"
    }
    assert primary.findtext("defaultOutputDevice") == "Speaker"
    assert {node.text for node in primary.findall("./attachedDevices/item")} == set(devices)
    assert {node.attrib["href"] for node in policy.iter("{http://www.w3.org/2001/XInclude}include")} == INCLUDES

    codecs = ET.parse(CODECS).getroot()
    assert codecs.tag == "MediaCodecs"
    observed = {}
    for section in codecs:
        for codec in section:
            name = codec.attrib["name"]
            assert name not in observed and codec.attrib["update"] == "true"
            observed[name] = (section.tag, codec.attrib["type"])
            assert codec.find("Alias") is None
    assert observed == EXPECTED_CODECS
    if base_root is None:
        return
    # Exercise the actual pinned-image inclusion graph, not stand-in fixtures.
    from lxml import etree
    with tempfile.TemporaryDirectory(prefix="audio-policy-") as temporary:
        staged = Path(temporary)
        shutil.copyfile(POLICY, staged / POLICY.name)
        for name in INCLUDES:
            shutil.copyfile(base_root / "vendor/etc" / name, staged / name)
        document = etree.parse(str(staged / POLICY.name))
        document.xinclude()
        assert {node.attrib["name"] for node in document.findall("./modules/module")} == {"primary", "r_submix"}
        assert document.find("volumes") is not None

    stock = ET.parse(base_root / "system/apex/com.android.media.swcodec/etc/media_codecs.xml").getroot()
    stock_codecs = {codec.attrib["name"]: (section.tag, codec) for section in stock if section.tag in {"Encoders", "Decoders"} for codec in section}
    for section in codecs:
        for codec in section:
            stock_section, existing = stock_codecs[codec.attrib["name"]]
            assert stock_section == section.tag and existing.attrib["type"] == codec.attrib["type"]
            assert existing.attrib.get("variant", "") == codec.attrib.get("variant", "")
            stock_details = {(node.tag, node.attrib.get("name")): node.attrib for node in existing if node.tag in {"Limit", "Feature"}}
            for child in codec:
                assert child.attrib == stock_details[(child.tag, child.attrib["name"])]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", action="store_true", help="also cross-build ARM64 to a temporary output")
    parser.add_argument("--base-root", type=Path, help="read-only extracted pinned image root for XML integration checks")
    args = parser.parse_args()
    xml_contract(args.base_root)
    compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("host_c_compiler_unavailable")
    with tempfile.TemporaryDirectory(prefix="audio-hal-") as temporary:
        output = Path(temporary)
        harness = output / "audio-contract"
        command = [
            compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            f'-DRAVEN_AUDIO_TAP_PATH="{output / "tap"}"',
            f'-DRAVEN_AUDIO_MIC_PATH="{output / "mic.pcm"}"',
            f"-DRAVEN_AUDIO_UID={os.getuid()}", f"-DRAVEN_AUDIO_GID={os.getgid()}",
            str(ROOT / "tests/audio-hal-contract/audio_contract.c"), "-pthread", "-lm", "-o", str(harness),
        ]
        subprocess.run(command, check=True, timeout=15)
        result = subprocess.run([str(harness)], text=True, capture_output=True, timeout=5)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "audio_harness_failed")
        report = json.loads(result.stdout)
        report["xml"] = "pinned-image" if args.base_root else "routes-and-codec-overlay"
        if args.ndk:
            library = output / "audio.primary.raven.so"
            subprocess.run([str(ROOT / "scripts/build-audio-hal.sh"), "arm64", str(library)],
                           check=True, stdout=subprocess.DEVNULL, text=True, timeout=20)
            with library.open("rb") as stream:
                header = stream.read(64)
            assert header[:7] == b"\x7fELF\x02\x01\x01"
            assert struct.unpack_from("<HH", header, 16) == (3, 183)  # ET_DYN, EM_AARCH64
            assert library.stat().st_mode & 0o777 == 0o644
            report["ndk"] = "arm64-elf"
        print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
