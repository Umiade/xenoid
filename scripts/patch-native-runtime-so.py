#!/usr/bin/env python3
"""Symbol-driven ELF64 AArch64 runtime shared-library patcher for Android 13/15/16.

Replaces fixed-offset inline patches for:
  - keymaster       (libpuresoftkeymasterdevice.so)
  - android-runtime (libandroid_runtime.so)
  - libui           (libui.so)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
SYM64 = struct.Struct("<IBBHQQ")
RELA64 = struct.Struct("<QQq")
U32 = struct.Struct("<I")

EM_AARCH64 = 183
PT_LOAD = 1
PF_X = 0x1
SHT_DYNSYM = 11
SHT_RELA = 4
R_AARCH64_JUMP_SLOT = 1026

# Exact Android 13 stock pin + patches for byte-for-byte preservation.
A13_KEYMASTER_STOCK_SHA256 = (
    "0508e4b8921656285e3315d3aecf1ce0ae0127c3072d857310ec9abf6e61933d"
)
A13_KEYMASTER_PATCHES: tuple[tuple[int, bytes, bytes], ...] = (
    # SoftAttestationContext::GetVerifiedBootParams @ 0xb5c0
    (0xB5EC, bytes.fromhex("4c008052"), bytes.fromhex("2c008052")),
    (0xB60C, bytes.fromhex("0c2000b9"), bytes.fromhex("1f2000b9")),
    (0xB610, bytes.fromhex("1f900039"), bytes.fromhex("0c900039")),
    (0xB654, bytes.fromhex("e2031f2a"), bytes.fromhex("020b8052")),
    # PureSoftKeymasterContext::GetVerifiedBootParams @ 0xe7e0
    (0xE80C, bytes.fromhex("4c008052"), bytes.fromhex("2c008052")),
    (0xE82C, bytes.fromhex("0c2000b9"), bytes.fromhex("1f2000b9")),
    (0xE830, bytes.fromhex("1f900039"), bytes.fromhex("0c900039")),
    (0xE874, bytes.fromhex("e2031f2a"), bytes.fromhex("020b8052")),
)

KEYMASTER_SYMBOLS = (
    "_ZNK9keymaster22SoftAttestationContext21GetVerifiedBootParamsEP17keymaster_error_t",
    "_ZNK9keymaster24PureSoftKeymasterContext21GetVerifiedBootParamsEP17keymaster_error_t",
)

LIBUI_OVERLOADS = (
    (
        "_ZNK7android14Gralloc2Mapper4lockEPK13native_handlemRKNS_4RectEiPPvPiS9_",
        bytes.fromhex("7400f837e003142a"),
        bytes.fromhex("800200714d000054"),
    ),
    (
        "_ZNK7android14Gralloc2Mapper4lockEPK13native_handlemRKNS_4RectEiP13android_ycbcr",
        bytes.fromhex("9300f837e003132a"),
        bytes.fromhex("600200716d000054"),
    ),
)

A13_ANDROID_RUNTIME_FALLBACK_OFFSET = 0x1C9CFC
INSN_CSET_W9_NE = 0x1A9F07E9  # csinc w9, wzr, wzr, eq (cset w9, ne)
INSN_MOVZ_W9_1 = 0x52800029   # movz w9, #1
INSN_CMP_W0_0 = 0x7100001F    # cmp w0, #0
INSN_BTI_C = 0xD503245F       # bti c
INSN_MOVI_V0_2D_0 = 0x6F00E400
INSN_MOVI_V0_16B_58 = 0x4F02E700
INSN_STP_Q0_Q0_X0 = 0xAD000000
INSN_STRB_WZR_X0_24 = 0x3900901F
INSN_STR_WZR_X0_20 = 0xB900201F


def sha256_bytes(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_extend(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def _decode_bl_target(pc: int, insn: int) -> int | None:
    if (insn & 0xFC000000) != 0x94000000:
        return None
    return pc + (_sign_extend(insn & 0x03FFFFFF, 26) << 2)


def _decode_adrp_page(pc: int, insn: int) -> tuple[int, int] | None:
    if (insn & 0x9F000000) != 0x90000000:
        return None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21)
    return rd, (pc & ~0xFFF) + (imm << 12)


def _decode_ldr_x_uimm(insn: int) -> tuple[int, int, int] | None:
    if (insn & 0xFFC00000) != 0xF9400000:
        return None
    rt = insn & 0x1F
    rn = (insn >> 5) & 0x1F
    imm12 = (insn >> 10) & 0xFFF
    return rt, rn, imm12 * 8


def _cstring(buf: bytes | bytearray, offset: int) -> str:
    end = buf.find(b"\0", offset)
    if end < 0:
        raise ValueError("unterminated ELF string")
    return bytes(buf[offset:end]).decode("ascii", errors="replace")


class Elf64Aarch64:
    """Minimal pure-Python ELF64 AArch64 parser for .dynsym and .plt resolution."""

    def __init__(self, data: bytes | bytearray) -> None:
        if len(data) < ELF_HEADER.size:
            raise ValueError("ELF header is truncated")
        header = ELF_HEADER.unpack_from(data, 0)
        ident = header[0]
        if ident[:4] != b"\x7fELF" or ident[4] != 2 or ident[5] != 1:
            raise ValueError("expected a little-endian ELF64 binary")
        if header[2] != EM_AARCH64:
            raise ValueError(f"expected EM_AARCH64 ({EM_AARCH64}), got {header[2]}")
        self.data = data
        self.phoff, self.shoff = header[5], header[6]
        self.phentsize, self.phnum = header[9], header[10]
        self.shentsize, self.shnum, self.shstrndx = header[11], header[12], header[13]
        if self.phentsize != PROGRAM_HEADER.size:
            raise ValueError("unexpected program-header size")

        self.loads: list[tuple[int, int, int, int, int]] = []
        for idx in range(self.phnum):
            ph = PROGRAM_HEADER.unpack_from(data, self.phoff + idx * self.phentsize)
            if ph[0] == PT_LOAD:
                # (flags, offset, vaddr, filesz, memsz)
                self.loads.append((ph[1], ph[2], ph[3], ph[5], ph[6]))
        if not self.loads:
            raise ValueError("ELF binary has no PT_LOAD segments")

        self.sections: list[dict[str, Any]] = []
        self.sections_by_name: dict[str, dict[str, Any]] = {}
        if self.shoff and self.shnum:
            if self.shentsize != SECTION_HEADER.size or self.shstrndx >= self.shnum:
                raise ValueError("unexpected section-header layout")
            shstr = SECTION_HEADER.unpack_from(
                data, self.shoff + self.shstrndx * self.shentsize
            )
            shstr_off, shstr_sz = shstr[4], shstr[5]
            for idx in range(self.shnum):
                sh = SECTION_HEADER.unpack_from(data, self.shoff + idx * self.shentsize)
                name = ""
                if sh[0] < shstr_sz:
                    name = _cstring(data, shstr_off + sh[0])
                sec = {
                    "index": idx,
                    "name": name,
                    "type": sh[1],
                    "flags": sh[2],
                    "addr": sh[3],
                    "offset": sh[4],
                    "size": sh[5],
                    "link": sh[6],
                    "info": sh[7],
                    "entsize": sh[9],
                }
                self.sections.append(sec)
                if name:
                    self.sections_by_name[name] = sec

    def vaddr_to_offset(self, vaddr: int) -> int:
        for _, offset, seg_vaddr, filesz, _ in self.loads:
            if seg_vaddr <= vaddr < seg_vaddr + filesz:
                return offset + (vaddr - seg_vaddr)
        raise ValueError(f"virtual address {vaddr:#x} is not in any file-backed PT_LOAD")

    def dynsym_entries(self) -> list[tuple[str, int, int]]:
        dynsym = self.sections_by_name.get(".dynsym")
        if dynsym is None:
            dynsym = next((s for s in self.sections if s["type"] == SHT_DYNSYM), None)
        if dynsym is None:
            raise ValueError(".dynsym section is missing")
        strtab = self.sections[dynsym["link"]]
        entsize = dynsym["entsize"] or SYM64.size
        count = dynsym["size"] // entsize
        entries: list[tuple[str, int, int]] = []
        for idx in range(count):
            st_name, _info, _other, _shndx, st_value, st_size = SYM64.unpack_from(
                self.data, dynsym["offset"] + idx * entsize
            )
            name = _cstring(self.data, strtab["offset"] + st_name) if st_name < strtab["size"] else ""
            entries.append((name, st_value, st_size))
        return entries

    def dynsym_map(self) -> dict[str, tuple[int, int]]:
        result: dict[str, tuple[int, int]] = {}
        for name, st_value, st_size in self.dynsym_entries():
            if name and st_value:
                result[name] = (st_value, st_size)
        return result

    def plt_map(self) -> dict[str, int]:
        plt = self.sections_by_name.get(".plt")
        rela_plt = self.sections_by_name.get(".rela.plt")
        if plt is None or rela_plt is None:
            return {}
        if rela_plt["type"] != SHT_RELA:
            return {}
        dynsym = self.dynsym_entries()
        entsize = rela_plt["entsize"] or RELA64.size
        got_to_sym: dict[int, str] = {}
        for pos in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], entsize):
            r_offset, r_info, _ = RELA64.unpack_from(self.data, pos)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            if r_type == R_AARCH64_JUMP_SLOT and r_sym < len(dynsym):
                got_to_sym[r_offset] = dynsym[r_sym][0]

        plt_off = plt["offset"]
        plt_addr = plt["addr"]
        plt_size = plt["size"]
        sym_to_plt: dict[str, int] = {}
        for rel in range(0, plt_size - 4, 4):
            pc = plt_addr + rel
            i0 = U32.unpack_from(self.data, plt_off + rel)[0]
            adrp = _decode_adrp_page(pc, i0)
            if adrp is None or adrp[0] != 16:
                continue
            i1 = U32.unpack_from(self.data, plt_off + rel + 4)[0]
            ldr = _decode_ldr_x_uimm(i1)
            if ldr is None or ldr[0] != 17 or ldr[1] != 16:
                continue
            got_addr = adrp[1] + ldr[2]
            sym = got_to_sym.get(got_addr)
            if sym is None:
                continue
            stub_addr = pc
            if rel >= 4:
                prev = U32.unpack_from(self.data, plt_off + rel - 4)[0]
                if prev == INSN_BTI_C:
                    stub_addr = pc - 4
            sym_to_plt[sym] = stub_addr
        return sym_to_plt


def _patch_keymaster_a13(data: bytearray, already_patched: bool) -> list[dict[str, Any]]:
    sites: list[dict[str, Any]] = []
    for offset, original, replacement in A13_KEYMASTER_PATCHES:
        actual = bytes(data[offset : offset + len(original)])
        expected = replacement if already_patched else original
        if actual != expected:
            raise SystemExit(
                f"keymaster A13 unexpected bytes at {offset:#x}: "
                f"expected {expected.hex()}, got {actual.hex()}"
            )
        if not already_patched:
            data[offset : offset + len(original)] = replacement
        sites.append(
            {
                "offset": f"{offset:#x}",
                "original": original.hex(),
                "replacement": replacement.hex(),
                "alreadyPatched": already_patched,
            }
        )
    return sites


def _find_keymaster_symbol_sites(
    elf: Elf64Aarch64, sym_name: str, st_value: int, st_size: int
) -> tuple[list[tuple[int, bytes, bytes, str]], bool]:
    """Locate VerifiedBootParams state/lock and vb_key fill sites in one symbol."""
    if st_size < 16 or st_size % 4 != 0:
        raise SystemExit(f"unexpected symbol size {st_size} for {sym_name}")
    base_off = elf.vaddr_to_offset(st_value)
    insns = [
        U32.unpack_from(elf.data, base_off + rel)[0]
        for rel in range(0, st_size, 4)
    ]

    # Site 1: mov wR, #2; strb wzr, [x0, #0x24]; str wR, [x0, #0x20]
    # (or swapped str / strb order) -> mov wR, #1; strb wR, [x0, #0x24]; str wzr, [x0, #0x20]
    unpatched_boot: list[tuple[int, bytes, bytes]] = []
    patched_boot: list[tuple[int, bytes, bytes]] = []
    for idx in range(len(insns) - 2):
        i0, i1, i2 = insns[idx], insns[idx + 1], insns[idx + 2]
        off = base_off + idx * 4
        # Unpatched order A: mov wR, #2; strb wzr, [x0, #0x24]; str wR, [x0, #0x20]
        if (i0 & ~0x1F) == 0x52800040:
            r = i0 & 0x1F
            if r != 31 and i1 == INSN_STRB_WZR_X0_24 and i2 == (0xB9002000 | r):
                orig = struct.pack("<III", i0, i1, i2)
                repl = struct.pack(
                    "<III", 0x52800020 | r, 0x39009000 | r, INSN_STR_WZR_X0_20
                )
                unpatched_boot.append((off, orig, repl))
            elif r != 31 and i1 == (0xB9002000 | r) and i2 == INSN_STRB_WZR_X0_24:
                orig = struct.pack("<III", i0, i1, i2)
                repl = struct.pack(
                    "<III", 0x52800020 | r, INSN_STR_WZR_X0_20, 0x39009000 | r
                )
                unpatched_boot.append((off, orig, repl))
        # Already-patched order A/B
        if (i0 & ~0x1F) == 0x52800020:
            r = i0 & 0x1F
            if r != 31 and i1 == (0x39009000 | r) and i2 == INSN_STR_WZR_X0_20:
                orig = struct.pack(
                    "<III", 0x52800040 | r, INSN_STRB_WZR_X0_24, 0xB9002000 | r
                )
                repl = struct.pack("<III", i0, i1, i2)
                patched_boot.append((off, orig, repl))
            elif r != 31 and i1 == INSN_STR_WZR_X0_20 and i2 == (0x39009000 | r):
                orig = struct.pack(
                    "<III", 0x52800040 | r, 0xB9002000 | r, INSN_STRB_WZR_X0_24
                )
                repl = struct.pack("<III", i0, i1, i2)
                patched_boot.append((off, orig, repl))

    if len(unpatched_boot) == 1 and len(patched_boot) == 0:
        boot_already = False
        boot_site = unpatched_boot[0]
    elif len(unpatched_boot) == 0 and len(patched_boot) == 1:
        boot_already = True
        boot_site = patched_boot[0]
    else:
        raise SystemExit(
            f"keymaster {sym_name}: ambiguous verified_boot_state/device_locked site "
            f"(unpatched={len(unpatched_boot)}, patched={len(patched_boot)})"
        )

    # Site 2: static vb_key 32-byte zero fill `movi v0.2d, #0` + `stp q0, q0, [x0]`
    # -> `movi v0.16b, #0x58` so verified_boot_key / verified_boot_hash are non-zero.
    has_stp_q0 = INSN_STP_Q0_Q0_X0 in insns
    unpatched_vb = [
        base_off + idx * 4
        for idx, insn in enumerate(insns)
        if insn == INSN_MOVI_V0_2D_0
    ]
    patched_vb = [
        base_off + idx * 4
        for idx, insn in enumerate(insns)
        if insn == INSN_MOVI_V0_16B_58
    ]
    if not has_stp_q0:
        raise SystemExit(f"keymaster {sym_name}: missing expected stp q0, q0, [x0]")

    if len(unpatched_vb) == 1 and len(patched_vb) == 0:
        vb_already = False
        vb_off = unpatched_vb[0]
    elif len(unpatched_vb) == 0 and len(patched_vb) == 1:
        vb_already = True
        vb_off = patched_vb[0]
    else:
        raise SystemExit(
            f"keymaster {sym_name}: ambiguous vb_key movi site "
            f"(unpatched={len(unpatched_vb)}, patched={len(patched_vb)})"
        )

    if boot_already != vb_already:
        raise SystemExit(f"keymaster {sym_name}: inconsistent partial patch state")

    patches = [
        (boot_site[0], boot_site[1], boot_site[2], f"{sym_name}:boot_params"),
        (
            vb_off,
            U32.pack(INSN_MOVI_V0_2D_0),
            U32.pack(INSN_MOVI_V0_16B_58),
            f"{sym_name}:vb_key_fill",
        ),
    ]
    return patches, boot_already


def patch_keymaster(source: Path, destination: Path) -> dict[str, Any]:
    original = source.read_bytes()
    digest = sha256_bytes(original)
    data = bytearray(original)
    elf = Elf64Aarch64(data)
    syms = elf.dynsym_map()

    if digest == A13_KEYMASTER_STOCK_SHA256:
        sites = _patch_keymaster_a13(data, already_patched=False)
        destination.write_bytes(data)
        return {
            "ok": True,
            "target": "keymaster",
            "mode": "a13-pinned",
            "sites": sites,
            "sha256": sha256_bytes(data),
        }

    # Recognize already-patched A13 binary cleanly for idempotence.
    if (
        syms.get(KEYMASTER_SYMBOLS[0], (0, 0))[0] == 0xB5C0
        and syms.get(KEYMASTER_SYMBOLS[1], (0, 0))[0] == 0xE7E0
        and all(
            bytes(data[off : off + len(repl)]) == repl
            for off, _, repl in A13_KEYMASTER_PATCHES
        )
    ):
        sites = _patch_keymaster_a13(data, already_patched=True)
        destination.write_bytes(original)
        return {
            "ok": True,
            "target": "keymaster",
            "mode": "a13-pinned",
            "sites": sites,
            "sha256": digest,
        }

    all_patches: list[tuple[int, bytes, bytes, str]] = []
    states: set[bool] = set()
    for sym_name in KEYMASTER_SYMBOLS:
        if sym_name not in syms:
            raise SystemExit(f"keymaster: required symbol {sym_name} missing from .dynsym")
        st_value, st_size = syms[sym_name]
        sym_patches, already = _find_keymaster_symbol_sites(elf, sym_name, st_value, st_size)
        all_patches.extend(sym_patches)
        states.add(already)

    if len(states) != 1:
        raise SystemExit("keymaster: inconsistent patch state across GetVerifiedBootParams symbols")
    already_patched = next(iter(states))

    sites: list[dict[str, Any]] = []
    for off, orig, repl, label in all_patches:
        if not already_patched:
            data[off : off + len(orig)] = repl
        sites.append(
            {
                "symbol": label,
                "offset": f"{off:#x}",
                "original": orig.hex(),
                "replacement": repl.hex(),
                "alreadyPatched": already_patched,
            }
        )

    destination.write_bytes(data)
    return {
        "ok": True,
        "target": "keymaster",
        "mode": "symbol-driven",
        "sites": sites,
        "sha256": sha256_bytes(data),
    }


def patch_android_runtime(source: Path, destination: Path) -> dict[str, Any]:
    original = source.read_bytes()
    data = bytearray(original)
    elf = Elf64Aarch64(data)
    plt = elf.plt_map()

    getenforce_plt = plt.get("security_getenforce")
    seapp_init_plt = plt.get("selinux_android_seapp_context_init")

    matches: list[tuple[int, int, bool]] = []
    if getenforce_plt is not None and seapp_init_plt is not None:
        text = elf.sections_by_name.get(".text")
        if text is not None:
            scan_ranges = [(text["offset"], text["addr"], text["size"])]
        else:
            scan_ranges = [
                (off, vaddr, filesz)
                for flags, off, vaddr, filesz, _ in elf.loads
                if flags & PF_X
            ]
        for base_off, base_vaddr, size in scan_ranges:
            for rel in range(0, size - 4, 4):
                pc = base_vaddr + rel
                insn = U32.unpack_from(data, base_off + rel)[0]
                if _decode_bl_target(pc, insn) != getenforce_plt:
                    continue
                window_end = min(size, rel + 64)
                seapp_rel = None
                for probe in range(rel + 4, window_end, 4):
                    p_insn = U32.unpack_from(data, base_off + probe)[0]
                    if _decode_bl_target(base_vaddr + probe, p_insn) == seapp_init_plt:
                        seapp_rel = probe
                        break
                if seapp_rel is None:
                    continue
                has_cmp = False
                candidates: list[tuple[int, int, bool]] = []
                for probe in range(rel + 4, seapp_rel, 4):
                    p_insn = U32.unpack_from(data, base_off + probe)[0]
                    if p_insn == INSN_CMP_W0_0:
                        has_cmp = True
                    elif p_insn == INSN_CSET_W9_NE:
                        candidates.append((base_off + probe, base_vaddr + probe, False))
                    elif p_insn == INSN_MOVZ_W9_1:
                        candidates.append((base_off + probe, base_vaddr + probe, True))
                if not has_cmp or len(candidates) != 1:
                    raise SystemExit(
                        f"android-runtime: unexpected instruction sequence between "
                        f"security_getenforce@plt ({pc:#x}) and "
                        f"selinux_android_seapp_context_init@plt"
                    )
                matches.append(candidates[0])
    else:
        # Fallback only if section headers / .plt were stripped (A13 offset).
        off = A13_ANDROID_RUNTIME_FALLBACK_OFFSET
        if off + 4 <= len(data):
            insn = U32.unpack_from(data, off)[0]
            if insn == INSN_CSET_W9_NE:
                matches.append((off, off, False))
            elif insn == INSN_MOVZ_W9_1:
                matches.append((off, off, True))

    if len(matches) != 1:
        raise SystemExit(
            f"android-runtime: expected exactly 1 Zygote seccomp gate site, found {len(matches)}"
        )

    site_off, site_vaddr, already_patched = matches[0]
    if not already_patched:
        U32.pack_into(data, site_off, INSN_MOVZ_W9_1)
    destination.write_bytes(data)
    return {
        "ok": True,
        "target": "android-runtime",
        "sites": [
            {
                "offset": f"{site_off:#x}",
                "vaddr": f"{site_vaddr:#x}",
                "original": U32.pack(INSN_CSET_W9_NE).hex(),
                "replacement": U32.pack(INSN_MOVZ_W9_1).hex(),
                "alreadyPatched": already_patched,
            }
        ],
        "sha256": sha256_bytes(data),
    }


def patch_libui(source: Path, destination: Path) -> dict[str, Any]:
    original = source.read_bytes()
    data = bytearray(original)
    elf = Elf64Aarch64(data)
    syms = elf.dynsym_map()
    close_plt = elf.plt_map().get("close")

    planned: list[tuple[str, int, int, bytes, bytes, bool]] = []
    for sym_name, orig_bytes, repl_bytes in LIBUI_OVERLOADS:
        if sym_name not in syms:
            raise SystemExit(f"libui: required symbol {sym_name} missing from .dynsym")
        st_value, st_size = syms[sym_name]
        base_off = elf.vaddr_to_offset(st_value)
        body = bytes(data[base_off : base_off + st_size])

        unpatched_hits: list[int] = []
        patched_hits: list[int] = []
        for rel in range(0, st_size - 12, 4):
            chunk = body[rel : rel + 8]
            if chunk != orig_bytes and chunk != repl_bytes:
                continue
            next_insn = U32.unpack_from(body, rel + 8)[0]
            bl_target = _decode_bl_target(st_value + rel + 8, next_insn)
            if bl_target is None:
                continue
            if close_plt is not None and bl_target != close_plt:
                continue
            if chunk == orig_bytes:
                unpatched_hits.append(rel)
            else:
                patched_hits.append(rel)

        if len(unpatched_hits) == 1 and len(patched_hits) == 0:
            rel = unpatched_hits[0]
            planned.append(
                (sym_name, base_off + rel, st_value + rel, orig_bytes, repl_bytes, False)
            )
        elif len(unpatched_hits) == 0 and len(patched_hits) == 1:
            rel = patched_hits[0]
            planned.append(
                (sym_name, base_off + rel, st_value + rel, orig_bytes, repl_bytes, True)
            )
        else:
            raise SystemExit(
                f"libui: expected 1 close-fence site in {sym_name}, "
                f"found unpatched={len(unpatched_hits)} patched={len(patched_hits)}"
            )

    states = {item[5] for item in planned}
    if len(states) != 1:
        raise SystemExit("libui: inconsistent patch state across Gralloc2Mapper::lock overloads")

    sites: list[dict[str, Any]] = []
    for sym_name, off, vaddr, orig_bytes, repl_bytes, already_patched in planned:
        if not already_patched:
            data[off : off + len(orig_bytes)] = repl_bytes
        sites.append(
            {
                "symbol": sym_name,
                "offset": f"{off:#x}",
                "vaddr": f"{vaddr:#x}",
                "original": orig_bytes.hex(),
                "replacement": repl_bytes.hex(),
                "alreadyPatched": already_patched,
            }
        )

    destination.write_bytes(data)
    return {
        "ok": True,
        "target": "libui",
        "sites": sites,
        "sha256": sha256_bytes(data),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="target", required=True)
    for name in ("keymaster", "android-runtime", "libui"):
        sub = subparsers.add_parser(name)
        sub.add_argument("source", type=Path)
        sub.add_argument("destination", type=Path, nargs="?")

    args = parser.parse_args()
    destination = args.destination or args.source

    if args.target == "keymaster":
        result = patch_keymaster(args.source, destination)
    elif args.target == "android-runtime":
        result = patch_android_runtime(args.source, destination)
    elif args.target == "libui":
        result = patch_libui(args.source, destination)
    else:
        raise SystemExit(f"unsupported target: {args.target}")

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
