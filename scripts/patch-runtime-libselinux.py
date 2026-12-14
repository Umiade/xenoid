#!/usr/bin/env python3
"""Restore standard file/process context APIs in redroid's arm64 libselinux."""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path
from typing import Any

STOCK_SHA256 = "91c4c689626fa00d28a0e7c0b7af208c9188e3003b0da905945e678d175cea34"
PATCHED_SHA256 = "936a738bc6d6c180ac859096cc39e27d1be6417e8da00eda76a05a9105327ec4"

ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
SYM64 = struct.Struct("<IBBHQQ")
RELA64 = struct.Struct("<QQq")
U32 = struct.Struct("<I")

EM_AARCH64 = 183
PT_LOAD = 1
SHT_RELA = 4
SHT_DYNSYM = 11
R_AARCH64_JUMP_SLOT = 1026

INSN_NOP = 0xD503201F
INSN_RET = 0xD65F03C0
INSN_BTI_C = 0xD503245F
INSN_CSET_W0_NE = 0x1A9F07E0

# Redroid's hardcoded "HACKED" stub signature:
#   mov w9, #0x4148; movk w9, #0x4b43, lsl #16; mov w10, #0x4445
REDROID_HACKED_INSNS = (0x52882909, 0x72A96869, 0x528888AA)

NR_GETXATTR = 8
NR_LGETXATTR = 9
PROC_SELF_EXE = b"/proc/self/exe\x00\x00"
SECURITY_SELINUX = b"security.selinux\x00"

PATCHES = (
    (
        0xBE28,
        "280000d008212d91080140f91f0100f1e0079f1ac0035fd6",
        "20008052c0035fd62f70726f632f73656c662f6578650000",
    ),
    (
        0xC934,
        "fd7bbea9f30b00f9fd030091f30301aae000805221008052f5090094e80300aa"
        "092988526968a972aa888852e0031f2a680200f9f30b40f9090100b90a090079"
        "fd7bc2a8c0035fd6",
        "f353bea9fe0b00f9f30300aaf40301aa0008805221008052f5090094800200f9"
        "e20300aae00313aa1f2003d5e120fb10e3078052280180d2010000d4fe0b40f9"
        "f353c2a8c0035fd6",
    ),
    (
        0xCDB4,
        "fd7bbea9f30b00f9fd030091f30300aae000805221008052d5080094e80300aa"
        "092988526968a972aa888852e0031f2a680200f9f30b40f9090100b90a090079"
        "fd7bc2a8c0035fd6",
        "fd7bbfa9fd030091e10300aa8083ff10dcfeff971f0000f1e0a3809afd7bc1a8"
        "c0035fd61f2003d51f2003d51f2003d51f2003d51f2003d51f2003d51f2003d5"
        "1f2003d51f2003d5",
    ),
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_extend(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def _cstring(buf: bytes | bytearray, offset: int) -> str:
    end = buf.find(b"\0", offset)
    if end < 0:
        raise ValueError("unterminated ELF string")
    return bytes(buf[offset:end]).decode("ascii", errors="replace")


def _encode_adr(rd: int, pc: int, target: int) -> int:
    imm = target - pc
    if not (-0x100000 <= imm <= 0xFFFFF):
        raise ValueError(f"adr target {target:#x} out of range from {pc:#x}")
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_adrp_add(rd: int, pc: int, target: int) -> tuple[int, int]:
    page_delta = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    if not (-0x100000 <= page_delta <= 0xFFFFF):
        raise ValueError(f"adrp target {target:#x} out of range from {pc:#x}")
    immlo = page_delta & 0x3
    immhi = (page_delta >> 2) & 0x7FFFF
    adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)
    add = 0x91000000 | ((target & 0xFFF) << 10) | ((rd & 0x1F) << 5) | (rd & 0x1F)
    return adrp, add


def _encode_addr_pair(rd: int, pc: int, target: int) -> tuple[int, int]:
    """Emit either (nop, adr rd, target) or (adrp rd, page; add rd, rd, #off)."""
    if -0x100000 <= (target - (pc + 4)) <= 0xFFFFF:
        return INSN_NOP, _encode_adr(rd, pc + 4, target)
    return _encode_adrp_add(rd, pc, target)


def _encode_bl(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 != 0 or not (-0x8000000 <= delta <= 0x7FFFFFC):
        raise ValueError(f"bl target {target:#x} out of range from {pc:#x}")
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def _parse_elf(data: bytes | bytearray) -> tuple[
    list[tuple[int, int, int]],
    dict[str, tuple[int, int]],
    dict[str, int],
    dict[str, dict[str, Any]],
]:
    if len(data) < ELF_HEADER.size:
        raise ValueError("ELF header is truncated")
    header = ELF_HEADER.unpack_from(data, 0)
    ident = header[0]
    if ident[:4] != b"\x7fELF" or ident[4] != 2 or ident[5] != 1:
        raise ValueError("expected a little-endian ELF64 binary")
    if header[2] != EM_AARCH64:
        raise ValueError(f"expected EM_AARCH64 ({EM_AARCH64}), got {header[2]}")

    phoff, shoff = header[5], header[6]
    phentsize, phnum = header[9], header[10]
    shentsize, shnum, shstrndx = header[11], header[12], header[13]
    if phentsize != PROGRAM_HEADER.size or shentsize != SECTION_HEADER.size:
        raise ValueError("unexpected ELF header entry sizes")
    if not shoff or not shnum or shstrndx >= shnum:
        raise ValueError("section headers are required for symbol-driven patching")

    loads: list[tuple[int, int, int]] = []
    for idx in range(phnum):
        ph = PROGRAM_HEADER.unpack_from(data, phoff + idx * phentsize)
        if ph[0] == PT_LOAD:
            loads.append((ph[2], ph[3], ph[5]))  # (offset, vaddr, filesz)

    shstr = SECTION_HEADER.unpack_from(data, shoff + shstrndx * shentsize)
    shstr_off, shstr_sz = shstr[4], shstr[5]
    sections: list[dict[str, Any]] = []
    sections_by_name: dict[str, dict[str, Any]] = {}
    for idx in range(shnum):
        sh = SECTION_HEADER.unpack_from(data, shoff + idx * shentsize)
        name = _cstring(data, shstr_off + sh[0]) if sh[0] < shstr_sz else ""
        sec = {
            "name": name,
            "type": sh[1],
            "addr": sh[3],
            "offset": sh[4],
            "size": sh[5],
            "link": sh[6],
            "entsize": sh[9],
        }
        sections.append(sec)
        if name:
            sections_by_name[name] = sec

    dynsym = sections_by_name.get(".dynsym") or next(
        (s for s in sections if s["type"] == SHT_DYNSYM), None
    )
    if dynsym is None:
        raise ValueError(".dynsym section is missing")
    strtab = sections[dynsym["link"]]
    sym_entsize = dynsym["entsize"] or SYM64.size
    sym_count = dynsym["size"] // sym_entsize
    sym_list: list[tuple[str, int, int]] = []
    sym_map: dict[str, tuple[int, int]] = {}
    for idx in range(sym_count):
        st_name, _info, _other, _shndx, st_value, st_size = SYM64.unpack_from(
            data, dynsym["offset"] + idx * sym_entsize
        )
        name = _cstring(data, strtab["offset"] + st_name) if st_name < strtab["size"] else ""
        sym_list.append((name, st_value, st_size))
        if name and st_value:
            sym_map[name] = (st_value, st_size)

    plt_map: dict[str, int] = {}
    plt = sections_by_name.get(".plt")
    rela_plt = sections_by_name.get(".rela.plt")
    if plt is not None and rela_plt is not None and rela_plt["type"] == SHT_RELA:
        rela_entsize = rela_plt["entsize"] or RELA64.size
        got_to_sym: dict[int, str] = {}
        for pos in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], rela_entsize):
            r_offset, r_info, _ = RELA64.unpack_from(data, pos)
            if (r_info & 0xFFFFFFFF) == R_AARCH64_JUMP_SLOT:
                sym_idx = r_info >> 32
                if sym_idx < len(sym_list):
                    got_to_sym[r_offset] = sym_list[sym_idx][0]

        plt_off, plt_addr, plt_sz = plt["offset"], plt["addr"], plt["size"]
        for rel in range(0, plt_sz - 4, 4):
            pc = plt_addr + rel
            i0 = U32.unpack_from(data, plt_off + rel)[0]
            if (i0 & 0x9F000000) != 0x90000000 or (i0 & 0x1F) != 16:
                continue
            i1 = U32.unpack_from(data, plt_off + rel + 4)[0]
            if (i1 & 0xFFC003FF) != (0xF9400000 | (16 << 5) | 17):
                continue
            immlo = (i0 >> 29) & 0x3
            immhi = (i0 >> 5) & 0x7FFFF
            page = (pc & ~0xFFF) + (_sign_extend((immhi << 2) | immlo, 21) << 12)
            got_addr = page + (((i1 >> 10) & 0xFFF) * 8)
            sym = got_to_sym.get(got_addr)
            if sym is None:
                continue
            stub_addr = pc
            if rel >= 4 and U32.unpack_from(data, plt_off + rel - 4)[0] == INSN_BTI_C:
                stub_addr = pc - 4
            plt_map[sym] = stub_addr

    return loads, sym_map, plt_map, sections_by_name


def _vaddr_to_offset(loads: list[tuple[int, int, int]], vaddr: int) -> int:
    for offset, seg_vaddr, filesz in loads:
        if seg_vaddr <= vaddr < seg_vaddr + filesz:
            return offset + (vaddr - seg_vaddr)
    raise ValueError(f"vaddr {vaddr:#x} not mapped in PT_LOAD")


def _find_rodata_string_vaddr(
    data: bytes | bytearray,
    sections_by_name: dict[str, dict[str, Any]],
    needle: bytes,
) -> int:
    rodata = sections_by_name.get(".rodata")
    if rodata is None:
        raise ValueError(".rodata section is missing")
    blob = bytes(data[rodata["offset"] : rodata["offset"] + rodata["size"]])
    first = blob.find(needle)
    if first < 0:
        raise ValueError(f"string {needle!r} not found in .rodata")
    if blob.find(needle, first + 1) >= 0:
        raise ValueError(f"string {needle!r} is not unique in .rodata")
    return rodata["addr"] + first


def _assemble_is_selinux_enabled(size: int) -> bytes:
    if size < 24 or size % 4 != 0:
        raise ValueError(f"is_selinux_enabled size {size} is too small")
    out = bytearray(struct.pack("<II", 0x52800020, INSN_RET))  # mov w0, #1; ret
    out += PROC_SELF_EXE
    while len(out) < size:
        out += U32.pack(INSN_NOP)
    return bytes(out)


def _assemble_xattr_getfilecon(
    vaddr: int,
    size: int,
    calloc_plt: int,
    sec_selinux_vaddr: int,
    *,
    syscall_nr: int,
    getxattr_plt: int | None = None,
) -> bytes:
    if size < 72 or size % 4 != 0:
        raise ValueError(f"getfilecon/lgetfilecon size {size} is too small")
    addr_i0, addr_i1 = _encode_addr_pair(1, vaddr + 0x28, sec_selinux_vaddr)
    if getxattr_plt is not None:
        call_i0 = INSN_NOP
        call_i1 = _encode_bl(vaddr + 0x38, getxattr_plt)
    else:
        call_i0 = 0xD2800008 | ((syscall_nr & 0xFFFF) << 5)  # mov x8, #syscall_nr
        call_i1 = 0xD4000001  # svc #0

    insns = [
        0xA9BE53F3,  # stp x19, x20, [sp, #-32]!
        0xF9000BFE,  # str x30, [sp, #16]
        0xAA0003F3,  # mov x19, x0 (path)
        0xAA0103F4,  # mov x20, x1 (char **con)
        0x52802000,  # mov w0, #256
        0x52800021,  # mov w1, #1
        _encode_bl(vaddr + 0x18, calloc_plt),
        0xF9000280,  # str x0, [x20]
        0xAA0003E2,  # mov x2, x0 (buf)
        0xAA1303E0,  # mov x0, x19 (path)
        addr_i0,     # nop / adrp x1, page
        addr_i1,     # adr x1, "security.selinux" / add x1, x1, #off
        0x52801FE3,  # mov w3, #255
        call_i0,     # nop / mov x8, #__NR_*getxattr
        call_i1,     # bl getxattr@plt / svc #0
        0xF9400BFE,  # ldr x30, [sp, #16]
        0xA8C253F3,  # ldp x19, x20, [sp], #32
        INSN_RET,    # ret
    ]
    while len(insns) * 4 < size:
        insns.append(INSN_NOP)
    return struct.pack(f"<{len(insns)}I", *insns)


def _assemble_getcon(
    vaddr: int,
    size: int,
    proc_self_exe_vaddr: int,
    lgetfilecon_vaddr: int,
) -> bytes:
    if size < 40 or size % 4 != 0:
        raise ValueError(f"getcon size {size} is too small")
    insns: list[int] = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0x910003FD,  # mov x29, sp
        0xAA0003E1,  # mov x1, x0 (char **con)
    ]
    if -0x100000 <= (proc_self_exe_vaddr - (vaddr + 0x0C)) <= 0xFFFFF:
        insns.append(_encode_adr(0, vaddr + 0x0C, proc_self_exe_vaddr))
    else:
        adrp, add = _encode_adrp_add(0, vaddr + 0x0C, proc_self_exe_vaddr)
        insns.extend((adrp, add))
    insns.extend(
        (
            _encode_bl(vaddr + len(insns) * 4, lgetfilecon_vaddr),
            0xF100001F,  # cmp x0, #0
            0x9A80A3E0,  # csel x0, xzr, x0, ge
            0xA8C17BFD,  # ldp x29, x30, [sp], #16
            INSN_RET,    # ret
        )
    )
    if len(insns) * 4 > size:
        raise ValueError(f"assembled getcon exceeds symbol size {size}")
    while len(insns) * 4 < size:
        insns.append(INSN_NOP)
    return struct.pack(f"<{len(insns)}I", *insns)


def _is_stock_is_selinux_enabled(body: bytes) -> bool:
    if len(body) < 8 or len(body) % 4 != 0:
        return False
    tail = struct.unpack_from("<II", body, len(body) - 8)
    return tail == (INSN_CSET_W0_NE, INSN_RET)


def _is_stock_redroid_hacked_stub(body: bytes) -> bool:
    if len(body) < 24 or len(body) % 4 != 0:
        return False
    insns = set(struct.unpack(f"<{len(body) // 4}I", body))
    return all(marker in insns for marker in REDROID_HACKED_INSNS)


def _patch_dynamic_elf(original: bytes, destination: Path) -> str:
    data = bytearray(original)
    try:
        loads, syms, plt, sections_by_name = _parse_elf(data)
    except ValueError as exc:
        raise SystemExit(f"libselinux ELF parse error: {exc}") from exc

    required_syms = ("is_selinux_enabled", "lgetfilecon", "getfilecon", "getcon")
    for name in required_syms:
        if name not in syms:
            raise SystemExit(f"libselinux: required symbol {name} missing from .dynsym")

    calloc_plt = plt.get("calloc")
    if calloc_plt is None:
        raise SystemExit("libselinux: required PLT entry calloc@plt not found")
    getxattr_plt = plt.get("getxattr")
    sec_selinux_vaddr = _find_rodata_string_vaddr(data, sections_by_name, SECURITY_SELINUX)

    ise_va, ise_sz = syms["is_selinux_enabled"]
    lget_va, lget_sz = syms["lgetfilecon"]
    get_va, get_sz = syms["getfilecon"]
    getcon_va, getcon_sz = syms["getcon"]

    proc_self_exe_va = ise_va + 8

    planned = (
        (
            "is_selinux_enabled",
            _vaddr_to_offset(loads, ise_va),
            ise_sz,
            _assemble_is_selinux_enabled(ise_sz),
            _is_stock_is_selinux_enabled,
        ),
        (
            "lgetfilecon",
            _vaddr_to_offset(loads, lget_va),
            lget_sz,
            _assemble_xattr_getfilecon(
                lget_va,
                lget_sz,
                calloc_plt,
                sec_selinux_vaddr,
                syscall_nr=NR_LGETXATTR,
                getxattr_plt=None,
            ),
            _is_stock_redroid_hacked_stub,
        ),
        (
            "getfilecon",
            _vaddr_to_offset(loads, get_va),
            get_sz,
            _assemble_xattr_getfilecon(
                get_va,
                get_sz,
                calloc_plt,
                sec_selinux_vaddr,
                syscall_nr=NR_GETXATTR,
                getxattr_plt=getxattr_plt,
            ),
            _is_stock_redroid_hacked_stub,
        ),
        (
            "getcon",
            _vaddr_to_offset(loads, getcon_va),
            getcon_sz,
            _assemble_getcon(getcon_va, getcon_sz, proc_self_exe_va, lget_va),
            _is_stock_redroid_hacked_stub,
        ),
    )

    already_flags: list[bool] = []
    for name, off, sz, replacement, validator in planned:
        actual = bytes(data[off : off + sz])
        if actual == replacement:
            already_flags.append(True)
        elif validator(actual):
            already_flags.append(False)
        else:
            raise SystemExit(
                f"libselinux: unexpected bytes in {name} at {off:#x} (len={sz})"
            )

    if all(already_flags):
        destination.write_bytes(original)
        return sha256(original)
    if any(already_flags):
        raise SystemExit("libselinux: inconsistent partial patch state across target symbols")

    for _, off, sz, replacement, _ in planned:
        data[off : off + sz] = replacement

    patched = bytes(data)
    destination.write_bytes(patched)
    return sha256(patched)


def patch(source: Path, destination: Path) -> str:
    original = source.read_bytes()
    digest = sha256(original)
    if digest == PATCHED_SHA256:
        destination.write_bytes(original)
        return PATCHED_SHA256
    if digest == STOCK_SHA256:
        data = bytearray(original)
        for offset, expected_hex, replacement_hex in PATCHES:
            expected = bytes.fromhex(expected_hex)
            replacement = bytes.fromhex(replacement_hex)
            if len(expected) != len(replacement):
                raise AssertionError(f"patch length mismatch at {offset:#x}")
            actual = bytes(data[offset : offset + len(expected)])
            if actual != expected:
                raise SystemExit(
                    f"unexpected bytes at {offset:#x}: expected {expected.hex()}, got {actual.hex()}"
                )
            data[offset : offset + len(expected)] = replacement

        patched = bytes(data)
        patched_digest = sha256(patched)
        if patched_digest != PATCHED_SHA256:
            raise SystemExit(
                f"patched SHA256 mismatch: expected {PATCHED_SHA256}, got {patched_digest}"
            )
        destination.write_bytes(patched)
        return PATCHED_SHA256

    return _patch_dynamic_elf(original, destination)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    args = parser.parse_args()
    patched_digest = patch(args.source, args.destination or args.source)
    print(patched_digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
