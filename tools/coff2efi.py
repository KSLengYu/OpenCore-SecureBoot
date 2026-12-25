#!/usr/bin/env python3
# Copyright (c) 2026 KSLengYu
# SPDX-License-Identifier: BSD-2-Clause
"""Minimal multi-object x86_64 COFF to PE32+ UEFI (.efi) linker and verifier.

Zero external dependencies. Designed for Apple Clang targeting
`x86_64-unknown-windows` when lld-link is not installed.
"""

from __future__ import annotations

import argparse
import dataclasses
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040

IMAGE_SUBSYSTEM_EFI_APPLICATION = 10
IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 11
IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER = 12

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_LNK_INFO = 0x00000200
IMAGE_SCN_LNK_REMOVE = 0x00000800
IMAGE_SCN_LNK_COMDAT = 0x00001000
IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_ALIGN_MASK = 0x00F00000

IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SYM_CLASS_LABEL = 6

IMAGE_REL_AMD64_ABSOLUTE = 0
IMAGE_REL_AMD64_ADDR64 = 1
IMAGE_REL_AMD64_ADDR32 = 2
IMAGE_REL_AMD64_ADDR32NB = 3
IMAGE_REL_AMD64_REL32 = 4
IMAGE_REL_AMD64_REL32_1 = 5
IMAGE_REL_AMD64_REL32_2 = 6
IMAGE_REL_AMD64_REL32_3 = 7
IMAGE_REL_AMD64_REL32_4 = 8
IMAGE_REL_AMD64_REL32_5 = 9
IMAGE_REL_AMD64_SECTION = 10
IMAGE_REL_AMD64_SECREL = 11

IMAGE_REL_BASED_DIR64 = 10

IMAGE_BASE = 0x0000000140000000
SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
DOS_HEADER_SIZE = 0x80
PE_SIGNATURE = b"PE\x00\x00"


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def decode_coff_align(characteristics: int) -> int:
    bits = (characteristics & IMAGE_SCN_ALIGN_MASK) >> 20
    if bits == 0:
        return 16
    return 1 << (bits - 1)


def read_coff_string(strtab: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(strtab):
        return ""
    end = strtab.find(b"\x00", offset)
    if end == -1:
        end = len(strtab)
    return strtab[offset:end].decode("utf-8", errors="replace")


def decode_name(raw8: bytes, strtab: bytes, is_section: bool) -> str:
    if is_section:
        s = raw8.rstrip(b"\x00").decode("ascii", errors="replace")
        if s.startswith("/") and s[1:].isdigit():
            return read_coff_string(strtab, int(s[1:]))
        return s
    first4, second4 = struct.unpack_from("<II", raw8, 0)
    if first4 == 0:
        return read_coff_string(strtab, second4)
    return raw8.rstrip(b"\x00").decode("utf-8", errors="replace")


def is_discarded_section(name: str, characteristics: int) -> bool:
    if characteristics & (
        IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE
    ):
        return True
    base = name.split("$", 1)[0]
    if base in (".drectve", ".llvm_addrsig", ".pdata", ".xdata", ".sxdata", ".chpe"):
        return True
    if base.startswith(".debug"):
        return True
    return False


def classify_section(name: str, characteristics: int) -> str:
    base = name.split("$", 1)[0]
    if (characteristics & IMAGE_SCN_CNT_CODE) or (
        characteristics & IMAGE_SCN_MEM_EXECUTE
    ):
        return ".text"
    if base == ".text":
        return ".text"
    if (characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) or base == ".bss":
        return ".bss"
    if base in (".rdata", ".rodata"):
        return ".rdata"
    if base == ".data":
        return ".data"
    if (characteristics & IMAGE_SCN_MEM_READ) and not (
        characteristics & IMAGE_SCN_MEM_WRITE
    ):
        return ".rdata"
    return ".data"


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    cksum = 0
    length = len(data)
    for i in range(0, length, 2):
        if i == checksum_offset or i == checksum_offset + 2:
            continue
        b0 = data[i]
        b1 = data[i + 1] if i + 1 < length else 0
        cksum += b0 | (b1 << 8)
        cksum = (cksum & 0xFFFF) + (cksum >> 16)
    cksum = (cksum & 0xFFFF) + (cksum >> 16)
    return (cksum + length) & 0xFFFFFFFF


@dataclasses.dataclass
class CoffReloc:
    vaddr: int
    sym_idx: int
    rtype: int


@dataclasses.dataclass
class CoffSymbol:
    index: int
    name: str
    value: int
    section_num: int  # 1-based; 0=undef/common; -1=abs; -2=debug
    sym_type: int
    storage_class: int
    num_aux: int
    aux_bytes: bytes = b""


@dataclasses.dataclass
class CoffSection:
    obj_index: int
    sec_index: int  # 0-based
    name: str
    out_group: str
    vsize: int
    raw_data: bytearray
    alignment: int
    characteristics: int
    is_comdat: bool
    comdat_key: str
    relocs: List[CoffReloc]
    skipped: bool = False
    out_offset: int = 0
    out_rva: int = 0


@dataclasses.dataclass
class CoffObject:
    obj_index: int
    path: Path
    sections: List[CoffSection]
    symbols: Dict[int, CoffSymbol]


def parse_coff_object(path: Path, obj_index: int) -> CoffObject:
    data = path.read_bytes()
    if len(data) < 20:
        raise ValueError(f"{path}: file too small to be COFF object")

    machine, nsec, _ts, symoff, nsym, optsz, _chars = struct.unpack_from(
        "<HHIIIHH", data, 0
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError(
            f"{path}: unsupported COFF machine 0x{machine:04x} (expected 0x8664)"
        )

    strtab_off = symoff + nsym * 18
    if symoff > len(data) or strtab_off > len(data):
        raise ValueError(f"{path}: invalid symbol table bounds")
    strtab = data[strtab_off:]

    symbols: Dict[int, CoffSymbol] = {}
    idx = 0
    while idx < nsym:
        off = symoff + idx * 18
        raw_name = data[off : off + 8]
        val, sec_num, sym_type, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        name = decode_name(raw_name, strtab, is_section=False)
        aux = data[off + 18 : off + 18 + naux * 18] if naux > 0 else b""
        symbols[idx] = CoffSymbol(
            index=idx,
            name=name,
            value=val,
            section_num=sec_num,
            sym_type=sym_type,
            storage_class=sclass,
            num_aux=naux,
            aux_bytes=aux,
        )
        idx += 1 + naux

    sec_hdr_off = 20 + optsz
    sections: List[CoffSection] = []
    for sidx in range(nsec):
        off = sec_hdr_off + sidx * 40
        (
            raw_name,
            vsize,
            _vaddr,
            rsz,
            rptr,
            relptr,
            _lnptr,
            nrel,
            _nln,
            chars,
        ) = struct.unpack_from("<8sIIIIIIHHI", data, off)
        name = decode_name(raw_name, strtab, is_section=True)
        skipped = is_discarded_section(name, chars)

        relocs: List[CoffReloc] = []
        if not skipped and nrel > 0:
            if (chars & IMAGE_SCN_LNK_NRELOC_OVFL) and nrel == 0xFFFF:
                actual_nrel, _s, _t = struct.unpack_from("<IIH", data, relptr)
                start_r = 1
                end_r = actual_nrel
            else:
                start_r = 0
                end_r = nrel
            for r in range(start_r, end_r):
                rv, rsym, rtype = struct.unpack_from("<IIH", data, relptr + r * 10)
                relocs.append(CoffReloc(vaddr=rv, sym_idx=rsym, rtype=rtype))

        if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
            raw_data = bytearray(rsz if rsz > 0 else vsize)
            eff_vsize = len(raw_data)
        else:
            if rsz > 0 and rptr > 0:
                raw_data = bytearray(data[rptr : rptr + rsz])
            elif rsz > 0:
                raw_data = bytearray(rsz)
            else:
                raw_data = bytearray()
            eff_vsize = max(vsize, len(raw_data)) if vsize else len(raw_data)
            if eff_vsize > len(raw_data):
                raw_data.extend(b"\x00" * (eff_vsize - len(raw_data)))

        out_group = classify_section(name, chars)
        align = decode_coff_align(chars)
        is_comdat = bool(chars & IMAGE_SCN_LNK_COMDAT)
        sections.append(
            CoffSection(
                obj_index=obj_index,
                sec_index=sidx,
                name=name,
                out_group=out_group,
                vsize=eff_vsize,
                raw_data=raw_data,
                alignment=align,
                characteristics=chars,
                is_comdat=is_comdat,
                comdat_key="",
                relocs=relocs,
                skipped=skipped,
            )
        )

    # Identify COMDAT primary symbol names for duplicate deduplication.
    for sym in symbols.values():
        if (
            sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            and sym.section_num > 0
            and sym.section_num <= len(sections)
        ):
            sec = sections[sym.section_num - 1]
            if sec.is_comdat and not sec.comdat_key:
                sec.comdat_key = sym.name

    return CoffObject(obj_index=obj_index, path=path, sections=sections, symbols=symbols)


def build_reloc_section(dir64_rvas: List[int]) -> bytes:
    if not dir64_rvas:
        return b""
    pages: Dict[int, List[int]] = {}
    for rva in sorted(set(dir64_rvas)):
        page = rva & ~0xFFF
        pages.setdefault(page, []).append(rva & 0xFFF)
    out = bytearray()
    for page in sorted(pages):
        entries = [(IMAGE_REL_BASED_DIR64 << 12) | off for off in pages[page]]
        if len(entries) % 2 == 1:
            entries.append(0)
        block_size = 8 + len(entries) * 2
        out.extend(struct.pack("<II", page, block_size))
        for ent in entries:
            out.extend(struct.pack("<H", ent))
    return bytes(out)


def link_coff_to_efi(
    obj_paths: List[Path],
    output_path: Path,
    entry_name: str,
    subsystem_name: str,
) -> None:
    if subsystem_name == "app":
        subsystem = IMAGE_SUBSYSTEM_EFI_APPLICATION
    elif subsystem_name == "driver":
        subsystem = IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
    elif subsystem_name == "runtime":
        subsystem = IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER
    else:
        raise ValueError(f"Unsupported subsystem: {subsystem_name}")

    objects = [parse_coff_object(p, i) for i, p in enumerate(obj_paths)]

    # Step 1: Collect global symbols and deduplicate COMDAT sections.
    global_defs: Dict[str, Tuple[int, Optional[CoffSection], int, bool]] = {}
    # Maps sym_name -> (kind: 0=sec, 1=abs, 2=common; sec; value; is_comdat)
    common_sizes: Dict[str, int] = {}
    skipped_comdat: set[Tuple[int, int]] = set()

    for obj in objects:
        # Check COMDAT sections first.
        for sec in obj.sections:
            if sec.skipped or not sec.is_comdat:
                continue
            key = sec.comdat_key
            if not key:
                continue
            if key in global_defs:
                prev_kind, prev_sec, _prev_val, prev_comdat = global_defs[key]
                if prev_comdat and prev_kind == 0 and prev_sec is not None:
                    sec.skipped = True
                    skipped_comdat.add((obj.obj_index, sec.sec_index))
                else:
                    raise ValueError(
                        f"Duplicate symbol '{key}' in {obj.path} (COMDAT vs strong)"
                    )

        for sym in obj.symbols.values():
            if sym.storage_class != IMAGE_SYM_CLASS_EXTERNAL:
                continue
            if sym.section_num == -2:
                continue
            if sym.section_num == -1:
                if sym.name in global_defs:
                    raise ValueError(f"Duplicate absolute symbol '{sym.name}' in {obj.path}")
                global_defs[sym.name] = (1, None, sym.value, False)
            elif sym.section_num == 0:
                if sym.value > 0:
                    # Common symbol
                    prev = common_sizes.get(sym.name, 0)
                    if sym.value > prev:
                        common_sizes[sym.name] = sym.value
            else:
                sec = obj.sections[sym.section_num - 1]
                if (obj.obj_index, sec.sec_index) in skipped_comdat or sec.skipped:
                    continue
                if sym.name in global_defs:
                    prev_kind, prev_sec, prev_val, prev_comdat = global_defs[sym.name]
                    if prev_comdat and sec.is_comdat:
                        continue
                    if prev_kind == 0 and prev_sec is sec and prev_val == sym.value:
                        continue
                    raise ValueError(
                        f"Duplicate external symbol '{sym.name}' in {obj.path}"
                    )
                global_defs[sym.name] = (0, sec, sym.value, sec.is_comdat)

    # Create synthetic .bss allocations for common symbols not defined strongly.
    common_offsets: Dict[str, int] = {}
    group_order = [".text", ".rdata", ".data", ".bss"]
    group_sections: Dict[str, List[CoffSection]] = {g: [] for g in group_order}
    for obj in objects:
        for sec in obj.sections:
            if not sec.skipped:
                group_sections[sec.out_group].append(sec)

    group_buffers: Dict[str, bytearray] = {g: bytearray() for g in group_order}
    for g in group_order:
        buf = group_buffers[g]
        for sec in group_sections[g]:
            off = align_up(len(buf), sec.alignment)
            if off > len(buf):
                buf.extend(b"\x00" * (off - len(buf)))
            sec.out_offset = off
            buf.extend(sec.raw_data)

    # Append common symbols into .bss buffer.
    bss_buf = group_buffers[".bss"]
    for cname in sorted(common_sizes):
        if cname in global_defs:
            continue
        sz = common_sizes[cname]
        if sz >= 4096:
            c_align = 4096
        elif sz >= 64:
            c_align = 64
        elif sz >= 16:
            c_align = 16
        elif sz >= 8:
            c_align = 8
        elif sz >= 4:
            c_align = 4
        else:
            c_align = 1
        off = align_up(len(bss_buf), c_align)
        if off > len(bss_buf):
            bss_buf.extend(b"\x00" * (off - len(bss_buf)))
        common_offsets[cname] = off
        bss_buf.extend(b"\x00" * sz)

    # Step 2: Assign virtual addresses (RVAs) to output sections.
    active_groups = [g for g in group_order if len(group_buffers[g]) > 0]
    if ".text" not in active_groups:
        raise ValueError("No executable .text section found in input objects")

    group_rva: Dict[str, int] = {}
    group_sec_index_1based: Dict[str, int] = {}
    cur_rva = SECTION_ALIGNMENT  # 0x1000
    for idx_g, g in enumerate(active_groups):
        group_rva[g] = cur_rva
        group_sec_index_1based[g] = idx_g + 1
        for sec in group_sections[g]:
            sec.out_rva = cur_rva + sec.out_offset
        cur_rva = align_up(cur_rva + len(group_buffers[g]), SECTION_ALIGNMENT)

    common_rvas: Dict[str, int] = {}
    if ".bss" in group_rva:
        for cname, coff_off in common_offsets.items():
            common_rvas[cname] = group_rva[".bss"] + coff_off

    # Helper to resolve any symbol in an object file.
    def resolve_symbol(obj: CoffObject, sym_idx: int) -> Tuple[int, str, bool]:
        # Returns (value_or_rva, group_name, is_absolute)
        if sym_idx not in obj.symbols:
            raise ValueError(f"{obj.path}: invalid relocation symbol index {sym_idx}")
        sym = obj.symbols[sym_idx]
        if sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL:
            if sym.section_num > 0:
                sec = obj.sections[sym.section_num - 1]
                if not sec.skipped:
                    return (sec.out_rva + sym.value, sec.out_group, False)
            if sym.name in global_defs:
                kind, gsec, gval, _ = global_defs[sym.name]
                if kind == 1:
                    return (gval, "", True)
                assert gsec is not None
                return (gsec.out_rva + gval, gsec.out_group, False)
            if sym.name in common_rvas:
                return (common_rvas[sym.name], ".bss", False)
            raise ValueError(f"Unresolved external symbol '{sym.name}' (referenced in {obj.path})")
        if sym.section_num == -1:
            return (sym.value, "", True)
        if sym.section_num <= 0 or sym.section_num > len(obj.sections):
            raise ValueError(
                f"{obj.path}: unsupported local symbol '{sym.name}' in section {sym.section_num}"
            )
        sec = obj.sections[sym.section_num - 1]
        if sec.skipped:
            # Local reference into skipped COMDAT section: resolve via its key if present.
            if sec.comdat_key in global_defs:
                kind, gsec, gval, _ = global_defs[sec.comdat_key]
                if kind == 0 and gsec is not None:
                    return (gsec.out_rva + sym.value, gsec.out_group, False)
            raise ValueError(
                f"{obj.path}: relocation references skipped section '{sec.name}' (sym '{sym.name}')"
            )
        return (sec.out_rva + sym.value, sec.out_group, False)

    # Step 3: Apply relocations and collect DIR64 base relocations.
    dir64_rvas: List[int] = []
    for obj in objects:
        for sec in obj.sections:
            if sec.skipped or not sec.relocs:
                continue
            buf = group_buffers[sec.out_group]
            for rel in sec.relocs:
                patch_off = sec.out_offset + rel.vaddr
                patch_rva = sec.out_rva + rel.vaddr
                if rel.rtype == IMAGE_REL_AMD64_ABSOLUTE:
                    continue
                target_val, target_group, is_abs = resolve_symbol(obj, rel.sym_idx)
                if rel.rtype == IMAGE_REL_AMD64_ADDR64:
                    addend = struct.unpack_from("<q", buf, patch_off)[0]
                    if is_abs:
                        final_val = (target_val + addend) & 0xFFFFFFFFFFFFFFFF
                    else:
                        final_val = (IMAGE_BASE + target_val + addend) & 0xFFFFFFFFFFFFFFFF
                        dir64_rvas.append(patch_rva)
                    struct.pack_into("<Q", buf, patch_off, final_val)
                elif rel.rtype == IMAGE_REL_AMD64_ADDR32:
                    sym = obj.symbols.get(rel.sym_idx)
                    sname = sym.name if sym else f"#{rel.sym_idx}"
                    raise ValueError(
                        f"{obj.path}({sec.name}+0x{rel.vaddr:x}): unsupported IMAGE_REL_AMD64_ADDR32 "
                        f"for '{sname}' (UEFI x86_64 must be relocatable above 4GB)"
                    )
                elif rel.rtype == IMAGE_REL_AMD64_ADDR32NB:
                    addend = struct.unpack_from("<i", buf, patch_off)[0]
                    final_val = target_val + addend
                    if not (0 <= final_val <= 0xFFFFFFFF):
                        raise ValueError(
                            f"{obj.path}({sec.name}+0x{rel.vaddr:x}): ADDR32NB overflow 0x{final_val:x}"
                        )
                    struct.pack_into("<I", buf, patch_off, final_val)
                elif IMAGE_REL_AMD64_REL32 <= rel.rtype <= IMAGE_REL_AMD64_REL32_5:
                    if is_abs:
                        raise ValueError(
                            f"{obj.path}({sec.name}+0x{rel.vaddr:x}): REL32 to absolute symbol unsupported"
                        )
                    disp_extra = rel.rtype - IMAGE_REL_AMD64_REL32
                    addend = struct.unpack_from("<i", buf, patch_off)[0]
                    delta = target_val - (patch_rva + 4 + disp_extra) + addend
                    if not (-0x80000000 <= delta <= 0x7FFFFFFF):
                        raise ValueError(
                            f"{obj.path}({sec.name}+0x{rel.vaddr:x}): REL32 overflow ({delta})"
                        )
                    struct.pack_into("<i", buf, patch_off, delta)
                elif rel.rtype == IMAGE_REL_AMD64_SECREL:
                    if is_abs:
                        raise ValueError(
                            f"{obj.path}({sec.name}+0x{rel.vaddr:x}): SECREL to absolute symbol unsupported"
                        )
                    addend = struct.unpack_from("<i", buf, patch_off)[0]
                    val = (target_val - group_rva[target_group] + addend) & 0xFFFFFFFF
                    struct.pack_into("<I", buf, patch_off, val)
                elif rel.rtype == IMAGE_REL_AMD64_SECTION:
                    if is_abs:
                        struct.pack_into("<H", buf, patch_off, 0)
                    else:
                        struct.pack_into("<H", buf, patch_off, group_sec_index_1based[target_group])
                else:
                    raise ValueError(
                        f"{obj.path}({sec.name}+0x{rel.vaddr:x}): unsupported relocation type {rel.rtype}"
                    )

    # Step 4: Resolve entry point.
    if entry_name not in global_defs:
        raise ValueError(f"Entry point symbol '{entry_name}' not found")
    ekind, esec, eval_, _ = global_defs[entry_name]
    if ekind != 0 or esec is None or esec.out_group != ".text":
        raise ValueError(f"Entry point '{entry_name}' must reside in .text")
    entry_rva = esec.out_rva + eval_

    # Step 5: Build .reloc section.
    reloc_bytes = build_reloc_section(dir64_rvas)
    out_sections: List[Tuple[str, int, int, int, bytes, int]] = []
    # Tuple: (name, rva, vsize, raw_size, raw_bytes_padded, characteristics)

    for g in active_groups:
        buf = bytes(group_buffers[g])
        vsize = len(buf)
        rva = group_rva[g]
        if g == ".text":
            chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
            raw_size = align_up(vsize, FILE_ALIGNMENT)
            raw_padded = buf + b"\x00" * (raw_size - vsize)
        elif g == ".rdata":
            chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
            raw_size = align_up(vsize, FILE_ALIGNMENT)
            raw_padded = buf + b"\x00" * (raw_size - vsize)
        elif g == ".data":
            chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE
            raw_size = align_up(vsize, FILE_ALIGNMENT)
            raw_padded = buf + b"\x00" * (raw_size - vsize)
        else:  # .bss
            chars = IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE
            raw_size = 0
            raw_padded = b""
        out_sections.append((g, rva, vsize, raw_size, raw_padded, chars))

    reloc_rva = 0
    reloc_vsize = 0
    if reloc_bytes:
        reloc_rva = cur_rva
        reloc_vsize = len(reloc_bytes)
        reloc_raw_size = align_up(reloc_vsize, FILE_ALIGNMENT)
        reloc_padded = reloc_bytes + b"\x00" * (reloc_raw_size - reloc_vsize)
        out_sections.append(
            (
                ".reloc",
                reloc_rva,
                reloc_vsize,
                reloc_raw_size,
                reloc_padded,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
            )
        )
        cur_rva = align_up(cur_rva + reloc_vsize, SECTION_ALIGNMENT)

    size_of_image = cur_rva
    num_sections = len(out_sections)
    opt_hdr_size = 112 + 16 * 8  # 240 bytes
    headers_raw_end = DOS_HEADER_SIZE + 4 + 20 + opt_hdr_size + num_sections * 40
    size_of_headers = align_up(headers_raw_end, FILE_ALIGNMENT)
    if size_of_headers > SECTION_ALIGNMENT:
        raise ValueError("PE headers exceed first 4KB section alignment")

    # Compute file offsets.
    file_pos = size_of_headers
    section_headers = bytearray()
    section_payloads = bytearray()
    size_of_code = 0
    size_of_init_data = 0
    size_of_uninit_data = 0
    base_of_code = group_rva[".text"]

    for sname, rva, vsize, raw_size, raw_padded, chars in out_sections:
        ptr_raw = file_pos if raw_size > 0 else 0
        if raw_size > 0:
            section_payloads.extend(raw_padded)
            file_pos += raw_size
        if chars & IMAGE_SCN_CNT_CODE:
            size_of_code += raw_size
        elif chars & IMAGE_SCN_CNT_INITIALIZED_DATA:
            size_of_init_data += raw_size
        elif chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
            size_of_uninit_data += align_up(vsize, SECTION_ALIGNMENT)
        name8 = sname.encode("ascii")[:8].ljust(8, b"\x00")
        section_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name8,
                vsize,
                rva,
                raw_size,
                ptr_raw,
                0,
                0,
                0,
                0,
                chars,
            )
        )

    # DOS header with e_lfanew = DOS_HEADER_SIZE (0x80).
    dos_hdr = bytearray(DOS_HEADER_SIZE)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, DOS_HEADER_SIZE)

    coff_hdr = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_AMD64,
        num_sections,
        0,
        0,
        0,
        opt_hdr_size,
        IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE,
    )

    opt_hdr = bytearray(opt_hdr_size)
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        opt_hdr,
        0,
        IMAGE_NT_OPTIONAL_HDR64_MAGIC,  # Magic
        1,  # MajorLinkerVersion
        0,  # MinorLinkerVersion
        size_of_code,
        size_of_init_data,
        size_of_uninit_data,
        entry_rva,
        base_of_code,
        IMAGE_BASE,
        SECTION_ALIGNMENT,
        FILE_ALIGNMENT,
        0,  # MajorOperatingSystemVersion
        0,  # MinorOperatingSystemVersion
        0,  # MajorImageVersion
        0,  # MinorImageVersion
        0,  # MajorSubsystemVersion
        0,  # MinorSubsystemVersion
        0,  # Win32VersionValue
        size_of_image,
        size_of_headers,
        0,  # CheckSum (filled below)
        subsystem,
        IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
        0x10000,  # SizeOfStackReserve
        0x10000,  # SizeOfStackCommit
        0x10000,  # SizeOfHeapReserve
        0x10000,  # SizeOfHeapCommit
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    )

    # DataDirectory[5] = Base Relocation Table
    if reloc_rva and reloc_vsize:
        struct.pack_into("<II", opt_hdr, 112 + 5 * 8, reloc_rva, reloc_vsize)

    image = bytearray()
    image.extend(dos_hdr)
    image.extend(PE_SIGNATURE)
    image.extend(coff_hdr)
    image.extend(opt_hdr)
    image.extend(section_headers)
    if len(image) < size_of_headers:
        image.extend(b"\x00" * (size_of_headers - len(image)))
    image.extend(section_payloads)

    checksum_offset = DOS_HEADER_SIZE + 4 + 20 + 64
    checksum = compute_pe_checksum(image, checksum_offset)
    struct.pack_into("<I", image, checksum_offset, checksum)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(image)


def verify_efi(path: Path, quiet: bool = False) -> dict:
    data = path.read_bytes()
    if len(data) < 0x100:
        raise ValueError(f"{path}: too small ({len(data)} bytes)")
    if data[0:2] != b"MZ":
        raise ValueError(f"{path}: missing MZ signature")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != PE_SIGNATURE:
        raise ValueError(f"{path}: invalid PE signature at 0x{pe_off:x}")

    machine, nsec, _ts, _symoff, _nsym, optsz, chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError(f"{path}: wrong machine 0x{machine:04x}")
    if not (chars & IMAGE_FILE_EXECUTABLE_IMAGE):
        raise ValueError(f"{path}: IMAGE_FILE_EXECUTABLE_IMAGE not set")

    opt_off = pe_off + 24
    if optsz < 112 or opt_off + optsz > len(data):
        raise ValueError(f"{path}: invalid optional header size {optsz}")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise ValueError(f"{path}: not PE32+ (magic=0x{magic:04x})")

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    sec_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
    size_of_image, size_of_headers, stored_cksum = struct.unpack_from(
        "<III", data, opt_off + 56
    )
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]

    if subsystem not in (
        IMAGE_SUBSYSTEM_EFI_APPLICATION,
        IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
        IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
    ):
        raise ValueError(f"{path}: unexpected subsystem {subsystem}")
    if size_of_headers % file_align != 0 or size_of_headers > len(data):
        raise ValueError(f"{path}: invalid SizeOfHeaders 0x{size_of_headers:x}")

    cksum_off = opt_off + 64
    calc_cksum = compute_pe_checksum(data, cksum_off)
    if calc_cksum != stored_cksum:
        raise ValueError(
            f"{path}: checksum mismatch (stored=0x{stored_cksum:08x}, calc=0x{calc_cksum:08x})"
        )

    sec_off = opt_off + optsz
    sections = []
    entry_in_text = False
    for i in range(nsec):
        raw_name, vsize, rva, rsz, rptr, _rel, _ln, _nr, _nl, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off + i * 40
        )
        sname = raw_name.rstrip(b"\x00").decode("ascii", errors="replace")
        if rva % sec_align != 0:
            raise ValueError(f"{path}: section {sname} RVA 0x{rva:x} not aligned to 0x{sec_align:x}")
        if rsz > 0:
            if rptr % file_align != 0:
                raise ValueError(f"{path}: section {sname} raw ptr 0x{rptr:x} not aligned")
            if rptr + rsz > len(data):
                raise ValueError(f"{path}: section {sname} exceeds file bounds")
        end_rva = rva + max(vsize, rsz)
        if end_rva > size_of_image:
            raise ValueError(f"{path}: section {sname} exceeds SizeOfImage")
        if (schars & IMAGE_SCN_MEM_EXECUTE) and (rva <= entry_rva < rva + vsize):
            entry_in_text = True
        sections.append(
            {
                "name": sname,
                "rva": rva,
                "vsize": vsize,
                "raw_size": rsz,
                "raw_ptr": rptr,
                "chars": schars,
            }
        )

    if not entry_in_text:
        raise ValueError(f"{path}: entry RVA 0x{entry_rva:x} not inside executable section")

    # Validate .reloc directory.
    reloc_entries: List[int] = []
    if num_dirs > 5:
        rel_rva, rel_sz = struct.unpack_from("<II", data, opt_off + 112 + 5 * 8)
        if rel_rva or rel_sz:
            rel_sec = next(
                (s for s in sections if s["rva"] <= rel_rva < s["rva"] + s["raw_size"]),
                None,
            )
            if rel_sec is None:
                raise ValueError(f"{path}: .reloc directory RVA 0x{rel_rva:x} not in any section")
            rel_file_off = rel_sec["raw_ptr"] + (rel_rva - rel_sec["rva"])
            rel_blob = data[rel_file_off : rel_file_off + rel_sz]
            pos = 0
            while pos < len(rel_blob):
                if pos + 8 > len(rel_blob):
                    raise ValueError(f"{path}: truncated .reloc block header")
                page_rva, blk_sz = struct.unpack_from("<II", rel_blob, pos)
                if blk_sz < 8 or pos + blk_sz > len(rel_blob):
                    raise ValueError(f"{path}: invalid .reloc block size {blk_sz}")
                for eoff in range(pos + 8, pos + blk_sz, 2):
                    ent = struct.unpack_from("<H", rel_blob, eoff)[0]
                    rtype = ent >> 12
                    roff = ent & 0xFFF
                    if rtype == 0:
                        continue
                    if rtype != IMAGE_REL_BASED_DIR64:
                        raise ValueError(f"{path}: unexpected base reloc type {rtype}")
                    target_rva = page_rva + roff
                    if target_rva + 8 > size_of_image:
                        raise ValueError(f"{path}: base reloc target 0x{target_rva:x} out of bounds")
                    reloc_entries.append(target_rva)
                pos += blk_sz

    info = {
        "path": str(path),
        "file_size": len(data),
        "image_base": image_base,
        "size_of_image": size_of_image,
        "entry_rva": entry_rva,
        "subsystem": subsystem,
        "checksum": stored_cksum,
        "sections": sections,
        "reloc_count": len(reloc_entries),
        "reloc_entries": reloc_entries,
    }
    if not quiet:
        if subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION:
            sub_label = "EFI_APPLICATION"
        elif subsystem == IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
            sub_label = "EFI_RUNTIME_SERVICES_DRIVER"
        else:
            sub_label = "EFI_BOOT_SERVICE_DRIVER"
        print(
            f"OK {path}: size={len(data)}B image=0x{size_of_image:x} "
            f"entry=0x{entry_rva:x} subsystem={subsystem}({sub_label}) "
            f"relocs={len(reloc_entries)} cksum=0x{stored_cksum:08x}"
        )
        for s in sections:
            print(
                f"  {s['name']:<8} rva=0x{s['rva']:06x} vsize=0x{s['vsize']:06x} "
                f"raw=0x{s['raw_size']:06x} ptr=0x{s['raw_ptr']:06x} chars=0x{s['chars']:08x}"
            )
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-object x86_64 COFF to PE32+ UEFI linker")
    ap.add_argument("--verify", metavar="EFI", help="Verify an existing PE32+ .efi image")
    ap.add_argument("--entry", default="efi_main", help="Entry point symbol name")
    ap.add_argument(
        "--subsystem",
        choices=("app", "driver", "runtime"),
        default="app",
        help="UEFI subsystem type",
    )
    ap.add_argument("-o", "--output", help="Output .efi path")
    ap.add_argument("objects", nargs="*", help="Input COFF .obj files")
    args = ap.parse_args()

    if args.verify:
        verify_efi(Path(args.verify))
        return 0

    if not args.output or not args.objects:
        ap.error("Provide -o <out.efi> and at least one input .obj file, or use --verify")

    link_coff_to_efi(
        [Path(p) for p in args.objects],
        Path(args.output),
        args.entry,
        args.subsystem,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
