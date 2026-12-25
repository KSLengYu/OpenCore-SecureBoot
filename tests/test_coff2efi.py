#!/usr/bin/env python3
# Copyright (c) 2026 KSLengYu
# SPDX-License-Identifier: BSD-2-Clause
"""Automated test suite for tools/coff2efi.py using Apple Clang."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import coff2efi  # noqa: E402

CLANG_FLAGS = [
    "clang",
    "-target",
    "x86_64-unknown-windows",
    "-ffreestanding",
    "-fno-stack-protector",
    "-mno-red-zone",
    "-mno-stack-arg-probe",
    "-fno-asynchronous-unwind-tables",
    "-fshort-wchar",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
]

SRC_A = r"""
#include <stdint.h>

extern uint64_t helper_b(uint64_t x);
extern uint64_t switch_test(int n);
extern int asm_vmx_smoke(uint64_t *pa);

static volatile int g_local = 11;
static int local_fn(int x) { return x + g_local; }

static const uint16_t kBanner[] = u"OpenCore Linker Test\r\n";

__attribute__((aligned(64))) uint8_t g_align64[128];
__attribute__((aligned(4096))) uint8_t g_align4096[4096];

typedef uint64_t (*fn_t)(uint64_t);
fn_t g_fn_table[2] = { helper_b, (fn_t)0 };

uint64_t efi_main(void *image_handle, void *system_table) {
    (void)image_handle;
    (void)system_table;
    if (g_fn_table[1] == 0) {
        g_fn_table[1] = (fn_t)(uintptr_t)local_fn;
    }
    uint64_t v = g_fn_table[0]((uint64_t)local_fn(5));
    v += switch_test((int)(v & 7));
    v += (uintptr_t)kBanner;
    v += (uintptr_t)g_align64;
    v += (uintptr_t)g_align4096;
    v += (uint64_t)(uintptr_t)asm_vmx_smoke;
    __asm__ volatile("nop");
    return v;
}
"""

SRC_B = r"""
#include <stdint.h>

static volatile int g_local = 99;
static int local_fn(int x) { return x * 3 + g_local; }

uint64_t g_common_buf[32];

uint64_t helper_b(uint64_t x) {
    g_common_buf[0] = x;
    return (uint64_t)local_fn((int)x) + g_common_buf[0];
}

uint64_t switch_test(int n) {
    switch (n) {
        case 0: return 101;
        case 1: return 203;
        case 2: return 307;
        case 3: return 409;
        case 4: return 503;
        case 5: return 607;
        case 6: return 701;
        default: return 809;
    }
}
"""

SRC_S = r"""
.text
.globl asm_vmx_smoke
asm_vmx_smoke:
    xorl %eax, %eax
    vmxon (%rcx)
    jc 1f
    jz 2f
    vmxoff
    ret
1:  movl $1, %eax
    ret
2:  movl $2, %eax
    ret
"""


def run_test() -> None:
    with tempfile.TemporaryDirectory(prefix="coff2efi_test_") as td:
        tmp = Path(td)
        a_c = tmp / "a.c"
        b_c = tmp / "b.c"
        s_f = tmp / "s.S"
        a_obj = tmp / "a.obj"
        b_obj = tmp / "b.obj"
        s_obj = tmp / "s.obj"
        out_efi = tmp / "test.efi"
        a_c.write_text(SRC_A, encoding="utf-8")
        b_c.write_text(SRC_B, encoding="utf-8")
        s_f.write_text(SRC_S, encoding="utf-8")

        for src, obj in ((a_c, a_obj), (b_c, b_obj)):
            res = subprocess.run(
                [*CLANG_FLAGS, "-c", str(src), "-o", str(obj)],
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0, f"clang failed for {src.name}:\n{res.stderr}"

        res_s = subprocess.run(
            ["clang", "-target", "x86_64-unknown-windows", "-c", str(s_f), "-o", str(s_obj)],
            capture_output=True,
            text=True,
        )
        assert res_s.returncode == 0, f"clang asm failed:\n{res_s.stderr}"

        coff2efi.link_coff_to_efi([a_obj, b_obj, s_obj], out_efi, "efi_main", "app")
        info = coff2efi.verify_efi(out_efi, quiet=False)

        assert info["subsystem"] == 10, f"expected EFI_APPLICATION (10), got {info['subsystem']}"
        assert info["reloc_count"] >= 1, "expected at least 1 DIR64 reloc for g_fn_table[0]"

        # Verify section alignment & symbol alignment in parsed COFF objects.
        obj_a = coff2efi.parse_coff_object(a_obj, 0)
        obj_b = coff2efi.parse_coff_object(b_obj, 1)
        data_sec_rva = next(s["rva"] for s in info["sections"] if s["name"] == ".data")
        bss_sec = next(s for s in info["sections"] if s["name"] == ".bss")
        assert data_sec_rva % 0x1000 == 0
        assert bss_sec["rva"] % 0x1000 == 0

        # Confirm g_align64 and g_align4096 alignments in COFF metadata.
        for sym in obj_a.symbols.values():
            if sym.name == "g_align64" and sym.section_num > 0:
                sec = obj_a.sections[sym.section_num - 1]
                assert sec.alignment >= 64, f"g_align64 align={sec.alignment}"
            if sym.name == "g_align4096" and sym.section_num > 0:
                sec = obj_a.sections[sym.section_num - 1]
                assert sec.alignment >= 4096, f"g_align4096 align={sec.alignment}"

        # Confirm .data relocation actually points inside .data.
        data_sec = next(s for s in info["sections"] if s["name"] == ".data")
        in_data = [r for r in info["reloc_entries"] if data_sec["rva"] <= r < data_sec["rva"] + data_sec["vsize"]]
        assert len(in_data) >= 1, f"expected DIR64 reloc inside .data, got {info['reloc_entries']}"

        # Also verify driver subsystem works cleanly.
        drv_efi = tmp / "test_drv.efi"
        coff2efi.link_coff_to_efi([a_obj, b_obj, s_obj], drv_efi, "efi_main", "driver")
        drv_info = coff2efi.verify_efi(drv_efi, quiet=True)
        assert drv_info["subsystem"] == 11

        # Confirm local symbols of same name coexisted cleanly in both objects.
        assert any(s.name == "g_local" for s in obj_a.symbols.values())
        assert any(s.name == "g_local" for s in obj_b.symbols.values())

        print("ALL coff2efi TESTS PASSED")


if __name__ == "__main__":
    run_test()
