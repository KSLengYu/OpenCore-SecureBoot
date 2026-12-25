#!/usr/bin/env python3
# Copyright (c) 2026 KSLengYu
# SPDX-License-Identifier: BSD-2-Clause
"""Unit tests for tools/secboot.py using real PE32+ binaries and system openssl."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "secboot.py"
sys.path.insert(0, str(ROOT / "tools"))
import secboot  # noqa: E402


def make_synthetic_pe32p() -> bytes:
    """Build a minimal valid PE32+ EFI binary (1 section)."""
    import struct

    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    pe = 0x80
    buf[pe:pe + 4] = b"PE\x00\x00"
    # Machine=AMD64, NumSec=1, SizeOfOptHdr=0xF0, Characteristics=0x22
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, 0x200)   # SizeOfHeaders
    struct.pack_into("<H", buf, opt + 68, 10)      # Subsystem EFI_APPLICATION
    struct.pack_into("<I", buf, opt + 108, 16)     # NumberOfRvaAndSizes
    sec = opt + 0xF0
    buf[sec:sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, sec + 36, 0x60000020)
    buf[0x200:0x204] = b"\x31\xc0\xc3\x90"  # xor eax, eax; ret; nop
    ck = secboot.compute_pe_checksum(bytes(buf), opt + 64)
    struct.pack_into("<I", buf, opt + 64, ck)
    return bytes(buf)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="secboot_test_") as td:
        tmp = Path(td)
        keys = tmp / "keys"
        fac = tmp / "factory"
        auth = tmp / "auth"
        fac.mkdir()

        subprocess.check_call([sys.executable, str(TOOL), "init-keys", "--out", str(keys)])
        # Synthetic factory ESL blobs
        (fac / "factory_db.esl").write_bytes(secboot.esl_sha256(secboot.SECBOOT_OWNER_GUID, b"\x11" * 32))
        (fac / "factory_KEK.esl").write_bytes(secboot.esl_sha256(secboot.SECBOOT_OWNER_GUID, b"\x22" * 32))

        pe_raw = make_synthetic_pe32p()
        pe_in = tmp / "boot.efi"
        pe_signed = tmp / "signed.efi"
        pe_in.write_bytes(pe_raw)

        h_unsigned = secboot.pe_authenticode_hash(pe_raw)
        subprocess.check_call([
            sys.executable, str(TOOL), "sign-pe",
            "--key", str(keys / "db.key"),
            "--cert", str(keys / "db.crt"),
            "--in", str(pe_in),
            "--out", str(pe_signed),
        ])
        h_signed = secboot.pe_authenticode_hash(pe_signed.read_bytes())
        assert h_unsigned == h_signed, "PE Authenticode hash changed after signing!"

        # Re-signing must be idempotent on digest (strips previous WIN_CERTIFICATE)
        pe_resigned = tmp / "resigned.efi"
        subprocess.check_call([
            sys.executable, str(TOOL), "sign-pe",
            "--key", str(keys / "db.key"),
            "--cert", str(keys / "db.crt"),
            "--in", str(pe_signed),
            "--out", str(pe_resigned),
        ])
        assert secboot.pe_authenticode_hash(pe_resigned.read_bytes()) == h_unsigned
        assert len(pe_resigned.read_bytes()) == len(pe_signed.read_bytes())

        subprocess.check_call([
            sys.executable, str(TOOL), "verify-pe",
            "--cert", str(keys / "db.crt"),
            str(pe_resigned),
        ])

        subprocess.check_call([
            sys.executable, str(TOOL), "build-auth",
            "--keys", str(keys),
            "--factory", str(fac),
            "--boot-efi", str(pe_in),
            "--out", str(auth),
        ])
        for fn, var, app in [
            ("db.auth", "db", False),
            ("KEK.auth", "KEK", False),
            ("PK.auth", "PK", False),
            ("db_boot_append.auth", "db", True),
        ]:
            cmd = [sys.executable, str(TOOL), "verify-auth", "--var", var,
                   "--cert", str(keys / ("KEK.crt" if var == "db" else "PK.crt"))]
            if app:
                cmd.append("--append")
            cmd.append(str(auth / fn))
            subprocess.check_call(cmd)

    # Test Apple-style non-trailing DataDirectory[4] (cert_sz=8 before trailing signature bytes)
    import hashlib, struct
    apple_pe = bytearray(pe_raw)
    cert_off = len(apple_pe) + 8
    apple_pe.extend(b"\x00" * 8)          # gap between section end and cert_off
    apple_pe.extend(b"\x10\x04\x00\x00\x20\x00\x00\x00")  # 8-byte pointer table
    apple_pe.extend(b"\xAA" * 32)       # trailing Apple signature blob
    opt = 0x80 + 24
    dd4 = opt + 112 + 32
    struct.pack_into("<II", apple_pe, dd4, cert_off, 8)
    apple_bytes = bytes(apple_pe)
    c_off = opt + 64
    expected_edk2 = hashlib.sha256(
        apple_bytes[0:c_off] + apple_bytes[c_off + 4:dd4] + apple_bytes[dd4 + 8:0x200] +
        apple_bytes[0x200:0x400] + apple_bytes[0x400:len(apple_bytes) - 8]
    ).digest()
    assert secboot.pe_authenticode_hash(apple_bytes) == expected_edk2, "EDK2 HashPeImage mismatch!"
    cands = secboot.pe_boot_candidate_hashes(apple_bytes)
    assert cands[0] == expected_edk2 and len(cands) == 3 and len(set(cands)) == len(cands)
    print(f"Apple-style PE candidate hashes: {len(cands)} (EDK2 primary OK)")

    print("ALL secboot TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
