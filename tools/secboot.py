#!/usr/bin/env python3
# Copyright (c) 2026 KSLengYu
# SPDX-License-Identifier: BSD-2-Clause
"""Zero-dependency UEFI Secure Boot tooling for OpenCore (Python 3 + system openssl).

Works with macOS LibreSSL 3.3.6 and OpenSSL 3.x. Never commit generated private keys.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import List, Tuple

OPENSSL = "/usr/bin/openssl" if Path("/usr/bin/openssl").exists() else (shutil.which("openssl") or "openssl")

EFI_GLOBAL_VARIABLE_GUID = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
EFI_IMAGE_SECURITY_DATABASE_GUID = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F"
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
EFI_CERT_SHA256_GUID = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
EFI_CERT_TYPE_PKCS7_GUID = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
SECBOOT_OWNER_GUID = uuid.UUID("4f435342-5749-4e4e-8100-5342544f4f4c").bytes_le

EFI_VAR_ATTR_AUTH_REPLACE = 0x27  # NV | BS | RT | TIME_BASED_AUTH_WRITE
EFI_VAR_ATTR_AUTH_APPEND = 0x67   # NV | BS | RT | TIME_BASED_AUTH_WRITE | APPEND_WRITE

WIN_CERT_REVISION = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_TYPE_EFI_GUID = 0x0EF1

OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"


# ---------- Minimal DER ASN.1 helpers ----------

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


def der_int(v: int) -> bytes:
    if v == 0:
        b = b"\x00"
    else:
        b = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return der_tlv(0x02, b)


def der_null() -> bytes:
    return b"\x05\x00"


def der_octet(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def der_bitstr(data: bytes, unused: int = 0) -> bytes:
    return der_tlv(0x03, bytes([unused]) + data)


def der_seq(items: bytes) -> bytes:
    return der_tlv(0x30, items)


def der_set(items: bytes) -> bytes:
    return der_tlv(0x31, items)


def der_ctx(num: int, data: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | num
    return der_tlv(tag, data)


def der_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        stk = []
        while p:
            stk.append(p & 0x7F)
            p >>= 7
        stk.reverse()
        for i, byte in enumerate(stk):
            out.append(byte | (0x80 if i < len(stk) - 1 else 0))
    return der_tlv(0x06, bytes(out))


def der_read_tlv(data: bytes, pos: int) -> Tuple[int, int, int, int]:
    """Return (tag, content_start, content_end, next_pos)."""
    tag = data[pos]
    pos += 1
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    return tag, pos, pos + length, pos + length


def der_children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tag, cs, ce, nxt = der_read_tlv(data, pos)
        out.append((tag, cs, ce))
        pos = nxt
    return out


def parse_cert_issuer_serial(cert_der: bytes) -> Tuple[bytes, bytes]:
    """Extract raw DER (issuer_tlv, serial_tlv) from an X.509 certificate."""
    tag, cs, ce, _ = der_read_tlv(cert_der, 0)
    assert tag == 0x30, "Certificate must be SEQUENCE"
    tbs_tag, tbs_cs, tbs_ce, _ = der_read_tlv(cert_der, cs)
    assert tbs_tag == 0x30, "TBSCertificate must be SEQUENCE"
    fields = der_children(cert_der, tbs_cs, tbs_ce)
    idx = 0
    if fields[0][0] == 0xA0:  # optional version [0]
        idx = 1
    serial_pos = fields[idx - 1][2] if idx > 0 else tbs_cs
    serial_tlv = cert_der[serial_pos:fields[idx][2]]
    issuer_start = fields[idx + 1][2]
    issuer_tlv = cert_der[issuer_start:fields[idx + 2][2]]
    return issuer_tlv, serial_tlv


# ---------- PE/COFF Authenticode helpers ----------

def parse_pe_layout(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a MZ/PE binary")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")
    _, num_sec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
        checksum_off = opt_off + 64
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
    elif opt_magic == 0x10B:  # PE32
        dd_off = opt_off + 96
        checksum_off = opt_off + 64
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
    else:
        raise ValueError(f"Unsupported PE optional magic: {hex(opt_magic)}")
    if num_rva < 5:
        raise ValueError("PE missing Certificate DataDirectory[4]")
    cert_dir_off = dd_off + 4 * 8
    cert_off, cert_sz = struct.unpack_from("<II", data, cert_dir_off)
    sec_tbl_off = opt_off + opt_sz
    sections = []
    for i in range(num_sec):
        off = sec_tbl_off + i * 40
        raw_sz, raw_ptr = struct.unpack_from("<II", data, off + 16)
        if raw_sz > 0:
            sections.append((raw_ptr, raw_sz))
    sections.sort(key=lambda x: x[0])
    return {
        "pe_off": pe_off,
        "checksum_off": checksum_off,
        "cert_dir_off": cert_dir_off,
        "cert_off": cert_off,
        "cert_sz": cert_sz,
        "size_of_headers": size_of_headers,
        "sections": sections,
    }


def compute_pe_checksum(data: bytes, checksum_off: int) -> int:
    total = 0
    length = len(data)
    limit = length & ~1
    for i in range(0, limit, 2):
        if i == checksum_off or i == checksum_off + 2:
            continue
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[limit]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def strip_existing_cert(data: bytes) -> bytes:
    info = parse_pe_layout(data)
    if info["cert_sz"] > 0 and info["cert_off"] > 0 and info["cert_off"] + info["cert_sz"] == len(data):
        out = bytearray(data[:info["cert_off"]])
        struct.pack_into("<II", out, info["cert_dir_off"], 0, 0)
        return bytes(out)
    return data


def pe_authenticode_hash(data: bytes) -> bytes:
    """Compute SHA-256 Authenticode digest per Microsoft PE/COFF spec."""
    info = parse_pe_layout(data)
    h = hashlib.sha256()
    c_off = info["checksum_off"]
    d_off = info["cert_dir_off"]
    hdr_end = info["size_of_headers"]

    h.update(data[0:c_off])
    h.update(data[c_off + 4:d_off])
    h.update(data[d_off + 8:hdr_end])

    hashed = hdr_end
    for raw_ptr, raw_sz in info["sections"]:
        if raw_ptr + raw_sz > len(data):
            raise ValueError("Section exceeds file size")
        h.update(data[raw_ptr:raw_ptr + raw_sz])
        hashed += raw_sz

    file_end = len(data)
    if info["cert_sz"] > 0:
        file_end = len(data) - info["cert_sz"]
    if hashed < file_end:
        h.update(data[hashed:file_end])
    return h.digest()


def pe_boot_candidate_hashes(data: bytes) -> List[bytes]:
    """Return deduplicated SHA-256 digests for boot.efi (EDK2 HashPeImage first)."""
    info = parse_pe_layout(data)
    primary = pe_authenticode_hash(data)
    hashes: List[bytes] = [primary]
    if info["cert_sz"] > 0 and info["cert_off"] + info["cert_sz"] != len(data):
        c_off = info["checksum_off"]
        d_off = info["cert_dir_off"]
        hdr_end = info["size_of_headers"]
        cert_off = info["cert_off"]
        cert_sz = info["cert_sz"]

        def base_ctx() -> Tuple[hashlib._Hash, int]:
            ctx = hashlib.sha256()
            ctx.update(data[0:c_off])
            ctx.update(data[c_off + 4:d_off])
            ctx.update(data[d_off + 8:hdr_end])
            s = hdr_end
            for raw_ptr, raw_sz in info["sections"]:
                ctx.update(data[raw_ptr:raw_ptr + raw_sz])
                s += raw_sz
            return ctx, s

        # V2: [sum .. cert_off)
        h2, s = base_ctx()
        if s < cert_off:
            h2.update(data[s:cert_off])
        # V3: [sum .. cert_off) + [cert_off + cert_sz .. len)
        h3, s = base_ctx()
        if s < cert_off:
            h3.update(data[s:cert_off])
        if cert_off + cert_sz < len(data):
            h3.update(data[cert_off + cert_sz:len(data)])
        # V4: [max_end .. cert_off)
        h4, _ = base_ctx()
        max_end = max((raw_ptr + raw_sz for raw_ptr, raw_sz in info["sections"]), default=hdr_end)
        if max_end < cert_off:
            h4.update(data[max_end:cert_off])

        for cand in (h2.digest(), h3.digest(), h4.digest()):
            if cand not in hashes:
                hashes.append(cand)
    return hashes


def build_authenticode_pkcs7(pe_hash: bytes, key_path: Path, cert_path: Path) -> bytes:
    cert_der = subprocess.check_output(
        [OPENSSL, "x509", "-in", str(cert_path), "-outform", "DER"]
    )
    issuer_tlv, serial_tlv = parse_cert_issuer_serial(cert_der)

    spc_pe_image_data = der_seq(
        der_bitstr(b"", 0) + der_ctx(0, der_ctx(2, der_tlv(0x80, b"")))
    )
    spc_indirect_value = (
        der_seq(der_oid(OID_SPC_PE_IMAGE_DATA) + spc_pe_image_data) +
        der_seq(der_seq(der_oid(OID_SHA256) + der_null()) + der_octet(pe_hash))
    )
    spc_indirect_tlv = der_seq(spc_indirect_value)
    spc_digest = hashlib.sha256(spc_indirect_value).digest()

    attr_ct = der_seq(der_oid(OID_CONTENT_TYPE) + der_set(der_oid(OID_SPC_INDIRECT_DATA)))
    attr_md = der_seq(der_oid(OID_MESSAGE_DIGEST) + der_set(der_octet(spc_digest)))
    attrs_body = b"".join(sorted([attr_ct, attr_md]))

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(der_set(attrs_body))
        attrs_path = Path(tf.name)
    try:
        sig = subprocess.check_output(
            [OPENSSL, "dgst", "-sha256", "-sign", str(key_path), str(attrs_path)]
        )
    finally:
        attrs_path.unlink(missing_ok=True)

    sha256_alg = der_seq(der_oid(OID_SHA256) + der_null())
    rsa_alg = der_seq(der_oid(OID_RSA_ENCRYPTION) + der_null())
    encap = der_seq(der_oid(OID_SPC_INDIRECT_DATA) + der_ctx(0, spc_indirect_tlv))
    signer_info = der_seq(
        der_int(1) +
        der_seq(issuer_tlv + serial_tlv) +
        sha256_alg +
        der_ctx(0, attrs_body) +
        rsa_alg +
        der_octet(sig)
    )
    signed_data = der_seq(
        der_int(1) +
        der_set(sha256_alg) +
        encap +
        der_ctx(0, cert_der) +
        der_set(signer_info)
    )
    return der_seq(der_oid(OID_SIGNED_DATA) + der_ctx(0, signed_data))


def sign_pe_bytes(raw: bytes, key_path: Path, cert_path: Path) -> bytes:
    base = bytearray(strip_existing_cert(raw))
    pad = (-len(base)) & 7
    if pad:
        base.extend(b"\x00" * pad)
    pe_hash = pe_authenticode_hash(bytes(base))
    p7 = build_authenticode_pkcs7(pe_hash, key_path, cert_path)
    p7_pad = (-len(p7)) & 7
    cert_entry = struct.pack("<IHH", 8 + len(p7) + p7_pad, WIN_CERT_REVISION, WIN_CERT_TYPE_PKCS_SIGNED_DATA) + p7 + (b"\x00" * p7_pad)
    cert_off = len(base)
    out = base + cert_entry
    info = parse_pe_layout(bytes(out))
    struct.pack_into("<II", out, info["cert_dir_off"], cert_off, len(cert_entry))
    cksum = compute_pe_checksum(bytes(out), info["checksum_off"])
    struct.pack_into("<I", out, info["checksum_off"], cksum)
    return bytes(out)


def extract_pe_pkcs7(data: bytes) -> bytes:
    info = parse_pe_layout(data)
    if info["cert_sz"] < 8 or info["cert_off"] == 0:
        raise ValueError("PE has no Authenticode signature")
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", data, info["cert_off"])
    if w_rev != WIN_CERT_REVISION or w_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        raise ValueError(f"Unexpected WIN_CERTIFICATE rev=0x{w_rev:x} type=0x{w_type:x}")
    p7_raw = data[info["cert_off"] + 8:info["cert_off"] + dw_len]
    # Trim 8-byte alignment trailing zeroes using DER outer length
    _, _, _, nxt = der_read_tlv(p7_raw, 0)
    return p7_raw[:nxt]


def verify_pe_file(pe_path: Path, cert_path: Path) -> Tuple[bool, str]:
    data = pe_path.read_bytes()
    info = parse_pe_layout(data)
    cksum_actual = struct.unpack_from("<I", data, info["checksum_off"])[0]
    cksum_calc = compute_pe_checksum(data, info["checksum_off"])
    if cksum_actual != cksum_calc:
        return False, f"PE checksum mismatch (got 0x{cksum_actual:08x}, expected 0x{cksum_calc:08x})"

    pe_hash = pe_authenticode_hash(data)
    p7 = extract_pe_pkcs7(data)

    # 1. Parse outer PKCS#7 structure with OpenSSL/LibreSSL d2i_PKCS7
    with tempfile.NamedTemporaryFile(delete=False) as tf_p7:
        tf_p7.write(p7)
        p7_path = Path(tf_p7.name)
    try:
        r_p7 = subprocess.run(
            [OPENSSL, "pkcs7", "-inform", "DER", "-in", str(p7_path), "-noout", "-print_certs"],
            capture_output=True, text=True
        )
        if r_p7.returncode != 0:
            return False, f"openssl pkcs7 parse failed: {r_p7.stderr.strip()}"
    finally:
        p7_path.unlink(missing_ok=True)

    # 2. Parse ContentInfo -> SignedData -> SpcIndirectDataContent, cert, SignerInfo
    tag, cs, ce, _ = der_read_tlv(p7, 0)
    if tag != 0x30:
        return False, "ContentInfo not SEQUENCE"
    ci_fields = der_children(p7, cs, ce)
    if len(ci_fields) != 2 or ci_fields[1][0] != 0xA0:
        return False, "Invalid ContentInfo layout"
    sd_tag, sd_cs, sd_ce, _ = der_read_tlv(p7, ci_fields[1][1])
    if sd_tag != 0x30:
        return False, "SignedData not SEQUENCE"
    sd_fields = der_children(p7, sd_cs, sd_ce)
    encap_tag, encap_cs, encap_ce = sd_fields[2]
    if encap_tag != 0x30:
        return False, "encapContentInfo not SEQUENCE"
    encap_fields = der_children(p7, encap_cs, encap_ce)
    if len(encap_fields) != 2 or encap_fields[1][0] != 0xA0:
        return False, "Missing SpcIndirectDataContent"
    spc_tag, spc_cs, spc_ce, _ = der_read_tlv(p7, encap_fields[1][1])
    if spc_tag != 0x30:
        return False, "SpcIndirectDataContent not SEQUENCE"
    spc_value = p7[spc_cs:spc_ce]
    spc_digest = hashlib.sha256(spc_value).digest()
    spc_fields = der_children(p7, spc_cs, spc_ce)
    di_tag, di_cs, di_ce = spc_fields[1]
    if di_tag != 0x30:
        return False, "DigestInfo not SEQUENCE"
    di_fields = der_children(p7, di_cs, di_ce)
    if di_fields[1][0] != 0x04:
        return False, "DigestInfo.digest not OCTET STRING"
    embedded_hash = p7[di_fields[1][1]:di_fields[1][2]]
    if embedded_hash != pe_hash:
        return False, f"PE hash mismatch (embedded={embedded_hash.hex()}, actual={pe_hash.hex()})"

    # 3. Verify embedded certificate matches expected db.crt DER exactly
    expected_cert_der = subprocess.check_output([OPENSSL, "x509", "-in", str(cert_path), "-outform", "DER"])
    certs_field = next((f for f in sd_fields if f[0] == 0xA0), None)
    if not certs_field:
        return False, "Missing certificates[0] in SignedData"
    embedded_cert_der = p7[certs_field[1]:certs_field[2]]
    if embedded_cert_der != expected_cert_der:
        return False, "Embedded signer certificate does not match expected cert"

    # 4. Extract SignerInfo -> authenticatedAttributes[0] and RSA signature
    sis_field = next((f for f in sd_fields if f[0] == 0x31 and f is not sd_fields[1]), None)
    if not sis_field:
        return False, "Missing signerInfos SET"
    si_tag, si_cs, si_ce, _ = der_read_tlv(p7, sis_field[1])
    if si_tag != 0x30:
        return False, "SignerInfo not SEQUENCE"
    si_fields = der_children(p7, si_cs, si_ce)
    aa_field = next((f for f in si_fields if f[0] == 0xA0), None)
    if not aa_field:
        return False, "Missing authenticatedAttributes[0]"
    attrs_body = p7[aa_field[1]:aa_field[2]]
    if der_oid(OID_SPC_INDIRECT_DATA) not in attrs_body:
        return False, "authenticatedAttributes missing SPC indirect data contentType"
    if der_octet(spc_digest) not in attrs_body:
        return False, "authenticatedAttributes messageDigest mismatch"
    sig_field = si_fields[-1]
    if sig_field[0] != 0x04:
        return False, "SignerInfo encryptedDigest not OCTET STRING"
    sig_bytes = p7[sig_field[1]:sig_field[2]]

    # 5. Cryptographically verify signature over SET(authenticatedAttributes) with db.crt public key
    pub_pem = subprocess.check_output([OPENSSL, "x509", "-in", str(cert_path), "-pubkey", "-noout"])
    with tempfile.NamedTemporaryFile(delete=False) as tf_pub,          tempfile.NamedTemporaryFile(delete=False) as tf_sig,          tempfile.NamedTemporaryFile(delete=False) as tf_msg:
        tf_pub.write(pub_pem)
        tf_sig.write(sig_bytes)
        tf_msg.write(der_set(attrs_body))
        pub_p, sig_p, msg_p = Path(tf_pub.name), Path(tf_sig.name), Path(tf_msg.name)
    try:
        r_v = subprocess.run(
            [OPENSSL, "dgst", "-sha256", "-verify", str(pub_p), "-signature", str(sig_p), str(msg_p)],
            capture_output=True, text=True
        )
        if r_v.returncode != 0:
            return False, f"openssl dgst -verify failed: {r_v.stderr.strip()} {r_v.stdout.strip()}"
    finally:
        pub_p.unlink(missing_ok=True)
        sig_p.unlink(missing_ok=True)
        msg_p.unlink(missing_ok=True)

    return True, f"OK pe_sha256={pe_hash.hex()}"


# ---------- UEFI ESL & Auth2 helpers ----------

def esl_x509(owner_guid_le: bytes, cert_der: bytes) -> bytes:
    sig_size = 16 + len(cert_der)
    list_size = 28 + sig_size
    return struct.pack("<16sIII", EFI_CERT_X509_GUID, list_size, 0, sig_size) + owner_guid_le + cert_der


def esl_sha256(owner_guid_le: bytes, digest32: bytes) -> bytes:
    assert len(digest32) == 32
    sig_size = 16 + 32
    list_size = 28 + sig_size
    return struct.pack("<16sIII", EFI_CERT_SHA256_GUID, list_size, 0, sig_size) + owner_guid_le + digest32


def efi_time_bytes(dt: datetime.datetime) -> bytes:
    return struct.pack("<HBBBBBBIHBB", dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, 0, 0, 0, 0, 0)


def build_auth2(var_name: str, vendor_guid_str: str, attrs: int, dt: datetime.datetime,
                payload_esl: bytes, signer_key: Path, signer_cert: Path) -> bytes:
    vendor_guid_le = uuid.UUID(vendor_guid_str).bytes_le
    ts = efi_time_bytes(dt)
    blob = var_name.encode("utf-16le") + vendor_guid_le + struct.pack("<I", attrs) + ts + payload_esl

    with tempfile.NamedTemporaryFile(delete=False) as tf_in, tempfile.NamedTemporaryFile(delete=False) as tf_out:
        tf_in.write(blob)
        in_path, out_path = Path(tf_in.name), Path(tf_out.name)
    try:
        subprocess.check_call(
            [OPENSSL, "cms", "-sign", "-signer", str(signer_cert), "-inkey", str(signer_key),
             "-binary", "-outform", "DER", "-md", "sha256", "-nosmimecap", "-noattr",
             "-in", str(in_path), "-out", str(out_path)]
        )
        p7 = out_path.read_bytes()
    finally:
        in_path.unlink(missing_ok=True)
        out_path.unlink(missing_ok=True)

    win_hdr = struct.pack("<IHH16s", 24 + len(p7), WIN_CERT_REVISION, WIN_CERT_TYPE_EFI_GUID, EFI_CERT_TYPE_PKCS7_GUID)
    return ts + win_hdr + p7 + payload_esl


def verify_auth2(auth_path: Path, var_name: str, vendor_guid_str: str, attrs: int, cert_path: Path) -> Tuple[bool, str]:
    data = auth_path.read_bytes()
    if len(data) < 16 + 24:
        return False, "auth file too short"
    ts = data[:16]
    dw_len, w_rev, w_type, cert_type = struct.unpack_from("<IHH16s", data, 16)
    if w_rev != WIN_CERT_REVISION or w_type != WIN_CERT_TYPE_EFI_GUID or cert_type != EFI_CERT_TYPE_PKCS7_GUID:
        return False, "invalid WIN_CERTIFICATE_UEFI_GUID header"
    p7 = data[40:16 + dw_len]
    payload = data[16 + dw_len:]
    vendor_guid_le = uuid.UUID(vendor_guid_str).bytes_le
    blob = var_name.encode("utf-16le") + vendor_guid_le + struct.pack("<I", attrs) + ts + payload

    with tempfile.NamedTemporaryFile(delete=False) as tf_c, tempfile.NamedTemporaryFile(delete=False) as tf_p:
        tf_c.write(blob)
        tf_p.write(p7)
        c_path, p_path = Path(tf_c.name), Path(tf_p.name)
    try:
        r = subprocess.run(
            [OPENSSL, "cms", "-verify", "-binary", "-inform", "DER", "-in", str(p_path),
             "-content", str(c_path), "-CAfile", str(cert_path), "-purpose", "any", "-out", os.devnull],
            capture_output=True, text=True
        )
        if r.returncode != 0:
            return False, f"openssl cms -verify failed: {r.stderr.strip()}"
    finally:
        c_path.unlink(missing_ok=True)
        p_path.unlink(missing_ok=True)
    return True, f"OK p7={len(p7)}B payload={len(payload)}B"


# ---------- CLI commands ----------

def cmd_init_keys(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    specs = [
        ("PK", "/CN=OpenCore Platform Key/", False),
        ("KEK", "/CN=OpenCore Key Exchange Key/", False),
        ("db", "/CN=OpenCore Signature Database Key/", True),
    ]
    for name, subj, is_codesign in specs:
        key_p = out / f"{name}.key"
        crt_p = out / f"{name}.crt"
        der_p = out / f"{name}.der"
        if key_p.exists() and not args.force:
            raise FileExistsError(f"{key_p} already exists (use --force to overwrite)")
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("[req]\n"
                     "distinguished_name = dn\n"
                     "x509_extensions = ext\n"
                     "prompt = no\n"
                     "[dn]\n"
                     f"CN = {subj.split('=', 1)[1].strip('/')}\n"
                     "[ext]\n")
            if is_codesign:
                tf.write("basicConstraints = CA:FALSE\n"
                         "keyUsage = critical, digitalSignature\n"
                         "extendedKeyUsage = codeSigning\n")
            else:
                tf.write("basicConstraints = critical, CA:TRUE\n"
                         "keyUsage = critical, digitalSignature, keyCertSign\n")
            cfg_path = Path(tf.name)
        try:
            subprocess.check_call([
                OPENSSL, "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_p), "-x509", "-sha256", "-days", "3650",
                "-config", str(cfg_path), "-out", str(crt_p)
            ])
        finally:
            cfg_path.unlink(missing_ok=True)
        os.chmod(key_p, 0o600)
        subprocess.check_call([OPENSSL, "x509", "-in", str(crt_p), "-outform", "DER", "-out", str(der_p)])
        print(f"Generated {name}: {key_p} / {crt_p} / {der_p}")
    return 0


def cmd_backup_factory(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for guid, name in [
        (EFI_GLOBAL_VARIABLE_GUID, "PK"),
        (EFI_GLOBAL_VARIABLE_GUID, "KEK"),
        (EFI_IMAGE_SECURITY_DATABASE_GUID, "db"),
        (EFI_IMAGE_SECURITY_DATABASE_GUID, "dbx"),
    ]:
        p = subprocess.run(["nvram", "-x", f"{guid}:{name}"], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError(f"Failed reading factory {name}: {p.stderr.decode('utf-8', 'replace')}")
        d = plistlib.loads(p.stdout)
        raw = d[f"{guid}:{name}"]
        dest = out / f"factory_{name}.esl"
        dest.write_bytes(raw)
        print(f"Backed up {name}: {dest} ({len(raw)} bytes)")
    return 0


def cmd_pe_hash(args: argparse.Namespace) -> int:
    print(pe_authenticode_hash(Path(args.file).read_bytes()).hex())
    return 0


def cmd_sign_pe(args: argparse.Namespace) -> int:
    src = Path(args.inp)
    dst = Path(args.out) if args.out else src
    signed = sign_pe_bytes(src.read_bytes(), Path(args.key), Path(args.cert))
    dst.write_bytes(signed)
    ok, msg = verify_pe_file(dst, Path(args.cert))
    if not ok:
        raise RuntimeError(f"Post-sign verify failed for {dst}: {msg}")
    print(f"SIGNED {dst} ({len(signed)} bytes): {msg}")
    return 0


def cmd_sign_efi_tree(args: argparse.Namespace) -> int:
    root = Path(args.efi_root)
    key_p, cert_p = Path(args.key), Path(args.cert)
    targets = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.name.startswith("._"):
            continue
        if p.suffix.lower() == ".efi":
            targets.append(p)
    if not targets:
        raise RuntimeError(f"No .efi files found under {root}")
    for p in targets:
        signed = sign_pe_bytes(p.read_bytes(), key_p, cert_p)
        p.write_bytes(signed)
        ok, msg = verify_pe_file(p, cert_p)
        if not ok:
            raise RuntimeError(f"Verify failed for {p}: {msg}")
        print(f"SIGNED {p}: {msg}")
    return 0


def cmd_verify_pe(args: argparse.Namespace) -> int:
    ok, msg = verify_pe_file(Path(args.file), Path(args.cert))
    print(f"{args.file}: {msg}")
    return 0 if ok else 1


def cmd_build_auth(args: argparse.Namespace) -> int:
    keys = Path(args.keys)
    factory = Path(args.factory)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

    pk_key, pk_crt, pk_der = keys / "PK.key", keys / "PK.crt", (keys / "PK.der").read_bytes()
    kek_key, kek_crt, kek_der = keys / "KEK.key", keys / "KEK.crt", (keys / "KEK.der").read_bytes()
    db_der = (keys / "db.der").read_bytes()

    fac_db = (factory / "factory_db.esl").read_bytes() if (factory / "factory_db.esl").exists() else b""
    fac_kek = (factory / "factory_KEK.esl").read_bytes() if (factory / "factory_KEK.esl").exists() else b""

    boot_hashes = pe_boot_candidate_hashes(Path(args.boot_efi).read_bytes()) if args.boot_efi else []
    boot_only_esl = b"".join(esl_sha256(SECBOOT_OWNER_GUID, bh) for bh in boot_hashes)
    db_append_esl = esl_x509(SECBOOT_OWNER_GUID, db_der) + boot_only_esl
    db_esl = fac_db + db_append_esl
    kek_esl = fac_kek + esl_x509(SECBOOT_OWNER_GUID, kek_der)
    pk_esl = esl_x509(SECBOOT_OWNER_GUID, pk_der)

    (out / "db.auth").write_bytes(build_auth2("db", EFI_IMAGE_SECURITY_DATABASE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, now, db_esl, kek_key, kek_crt))
    (out / "KEK.auth").write_bytes(build_auth2("KEK", EFI_GLOBAL_VARIABLE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, now, kek_esl, pk_key, pk_crt))
    (out / "PK.auth").write_bytes(build_auth2("PK", EFI_GLOBAL_VARIABLE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, now, pk_esl, pk_key, pk_crt))
    if boot_hashes:
        (out / "db_boot_append.auth").write_bytes(
            build_auth2("db", EFI_IMAGE_SECURITY_DATABASE_GUID, EFI_VAR_ATTR_AUTH_APPEND, now, boot_only_esl, kek_key, kek_crt)
        )
        for idx, bh in enumerate(boot_hashes):
            print(f"boot.efi Authenticode SHA-256[{idx}]: {bh.hex()}")

    checks = [
        ("db.auth", "db", EFI_IMAGE_SECURITY_DATABASE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, kek_crt),
        ("KEK.auth", "KEK", EFI_GLOBAL_VARIABLE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, pk_crt),
        ("PK.auth", "PK", EFI_GLOBAL_VARIABLE_GUID, EFI_VAR_ATTR_AUTH_REPLACE, pk_crt),
    ]
    if boot_hashes:
        checks.append(("db_boot_append.auth", "db", EFI_IMAGE_SECURITY_DATABASE_GUID, EFI_VAR_ATTR_AUTH_APPEND, kek_crt))
    for fn, vname, guid, attrs, crt in checks:
        ok, msg = verify_auth2(out / fn, vname, guid, attrs, crt)
        if not ok:
            raise RuntimeError(f"Auth verify failed for {fn}: {msg}")
        print(f"VERIFIED {out / fn} ({(out / fn).stat().st_size}B): {msg}")
    return 0


def cmd_verify_auth(args: argparse.Namespace) -> int:
    attrs = EFI_VAR_ATTR_AUTH_APPEND if args.append else EFI_VAR_ATTR_AUTH_REPLACE
    guid = EFI_IMAGE_SECURITY_DATABASE_GUID if args.var == "db" else EFI_GLOBAL_VARIABLE_GUID
    ok, msg = verify_auth2(Path(args.file), args.var, guid, attrs, Path(args.cert))
    print(f"{args.file}: {msg}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-dependency UEFI Secure Boot tool for OpenCore")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-keys")
    p_init.add_argument("--out", required=True)
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init_keys)

    p_bak = sub.add_parser("backup-factory")
    p_bak.add_argument("--out", required=True)
    p_bak.set_defaults(func=cmd_backup_factory)

    p_hash = sub.add_parser("pe-hash")
    p_hash.add_argument("file")
    p_hash.set_defaults(func=cmd_pe_hash)

    p_sig = sub.add_parser("sign-pe")
    p_sig.add_argument("--key", required=True)
    p_sig.add_argument("--cert", required=True)
    p_sig.add_argument("--in", dest="inp", required=True)
    p_sig.add_argument("--out", default="")
    p_sig.set_defaults(func=cmd_sign_pe)

    p_tree = sub.add_parser("sign-efi-tree")
    p_tree.add_argument("--key", required=True)
    p_tree.add_argument("--cert", required=True)
    p_tree.add_argument("--efi-root", required=True)
    p_tree.set_defaults(func=cmd_sign_efi_tree)

    p_vpe = sub.add_parser("verify-pe")
    p_vpe.add_argument("--cert", required=True)
    p_vpe.add_argument("file")
    p_vpe.set_defaults(func=cmd_verify_pe)

    p_auth = sub.add_parser("build-auth")
    p_auth.add_argument("--keys", required=True)
    p_auth.add_argument("--factory", required=True)
    p_auth.add_argument("--boot-efi", default="")
    p_auth.add_argument("--out", required=True)
    p_auth.set_defaults(func=cmd_build_auth)

    p_va = sub.add_parser("verify-auth")
    p_va.add_argument("--var", choices=["PK", "KEK", "db"], required=True)
    p_va.add_argument("--cert", required=True)
    p_va.add_argument("--append", action="store_true")
    p_va.add_argument("file")
    p_va.set_defaults(func=cmd_verify_auth)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
