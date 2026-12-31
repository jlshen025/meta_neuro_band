#!/usr/bin/env python3
"""
Firmware decoder: extract certificates, analyze strings, and attempt blind decryption.
Extends otbh_parser.py output with deeper analysis.

Usage:
    python3 decode_firmware.py [partitions_dir]
"""

import struct
import os
import re
import sys
import hashlib
import math
from collections import Counter


# ── Certificate Parsing ────────────────────────────────────────────────────────

def parse_der_tag(data, offset):
    """Parse a DER tag and length. Returns (tag_bytes, length, value_offset)."""
    tag = data[offset]
    offset += 1
    if tag & 0x1f == 0x1f:
        # Multi-byte tag
        while data[offset] & 0x80:
            offset += 1
        offset += 1

    # Length
    len_byte = data[offset]
    offset += 1
    if len_byte & 0x80:
        n_bytes = len_byte & 0x7f
        if n_bytes == 1:
            length = data[offset]
            offset += 1
        elif n_bytes <= 3:
            length = int.from_bytes(data[offset:offset+n_bytes], 'big')
            offset += n_bytes
        else:
            return tag, 0, offset  # Indefinite length
    else:
        length = len_byte

    return tag, length, offset


def find_certificates(data, base_offset=0):
    """Find all X.509 certificates in binary data by DER scanning."""
    certs = []
    pos = 0
    while pos < len(data) - 4:
        idx = data.find(b'\x30\x82', pos)
        if idx == -1:
            break
        seq_len = struct.unpack_from('>H', data, idx + 2)[0]
        if 200 < seq_len < 4000 and idx + 4 + seq_len <= len(data):
            # Verify it's a cert (inner structure starts with SEQUENCE)
            inner = data[idx+4:idx+6]
            if inner[:1] == b'\x30':
                cert_data = data[idx:idx + 4 + seq_len]
                certs.append((idx, cert_data))
        pos = idx + 2
    return certs


def extract_cert_fields(cert_der):
    """Extract key fields from an X.509 cert DER without full ASN.1 parsing."""
    info = {}

    # Try to find the subject/issuer by scanning for known OIDs
    # OID for CN (Common Name): 2.5.4.3 = 55 04 03
    # OID for O (Organization): 2.5.4.10 = 55 04 0a
    # OID for RSA: 1.2.840.113549.1.1.1

    # Extract CN values (printable strings after 55 04 03)
    cn_oid = b'\x55\x04\x03'
    pos = 0
    cns = []
    while True:
        idx = cert_der.find(cn_oid, pos)
        if idx == -1:
            break
        # After OID tag+length, comes a STRING (tag 0x0c = UTF8String or 0x13 = PrintableString)
        after_oid = idx + 3
        if after_oid < len(cert_der):
            str_tag = cert_der[after_oid]
            if str_tag in (0x0c, 0x13, 0x0e):  # UTF8String, PrintableString, IA5String
                str_len = cert_der[after_oid + 1]
                cn = cert_der[after_oid+2:after_oid+2+str_len]
                cns.append(cn.decode('ascii', 'replace'))
        pos = idx + 1

    info['common_names'] = cns

    # Extract validity dates (UTCTime = tag 0x17)
    dates = []
    pos = 0
    utc_tag = b'\x17\x0d'  # UTCTime tag + length 13
    while True:
        idx = cert_der.find(utc_tag, pos)
        if idx == -1:
            break
        date_str = cert_der[idx+2:idx+15].decode('ascii', 'replace')
        dates.append(date_str)
        pos = idx + 1
    info['dates'] = dates

    return info


# ── String Extraction ──────────────────────────────────────────────────────────

def extract_strings(data, min_len=6):
    """Extract printable ASCII strings from binary data."""
    strings = []
    current = bytearray()
    for b in data:
        if 0x20 <= b <= 0x7e:
            current.append(b)
        else:
            if len(current) >= min_len:
                strings.append(current.decode('ascii'))
            current = bytearray()
    if len(current) >= min_len:
        strings.append(current.decode('ascii'))
    return strings


# ── Encryption Analysis ────────────────────────────────────────────────────────

def shannon_entropy(data):
    if not data:
        return 0.0
    freq = Counter(data)
    total = len(data)
    return -sum(c/total * math.log2(c/total) for c in freq.values())


def find_structured_regions(data, threshold=7.5, window=256):
    """Find regions with varying entropy - may indicate mixed encrypted/plaintext."""
    regions = []
    for i in range(0, len(data), window):
        chunk = data[i:i+window]
        h = shannon_entropy(chunk)
        if h < threshold:
            regions.append((i, h))
    return regions


# ── Blind Decryption Attempts ──────────────────────────────────────────────────

def try_xor_decrypt(data, key_bytes):
    """Try XOR with a repeating key."""
    if not key_bytes:
        return data
    return bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))


def try_zero_iv_ctr(data, block_size=16):
    """
    Simplified AES-CTR simulation: XOR with counter blocks.
    Not real AES without a key, but tests the pattern.
    """
    result = bytearray(data)
    counter = 0
    for i in range(0, len(data), block_size):
        # XOR with counter value bytes
        ctr_bytes = struct.pack('>Q', counter) + b'\x00' * (block_size - 8)
        for j in range(min(block_size, len(data) - i)):
            result[i + j] ^= ctr_bytes[j]
        counter += 1
    return bytes(result)


def check_elf_header(data):
    """Check if data starts with valid ELF header."""
    if len(data) < 52:
        return False
    return data[:4] == b'\x7fELF'


def check_thumb_code(data, max_words=100):
    """Heuristic: check if data looks like Thumb-2 code."""
    thumb_indicators = 0
    total = 0
    for i in range(0, min(len(data), max_words * 4), 2):
        if i + 1 >= len(data):
            break
        word = struct.unpack_from('<H', data, i)[0]
        # Common Thumb instructions:
        # push {lr, ...} = 0xb5xx or 0xe9d0
        # mov r8, #0 = 0x2000
        # ldr r0, [rX] = 0x68xx
        # bx lr = 0x4770 or 0x4718
        if (word & 0xff80) == 0xb500 or word in (0x4770, 0x4778):
            thumb_indicators += 1
        total += 1
    return thumb_indicators / max(1, total) > 0.1


# ── Main Analysis ──────────────────────────────────────────────────────────────

def analyze_sbl(data):
    """Deep analysis of SBL_CANDIDAT."""
    print(f"\n{'='*70}")
    print("  SBL_CANDIDAT Deep Analysis")
    print(f"{'='*70}")
    print(f"  Size: {len(data):,} bytes")

    # Extract and analyze certificates
    certs = find_certificates(data)
    print(f"\n  Certificates found: {len(certs)}")
    for i, (off, cert_der) in enumerate(certs):
        fields = extract_cert_fields(cert_der)
        print(f"\n  Cert {i}: offset=0x{off:04x}, length={len(cert_der)}")
        if fields['common_names']:
            for cn in fields['common_names']:
                print(f"    CN: {cn}")
        if fields['dates']:
            print(f"    Validity: {' -> '.join(fields['dates'])}")

    # Extract log strings
    strings = extract_strings(data, 8)
    log_strings = [s for s in strings if '<' in s and '>' in s]
    if log_strings:
        print(f"\n  Log format strings ({len(log_strings)}):")
        for s in log_strings[:20]:
            print(f"    {s}")

    # Key-related strings
    key_strings = [s for s in strings if any(k in s.lower() for k in ['key', 'kek', 'aes', 'decrypt', 'cipher', 'hash'])]
    if key_strings:
        print(f"\n  Crypto-related strings ({len(key_strings)}):")
        for s in key_strings[:20]:
            print(f"    {s}")


def analyze_ram_patch(data):
    """Deep analysis of QCC_RAM_patc."""
    print(f"\n{'='*70}")
    print("  QCC_RAM_patc Deep Analysis")
    print(f"{'='*70}")
    print(f"  Size: {len(data):,} bytes")

    strings = extract_strings(data, 6)
    print(f"\n  Strings ({len(strings)}):")
    for s in strings[:40]:
        print(f"    {s}")

    # Version info
    version_strings = [s for s in strings if 'BTFW' in s or 'PATCH' in s or 'VERSION' in s.upper()]
    if version_strings:
        print(f"\n  Version info:")
        for s in version_strings:
            print(f"    {s}")


def analyze_encrypted_partition(name, data):
    """Analyze an encrypted partition."""
    print(f"\n{'='*70}")
    print(f"  {name} Encrypted Analysis")
    print(f"{'='*70}")
    print(f"  Size: {len(data):,} bytes")
    print(f"  Entropy: {shannon_entropy(data):.4f}")

    # Check for ELF header
    if check_elf_header(data):
        print(f"  Has ELF header: YES")
        elf_type = struct.unpack_from('<H', data, 16)[0]
        elf_machine = struct.unpack_from('<H', data, 18)[0]
        entry = struct.unpack_from('<I', data, 24)[0]
        print(f"  ELF type={elf_type} machine={elf_machine} entry=0x{entry:08X}")
    else:
        print(f"  Has ELF header: NO")

    # Look for structured regions
    regions = find_structured_regions(data)
    if regions:
        print(f"  Low-entropy regions (possible structure): {len(regions)}")
        for off, h in regions[:5]:
            print(f"    0x{off:06X}: H={h:.2f}")

    # Magic scan: with entropy ≈ 8.0 the whole partition is encrypted, so a
    # 2-byte magic is indistinguishable from noise (~len/65536 expected hits).
    # Structural evidence requires long 0x00/0xFF runs or low-entropy islands.
    runs0 = max((len(m.group()) for m in re.finditer(rb'\x00+', data)), default=0)
    runsF = max((len(m.group()) for m in re.finditer(rb'\xff+', data)), default=0)
    verdict = ('no long runs → fully encrypted, no plaintext islands'
               if max(runs0, runsF) < 16 else 'long runs present → possible plaintext islands')
    print(f"  Longest 0x00 run: {runs0}  Longest 0xFF run: {runsF}  ({verdict})")

    # First 64 bytes hex dump
    print(f"\n  First 64 bytes:")
    for row in range(0, 64, 16):
        hex_str = ' '.join(f'{b:02x}' for b in data[row:row+16])
        ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in data[row:row+16])
        print(f"    {row:04x}: {hex_str}  {ascii_str}")


def analyze_keystore(name, data):
    """Analyze a keystore partition."""
    print(f"\n{'='*70}")
    print(f"  {name} Analysis")
    print(f"{'='*70}")
    print(f"  Size: {len(data)} bytes")
    print(f"  Entropy: {shannon_entropy(data):.2f}")

    # Hex dump
    for row in range(0, min(len(data), 160), 16):
        hex_str = ' '.join(f'{b:02x}' for b in data[row:row+16])
        print(f"    {row:04x}: {hex_str}")


def analyze_slnv20(data):
    """Analyze slnv20_IMAGE (serial number/version info)."""
    print(f"\n{'='*70}")
    print("  slnv20_IMAGE Analysis")
    print(f"{'='*70}")
    print(f"  Size: {len(data):,} bytes")

    # Hex dump first 512 bytes
    print(f"\n  First 512 bytes:")
    for row in range(0, min(len(data), 512), 16):
        hex_str = ' '.join(f'{b:02x}' for b in data[row:row+16])
        ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in data[row:row+16])
        print(f"    {row:04x}: {hex_str}  {ascii_str}")


# ── Entry Point ────────────────────────────────────────────────────────────────

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    partitions_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(script_dir, 'build_75_1107599527_partitions')

    if not os.path.isdir(partitions_dir):
        print(f"Not a directory: {partitions_dir}")
        sys.exit(1)

    files = sorted(os.listdir(partitions_dir))
    print(f"Analyzing partitions in: {partitions_dir}")
    print(f"Files: {', '.join(files)}")

    for fname in files:
        fpath = os.path.join(partitions_dir, fname)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, 'rb') as f:
            data = f.read()

        if len(data) == 0:
            continue

        name = fname.split('_', 1)[-1] if '_' in fname else fname

        if name == 'SBL_CANDIDAT':
            analyze_sbl(data)
        elif name == 'QCC_RAM_patc':
            analyze_ram_patch(data)
        elif name == 'slnv20_IMAGE':
            analyze_slnv20(data)
        elif name in ('QCC_IMAGE', 'ASSETS', 'ML_CC_MODEL', 'ML_WAKE_MODE', 'ML_HW_MODEL'):
            analyze_encrypted_partition(name, data)
        elif name in ('FW_KEYSTORE', 'ML_KEYSTORE'):
            analyze_keystore(name, data)
        else:
            print(f"\n  {name}: {len(data):,} bytes, H={shannon_entropy(data):.2f}")


if __name__ == '__main__':
    main()