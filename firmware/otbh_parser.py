#!/usr/bin/env python3
"""
OTBH Container Parser for Meta/Ray-Ban Swiftlet Smart Glasses OTA packages.

Reverses the Qualcomm OTBH (Over-The-Block Header) container format used
to package firmware and ML model partitions into flash-ready blobs.

Usage:
    python3 otbh_parser.py                     # Parse all ZIPs in script dir
    python3 otbh_parser.py <file.zip|file.bin> # Parse specific file
"""

import struct
import os
import sys
import math
import hashlib
import zipfile
import tempfile
import json
from collections import Counter

# ── Constants ──────────────────────────────────────────────────────────────────
OTBH_MAGIC       = b'OTBH'
QCOMPART_MAGIC   = b'QcomPart'
MAIN_HDR_SIZE    = 18       # OTBH header prefix before hash (magic+meta+seq+tocsize+2B)
HASH_SIZE        = 32       # SHA256 hash stored at [18:50]
HDR_SIZE         = 50       # Main OTBH header total size (18 + 32)
QCOMPART_HDR     = 32       # QcomPart header: magic(8)+ver(4)+num(4)+descriptor(16)
ENTRY_SIZE       = 64       # Per-partition TOC entry size
SUB_HDR_SIZE     = 50       # Per-block sub-OTBH header size
PAYLOAD_SIZE     = 8192     # Max data payload per block
BLOCK_STRIDE     = SUB_HDR_SIZE + PAYLOAD_SIZE  # 8242
FLASH_SECTOR     = 65536    # Flash sector size

# ── Partition Entry ────────────────────────────────────────────────────────────

class PartitionEntry:
    def __init__(self, blob, offset):
        self.reserved0  = struct.unpack_from('<H', blob, offset + 0x00)[0]
        self.group      = struct.unpack_from('<H', blob, offset + 0x02)[0]
        self.seq        = self.group   # 兼容旧名：分区顺序 = 块组顺序
        self.type       = struct.unpack_from('<H', blob, offset + 0x04)[0]
        self.reserved6  = struct.unpack_from('<H', blob, offset + 0x06)[0]
        self.name       = blob[offset+0x08:offset+0x14].rstrip(b'\x00').rstrip(b' ').decode('ascii', 'replace')
        self.sectors    = struct.unpack_from('<H', blob, offset + 0x16)[0]
        self.size       = struct.unpack_from('<I', blob, offset + 0x18)[0]
        self.group_count = struct.unpack_from('<H', blob, offset + 0x1A)[0]
        self.hash_flag  = struct.unpack_from('<I', blob, offset + 0x1C)[0]
        # TOC hash 字段宽 16 字节；+0x2C..+0x40 为 0xFF 填充
        self.hash       = blob[offset+0x20:offset+0x30] if self.hash_flag else b''

    def __repr__(self):
        h = self.hash.hex() if self.hash_flag else ''
        return (f"group={self.group:>3} type={self.type:>3} {self.name:<16s} "
                f"size={self.size:>8,} sectors={self.sectors:>3d} groups={self.group_count:>3d}" +
                (f" hash={h[:16]}…" if h else ""))


# ── OTBH Block ─────────────────────────────────────────────────────────────────

class OTBHBlock:
    def __init__(self, blob, offset, is_trailer=False):
        self.offset   = offset
        self.is_trailer = is_trailer
        self.magic    = blob[offset:offset+4]
        self.meta_off = struct.unpack_from('<I', blob, offset+4)[0]
        self.seq      = struct.unpack_from('<H', blob, offset+8)[0]
        self.type     = struct.unpack_from('<I', blob, offset+12)[0]
        self.payload_size = struct.unpack_from('<H', blob, offset+14)[0]
        self.sha256   = blob[offset+18:offset+50]
        avail = min(PAYLOAD_SIZE, max(0, len(blob) - offset - SUB_HDR_SIZE))
        actual_size = min(self.payload_size, avail) if not is_trailer else avail
        self.payload  = blob[offset+SUB_HDR_SIZE:offset+SUB_HDR_SIZE+actual_size]
        
        if is_trailer:
            # Parse trailer payload structure
            if len(self.payload) >= 132:
                self.trailer_marker1 = struct.unpack_from('<H', self.payload, 0)[0]
                self.var_hash1 = self.payload[2:34]
                self.var_hash2 = self.payload[34:66]
                self.trailer_marker2 = struct.unpack_from('<H', self.payload, 66)[0]
                self.fixed_hash1 = self.payload[68:100]
                self.fixed_hash2 = self.payload[100:132]
            else:
                self.payload_size = 0
                self.trailer_marker1 = 0
                self.var_hash1 = b''
                self.var_hash2 = b''
                self.trailer_marker2 = 0
                self.fixed_hash1 = b''
                self.fixed_hash2 = b''


# ── Parser Functions ───────────────────────────────────────────────────────────

def find_all_otbh_blocks(blob, data_start):
    """
    Find all OTBH blocks by scanning for the magic string.
    
    Note: After the first partition boundary, blocks are NOT necessarily
    stride-aligned from data_start. The stride between consecutive OTBH
    headers is usually 8242 but can vary at partition boundaries where
    there are gaps or padding. We find each block by its magic and extract
    payload accordingly.
    """
    blocks = []
    off = data_start
    trailer_off = len(blob) - 182
    
    while True:
        idx = blob.find(OTBH_MAGIC, off)
        if idx == -1:
            break
        # Validate: seq field should be a small integer (< 200)
        seq = struct.unpack_from('<H', blob, idx + 8)[0]
        if seq < 200:
            is_trailer = (idx >= trailer_off)
            avail = min(PAYLOAD_SIZE, max(0, len(blob) - idx - SUB_HDR_SIZE))
            if avail > 0:
                payload = blob[idx + SUB_HDR_SIZE : idx + SUB_HDR_SIZE + avail]
            else:
                payload = b''
            typ = struct.unpack_from('<I', blob, idx + 12)[0]
            blocks.append(OTBHBlock(blob, idx, is_trailer))
        off = idx + 4  # Skip past this magic to find next
    return blocks


def parse_blob(blob):
    """Parse a complete OTBH blob: header, TOC, and all blocks."""
    assert blob[:4] == OTBH_MAGIC, f"Bad magic: {blob[:4]}"
    
    # Main header (50 bytes total):
    #   [0:4]   Magic "OTBH"
    #   [4:8]   Meta offset
    #   [8:12]  Sequence number
    #   [12:14] Reserved (0)
    #   [14:16] TOC data size (uint16 LE)
    #   [16:18] Reserved (0)
    #   [18:50] SHA256 hash of blob[0:18] + blob[50:50+toc_size]
    toc_size = struct.unpack_from('<H', blob, 14)[0]
    toc_hash = blob[18:50]
    
    # Verify main header hash
    computed_hash = hashlib.sha256(blob[0:18] + blob[50:50+toc_size]).digest()
    assert computed_hash == toc_hash, \
        f"Header hash mismatch: {computed_hash.hex()} != {toc_hash.hex()}"
    
    # QcomPart TOC (starts at offset 50)
    assert blob[50:58] == QCOMPART_MAGIC
    version = struct.unpack_from('<I', blob, 58)[0]
    num_parts = struct.unpack_from('<I', blob, 62)[0]
    
    # Partition entries (start at 50 + 32 = 82)
    entries_off = 50 + QCOMPART_HDR
    entries = []
    for i in range(num_parts):
        entries.append(PartitionEntry(blob, entries_off + i * ENTRY_SIZE))
    
    # Data area starts right after TOC entries
    data_start = entries_off + num_parts * ENTRY_SIZE
    
    # Find OTBH blocks
    blocks = find_all_otbh_blocks(blob, data_start)
    
    # Separate data blocks from trailer
    data_blocks = [b for b in blocks if not b.is_trailer]
    trailer_blocks = [b for b in blocks if b.is_trailer]
    
    return {
        'blob': blob,
        'toc_size': toc_size,
        'toc_hash': toc_hash,
        'qcompart_version': version,
        'num_parts': num_parts,
        'entries': entries,
        'data_start': data_start,
        'blocks': blocks,
        'data_blocks': data_blocks,
        'trailer_blocks': trailer_blocks,
    }


def extract_partitions(parsed):
    """
    Extract partition data by sequentially assigning OTBH block payloads.
    
    Blocks are assigned to partitions in TOC order. Each partition consumes
    ceil(size / 8192) blocks. The last blocks may have less than 8192 bytes
    of payload.
    """
    entries = parsed['entries']
    blocks = parsed['blocks']
    blob = parsed['blob']
    
    results = {}
    cur = 0
    
    for ent in entries:
        if ent.size == 0:
            results[ent.name] = b''
            continue
        
        part_data = b''
        blocks_used = 0
        
        while len(part_data) < ent.size and cur < len(blocks):
            remaining = ent.size - len(part_data)
            chunk = blocks[cur].payload[:min(len(blocks[cur].payload), remaining)]
            part_data += chunk
            blocks_used += 1
            cur += 1
        
        results[ent.name] = part_data
    
    return results


def entropy(data):
    """Shannon entropy in bits."""
    if not data:
        return 0.0
    freq = Counter(data)
    total = len(data)
    return -sum(c/total * math.log2(c/total) for c in freq.values())


def analyze_partition(data):
    """Basic analysis of partition content."""
    info = {'entropy': entropy(data)}
    if len(data) >= 52 and data[:4] == b'\x7fELF':
        info['elf'] = True
        info['elf_machine'] = struct.unpack_from('<H', data, 18)[0]
        info['elf_entry'] = struct.unpack_from('<I', data, 24)[0]
        info['elf_phnum'] = struct.unpack_from('<H', data, 44)[0]
    else:
        info['elf'] = False
    info['encrypted'] = info['entropy'] > 7.5
    return info


# ── Blob Processing ────────────────────────────────────────────────────────────

def process_blob(blob_path, outdir, prefix):
    """Parse and extract a single OTBH blob."""
    with open(blob_path, 'rb') as f:
        blob = f.read()
    
    parsed = parse_blob(blob)
    entries = parsed['entries']
    blocks = parsed['blocks']
    data_blocks = parsed['data_blocks']
    trailer_blocks = parsed['trailer_blocks']
    
    print(f"\n{'='*70}")
    print(f"  {os.path.basename(blob_path)}")
    print(f"  Size: {len(blob):,} bytes | Partitions: {len(entries)} | "
          f"Data blocks: {len(data_blocks)} | Trailer: {len(trailer_blocks)}")
    print(f"{'='*70}")
    
    # Print TOC
    for e in entries:
        print(f"  {e}")
    
    # Print trailer info
    for tb in trailer_blocks:
        print(f"\n  Trailer block at offset {tb.offset}:")
        print(f"    meta_offset: {tb.meta_off:#010x} (lo16={tb.meta_off & 0xFFFF})")
        print(f"    payload_size: {tb.payload_size}")
        if tb.var_hash1:
            print(f"    var_hash1: {tb.var_hash1.hex()[:32]}…")
            print(f"    var_hash2: {tb.var_hash2.hex()[:32]}…")
            print(f"    fixed_hash1: {tb.fixed_hash1.hex()[:32]}…")
            print(f"    fixed_hash2: {tb.fixed_hash2.hex()[:32]}…")
    
    # Extract
    results = extract_partitions(parsed)
    
    # Write partitions
    os.makedirs(outdir, exist_ok=True)
    for ent in entries:
        data = results[ent.name]
        outpath = os.path.join(outdir, f"{prefix}_{ent.name}")
        with open(outpath, 'wb') as f:
            f.write(data)
        
        analysis = analyze_partition(data)
        enc = "🔒" if analysis['encrypted'] else "🔓"
        match = "✓" if len(data) == ent.size else f"✗({len(data):,}/{ent.size:,})"
        
        elf_info = ""
        if analysis['elf']:
            elf_info = f"ELF32 entry=0x{analysis['elf_entry']:08X}"
        
        print(f"  {enc} {match} {ent.name:<16s} {len(data):>10,} bytes  "
              f"H={analysis['entropy']:.2f}  {elf_info}")
    
    return results


def process_zip(zip_path, output_dir):
    """Process an OTA ZIP package."""
    print(f"\n{'#'*70}")
    print(f"  PACKAGE: {os.path.basename(zip_path)}")
    print(f"{'#'*70}")
    
    with zipfile.ZipFile(zip_path, 'r') as zf:
        manifest = json.loads(zf.read('manifest.json'))
        
        print(f"\n  Device:   {manifest['device']}")
        print(f"  Date:     {manifest['date']}")
        print(f"  KEK:      v{manifest['kek_version']}")
        print(f"  Digest:   {manifest['digest_algorithm']}")
        for item in manifest['items']:
            print(f"  Item:     type={item['item_type']} ver={item['version']} "
                  f"{item['path']} ({item['size']:,} bytes)")
        
        with tempfile.TemporaryDirectory() as tmpdir:
            zf.extractall(tmpdir)
            
            for container, prefix in [('FW', 'fw'), ('ML', 'ml')]:
                blob_path = os.path.join(tmpdir, container, f'{container.lower()}_blob.bin')
                if os.path.exists(blob_path):
                    process_blob(blob_path, output_dir, prefix)


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    if len(sys.argv) < 2:
        # Process all ZIPs in script directory
        for name in sorted(os.listdir(script_dir)):
            if name.endswith('.zip'):
                path = os.path.join(script_dir, name)
                outdir = os.path.join(script_dir, name.replace('.zip', '_partitions'))
                process_zip(path, outdir)
        return
    
    arg = sys.argv[1]
    
    if arg == '--all':
        for name in sorted(os.listdir(script_dir)):
            if name.endswith('.zip'):
                path = os.path.join(script_dir, name)
                outdir = os.path.join(script_dir, name.replace('.zip', '_partitions'))
                process_zip(path, outdir)
    elif arg.endswith('.zip'):
        outdir = os.path.join(script_dir, os.path.basename(arg).replace('.zip', '_partitions'))
        process_zip(arg, outdir)
    elif arg.endswith('.bin'):
        outdir = os.path.join(script_dir, os.path.basename(arg) + '_partitions')
        process_blob(arg, outdir, 'blob')
    else:
        print(f"Unknown: {arg}\n{__doc__}")

if __name__ == '__main__':
    main()
