#!/usr/bin/env python3
"""
完整性记录扫描器：列出 QCC_IMAGE / SBL_CANDIDAT 内嵌的 148 B SHA-384 完整性记录，
并自动识别每条记录两个字段的输入。

记录布局（seg0 内偏移）：
    [标记 56 55 15 00 @+0][f0 48 B @+4][零 48 B @+52][f2 48 B @+100]

  f0 = 记录旁那个嵌套 ELF 的「头 + 段表」（长度取 e_ehsize）的 SHA-384；
  f2 = 该 ELF 自己 phdr 声明的某个加载段的 SHA-384。

关键一点：嵌套 ELF 的 phdr 里 `off` 是**相对整个分区文件**的偏移（不是相对 ELF 自身），
所以段内容必须按文件偏移取；按 ELF 相对偏移取会全部 miss。本脚本两种基准都试。

用法：
    python3 integrity_records.py            # 扫描两个 build 的 QCC / SBL / patc
"""

import hashlib
import os
import re
import struct

MARKER = bytes.fromhex('56551500')
SIG_MARKER = bytes.fromhex('569a1500')     # 签名记录：与 56 55 15 00 只差 1 字节
REC_LEN = 148
ZERO_FIELD = bytes(48)

# 分区文件 → seg0 在文件中的偏移（seg0 = 外层 ELF phdr[0] 段）
SEG0_LOC = {
    'b75 QCC': ('build_75_1107599527_partitions/fw_QCC_IMAGE', 0x454),
    'b64 QCC': ('build_64_1003366292_partitions/fw_QCC_IMAGE', 0x434),
    'b75 SBL': ('build_75_1107599527_partitions/fw_SBL_CANDIDAT', 0x234),
    'b64 SBL': ('build_64_1003366292_partitions/fw_SBL_CANDIDAT', 0x234),
    # patc 的 phdr[0] 段就是它自己的 ELF 头，记录直接嵌在头里
    'b75 patc': ('build_75_1107599527_partitions/fw_QCC_RAM_patc', 0),
    'b64 patc': ('build_64_1003366292_partitions/fw_QCC_RAM_patc', 0),
}


def sha384(data):
    return hashlib.sha384(data).digest()


def find_records(seg0):
    """返回 seg0 内全部完整性记录 [(偏移, f0, f2)]。中段 48 B 必须全零。"""
    out = []
    for m in re.finditer(re.escape(MARKER), seg0):
        off = m.start()
        rec = seg0[off:off + REC_LEN]
        if len(rec) == REC_LEN and rec[52:100] == ZERO_FIELD:
            out.append((off, rec[4:52], rec[100:148]))
    return out


def elf32_phdrs(data, base):
    """解析 base 处的 ELF32 头，返回 (phnum, ehsize, [(type, off, vaddr, filesz, memsz)])。"""
    phoff, = struct.unpack_from('<I', data, base + 28)
    ehsize, phentsize, phnum = struct.unpack_from('<HHH', data, base + 40)
    if phentsize == 0 or phnum == 0:
        raise ValueError('bad phdr table')
    out = []
    for i in range(phnum):
        t, off, _vaddr, va, fsz, msz, _fl, _al = struct.unpack_from(
            '<IIIIIIII', data, base + phoff + i * phentsize)
        out.append((t, off, va, fsz, msz))
    return phnum, ehsize, out


def owner_of(seg0, f0):
    """返回 seg0 内「头+段表」哈希为 f0 的嵌套 ELF 的 (偏移, phnum, phdr 表)。"""
    for m in re.finditer(b'\x7fELF', seg0):
        base = m.start()
        try:
            phnum, ehsize, ph = elf32_phdrs(seg0, base)
        except (ValueError, struct.error):
            continue
        hdr_len = max(ehsize, 52 + phnum * 32)
        if base + hdr_len > len(seg0):
            continue
        if sha384(seg0[base:base + hdr_len]) == f0:
            return base, phnum, ph
    return None


def segment_sources(data, base, ph, tag):
    """一个 ELF 的加载段候选：段偏移既可能相对分区文件、也可能相对该 ELF 自身。"""
    out = {}
    for i, (_t, off, _va, fsz, _msz) in enumerate(ph):
        if fsz == 0:
            continue
        for label, start in (('file', off), ('elf', base + off)):
            if start + fsz > len(data):
                continue
            if data[start:start + REC_LEN][:4] == MARKER:
                continue            # 该「段」就是完整性记录本身
            out[sha384(data[start:start + fsz])] = (
                f'{tag}phdr[{i}] 段 off={off:#x} {fsz} B'
                f'（按{"文件" if label == "file" else "ELF"}偏移）')
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    # patc 的段不在 QCC/SBL 文件内，需要单独读入 patc 头才能识别「patc 副本」那条记录
    extra = []
    for key in ('b75 patc', 'b64 patc'):
        rel = SEG0_LOC[key][0]
        for other in (SEG0_LOC['b75 QCC'][0], SEG0_LOC['b64 QCC'][0],
                      SEG0_LOC['b75 SBL'][0], SEG0_LOC['b64 SBL'][0]):
            if rel == other:
                continue
            p = os.path.join(here, rel)
            if not os.path.exists(p) or p in [e[0] for e in extra]:
                continue
            extra.append((p, open(p, 'rb').read()))
    for name, (rel, base) in SEG0_LOC.items():
        path = os.path.join(here, rel)
        if not os.path.exists(path):
            print(f'{name}: 缺少 {rel}')
            continue
        data = open(path, 'rb').read()
        seg0 = data[base:]
        recs = find_records(seg0)
        sig = []
        # 各嵌套 ELF 的段、外层分区段、以及 patc 文件的段，作为 f2 的候选来源
        nested = {}
        for m in re.finditer(b'\x7fELF', seg0):
            try:
                _n, _e, ph = elf32_phdrs(seg0, m.start())
            except (ValueError, struct.error):
                continue
            for h, s in segment_sources(seg0, m.start(), ph, f'seg0+{m.start():#x} 的 ').items():
                nested.setdefault(h, s)
        outer = {}
        try:
            _, _, oph = elf32_phdrs(data, 0)
            outer = segment_sources(data, 0, oph, '外层 ')
        except (ValueError, struct.error):
            pass
        # 签名记录（标记 56 9a 15 00）：只识别它的 f2（= 外层某个 phdr 段）
        for m in re.finditer(re.escape(SIG_MARKER), seg0):
            so = m.start()
            want = seg0[so + 100:so + 148]
            hit = next((s for h, s in outer.items() if h == want), None)
            sig += [(so, f'SHA384({hit})' if hit else '未识别')]
        for p, pdata in extra:
            try:
                _n, _e, ph = elf32_phdrs(pdata, 0)
            except (ValueError, struct.error):
                continue
            for h, s in segment_sources(pdata, 0, ph,
                                        f'{os.path.basename(p)} 的 ').items():
                nested.setdefault(h, s)
        print(f'{name}: {len(recs)} 条记录 + {len(sig)} 条签名记录（{rel}，seg0 @{base:#x}）')
        for off, f0, f2 in recs:
            own = owner_of(seg0, f0)
            desc = (f'f0 = SHA384(seg0+{own[0]:#x} 的头+phdr, phnum={own[1]})'
                    if own else 'f0 = 未识别')
            src = outer.get(f2) or nested.get(f2)
            print(f'  +{off:#06x} {desc}')
            print(f'          f2 = SHA384({src})' if src else '          f2 = 未识别')
        for so, desc in sig:
            print(f'  +{so:#06x} 签名记录（{SIG_MARKER.hex()}）')
            print(f'          f2 = {desc}')


if __name__ == '__main__':
    main()
