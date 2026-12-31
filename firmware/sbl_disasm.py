#!/usr/bin/env python3
"""SBL 的 Thumb-2 反汇编：反汇编代码段，并把字面量池的 `ldr [pc]` 目标标注出来。

系统 objdump 不支持 ARM，这里用 capstone。字面量本身会被反汇编成看似合法的指令，
因此额外报告每条 `ldr rN, [pc, #imm]` 取到的值（字符串则打印内容）。

    python3 sbl_disasm.py                     反汇编入口，并列出代码段
    python3 sbl_disasm.py --at 0x2db300       从某个 vaddr 开始
    python3 sbl_disasm.py --range A,B         只反汇编 vaddr 区间
"""
import argparse
import os
import struct
import sys

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
except ImportError:
    sys.exit('需要 capstone：pip install capstone')

PART = 'build_75_1107599527_partitions'


def phdrs(data):
    machine, = struct.unpack_from('<H', data, 18)
    if machine != 40:  # 只有 32 位 ARM 的分区才是这个布局
        sys.exit(f'{machine = }：不是 32 位 ARM 分区')
    phoff, = struct.unpack_from('<I', data, 28)
    _esize, peh, pnum = struct.unpack_from('<HHH', data, 40)
    entry = struct.unpack_from('<I', data, 24)[0]
    return [struct.unpack_from('<IIIIIIII', data, phoff + i * peh) for i in range(pnum)], entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--part', default='fw_SBL_CANDIDAT')
    ap.add_argument('--dir', default=PART)
    ap.add_argument('--at', default=None, help='起始 vaddr')
    ap.add_argument('--range', default=None, help='vaddr 区间 A,B')
    ap.add_argument('--no-literals', action='store_true')
    a = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    data = open(os.path.join(here, a.dir, a.part), 'rb').read()
    ph, entry = phdrs(data)
    ph = [p for p in ph if p[4]]
    # 可加载段：(file_off, vaddr, size_in_file, flags)
    segs = [(p[1], p[2], p[4], p[6]) for p in ph]

    def v2f(v):
        for off, va, sz, _ in segs:
            if va <= v < va + sz:
                return off + v - va
        return None

    def f2v(o):
        for off, va, sz, _ in segs:
            if off <= o < off + sz:
                return va + o - off
        return None

    def cstr(f):
        end = data.find(b'\0', f)
        b = data[f:end if end >= 0 else f + 80]
        if b and all(32 <= c < 127 for c in b):
            return b.decode()
        return None

    def annotate(v):
        f = v2f(v)
        if f is None:
            return f'-> {v:#x}'
        s = cstr(f)
        return f'-> {v:#x} (file {f:#x})' + (f'  "{s}"' if s else '')

    def seg_of(v):
        for s in segs:
            if s[1] <= v < s[1] + s[2]:
                return s
        return None

    if a.range:
        lo, hi = (int(x, 0) for x in a.range.split(','))
    elif a.at:
        lo = int(a.at, 0)
        _, va, sz, _ = seg_of(lo)
        hi = va + sz
    else:
        code = [s for s in segs if s[3] & 4]
        print(f'{a.part}: {len(ph)} 个段，entry {entry:#x}')
        for off, va, sz, fl in code:
            print(f'  代码段 vaddr {va:#08x} file {off:#08x} {sz} B flags={fl:#x}')
        lo = entry & ~1
        _, va, sz, _ = seg_of(lo)
        hi = min(lo + 0x400, va + sz)

    # hi 可能落在段间隙（vaddr 不连续）或 BSS（p_memsz > p_filesz）里：
    # 换算成文件偏移后夹到该段在文件中的末尾，越界时直接截断
    f = v2f(lo)
    if f is None:
        sys.exit(f'{lo:#x} 不在任何段内')
    off, va, sz, _ = seg_of(lo)
    end = min(v2f(hi) if v2f(hi) is not None else len(data), off + sz, len(data))
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    # capstone 5 的 ARM/Thumb 引擎遇到无法解码的半字就整体停止（literal pool 会被
    # 反成看似合法的指令，再往后就断流）；开 SKIPDATA 才能线性覆盖整个段，未解码处
    # 输出为 `.short`
    md.skipdata_setup = ('.short', None, None)
    md.skipdata = True
    for i in md.disasm(data[f:end], lo):
        note = ''
        if not a.no_literals and i.mnemonic == 'ldr' and '[pc, #' in i.op_str:
            imm = int(i.op_str.split('#')[1].rstrip(']'), 0)
            la = ((i.address + 4) & ~3) + imm
            lf = v2f(la)
            if lf is not None:
                note = '   ; ' + annotate(struct.unpack_from('<I', data, lf)[0])
        print(f'{i.address:#08x}  {i.mnemonic}\t{i.op_str}{note}')


if __name__ == '__main__':
    main()
