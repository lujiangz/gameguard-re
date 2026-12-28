# -*- coding: utf-8 -*-
"""New acdrv.sys (30.46MB) static helper: annotated disasm, RIP-ref scan, direct callers.
Usage: python newdrv_tools.py dis <hexstart> [count]
       python newdrv_tools.py refs <hextarget> [more...]
       python newdrv_tools.py callers <hextarget> [more...]
"""
import sys, re, struct, pefile
from capstone import *
from capstone.x86_const import *
import numpy as np

FN = r'C:\Users\luji\Desktop\asdasd\samples\acdrv_new_embedded.sys'
data = open(FN, 'rb').read()
pe = pefile.PE(FN, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def sec_of(name):
    return [s for s in secs if s[0] == name][0]

def r2o(r):
    for nm, rv, vs, ro, rs in secs:
        if rv <= r < rv + max(vs, rs):
            return ro + (r - rv)
    return None

def o2r(o):
    for nm, rv, vs, ro, rs in secs:
        if ro <= o < ro + rs:
            return nm, rv + (o - ro)
    return None, None

strmap = {}
_rd = sec_of('.rdata')
_blob = data[_rd[3]:_rd[3] + _rd[4]]
for m in re.finditer(rb'[ -~]{4,}', _blob):
    strmap.setdefault(_rd[1] + m.start(), m.group().decode('latin1'))
for m in re.finditer(rb'(?:[ -~]\x00){3,}', _blob):
    strmap.setdefault(_rd[1] + m.start(), m.group().decode('utf-16le', 'replace'))

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def anno(ins):
    out = ''
    try:
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp - base
                s = strmap.get(t)
                out += ' ; "%s"' % s[:70] if s else ' ; %#x' % t
        if ins.mnemonic in ('call', 'jmp') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            v = ins.operands[0].imm - base
            if 0 <= v < 0x1d20000:
                out += ' ; tgt %#x' % v
    except Exception:
        pass
    return out

def dis(start, count=80):
    o = r2o(start)
    n = 0
    for ins in md.disasm(data[o:o + count * 16], base + start):
        print('%x: %-8s %-44s%s' % (ins.address - base, ins.mnemonic, ins.op_str, anno(ins)))
        n += 1
        if n >= count:
            break

def iter_sec(name):
    nm, rv, vs, ro, rs = sec_of(name)
    size = min(rs, len(data) - ro)
    return rv, data[ro:ro + size]

def refs(targets):
    tg = set(targets)
    for sn in ('.text', '.tkz'):
        rv, buf = iter_sec(sn)
        size = len(buf)
        arr = np.ndarray(shape=(size - 3,), dtype='<i4', buffer=buf, strides=(1,)).astype(np.int64)
        idx = np.arange(size - 3, dtype=np.int64)
        t = idx + 4 + arr + rv
        lo, hi = min(tg), max(tg)
        m = (t >= lo) & (t <= hi)
        pos = np.nonzero(m)[0]
        hits = []
        for p in pos:
            p = int(p)
            if int(t[p]) in tg:
                hits.append((rv + p, int(t[p]), buf[p - 2:p].hex()))
        print('refs %s: %d' % (sn, len(hits)))
        for a, t2, ctx in hits[:40]:
            print('   %#x -> %#x (%s)' % (a, t2, ctx))

def callers(targets):
    tg = set(targets)
    for sn in ('.text', '.tkz'):
        rv, buf = iter_sec(sn)
        size = len(buf)
        b8 = np.frombuffer(buf, dtype=np.uint8)
        pos = np.nonzero(b8 == 0xE8)[0]
        pos = pos[pos < size - 5]
        d32 = np.ndarray(shape=(size - 3,), dtype='<i4', buffer=buf, strides=(1,))
        t = rv + pos.astype(np.int64) + 5 + d32[pos + 1].astype(np.int64)
        for tt in tg:
            for p in pos[t == tt][:20]:
                print('caller %#x -> %#x (%s)' % (rv + int(p), tt, sn))

if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'dis':
        dis(int(sys.argv[2], 16), int(sys.argv[3]) if len(sys.argv) > 3 else 80)
    elif cmd == 'refs':
        refs([int(x, 16) for x in sys.argv[2:]])
    elif cmd == 'callers':
        callers([int(x, 16) for x in sys.argv[2:]])
