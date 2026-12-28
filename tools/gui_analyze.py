# -*- coding: utf-8 -*-
import sys, struct, bisect
from capstone import *
from capstone.x86 import *
IMG = r'C:\Users\luji\Desktop\asdasd\share\uploaded\gui_testgui_image.bin'
img = open(IMG, 'rb').read()
BASE = 0x140000000
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True

def parse_imports():
    e_lfanew = struct.unpack_from('<I', img, 0x3c)[0]
    opt = e_lfanew + 24
    opts = struct.unpack_from('<H', img, opt)[0]
    dd = opt + (0x70 if opts == 0x20b else 0x60)
    imp_rva, imp_sz = struct.unpack_from('<II', img, dd + 8)
    out = {}
    o = imp_rva
    while True:
        ilt, ts, fc, name_rva, iat = struct.unpack_from('<IIIII', img, o)
        if ilt == 0 and name_rva == 0 and iat == 0: break
        dll = img[name_rva:img.find(b'\0', name_rva)].decode('latin1', 'replace')
        t = ilt or iat; k = 0
        while True:
            v = struct.unpack_from('<Q', img, t + k * 8)[0]
            if v == 0: break
            if v & (1 << 63): nm = 'ord#%d' % (v & 0xffff)
            else:
                nr = v & 0x7fffffff
                nm = img[nr + 2:img.find(b'\0', nr + 2)].decode('latin1', 'replace')
            out[iat + k * 8] = '%s!%s' % (dll, nm)
            k += 1
        o += 20
    return out

IAT = parse_imports()
ADDR2NAME = {}
for _rva, _nm in IAT.items():
    try:
        _v = struct.unpack_from('<Q', img, _rva)[0]
        ADDR2NAME[_v] = _nm
    except Exception: pass

def ref_name(tgt):
    if tgt in IAT: return IAT[tgt]
    try:
        q = struct.unpack_from('<Q', img, tgt)[0]
        if q in ADDR2NAME: return ADDR2NAME[q]
    except Exception: pass
    return None

def cstr(rva, maxn=200):
    if rva < 0 or rva >= len(img): return None
    b = img[rva:rva + maxn]; z = b.find(b'\0')
    if z < 0: z = len(b)
    s = b[:z]
    try: t = s.decode('ascii')
    except Exception: return None
    if len(t) >= 2 and all(32 <= ord(c) < 127 or c in '\r\n\t' for c in t): return t
    return None

def annot(rva, end, out=None, maxlines=100000):
    lines = []
    for ins in md.disasm(img[rva:end], BASE + rva):
        note = ''
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp - BASE
                rn = ref_name(tgt)
                if rn: note = ' ; [%#x]=%s' % (tgt, rn)
                else:
                    s = cstr(tgt)
                    if s: note = ' ; str@%#x=%r' % (tgt, s[:80])
                    else: note = ' ; [rva %#x]' % tgt
            elif op.type == X86_OP_IMM and ins.mnemonic in ('call', 'jmp'):
                pass
        lines.append('%#x: %-8s %s%s' % (ins.address - BASE, ins.mnemonic, ins.op_str, note))
        if len(lines) >= maxlines: break
    if out:
        open(out, 'w', encoding='utf-8', newline='\n').write('\n'.join(lines) + '\n')
    return lines

def parse_funcs():
    rva = 0x1e13c60; sz = 0xcfb4; n = sz // 12
    fs = []
    for i in range(n):
        b, e, u = struct.unpack_from('<III', img, rva + i * 12)
        if b or e: fs.append((b, e, u))
    return fs

FUNCS = parse_funcs()
BEGINS = [f[0] for f in FUNCS]

def find_fn(r):
    i = bisect.bisect_right(BEGINS, r) - 1
    if 0 <= i < len(FUNCS) and FUNCS[i][0] <= r < FUNCS[i][1]: return FUNCS[i]
    return None

if __name__ == '__main__':
    print('IAT entries', len(IAT))
    for a in (0x10e6a0,0x10e698,0x10e690,0x10e3a8,0x10e768,0x10e4d8,0x10e4f0,0x10e770,0x10e508,0x10e048,0x10e7f0,0x10e338,0x10e850,0x10e6b0,0x10e028,0x10e030):
        print(hex(a), ref_name(a))
