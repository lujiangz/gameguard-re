# -*- coding: utf-8 -*-
"""Recover old acdrv.sys IOCTL switch tree (0xb65e0...) -> handler map.

1) DFS over the compare tree collecting candidate case values.
2) For every candidate, concretely simulate the decision chain to the handler.
3) Disassemble handler head with .rdata string annotations.
"""
import re, struct, sys, pefile
from capstone import *
from capstone.x86_const import *

FN = r'C:\Users\luji\Desktop\asdasd\samples\acdrv.sys'
data = open(FN, 'rb').read()
pe = pefile.PE(FN, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def r2o(rva):
    for nm, rv, vs, ro, rs in SECS:
        if rv <= rva < rv + max(vs, rs):
            return ro + (rva - rv)
    return None

# string map for .rdata
strmap = {}
for nm, rv, vs, ro, rs in SECS:
    if nm != '.rdata':
        continue
    blob = data[ro:ro + rs]
    for m in re.finditer(rb'(?:[ -~]\x00){3,}', blob):
        strmap[BASE + rv + m.start()] = m.group().decode('utf-16le', 'replace')
    for m in re.finditer(rb'[ -~]{5,}', blob):
        s = m.group().decode('latin1')
        strmap.setdefault(BASE + rv + m.start(), s)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
_ins_cache = {}

def insn1(rva):
    if rva in _ins_cache:
        return _ins_cache[rva]
    o = r2o(rva)
    if o is None:
        _ins_cache[rva] = None
        return None
    it = md.disasm(data[o:o + 20], BASE + rva, count=1)
    ins = next(it, None)
    _ins_cache[rva] = ins
    return ins

def anno(ins):
    if ins is None:
        return ''
    out = []
    try:
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if t in strmap:
                    out.append('"%s"' % strmap[t][:80])
    except Exception:
        pass
    return ' ; ' + ' | '.join(out) if out else ''

DEC_OPS = {'mov', 'movzx', 'movsxd', 'cmp', 'test', 'sub', 'add', 'lea', 'jmp', 'je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp', 'nop', 'xchg', 'and', 'or', 'xor', 'shr', 'shl'}

def is_reg_op(s, regs=('eax', 'rax', 'r12d', 'r12', 'r8d', 'r15d', 'r11d', 'ecx', 'edx', 'esi', 'edi', 'r9d', 'r10d', 'ebx')):
    return s.strip() in regs

def step_sim(ins, st):
    """Concrete emulation of decision-chain ops. Returns (next_rva_or_None, handler_bool)."""
    m = ins.mnemonic
    ops = ins.op_str
    if m == 'mov':
        dst, src = [x.strip() for x in ops.split(',')]
        if dst in ('eax',):
            if re.fullmatch(r'0x[0-9a-f]+|\d+', src):
                st['eax'] = int(src, 0) & 0xffffffff
            elif src == 'r12d':
                st['eax'] = st['r12'] & 0xffffffff
            elif src in ('ecx',):
                st['eax'] = st.get('ecx', 0)
            else:
                return None, True
        elif dst in ('ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d'):
            if re.fullmatch(r'0x[0-9a-f]+|\d+', src):
                st[dst] = int(src, 0) & 0xffffffff
            elif src in st:
                st[dst] = st[src] & 0xffffffff
            elif src == 'r12d':
                st[dst] = st['r12']
            else:
                pass
        elif dst == 'r12d':
            return None, True
        else:
            # memory writes etc. -> handler
            return None, True
        return ins.address + ins.size - BASE, False
    if m == 'xchg':
        return ins.address + ins.size - BASE, False
    if m in ('movzx', 'movsxd'):
        dst, src = [x.strip() for x in ops.split(',')]
        if dst in ('eax', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d') and src in st:
            st[dst] = st[src] & 0xffffffff
            return ins.address + ins.size - BASE, False
        return None, True
    if m == 'lea':
        dst, src = [x.strip() for x in ops.split(',', 1)]
        mm = re.fullmatch(r'\[(r12|eax|ecx|edx|esi|edi|r8|r9|r10|r11|r13|r14|r15|rbx|rbp|rsp)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]', src)
        if mm and dst in ('eax', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d'):
            base = mm.group(1)
            disp = int(mm.group(2), 0) if mm.group(2) else 0
            if base == 'r12':
                st[dst] = (st['r12'] + disp) & 0xffffffff
            elif base in st:
                st[dst] = (st[base] + disp) & 0xffffffff
            else:
                st[dst] = 0
            return ins.address + ins.size - BASE, False
        return None, True
    if m in ('sub', 'add', 'and', 'or', 'xor'):
        dst, src = [x.strip() for x in ops.split(',', 1)]
        if dst == 'esp' or dst == 'rsp':
            return None, True
        if dst in ('eax', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d', 'r12d'):
            if dst == 'eax' and src == 'eax' and m == 'xor':
                st['eax'] = 0
                st['zf'] = True; st['cf'] = False; st['sf'] = False; st['of'] = False
                return ins.address + ins.size - BASE, False
            if re.fullmatch(r'0x[0-9a-f]+|\d+', src):
                v = int(src, 0) & 0xffffffff
            elif src in st:
                v = st[src] & 0xffffffff
            else:
                return None, True
            a = st.get(dst, 0) & 0xffffffff
            res = {'sub': a - v, 'add': a + v, 'and': a & v, 'or': a | v, 'xor': a ^ v}[m]
            r32 = res & 0xffffffff
            st['zf'] = r32 == 0
            st['sf'] = bool(r32 & 0x80000000)
            if m == 'sub':
                st['cf'] = a < v
                st['of'] = ((a ^ v) & (a ^ r32)) & 0x80000000 != 0
            elif m == 'add':
                st['cf'] = (a + v) > 0xffffffff
                st['of'] = (~(a ^ v) & (a ^ r32)) & 0x80000000 != 0
            else:
                st['cf'] = False; st['of'] = False
            st[dst] = r32
            return ins.address + ins.size - BASE, False
        return None, True
    if m in ('cmp', 'test'):
        aop, bop = [x.strip() for x in ops.split(',', 1)]
        REGS = ('eax', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d', 'r12d')
        def _v(x):
            if x in REGS:
                return st['r12'] if x == 'r12d' else (st.get(x, 0) & 0xffffffff)
            if re.fullmatch(r'0x[0-9a-f]+|\d+', x):
                return int(x, 0) & 0xffffffff
            return None
        va = _v(aop); vb = _v(bop)
        if va is None or vb is None:
            return None, True
        r32 = (va ^ vb) if m == 'test' else ((va - vb) & 0xffffffff)
        st['zf'] = r32 == 0
        st['sf'] = bool(r32 & 0x80000000)
        if m == 'cmp':
            st['cf'] = va < vb
            st['of'] = (((va ^ vb) & (va ^ r32)) & 0x80000000) != 0
        else:
            st['cf'] = False; st['of'] = False
        return ins.address + ins.size - BASE, False
    if m in ('je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'js', 'jns'):
        tgt = int(ops.strip(), 16) - BASE
        zf = st.get('zf', False); cf = st.get('cf', False); sf = st.get('sf', False); of = st.get('of', False)
        if m == 'je': take = zf
        elif m == 'jne': take = not zf
        elif m == 'ja': take = (not cf) and (not zf)
        elif m == 'jae': take = not cf
        elif m == 'jb': take = cf
        elif m == 'jbe': take = cf or zf
        elif m == 'jg': take = (not zf) and (sf == of)
        elif m == 'jge': take = sf == of
        elif m == 'jl': take = sf != of
        elif m == 'jle': take = zf or (sf != of)
        elif m == 'js': take = sf
        elif m == 'jns': take = not sf
        return (tgt if take else ins.address + ins.size - BASE), False
    if m == 'jmp':
        try:
            if ops.strip().startswith('0x'):
                return int(ops.strip(), 16) - BASE, False
        except Exception:
            pass
        return None, True
    if m == 'nop':
        return ins.address + ins.size - BASE, False
    # any other instruction (call, memory access, etc.) -> handler entry
    return None, True

def simulate(code, start=0xb65e0, maxsteps=400):
    st = {'r12': code & 0xffffffff}
    a = start
    for _ in range(maxsteps):
        ins = insn1(a)
        if ins is None:
            return None, 'bad'
        nxt, is_handler = step_sim(ins, st)
        if is_handler:
            return a, ins
        if nxt is None:
            return None, 'bad2'
        a = nxt
    return None, 'loop'

# ---- 1) symbolic DFS over decision tree collecting case candidates ----
cands = set()
visited = set()
sys.setrecursionlimit(100000)

def collect(a, eax, depth=0):
    # eax: ('C', const) or ('X', k) or None
    if depth > 600:
        return
    key = (a, eax)
    if key in visited:
        return
    visited.add(key)
    ins = insn1(a)
    if ins is None:
        return
    m = ins.mnemonic; ops = ins.op_str
    if m == 'mov':
        dst, src = [x.strip() for x in ops.split(',', 1)]
        if dst == 'eax':
            if re.fullmatch(r'0x[0-9a-f]+|\d+', src):
                collect(ins.address + ins.size - BASE, ('C', int(src, 0) & 0xffffffff), depth + 1)
            elif src == 'r12d':
                collect(ins.address + ins.size - BASE, ('X', 0), depth + 1)
            else:
                collect(ins.address + ins.size - BASE, None, depth + 1)
            return
        if dst in ('r12d',) and not re.fullmatch(r'0x[0-9a-f]+|\d+', src):
            return
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m in ('sub', 'add'):
        dst, src = [x.strip() for x in ops.split(',', 1)]
        if dst == 'eax' and re.fullmatch(r'0x[0-9a-f]+|\d+', src):
            v = int(src, 0) & 0xffffffff
            ne = None
            if eax and eax[0] == 'C':
                ne = ('C', (eax[1] - v if m == 'sub' else eax[1] + v) & 0xffffffff)
            elif eax and eax[0] == 'X':
                ne = ('X', (eax[1] + v if m == 'sub' else eax[1] - v) & 0xffffffff)
                if m == 'sub':
                    cands.add(ne[1])
            collect(ins.address + ins.size - BASE, ne, depth + 1); return
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m == 'cmp':
        aop, bop = [x.strip() for x in ops.split(',', 1)]
        if aop == 'r12d' and re.fullmatch(r'0x[0-9a-f]+|\d+', bop):
            cands.add(int(bop, 0) & 0xffffffff)
        if aop == 'r12d' and bop in ('eax', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r15d', 'r11d'):
            if bop == 'eax' and eax and eax[0] == 'C':
                cands.add(eax[1])
        if aop == 'eax' and bop not in ('eax',) and re.fullmatch(r'0x[0-9a-f]+|\d+', bop):
            if eax and eax[0] == 'X':
                cands.add((eax[1] + int(bop, 0)) & 0xffffffff)
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m in ('je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'js', 'jns'):
        try:
            tgt = int(ops.strip(), 16) - BASE
        except Exception:
            return
        collect(tgt, eax, depth + 1)
        collect(ins.address + ins.size - BASE, eax, depth + 1)
        return
    if m == 'jmp':
        try:
            collect(int(ops.strip(), 16) - BASE, eax, depth + 1)
        except Exception:
            pass
        return
    if m in ('nop',):
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m in ('lea', 'movzx', 'movsxd', 'xor', 'and', 'or', 'test'):
        # keep walking while in the decision tree; if it's actually handler code it'll stop soon
        if m == 'xor' and ops.replace(' ', '') in ('eax,eax', 'ecx,ecx'):
            pass
        collect(ins.address + ins.size - BASE, eax if m not in ('xor',) else None, depth + 1); return
    # handler instruction (call / memory access / etc.)
    return

collect(0xb65e0, None)
print('candidate count', len(cands))
sys.setrecursionlimit(10000)
print('candidate count', len(cands))

# ---- 2) simulate all candidates ----
handlers = {}
for c in sorted(cands):
    h, info = simulate(c)
    if h is None:
        continue
    if h in (0xb7bfa,):  # default
        continue
    handlers[c] = h

print('resolved handlers', len(handlers))
for c in sorted(handlers):
    h = handlers[c]
    ins = insn1(h)
    print('  code %#06x -> %#x   %s %s%s' % (c, h, ins.mnemonic if ins else '?', ins.op_str if ins else '', anno(ins) if ins else ''))

# specific probe codes
print('--- probes ---')
for c in (0x44, 0xc068, 0xc0a0, 0xc0b8, 0xc02c, 0xc05c, 0xc060, 0x4, 0x14, 0x34, 0x4c, 0x50, 0x58, 0x8c, 0xa0):
    h, info = simulate(c)
    ins = insn1(h) if h else None
    print('probe %#x -> handler %s %s %s' % (c, hex(h) if h else None, ins.mnemonic if ins else '', ins.op_str if ins else ''))

import pickle
pickle.dump(handlers, open(r'C:\Users\luji\Desktop\asdasd\evidence\olddrv_ioctl_handlers.pkl', 'wb'))
