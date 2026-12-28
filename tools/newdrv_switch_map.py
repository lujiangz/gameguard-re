# -*- coding: utf-8 -*-
"""New acdrv.sys IOCTL switch tree (0xb9611...) -> handler map.

1) symbolic DFS over compare tree collecting candidate case codes
2) concrete simulation for each candidate to its handler address
"""
import re, sys, struct, pickle, pefile
from capstone import *
from capstone.x86_const import *

FN = r'C:\Users\luji\Desktop\asdasd\samples\acdrv_new_embedded.sys'
data = open(FN, 'rb').read()
pe = pefile.PE(FN, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def r2o(rva):
    for nm, rv, vs, ro, rs in SECS:
        if rv <= rva < rv + max(vs, rs):
            return ro + (rva - rv)
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
_cache = {}

def insn1(rva):
    if rva in _cache:
        return _cache[rva]
    o = r2o(rva)
    if o is None:
        _cache[rva] = None
        return None
    it = md.disasm(data[o:o + 20], BASE + rva, count=1)
    ins = next(it, None)
    _cache[rva] = ins
    return ins

REG32 = ('eax','ecx','edx','esi','edi','r8d','r9d','r10d','r11d','r13d','r14d','r15d')
ALLREG = REG32 + ('r12d','rax','rbx','rcx','rdx','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15','rbx','rbp','rsp')

def is_mem(ins, op):
    return op.type == X86_OP_MEM

def has_mem_deref(ins):
    """memory operand other than simple lea [reg+disp]?"""
    for op in ins.operands:
        if op.type == X86_OP_MEM:
            if ins.mnemonic == 'lea':
                continue
            return True
    return False

def step_sim(ins, st):
    m = ins.mnemonic; ops = ins.operands
    if m == 'mov' and len(ops) == 2:
        d, s = ops
        if d.type == X86_OP_REG:
            dn = ins.reg_name(d.reg)
            if has_mem_deref(ins):
                return None, True
            if s.type == X86_OP_IMM:
                st[dn] = s.imm & 0xffffffff
            elif s.type == X86_OP_REG:
                sn = ins.reg_name(s.reg)
                if sn == 'r12d':
                    st[dn] = st['r12'] & 0xffffffff
                elif sn in st:
                    st[dn] = st[sn] & 0xffffffff
                else:
                    st[dn] = None
            else:
                return None, True
            return ins.address + ins.size - BASE, False
        return None, True
    if m in ('sub', 'add', 'and', 'or', 'xor', 'cmp', 'test') and len(ops) == 2:
        d, s = ops
        if has_mem_deref(ins):
            return None, True
        def val(op):
            if op.type == X86_OP_IMM: return op.imm & 0xffffffff
            if op.type == X86_OP_REG:
                n = ins.reg_name(op.reg)
                if n == 'r12d': return st['r12'] & 0xffffffff
                return st.get(n)
            return None
        va = val(d); vb = val(s)
        if va is None or vb is None:
            return None, True
        if m in ('cmp', 'test'):
            r = (va ^ vb) if m == 'test' else ((va - vb) & 0xffffffff)
            st['zf'] = r == 0; st['sf'] = bool(r & 0x80000000)
            if m == 'cmp':
                st['cf'] = va < vb
                st['of'] = (((va ^ vb) & (va ^ r)) & 0x80000000) != 0
            else:
                st['cf'] = False; st['of'] = False
            return ins.address + ins.size - BASE, False
        if d.type == X86_OP_REG:
            dn = ins.reg_name(d.reg)
            r = {'sub': va - vb, 'add': va + vb, 'and': va & vb, 'or': va | vb, 'xor': va ^ vb}[m] & 0xffffffff
            st['zf'] = r == 0; st['sf'] = bool(r & 0x80000000)
            if m == 'sub':
                st['cf'] = va < vb; st['of'] = (((va ^ vb) & (va ^ r)) & 0x80000000) != 0
            elif m == 'add':
                st['cf'] = (va + vb) > 0xffffffff; st['of'] = ((~(va ^ vb) & (va ^ r)) & 0x80000000) != 0
            else:
                st['cf'] = False; st['of'] = False
            st[dn] = r
            return ins.address + ins.size - BASE, False
        return None, True
    if m == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG:
        mm = ops[1].mem
        dn = ins.reg_name(ops[0].reg)
        base = ins.reg_name(mm.base) if mm.base else None
        idx = ins.reg_name(mm.index) if mm.index else None
        if base and not idx and mm.scale in (0, 1):
            if base == 'r12':
                st[dn] = (st['r12'] + mm.disp) & 0xffffffff
            elif base in st and st[base] is not None:
                st[dn] = (st[base] + mm.disp) & 0xffffffff
            else:
                st[dn] = None
            return ins.address + ins.size - BASE, False
        return None, True
    if m in ('je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'js', 'jns'):
        tgt = ops[0].imm - BASE
        zf = st.get('zf', False); cf = st.get('cf', False); sf = st.get('sf', False); of = st.get('of', False)
        take = {'je': zf, 'jne': not zf, 'ja': (not cf) and (not zf), 'jae': not cf,
                'jb': cf, 'jbe': cf or zf, 'jg': (not zf) and (sf == of), 'jge': sf == of,
                'jl': sf != of, 'jle': zf or (sf != of), 'js': sf, 'jns': not sf}[m]
        return (tgt if take else ins.address + ins.size - BASE), False
    if m == 'jmp':
        if ops[0].type == X86_OP_IMM:
            return ops[0].imm - BASE, False
        return None, True
    if m == 'nop':
        return ins.address + ins.size - BASE, False
    return None, True

def simulate(code, start=0xb9611, maxsteps=800):
    st = {'r12': code & 0xffffffff}
    a = start
    for _ in range(maxsteps):
        ins = insn1(a)
        if ins is None:
            return None
        nxt, handler = step_sim(ins, st)
        if handler:
            return a
        if nxt is None:
            return None
        a = nxt
    return None

# ---- 1) symbolic DFS ----
cands = set()
seen = set()
sys.setrecursionlimit(200000)

def collect(a, eax, depth=0):
    if depth > 400:
        return
    key = (a, eax)
    if key in seen:
        return
    seen.add(key)
    ins = insn1(a)
    if ins is None:
        return
    m = ins.mnemonic; ops = ins.operands
    if has_mem_deref(ins):
        return
    if m == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG:
        dn = ins.reg_name(ops[0].reg)
        if ops[1].type == X86_OP_IMM:
            v = ops[1].imm & 0xffffffff
            if dn == 'eax': collect(ins.address + ins.size - BASE, ('C', v), depth + 1)
            else: collect(ins.address + ins.size - BASE, eax, depth + 1)
            return
        if ops[1].type == X86_OP_REG:
            sn = ins.reg_name(ops[1].reg)
            if dn == 'eax':
                if sn == 'r12d': collect(ins.address + ins.size - BASE, ('X', 0), depth + 1)
                elif sn in ('eax','ecx','edx','esi','edi','r8d','r9d','r10d','r11d','r13d','r14d','r15d') and eax is not None and sn == 'eax':
                    collect(ins.address + ins.size - BASE, eax, depth + 1)
                else: collect(ins.address + ins.size - BASE, None, depth + 1)
            else:
                if sn == 'r12d' and dn != 'eax':
                    pass
                collect(ins.address + ins.size - BASE, eax, depth + 1)
            return
    if m == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG:
        collect(ins.address + ins.size - BASE, None if ins.reg_name(ops[0].reg) == 'eax' else eax, depth + 1)
        return
    if m in ('sub', 'add') and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
        dn = ins.reg_name(ops[0].reg)
        if dn == 'eax':
            v = ops[1].imm & 0xffffffff
            ne = None
            if eax and eax[0] == 'C': ne = ('C', (eax[1] - v if m == 'sub' else eax[1] + v) & 0xffffffff)
            elif eax and eax[0] == 'X':
                ne = ('X', (eax[1] + v if m == 'sub' else eax[1] - v) & 0xffffffff)
                if m == 'sub': cands.add(ne[1])
            collect(ins.address + ins.size - BASE, ne, depth + 1); return
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m == 'cmp' and len(ops) == 2:
        aop, bop = ops
        if aop.type == X86_OP_REG and ins.reg_name(aop.reg) == 'r12d':
            if bop.type == X86_OP_IMM: cands.add(bop.imm & 0xffffffff)
            elif bop.type == X86_OP_REG and ins.reg_name(bop.reg) == 'eax' and eax and eax[0] == 'C': cands.add(eax[1])
        elif aop.type == X86_OP_REG and ins.reg_name(aop.reg) == 'eax' and bop.type == X86_OP_IMM:
            if eax and eax[0] == 'X': cands.add((eax[1] + (bop.imm & 0xffffffff)) & 0xffffffff)
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m in ('je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle', 'js', 'jns'):
        if ops[0].type == X86_OP_IMM:
            collect(ops[0].imm - BASE, eax, depth + 1)
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    if m == 'jmp':
        if ops[0].type == X86_OP_IMM: collect(ops[0].imm - BASE, eax, depth + 1)
        return
    if m in ('nop',) or (m in ('and','or','xor','sub','add','test') and not has_mem_deref(ins)):
        collect(ins.address + ins.size - BASE, eax, depth + 1); return
    # handler / unknown
    return

collect(0xb9611, None)
print('candidates', len(cands))
# add full 4-aligned scan range too
for c in range(0, 0x100, 4): cands.add(c)
for c in range(0xc000, 0xc100, 4): cands.add(c)

handlers = {}
for c in sorted(cands):
    h = simulate(c)
    if h is None: continue
    handlers[c] = h
# default handler target 0xbad2f?
print('resolved handlers', len(handlers))
for c in sorted(handlers):
    print('  code %#06x -> %#x' % (c, handlers[c]))
pickle.dump(handlers, open(r'C:\Users\luji\Desktop\asdasd\evidence\newdrv_ioctl_handlers.pkl', 'wb'))
