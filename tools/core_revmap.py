# -*- coding: utf-8 -*-
"""Reverse page-table lookup (optimized bulk table reads): find virtual addresses mapping a physical page."""
import struct, sys
sys.path.insert(0, r'C:\Users\luji\Desktop\asdasd')
from core_mem import CoreMem

PFN_MASK = 0x000FFFFFFFFFF000

def revmap(cm, phys_page, max_hits=64, verbose=False):
    phys_page &= ~0xFFF
    hits = []
    pm = cm.cr3 & PFN_MASK
    pmb = cm.read_phys(pm, 4096)
    for i4 in range(512):
        e4 = struct.unpack_from('<Q', pmb, i4 * 8)[0]
        if not (e4 & 1): continue
        pdpt = e4 & PFN_MASK
        pdptb = cm.read_phys(pdpt, 4096)
        for i3 in range(512):
            e3 = struct.unpack_from('<Q', pdptb, i3 * 8)[0]
            if not (e3 & 1): continue
            if e3 & 0x80:  # 1GB
                base = e3 & 0x000FFFFFC0000000
                if base <= phys_page < base + (1 << 30):
                    hits.append(((i4 << 39) | (i3 << 30)) + (phys_page - base))
                continue
            pd = e3 & PFN_MASK
            pdb = cm.read_phys(pd, 4096)
            for i2 in range(512):
                e2 = struct.unpack_from('<Q', pdb, i2 * 8)[0]
                if not (e2 & 1): continue
                if e2 & 0x80:  # 2MB
                    base = e2 & 0x000FFFFFFFE00000
                    if base <= phys_page < base + (1 << 21):
                        hits.append(((i4 << 39) | (i3 << 30) | (i2 << 21)) + (phys_page - base))
                    continue
                pt = e2 & PFN_MASK
                ptb = cm.read_phys(pt, 4096)
                for i1 in range(512):
                    e1 = struct.unpack_from('<Q', ptb, i1 * 8)[0]
                    if (e1 & 1) and ((e1 & PFN_MASK) == phys_page):
                        hits.append((i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12))
                        if len(hits) >= max_hits: return hits
    return hits

if __name__ == '__main__':
    core = sys.argv[1]; phys = int(sys.argv[2], 16)
    cm = CoreMem(core); cm.cr3 = 0x1ac000
    hits = revmap(cm, phys)
    print('phys %#x hits %d:' % (phys, len(hits)))
    for h in hits[:80]:
        print('  VA %#x' % h)
