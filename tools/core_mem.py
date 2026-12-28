# -*- coding: utf-8 -*-
"""Read virtual memory from a VirtualBox ELF VM core via physical segments + page tables."""
import struct, sys

class CoreMem:
    def __init__(self, path):
        self.path = path
        self.f = open(path, 'rb')
        eh = self.f.read(64)
        phoff = struct.unpack_from('<Q', eh, 32)[0]
        phes = struct.unpack_from('<H', eh, 54)[0]
        phn = struct.unpack_from('<H', eh, 56)[0]
        self.f.seek(phoff)
        ph = self.f.read(phes * phn)
        self.segs = []
        for i in range(phn):
            t, fl, off, va, pa, fs, ms, al = struct.unpack_from('<IIQQQQQQ', ph[i*phes:(i+1)*phes], 0)
            if t == 1 and fs > 0:
                self.segs.append((pa, pa + fs, off, fs))
        self.segs.sort()
        self.cr3 = 0x1ac000
        self._cache = {}

    def read_phys(self, pa, n):
        out = bytearray()
        while n > 0:
            found = False
            for s, e, off, fs in self.segs:
                if s <= pa < e:
                    avail = min(n, e - pa)
                    self.f.seek(off + (pa - s))
                    out += self.f.read(avail)
                    pa += avail; n -= avail; found = True
                    break
            if not found:
                # try next segment start if gap, else zero
                nxt = None
                for s, e, off, fs in self.segs:
                    if s > pa:
                        nxt = s; break
                if nxt is None: return bytes(out) + b'\x00' * n
                gap = min(n, nxt - pa)
                out += b'\x00' * gap; pa += gap; n -= gap
        return bytes(out)

    def u64p(self, pa):
        return struct.unpack('<Q', self.read_phys(pa, 8))[0]

    def translate(self, va, cr3=None):
        cr3 = cr3 if cr3 is not None else self.cr3
        pml4 = cr3 & 0x000FFFFFFFFFF000
        off = va & 0xFFF
        idx = (va >> 12) & 0x1FF
        pte_pa = pml4 + 8 * ((va >> 39) & 0x1FF)
        e = self.u64p(pte_pa)
        if not (e & 1): return None
        base = e & 0x000FFFFFFFFFF000
        e = self.u64p(base + 8 * ((va >> 30) & 0x1FF))
        if not (e & 1): return None
        if e & 0x80:  # 1GB
            return (e & 0x000FFFFFC0000000) + (va & 0x3FFFFFFF)
        base = e & 0x000FFFFFFFFFF000
        e = self.u64p(base + 8 * ((va >> 21) & 0x1FF))
        if not (e & 1): return None
        if e & 0x80:  # 2MB
            return (e & 0x000FFFFFFFE00000) + (va & 0x1FFFFF)
        base = e & 0x000FFFFFFFFFF000
        e = self.u64p(base + 8 * idx)
        if not (e & 1): return None
        return (e & 0x000FFFFFFFFFF000) + off

    def read_virt(self, va, n, cr3=None):
        out = bytearray()
        while n > 0:
            pa = self.translate(va, cr3)
            if pa is None:
                return None
            chunk = min(n, 0x1000 - (va & 0xFFF))
            out += self.read_phys(pa, chunk)
            va += chunk; n -= chunk
        return bytes(out)

if __name__ == '__main__':
    cm = CoreMem(r'D:\sanal\gglab\ggcore_loaded_after_init.elf')
    base = 0xfffff8022aa60000
    for off in (0, 0xe5af8, 0x25adb0, 0x25ad68):
        b = cm.read_virt(base + off, 16)
        print(hex(base+off), '->', None if b is None else b.hex())
