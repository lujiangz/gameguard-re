# -*- coding: utf-8 -*-
"""Full extraction: map record physical pages to VAs in gglihhk.exe address space (CR3), read via virtual memory,
decrypt AES-256-OFB (key=BlobDecryptKey, IV=0), inflate where needed, save plaintext config."""
import sys, os, struct, pickle, zlib, time
sys.path.insert(0, r'C:\Users\luji\Desktop\asdasd')
from core_mem import CoreMem
from Crypto.Cipher import AES

CORE = r'D:\sanal\gglab\ggcore_p14_s1b.elf'
REC = r'C:\Users\luji\Desktop\asdasd\evidence\p14_records_full.pkl'
OUT = r'C:\Users\luji\Desktop\asdasd\evidence\config_final'
CR3 = 0x1dd31000
PFN = 0x000FFFFFFFFFF000
os.makedirs(OUT, exist_ok=True)

def revmap(cm, cr3, phys_page, max_hits=32):
    phys_page &= ~0xFFF; hits=[]
    pm = cr3 & PFN; pmb = cm.read_phys(pm, 4096)
    for i4 in range(256):
        e4 = struct.unpack_from('<Q', pmb, i4*8)[0]
        if not (e4 & 1): continue
        pdpt = e4 & PFN; pdptb = cm.read_phys(pdpt, 4096)
        for i3 in range(512):
            e3 = struct.unpack_from('<Q', pdptb, i3*8)[0]
            if not (e3 & 1): continue
            if e3 & 0x80:
                base = e3 & 0x000FFFFFC0000000
                if base <= phys_page < base + (1<<30): hits.append(((i4<<39)|(i3<<30)) + (phys_page-base))
                continue
            pd = e3 & PFN; pdb = cm.read_phys(pd, 4096)
            for i2 in range(512):
                e2 = struct.unpack_from('<Q', pdb, i2*8)[0]
                if not (e2 & 1): continue
                if e2 & 0x80:
                    base = e2 & 0x000FFFFFFFE00000
                    if base <= phys_page < base + (1<<21): hits.append(((i4<<39)|(i3<<30)|(i2<<21)) + (phys_page-base))
                    continue
                pt = e2 & PFN; ptb = cm.read_phys(pt, 4096)
                for i1 in range(512):
                    e1 = struct.unpack_from('<Q', ptb, i1*8)[0]
                    if (e1 & 1) and ((e1 & PFN) == phys_page):
                        hits.append((i4<<39)|(i3<<30)|(i2<<21)|(i1<<12))
                        if len(hits) >= max_hits: return hits
    return hits

def read_record(cm, r):
    """Return full value bytes: prefer VA read through CR3 if mapping found; fall back to physical read."""
    voff = r['voff']; ln = len(r['val'])
    pg = voff & ~0xFFF; off = voff & 0xFFF
    try: hits = revmap(cm, CR3, pg)
    except Exception: hits = []
    for h in hits:
        va = h + off
        try: v = cm.read_virt(va, ln, CR3)
        except Exception: v = None
        if v and v[:min(64, ln)] == r['val'][:min(64, ln)]:
            return v, va
    return r['val'], None

def classify_utf16(b):
    if len(b) % 2 != 0: return None, 0
    t = b.decode('utf-16le', 'replace')
    ok = sum(1 for ch in t if ch == '\x00' or 32 <= ord(ch) < 127 or ch in '\r\n\t')
    return t, ok / max(1, len(t))

def main():
    cm = CoreMem(CORE); cm.cr3 = 0x1ac000
    recs = pickle.load(open(REC, 'rb'))
    by = {}
    for r in recs: by.setdefault(r['name'], []).append(r)
    key = by['BlobDecryptKey'][0]['val']
    inf = {'pciIdBlob': struct.unpack('<I', by['pciIdBlobInflatedSize'][0]['val'])[0],
           'devClassesBlob': struct.unpack('<I', by['devClassesBlobInflatedSize'][0]['val'])[0]}
    skip = {'BlobDecryptKey','pciIdBlobKey','devClassesBlobKey','pciIdBlobInflatedSize','devClassesBlobInflatedSize','BlobNamesList'}
    summary = {}
    for name in sorted(by):
        if name in skip: continue
        r = by[name][0]
        full, va = read_record(cm, r)
        pt = AES.new(key, AES.MODE_OFB, iv=b'\x00'*16).decrypt(full)
        if name in ('pciIdBlob','devClassesBlob'):
            try:
                d = zlib.decompress(pt)
                open(os.path.join(OUT, name + '.inflated'), 'wb').write(d)
                summary[name] = 'inflated len=%d expected=%d OK=%s' % (len(d), inf[name], len(d)==inf[name])
                print('%-24s ct=%d -> %s' % (name, len(full), summary[name]))
            except Exception as e:
                summary[name] = 'inflate FAIL: %s' % e
                print('%-24s ct=%d -> %s' % (name, len(full), summary[name]))
            continue
        # try utf16 text / ascii
        t, ratio = classify_utf16(pt)
        handled = False
        if t is not None and ratio >= 0.99:
            parts = [p for p in t.split('\x00') if p]
            open(os.path.join(OUT, name + '.txt'), 'w', encoding='utf-8').write('\n'.join(parts))
            summary[name] = 'UTF16 text len=%d chars, parts=%d, va=%s' % (len(t), len(parts), hex(va) if va else None)
            print('%-24s ct=%d -> %s' % (name, len(full), summary[name]))
            handled = True
        if not handled:
            try:
                ta = pt.decode('ascii')
                ra = sum(1 for ch in ta if ch == '\x00' or 32 <= ord(ch) < 127 or ch in '\r\n\t') / max(1, len(ta))
                if ra >= 0.98:
                    parts = [p for p in ta.split('\x00') if p]
                    open(os.path.join(OUT, name + '.txt'), 'w', encoding='utf-8').write('\n'.join(parts))
                    summary[name] = 'ASCII text len=%d, parts=%d, preview=%r' % (len(ta), len(parts), parts[:2])
                    print('%-24s ct=%d -> %s' % (name, len(full), summary[name]))
                    handled = True
            except Exception:
                pass
        if not handled:
            open(os.path.join(OUT, name + '.bin'), 'wb').write(pt)
            summary[name] = 'BINARY len=%d first16=%s va=%s' % (len(pt), pt[:16].hex(), hex(va) if va else None)
            print('%-24s ct=%d -> %s' % (name, len(full), summary[name]))
    pickle.dump(summary, open(os.path.join(OUT, 'summary.pkl'), 'wb'))

if __name__ == '__main__':
    main()
