# -*- coding: utf-8 -*-
"""Scan VBox ELF core for named-blob TLV records (v2: direct core reads, saves candidates and full records)."""
import sys, struct, pickle, time
sys.path.insert(0, r'C:\Users\luji\Desktop\asdasd')
from core_mem import CoreMem

NAMES = ['BlobDecryptKey','BlobNamesList','AllowedSteam','AllowedCS16','AllowedCSGO','AllowedCS2','AllowedCommon',
         'BlockedSystem','AllowedSystemCS2','VMTWhitelist','VMTBlacklist','ImageInfoSendOnce','SignFiltersSend',
         'SignFiltersNotSend','InvasiveSuspend','CS16Models','CS16ModelsHD','TrustedCerts','pciIdBlob','pciIdBlobKey',
         'pciIdBlobInflatedSize','devClassesBlob','devClassesBlobKey','devClassesBlobInflatedSize','ioctlKey',
         'jsonData','jsonDataPriority','ProtectedProcesses','LoggedProcesses']

def main():
    core = sys.argv[1]
    cm = CoreMem(core); cm.cr3 = 0x1ac000
    NEED = [n.encode() for n in NAMES]
    cand = []
    CH = 128 * 1024 * 1024
    t0 = time.time()
    for (s, e, off, fs) in cm.segs:
        cm.f.seek(off); pa = s; remain = fs; tail = b''
        while remain > 0:
            chunk = cm.f.read(min(CH, remain))
            if not chunk: break
            buf = tail + chunk; basepa = pa - len(tail)
            for n in NEED:
                i = 0
                while True:
                    j = buf.find(n, i)
                    if j < 0: break
                    hp = basepa + j
                    # only keep if preceding byte is not printable-alnum (avoid substrings like pciIdBlob inside pciIdBlobKey? we handle by parsing name==needle)
                    cand.append((n.decode(), hp))
                    i = j + 1
            tail = buf[-64:]; pa += len(chunk); remain -= len(chunk)
    print('scan %.1fs candidates %d' % (time.time() - t0, len(cand)))
    pickle.dump(cand, open(r'C:\Users\luji\Desktop\asdasd\evidence\p14_candidates.pkl', 'wb'))
    recs = []
    seen = set()
    for nm, hp in cand:
        if (nm, hp) in seen: continue
        seen.add((nm, hp))
        # quick header read
        try:
            hdr = cm.read_phys(hp, 64)
        except Exception:
            continue
        z = hdr.find(b'\x00', 0, 48)
        if z < 0: continue
        nm2 = hdr[:z]
        if not (3 <= len(nm2) <= 40 and all(32 <= c < 127 for c in nm2)): continue
        if z + 5 > len(hdr): continue
        t = struct.unpack_from('<I', hdr, z + 1)[0]
        if t == 5:
            if z + 13 > len(hdr): continue
            ln = struct.unpack_from('<Q', hdr, z + 5)[0]
            if ln <= 0 or ln > 0x4000000: continue
            val = cm.read_phys(hp + z + 13, ln)
            recs.append({'name': nm2.decode('ascii'), 'pa': hp, 'type': 5, 'val': val, 'voff': hp + z + 13})
        elif t == 1:
            v = struct.unpack_from('<I', hdr, z + 5)[0]
            recs.append({'name': nm2.decode('ascii'), 'pa': hp, 'type': 1, 'val': struct.pack('<I', v), 'voff': hp + z + 5})
        elif t == 3:
            buf = cm.read_phys(hp, 0x1000)
            k = buf.find(b'\x00', z + 5)
            if k < 0: continue
            val = bytes(buf[z + 5:k])
            recs.append({'name': nm2.decode('ascii'), 'pa': hp, 'type': 3, 'val': val, 'voff': hp + z + 5})
        else:
            continue
    print('parsed records', len(recs))
    # dedupe by (name, type, val length, sha1(val)[:8])? keep all but print compact
    byname = {}
    for r in recs:
        byname.setdefault(r['name'], []).append(r)
    for nm in sorted(byname):
        arr = byname[nm]
        sigs = {}
        for r in arr:
            key = (r['type'], len(r['val']), hash(r['val'][:64]))
            sigs.setdefault(key, []).append(r)
        print('%-28s occurrences=%d distinct=%d' % (nm, len(arr), len(sigs)))
        for (t, ln, h), rs in sigs.items():
            r = rs[0]
            if r['type'] == 3:
                print('    type=3 len=%d at %#x val=%r' % (ln, r['pa'], r['val'][:160].decode('latin1')))
            elif r['type'] == 1:
                print('    type=1 value=%d (%#x) at %#x' % (struct.unpack('<I', r['val'])[0], struct.unpack('<I', r['val'])[0], r['pa']))
            else:
                print('    type=5 len=%d at %#x (x%d) first24=%s' % (ln, r['pa'], len(rs), r['val'][:24].hex()))
    pickle.dump(recs, open(r'C:\Users\luji\Desktop\asdasd\evidence\p14_records_full.pkl', 'wb'))
    print('saved full records')

if __name__ == '__main__':
    main()
