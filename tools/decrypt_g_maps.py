# -*- coding: utf-8 -*-
"""Decrypt all G-tree blobs from ggcore_loaded_after_init.elf.
Scheme inferred:
  C = nonce[12] || ciphertext[len] || tag[16]
  AES-256-GCM, key = [base+0x1ec5c8..+0x20], nonce = C[:12], AAD = node+0x28..+0x30 (8 bytes), tag = last16.
Node fields:
  +0x00 right, +0x08 left, +0x10 parent, +0x18 color
  +0x20 key/hash, +0x28 nonce(8), +0x30 dword plaintext_len, +0x34 dword flag1
  +0x38 key_ptr, +0x40 key_len=0x20, +0x48 flag (1=append NUL?), +0x50 cptr, +0x58 cend
"""
import sys, struct, json, os, re
sys.path.insert(0, r'C:\Users\luji\Desktop\asdasd')
from core_mem import CoreMem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CORE = r'D:\sanal\gglab\ggcore_loaded_after_init.elf'
BASE = 0xfffff8022aa60000
G = 0xffffc4057925f4d0

def main():
    cm = CoreMem(CORE)
    def rd(va, n):
        b = cm.read_virt(va, n)
        if b is None: raise RuntimeError('read fail %#x' % va)
        return b
    def u64(va): return struct.unpack('<Q', rd(va, 8))[0]
    def u32(va): return struct.unpack('<I', rd(va, 4))[0]
    key = rd(BASE + 0x1ec5c8, 0x20)
    print('master key:', key.hex())
    out = {}
    for name, hdr in [('map1', G + 0x18), ('map2', G + 0x48)]:
        root = u64(hdr + 0x10)
        count_expected = u64(hdr + 0x20)
        print('=== %s root=%#x expected_count=%d ===' % (name, root, count_expected))
        entries = []
        stack = [root]
        seen = set()
        fail = 0
        while stack:
            node = stack.pop()
            if not node or node == hdr or node in seen: continue
            seen.add(node)
            try:
                nb = rd(node, 0x60)
            except Exception:
                fail += 1; continue
            right, left, parent, color, k1, k2, lnflag, keyptr, keylen, nflag, cptr, cend = struct.unpack('<12Q', nb)
            # sanity: children
            for ch in (right, left):
                if ch and ch != hdr and ch not in seen:
                    # avoid absurd pointers
                    if (ch >> 48) in (0xffff, 0x0000): stack.append(ch)
            plen = lnflag & 0xffffffff
            extra = (lnflag >> 32) & 0xffffffff
            if cptr < 0xffff800000000000 or cend < cptr or (cend - cptr) < 28:
                fail += 1; continue
            clen = cend - cptr
            if clen - 28 != plen:
                print('  WARN len mismatch node=%#x plen=%#x clen=%#x' % (node, plen, clen))
            try:
                C = rd(cptr, clen)
            except Exception:
                fail += 1; continue
            nonce = C[:12]; ct = C[12:12 + plen]; tag = C[12 + plen:12 + plen + 16]
            # AAD is the 8-byte qword at node+0x28 as stored in memory
            aad = nb[0x28:0x30]
            try:
                pt = AESGCM(key).decrypt(nonce, ct + tag, aad)
            except Exception as e:
                # try other AAD variants? count fail
                fail += 1
                if fail < 5:
                    print('  decrypt fail node=%#x key=%#x plen=%#x err=%s' % (node, k1, plen, e))
                continue
            entries.append({
                'node': node, 'key': k1, 'nonce': k2, 'plen': plen,
                'flag': nflag, 'extra': extra, 'pt_hex': pt.hex(),
            })
        print('%s: nodes_seen=%d decrypted=%d fail=%d' % (name, len(seen), len(entries), fail))
        out[name] = entries
    # write JSON
    outpath = r'C:\Users\luji\Desktop\asdasd\evidence\g_maps_decrypted.json'
    with open(outpath, 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False)
    print('wrote', outpath, 'map1=%d map2=%d' % (len(out['map1']), len(out['map2'])))
    # summarize strings
    def decode_pt(pt, flag):
        if flag:
            # maybe no NUL? keep raw
            pass
        if len(pt) >= 2 and pt[1::2].count(0) > len(pt) // 4:
            try:
                s = pt.decode('utf-16le').rstrip('\x00')
                return ('utf16', s)
            except Exception:
                pass
        try:
            s = pt.decode('utf-8')
            if all(32 <= ord(c) < 127 or c in '\r\n\t' for c in s):
                return ('utf8', s.rstrip('\x00'))
        except Exception:
            pass
        return ('bin', pt.hex())
    for name in ('map2', 'map1'):
        print('=== sample %s decoded (first 40) ===' % name)
        for e in out[name][:40]:
            pt = bytes.fromhex(e['pt_hex'])
            typ, val = decode_pt(pt, e['flag'])
            print('  key=%016x len=%d flag=%d type=%s val=%r' % (e['key'], e['plen'], e['flag'], typ, val[:120] if typ != 'bin' else val[:120]))

if __name__ == '__main__':
    main()
