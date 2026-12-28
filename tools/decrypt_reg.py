import struct, re, hashlib
from emu_gc import Emu, decrypt_blob
dwords = [0x7d801c11, 0x31c00cbb, 0x39e1201f, 0xd7086df1, 0x0fd3c957, 0x837cbeee, 0x096243b2, 0x461d6e24]
key = b''.join(struct.pack('<I', x) for x in dwords)
print('key', len(key), key.hex())
raw = open(r'artifacts\Gameguard_registry.reg', 'rb').read()
try:
    txt = raw.decode('utf-16')
except Exception:
    txt = raw.decode('utf-8', 'ignore')
txt = re.sub(r'\\\r?\n', '', txt)
blobs = {}
for line in txt.splitlines():
    m = re.match(r'\s*"([^"]+)"=hex:([0-9a-fA-F,\s]+)', line)
    if m:
        blobs[m.group(1)] = bytes.fromhex(re.sub(r'[^0-9a-fA-F]', '', m.group(2)))
emu = Emu()
for name, blob in blobs.items():
    print('==', name, 'len', len(blob))
    if len(blob) <= 16:
        print('   short', blob.hex())
        continue
    ok, outlen, pt = decrypt_blob(emu, name, blob, key)
    print('   ok', ok, 'outlen', outlen)
    print('   pt hex:', pt.hex())
    print('   pt repr:', repr(pt))
    body, tag = pt[:-16], pt[-16:]
    print('   md5(body):', hashlib.md5(body).hexdigest(), 'tag:', tag.hex(), 'match:', hashlib.md5(body).digest() == tag)
print('api summary:')
from collections import Counter
print(Counter(a[0] for a in emu.api_log))
