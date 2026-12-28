import pefile, struct, hashlib, re, sys
from unicorn import *
from unicorn.x86_const import *

IMAGE_BASE = 0x140000000
MAGIC_RET = 0x90000000
HEAP_BASE = 0x30000000
HEAP_SIZE = 0x400000
DATA_BASE = 0x20000000
STUB_BASE = 0x60000000
STUB_STRIDE = 0x10

class DebugBreakHit(Exception):
    pass

class Emu:
    def __init__(self, log_apis=True):
        self.pe = pefile.PE(r'samples\acsvc.exe')
        self.img = bytearray(self.pe.get_memory_mapped_image())
        # patch IAT with stubs
        self.imports = {}
        idx = 0
        for e in self.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in e.imports:
                name = (imp.name or ('#%d' % imp.ordinal).encode()).decode()
                stub = STUB_BASE + idx * STUB_STRIDE
                rva = imp.address - IMAGE_BASE
                struct.pack_into('<Q', self.img, rva, stub)
                self.imports[stub] = (e.dll.decode(), name)
                idx += 1
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        size = (len(self.img) + 0xfff) & ~0xfff
        self.uc.mem_map(IMAGE_BASE, size)
        self.uc.mem_write(IMAGE_BASE, bytes(self.img))
        # stack
        self.stack_base = 0x70000000
        self.stack_size = 0x400000
        self.uc.mem_map(self.stack_base, self.stack_size)
        # magic page
        self.uc.mem_map(MAGIC_RET, 0x1000)
        self.uc.mem_write(MAGIC_RET, b'\xcc')
        # data region
        self.uc.mem_map(DATA_BASE, 0x100000)
        # stub region filled with RET
        self.uc.mem_map(STUB_BASE, 0x10000)
        self.uc.mem_write(STUB_BASE, b'\xc3' * 0x10000)
        # heap region
        self.uc.mem_map(HEAP_BASE, HEAP_SIZE)
        self.heap_ptr = HEAP_BASE + 0x1000
        self.heap_sizes = {}
        self.last_error = 0
        self.log_apis = log_apis
        self.api_log = []
        self.debug_breaks = []
        self.uc.mem_write(IMAGE_BASE + 0x941c0, struct.pack('<II', 1, 0))  # cpuid init
        self.uc.hook_add(UC_HOOK_CODE, self.hook_code, begin=STUB_BASE, end=STUB_BASE + 0xffff)
        self.uc.hook_add(UC_HOOK_CODE, self.hook_code, begin=MAGIC_RET, end=MAGIC_RET)

    def alloc(self, size, zero=True):
        size = max(16, (int(size) + 15) & ~15)
        p = self.heap_ptr
        self.heap_ptr += size
        if self.heap_ptr >= HEAP_BASE + HEAP_SIZE:
            raise RuntimeError('fake heap exhausted')
        if zero:
            self.uc.mem_write(p, b'\0' * size)
        self.heap_sizes[p] = size
        return p

    def _cstr(self, addr, maxlen=4096):
        out = bytearray()
        for i in range(maxlen):
            b = self.uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return bytes(out)

    def _wstr(self, addr, maxlen=2048):
        out = bytearray()
        for i in range(maxlen):
            b = self.uc.mem_read(addr + i * 2, 2)
            if b == b'\0\0':
                break
            out += b
        return bytes(out)

    def hook_code(self, uc, address, size, user_data):
        if address == MAGIC_RET:
            uc.emu_stop()
            return
        dll, name = self.imports.get(address, ('?', '?'))
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        r9 = uc.reg_read(UC_X86_REG_R9)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ret = struct.unpack('<Q', uc.mem_read(rsp, 8))[0]
        self.api_log.append((name, hex(ret), hex(rcx), hex(rdx), hex(r8), hex(r9)))
        rax = 0
        if name == 'GetProcessHeap':
            rax = 0x1000
        elif name == 'HeapAlloc':
            rax = self.alloc(r8, zero=bool(rdx & 8))
        elif name == 'HeapReAlloc':
            # rcx heap, rdx flags, r8 ptr, r9 size
            old = self.heap_sizes.get(r8, 0)
            newp = self.alloc(r9, zero=bool(rdx & 8))
            if r8 and old:
                data = bytes(uc.mem_read(r8, min(old, int(r9))))
                uc.mem_write(newp, data)
            rax = newp
        elif name == 'HeapFree':
            rax = 1
        elif name == 'HeapSize':
            rax = self.heap_sizes.get(r8, 0xffffffffffffffff)
        elif name == 'GetLastError':
            rax = self.last_error
        elif name == 'SetLastError':
            self.last_error = rcx & 0xffffffff
            rax = 0
        elif name == 'DebugBreak':
            self.debug_breaks.append(ret)
            raise DebugBreakHit('DebugBreak called from %s' % hex(ret))
        elif name == 'IsDebuggerPresent':
            rax = 0
        elif name == 'GetCurrentProcessId':
            rax = 1234
        elif name == 'GetCurrentThreadId':
            rax = 5678
        elif name == 'GetTickCount':
            rax = 100000
        elif name == 'QueryPerformanceCounter':
            uc.mem_write(rcx, struct.pack('<Q', 0x12345678))
            rax = 1
        elif name == 'GetSystemTimeAsFileTime':
            uc.mem_write(rcx, struct.pack('<Q', 0x01d9000000000000))
            rax = 0
        elif name == 'EnterCriticalSection' or name == 'LeaveCriticalSection' or name == 'InitializeCriticalSection' or name == 'DeleteCriticalSection':
            rax = 0
        elif name == 'InitializeCriticalSectionEx':
            rax = 1
        elif name == 'InitializeSListHead':
            rax = 0
        elif name == 'EncodePointer' or name == 'DecodePointer':
            rax = rcx
        elif name == 'FlsAlloc':
            rax = 1
        elif name == 'FlsGetValue':
            rax = 0
        elif name == 'FlsSetValue':
            rax = 1
        elif name == 'FlsFree':
            rax = 1
        elif name == 'SetLastError':
            self.last_error = rcx
            rax = 0
        elif name == 'lstrlenW':
            s = self._wstr(rcx)
            rax = len(s) // 2
        elif name == 'lstrlenA':
            s = self._cstr(rcx)
            rax = len(s)
        elif name == 'memcpy' or name == 'memmove':
            data = bytes(uc.mem_read(rdx, r8))
            uc.mem_write(rcx, data)
            rax = rcx
        elif name == 'memset':
            uc.mem_write(rcx, bytes([rdx & 0xff]) * r8)
            rax = rcx
        elif name == 'RtlCaptureContext':
            rax = 0
        else:
            if self.log_apis:
                print('UNHANDLED API', dll, name, 'from', hex(ret), 'args', hex(rcx), hex(rdx), hex(r8), hex(r9))
                sys.stdout.flush()
            rax = 0
        uc.reg_write(UC_X86_REG_RAX, rax & 0xffffffffffffffff)

    def call(self, addr, rcx=0, rdx=0, r8=0, r9=0, stack_args=(), max_insn=500_000_000):
        uc = self.uc
        entry_rsp = self.stack_base + self.stack_size - 0x1000
        entry_rsp &= ~0xf
        entry_rsp -= 8
        # clear some stack? not necessary
        uc.mem_write(entry_rsp, struct.pack('<Q', MAGIC_RET))
        for i, v in enumerate(stack_args):
            uc.mem_write(entry_rsp + 0x28 + i * 8, struct.pack('<Q', v & 0xffffffffffffffff))
        uc.reg_write(UC_X86_REG_RSP, entry_rsp)
        uc.reg_write(UC_X86_REG_RCX, rcx)
        uc.reg_write(UC_X86_REG_RDX, rdx)
        uc.reg_write(UC_X86_REG_R8, r8)
        uc.reg_write(UC_X86_REG_R9, r9)
        uc.reg_write(UC_X86_REG_RIP, addr)
        uc.emu_start(addr, MAGIC_RET, timeout=0, count=max_insn)
        return uc.reg_read(UC_X86_REG_RAX)

    def read(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))

    def write(self, addr, data):
        self.uc.mem_write(addr, data)

def decrypt_blob(emu, name, blob, key):
    if len(blob) <= 16:
        return None
    ct_addr = DATA_BASE + 0x100
    key_addr = DATA_BASE + 0x2000
    out_addr = DATA_BASE + 0x4000
    outlen_addr = DATA_BASE + 0x8000
    emu.write(ct_addr, blob)
    emu.write(key_addr, key)
    emu.write(out_addr, b'\0' * (len(blob) + 0x100))
    emu.write(outlen_addr, struct.pack('<Q', 0))
    rax = emu.call(0x140001150,
                   rcx=len(blob), rdx=ct_addr, r8=key_addr, r9=0,
                   stack_args=(ct_addr, len(blob), out_addr, outlen_addr))
    ok = rax & 0xff
    outlen = struct.unpack('<Q', emu.read(outlen_addr, 8))[0]
    pt = emu.read(out_addr, len(blob))
    return ok, outlen, pt

if __name__ == '__main__':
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
    key = bytes.fromhex('111c807dbb0cc0311f20e139f16d08d757c9d30feebe7c8392436209246e1d46')
    emu = Emu()
    for name, blob in blobs.items():
        print('==', name, 'len', len(blob), 'blob', blob.hex()[:80])
        if len(blob) <= 16:
            print('   too short, skipped by 0x140022fbc')
            continue
        try:
            ok, outlen, pt = decrypt_blob(emu, name, blob, key)
        except Exception as e:
            print('   EXC', type(e).__name__, e)
            break
        print('   ok', ok, 'outlen', outlen)
        print('   pt hex:', pt.hex())
        print('   pt repr:', repr(pt))
        body, tag = pt[:-16], pt[-16:]
        print('   md5(body):', hashlib.md5(body).hexdigest(), 'tag:', tag.hex(), 'match:', hashlib.md5(body).digest() == tag)
    print('api calls:', len(emu.api_log))
    seen = {}
    for a in emu.api_log:
        seen[a[0]] = seen.get(a[0], 0) + 1
    print('api summary:', seen)
    if emu.debug_breaks:
        print('debug_breaks:', [hex(x) for x in emu.debug_breaks])
