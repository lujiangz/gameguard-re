# -*- coding: utf-8 -*-
"""Unicorn emulator for acdrv.sys DriverEntry/init. Purpose: observe write to base+0x25f3f8 (K0) and trace code."""
import sys, os, struct, time, traceback
from collections import deque
tail_ring = deque(maxlen=250000)
import pefile
from unicorn import *
from unicorn.x86_const import *
from capstone import *

FN = r'C:\Users\luji\Desktop\asdasd\samples\acdrv_new_p1_signed.sys'
BASE = 0x180000000
STACK_BASE = 0x0000000010000000
STACK_SIZE = 0x1000000
STACK_TOP = STACK_BASE + STACK_SIZE - 0x1000
STUB_BASE = 0x0000000020000000
STUB_SIZE = 0x10000
FAKE_BASE = 0x0000000030000000
FAKE_SIZE = 0x200000
KUSER_BASE = 0x000FF78000000000
KUSER_SIZE = 0x2000
SENTINEL = 0x0000000050000000
HEAP_BASE = 0x0000000060000000
HEAP_SIZE = 0x20000000
TARGET_RVA = 0x25f3f8
NT_BASE = 0x0000000140000000
NT_SIZE = 0x04000000
POOLTAGS_DATA = b''
ACPI_ENUM_DATA = b''
try:
    POOLTAGS_DATA = open(r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_pooltags_full.bin','rb').read()
    ACPI_ENUM_DATA = open(r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_acpi_enum.bin','rb').read()
    print('loaded pooltags', len(POOLTAGS_DATA), 'acpi', len(ACPI_ENUM_DATA))
except Exception as e:
    print('checkdata load failed', e)
REAL_MODS = []
try:
    for line in open(r'C:\Users\luji\AppData\Local\Temp\opencode\real_modlist.txt', encoding='utf-8-sig', errors='ignore'):
        line=line.strip('\ufeff\r\n')
        if '|' not in line: continue
        parts=line.split('|')
        if len(parts) < 9: continue
        idx=int(parts[0]); image=int(parts[1],16); size=int(parts[2],16); flags=int(parts[3],16)
        lo=int(parts[4]); io=int(parts[5]); lc=int(parts[6]); ofn=int(parts[7],16)
        path=parts[8].split('\x00')[0].strip('\x00')
        REAL_MODS.append((idx, image, size, flags, lo, io, lc, ofn, path))
    print('loaded REAL_MODS', len(REAL_MODS))
except Exception as e:
    print('REAL_MODS load failed', e)

# ---- [vA5] realistic process metadata for QSI(5) / PsLookup / ObOpen / QIP ----
PROC_DEFS = [
    (0,   0,   'System Idle Process', '', ''),
    (4,   0,   'System',              '\\Device\\HarddiskVolume3\\Windows\\System32\\ntoskrnl.exe', 'C:\\Windows\\System32\\ntoskrnl.exe'),
    (300, 4,   'smss.exe',            '\\Device\\HarddiskVolume3\\Windows\\System32\\smss.exe',    'C:\\Windows\\System32\\smss.exe'),
    (420, 300, 'csrss.exe',           '\\Device\\HarddiskVolume3\\Windows\\System32\\csrss.exe',   'C:\\Windows\\System32\\csrss.exe'),
    (520, 300, 'wininit.exe',         '\\Device\\HarddiskVolume3\\Windows\\System32\\wininit.exe', 'C:\\Windows\\System32\\wininit.exe'),
    (640, 520, 'services.exe',        '\\Device\\HarddiskVolume3\\Windows\\System32\\services.exe','C:\\Windows\\System32\\services.exe'),
    (660, 520, 'lsass.exe',           '\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe',   'C:\\Windows\\System32\\lsass.exe'),
    (900, 640, 'svchost.exe',         '\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe', 'C:\\Windows\\System32\\svchost.exe'),
]
PROCS = []
PROC_BY_PID = {}
EPROC2PROC = {}
NAME2PROC = {}
HANDLE2PROC = {}
HANDLE_INFO = {}
for _i, (_pid, _ppid, _name, _devpath, _dospath) in enumerate(PROC_DEFS):
    _pr = {'idx': _i, 'pid': _pid, 'ppid': _ppid, 'name': _name, 'devpath': _devpath, 'dospath': _dospath,
           'eproc': 0, 'nameptr': 0, 'peb': 0, 'base': 0}
    PROCS.append(_pr); PROC_BY_PID[_pid] = _pr
CREATED_THREADS = []
FLAG_RVA = 0x25f07c

data = open(FN, 'rb').read()
pe = pefile.PE(data=data, fast_load=False)
secs = []
image_size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
TRACE = True
ring = []
trace_on = [False]

uc = Uc(UC_ARCH_X86, UC_MODE_64)

def map_region(addr, size):
    uc.mem_map(addr, size)

map_region(BASE, image_size)
# headers
hdr = data[:pe.OPTIONAL_HEADER.SizeOfHeaders]
uc.mem_write(BASE, hdr)
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode('latin1')
    va = BASE + s.VirtualAddress
    raw = data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
    if raw:
        uc.mem_write(va, raw)
    secs.append((nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, va))
    print('sec %-8s va=%#x vsize=%#x raw=%#x' % (nm, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData))

map_region(STACK_BASE, STACK_SIZE)
map_region(STUB_BASE, STUB_SIZE)
uc.mem_write(STUB_BASE, b'\xc3' * STUB_SIZE)
map_region(FAKE_BASE, FAKE_SIZE)
map_region(KUSER_BASE, KUSER_SIZE)
map_region(SENTINEL, 0x1000)
uc.mem_write(SENTINEL, b'\xf4' * 0x1000)
map_region(HEAP_BASE, HEAP_SIZE)
# [FIX] null-page mapping removed (diagnostic null-page tolerance disabled)

# KUSER: KdDebuggerEnabled=0 at 0x2d4; NtBuildNumber etc at 0x260
uc.mem_write(KUSER_BASE + 0x2d4, b'\x00')
uc.mem_write(KUSER_BASE + 0x30, 'C:\\Windows'.encode('utf-16le') + b'\x00\x00')
uc.mem_write(KUSER_BASE + 0x238, 'C:\\Windows'.encode('utf-16le') + b'\x00\x00')
KUSER_HI = 0xfffff78000000000
try:
    uc.mem_map(KUSER_HI, KUSER_SIZE)
    uc.mem_write(KUSER_HI, bytes(uc.mem_read(KUSER_BASE, KUSER_SIZE)))
    print('mapped KUSER high alias')
except Exception as _e:
    print('KUSER hi map failed', _e)
uc.mem_write(KUSER_BASE + 0x260, struct.pack('<I', 26300))  # NtBuildNumber
uc.mem_write(KUSER_BASE + 0x264, struct.pack('<I', 1))      # NtProductType WinNt
uc.mem_write(KUSER_BASE + 0x268, struct.pack('<I', 0x90001))                  # ProductTypeIsValid
uc.mem_write(KUSER_BASE + 0x26c, struct.pack('<I', 10))     # NtMajorVersion
uc.mem_write(KUSER_BASE + 0x270, struct.pack('<I', 0))      # NtMinorVersion
# populate KUSER time fields (SystemTime @0x14, InterruptTime @0x08, TickCount @0x320)
import time as _time
_ft = (int(_time.time()) + 11644473600) * 10000000
uc.mem_write(KUSER_BASE + 0x14, struct.pack('<III', _ft & 0xffffffff, (_ft >> 32) & 0xffffffff, (_ft >> 32) & 0xffffffff))
uc.mem_write(KUSER_BASE + 0x08, struct.pack('<III', 0x10000000, 0, 0))
uc.mem_write(KUSER_BASE + 0x320, struct.pack('<III', 0x7A120, 0, 0))  # 500000 ms

# ---- imports / IAT ----
imports = []   # (dll, name, iat_va, slot_va)
iat_map = {}
data_imports = {'NtBuildNumber'}
stub_by_addr = {}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    dll = ent.dll.decode('latin1')
    for imp in ent.imports:
        nm = imp.name.decode('latin1') if imp.name else ('ord_%x' % imp.ordinal)
        slot = imp.address  # VA with ImageBase preferred
        # pefile's imp.address is based on ImageBase from file = 0x180000000
        idx = len(imports)
        imports.append((dll, nm, BASE + (slot - pe.OPTIONAL_HEADER.ImageBase)))
        iat_map[slot] = nm
        sva = imports[-1][2]
        if nm in data_imports:
            # point to fake data cell
            cell = FAKE_BASE + 0x1000 + idx * 8
            uc.mem_write(cell, struct.pack('<I', 0xF00066BC))
            uc.mem_write(sva, struct.pack('<Q', cell))
        else:
            sa = STUB_BASE + idx * 0x10
            stub_by_addr[sa] = nm
            uc.mem_write(sva, struct.pack('<Q', sa))
print('imports', len(imports))

# fake objects
uc.mem_write(FAKE_BASE + 0x30000, b'System\x00' + b'\x00' * 8)
# [vA12] high canonical kernel page for fake HandleTableList pointers
HT_HI = 0xfffff80010000000
try:
    uc.mem_map(HT_HI, 0x10000)
except Exception as _e:
    print('HT_HI map err', _e)
# [vA5] per-process fake EPROCESS names + PEB/ProcessParameters/ImagePathName
for _pr in PROCS:
    _i = _pr['idx']
    _ep = FAKE_BASE + 0x170000 + _i * 0x400  # [vA8] moved off IDT_BASE (FAKE_BASE+0x80000)
    _pr['eproc'] = _ep
    EPROC2PROC[_ep] = _pr
    _np = FAKE_BASE + 0x30000 if _pr['pid'] == 4 else FAKE_BASE + 0x128000 + _i * 0x20
    _pr['nameptr'] = _np
    if _pr['name']:
        _nb = _pr['name'].encode('ascii', 'replace')[:15] + b'\x00'
        uc.mem_write(_np, _nb)
        NAME2PROC[_np] = _pr
    # PEB block: PEB @+0, ProcessParameters @+0x1000, ImagePath buffer @+0x2000
    _blk = FAKE_BASE + 0x140000 + _i * 0x4000
    _peb = _blk; _pp = _blk + 0x1000; _pstr = _blk + 0x2000
    uc.mem_write(_peb, b'\x00' * 0x200)
    uc.mem_write(_pp, b'\x00' * 0x100)
    _ps = _pr['dospath'].encode('utf-16le')
    if _ps:
        uc.mem_write(_pstr, _ps + b'\x00\x00')
        uc.mem_write(_pp + 0x60, struct.pack('<HH4xQ', len(_ps), len(_ps) + 2, _pstr))
        uc.mem_write(_pp + 0x70, struct.pack('<HH4xQ', len(_ps), len(_ps) + 2, _pstr))
    uc.mem_write(_peb + 0x20, struct.pack('<Q', _pp))                  # ProcessParameters
    uc.mem_write(_peb + 0x30, struct.pack('<Q', FAKE_BASE + 0x10c000)) # ProcessHeap
    uc.mem_write(_peb + 0x118, bytes([10, 0, 0, 0, 0, 0, 0, 0]))      # OSMajor=10, OSMinor=0
    uc.mem_write(_peb + 0x120, struct.pack('<H', 26300))              # OSBuildNumber
    _pr['peb'] = _peb
    _pr['base'] = 0 if _pr['pid'] in (0, 4) else (0x7ff700000000 + _i * 0x100000)
    # [vA7] Win11 24H2 (26100) EPROCESS key offsets + fake HANDLE_TABLE (ObjectTable @ +0x300)
    _ht = FAKE_BASE + 0x180000 + _i * 0x100
    uc.mem_write(_ht, b'\x00' * 0x100)
    uc.mem_write(_ht + 0x00, struct.pack('<I', 0x800))      # NextHandleNeedingPool
    uc.mem_write(_ht + 0x04, struct.pack('<i', 0))          # ExtraInfoPages
    uc.mem_write(_ht + 0x08, struct.pack('<Q', _ht + 0x40)) # TableCode (level 0 ptr)
    uc.mem_write(_ht + 0x10, struct.pack('<Q', _ep))        # QuotaProcess
    uc.mem_write(_ht + 0x28, struct.pack('<I', _pr['pid'])) # UniqueProcessId
    _pr['objtable'] = _ht
    uc.mem_write(_ep + 0x1d0, struct.pack('<Q', _pr['pid']))            # UniqueProcessId
    uc.mem_write(_ep + 0x248, struct.pack('<Q', FAKE_BASE + 0x168000))  # Token (fake)
    uc.mem_write(_ep + 0x2b0, struct.pack('<Q', _pr['base']))           # SectionBaseAddress
    uc.mem_write(_ep + 0x2e0, struct.pack('<Q', _peb))                  # Peb
    uc.mem_write(_ep + 0x300, struct.pack('<Q', _ht))                   # ObjectTable
# [vA12] circular HandleTableList in high canonical kernel page; low copy Flink/Blink -> high nodes
for _j, _prj in enumerate(PROCS):
    _htj = FAKE_BASE + 0x180000 + _j * 0x100
    _hhj = HT_HI + _j * 0x100
    uc.mem_write(_hhj, b'\x00' * 0x100)
    uc.mem_write(_hhj + 0x00, struct.pack('<I', 0x800))
    uc.mem_write(_hhj + 0x08, struct.pack('<Q', _hhj + 0x40))
    uc.mem_write(_hhj + 0x10, struct.pack('<Q', _prj['eproc']))
    uc.mem_write(_hhj + 0x28, struct.pack('<I', _prj['pid']))
    _hhn = HT_HI + ((_j + 1) % len(PROCS)) * 0x100
    _hhp = HT_HI + ((_j - 1) % len(PROCS)) * 0x100
    uc.mem_write(_hhj + 0x18, struct.pack('<Q', _hhn + 0x18))
    uc.mem_write(_hhj + 0x20, struct.pack('<Q', _hhp + 0x18))
    uc.mem_write(_htj + 0x18, struct.pack('<Q', _hhn + 0x18))
    uc.mem_write(_htj + 0x20, struct.pack('<Q', _hhp + 0x18))
# legacy shared PEB pointer kept for non-process callers
_fake_peb0 = FAKE_BASE + 0x100000; _fake_pp0 = FAKE_BASE + 0x104000; _fake_pstr0 = FAKE_BASE + 0x108000
uc.mem_write(_fake_peb0, b'\x00' * 0x200)
uc.mem_write(_fake_pp0, b'\x00' * 0x100)
_ps0 = 'C:\\Windows\\System32\\svchost.exe'.encode('utf-16le')
uc.mem_write(_fake_pstr0, _ps0 + b'\x00\x00')
uc.mem_write(_fake_peb0 + 0x20, struct.pack('<Q', _fake_pp0))
uc.mem_write(_fake_peb0 + 0x118, bytes([10, 0, 0, 0, 0, 0, 0, 0]))
uc.mem_write(_fake_peb0 + 0x120, struct.pack('<H', 26300))
uc.mem_write(_fake_pp0 + 0x60, struct.pack('<HH4xQ', len(_ps0), len(_ps0) + 2, _fake_pstr0))
uc.mem_write(_fake_pp0 + 0x70, struct.pack('<HH4xQ', len(_ps0), len(_ps0) + 2, _fake_pstr0))
# [vA6] TrustedInstaller owner SID + self-relative SECURITY_DESCRIPTOR for file owner checks
VA6_TI_SUBS = [80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464]
VA6_TI_SID = bytes([1, len(VA6_TI_SUBS)]) + (5).to_bytes(6, 'big') + b''.join(struct.pack('<I', x) for x in VA6_TI_SUBS)
def _vA6_make_sd():
    sd = bytearray(0x14 + len(VA6_TI_SID))
    sd[0] = 1
    struct.pack_into('<H', sd, 2, 0x8000)   # SE_SELF_RELATIVE
    struct.pack_into('<I', sd, 4, 0x14)     # Owner offset
    sd[0x14:] = VA6_TI_SID
    return bytes(sd)
def _vA6_sid_to_str(sid_ptr):
    rev = uc.mem_read(sid_ptr, 1)[0]
    cnt = uc.mem_read(sid_ptr + 1, 1)[0]
    auth = int.from_bytes(uc.mem_read(sid_ptr + 2, 6), 'big')
    subs = [struct.unpack('<I', bytes(uc.mem_read(sid_ptr + 8 + 4 * i, 4)))[0] for i in range(cnt)]
    return 'S-%d-%d' % (rev, auth) + ''.join('-%d' % x for x in subs)
DRIVER_OBJ = FAKE_BASE + 0x10000
REG_PATH = FAKE_BASE + 0x20000
# UNICODE_STRING RegistryPath at REG_PATH and buffer
regstr = '\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\acdrv'
regbuf = FAKE_BASE + 0x21000
uc.mem_write(regbuf, regstr.encode('utf-16le') + b'\x00\x00')
uc.mem_write(REG_PATH, struct.pack('<HHIQ', len(regstr) * 2, len(regstr) * 2 + 2, 0, regbuf))

# Populate realistic DRIVER_OBJECT + LDR_DATA_TABLE_ENTRY at FAKE_BASE+0x10000
def put_ustr(at, text, bufaddr):
    b = text.encode('utf-16le') + b'\x00\x00'
    uc.mem_write(bufaddr, b)
    uc.mem_write(at, struct.pack('<HHIQ', len(text) * 2, len(text) * 2 + 2, 0, bufaddr))
LDR = FAKE_BASE + 0x50000
DRVEXT = FAKE_BASE + 0x60000
uc.mem_write(DRIVER_OBJ, struct.pack('<HH', 4, 0x150))  # Type, Size
uc.mem_write(DRIVER_OBJ + 0x18, struct.pack('<Q', BASE))  # DriverStart
uc.mem_write(DRIVER_OBJ + 0x20, struct.pack('<I', image_size))  # DriverSize
uc.mem_write(DRIVER_OBJ + 0x28, struct.pack('<Q', LDR))  # DriverSection
uc.mem_write(DRIVER_OBJ + 0x30, struct.pack('<Q', DRVEXT))  # DriverExtension
put_ustr(DRIVER_OBJ + 0x38, '\\Driver\\acdrv', FAKE_BASE + 0x21000 + 0x1000)
HWDB = FAKE_BASE + 0x70000
put_ustr(HWDB, '\\Registry\\Machine\\Hardware', FAKE_BASE + 0x21000 + 0x1100)
uc.mem_write(DRIVER_OBJ + 0x48, struct.pack('<Q', HWDB))
uc.mem_write(DRIVER_OBJ + 0x58, struct.pack('<Q', BASE + 0xeab1c))  # DriverInit
# LDR entry
uc.mem_write(LDR + 0x00, struct.pack('<QQ', LDR + 0x00, LDR + 0x00))
uc.mem_write(LDR + 0x10, struct.pack('<QQ', LDR + 0x10, LDR + 0x10))
uc.mem_write(LDR + 0x20, struct.pack('<QQ', LDR + 0x20, LDR + 0x20))
uc.mem_write(LDR + 0x30, struct.pack('<Q', BASE))  # DllBase
uc.mem_write(LDR + 0x38, struct.pack('<Q', BASE + 0xeab1c))  # EntryPoint
uc.mem_write(LDR + 0x40, struct.pack('<I', image_size))
put_ustr(LDR + 0x48, '\\SystemRoot\\System32\\drivers\\acdrv.sys', FAKE_BASE + 0x21000 + 0x1200)
put_ustr(LDR + 0x58, 'acdrv.sys', FAKE_BASE + 0x21000 + 0x1400)

# heap allocator
heap_cur = [HEAP_BASE + 0x10000]
def alloc(sz, tag=0, align=16):
    sz = (sz + align - 1) & ~(align - 1)
    if sz == 0: sz = align
    p = heap_cur[0]
    heap_cur[0] += sz + 0x100
    if heap_cur[0] > HEAP_BASE + HEAP_SIZE:
        raise RuntimeError('heap exhausted')
    return p

# handles
handles = {}
next_handle = [0x1000]

def read_u16(addr): return struct.unpack('<H', uc.mem_read(addr, 2))[0]
def read_u32(addr): return struct.unpack('<I', uc.mem_read(addr, 4))[0]
def read_u64(addr): return struct.unpack('<Q', uc.mem_read(addr, 8))[0]
def write_u32(addr, v): uc.mem_write(addr, struct.pack('<I', v & 0xffffffff))
def write_u16(addr, v): uc.mem_write(addr, struct.pack('<H', v & 0xffff))
def write_u64(addr, v): uc.mem_write(addr, struct.pack('<Q', v & 0xffffffffffffffff))
def read_cstr(addr, maxlen=4096):
    b = bytearray()
    while len(b) < maxlen:
        c = uc.mem_read(addr + len(b), 1)[0]
        if c == 0: break
        b.append(c)
    return bytes(b)
def read_wstr(addr, maxchars=4096):
    b = bytearray()
    for i in range(maxchars):
        ch = uc.mem_read(addr + 2 * i, 2)
        if ch == b'\x00\x00': break
        b += ch
    return bytes(b).decode('utf-16le', 'replace')
def get_file_data(oname):
    import os
    bn = oname.replace('/','\\').split('\\')[-1].lower()
    if bn in file_state['cache']: return file_state['cache'][bn]
    paths = {
        'ntoskrnl.exe': r'C:\Users\luji\Desktop\asdasd\share\uploaded\clean_ntoskrnl.exe',
        'hal.dll': r'C:\Users\luji\Desktop\asdasd\share\uploaded\clean_hal.dll',
        'acdrv.sys': r'C:\Users\luji\Desktop\asdasd\samples\acdrv_new_p1_signed.sys',
        'ci.dll': r'C:\Users\luji\Desktop\asdasd\share\uploaded\clean_ci.dll',
        'fltmgr.sys': r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_fltmgr.sys',
        'netio.sys': r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_netio.sys',
        'tdi.sys': r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_tdi.sys',
        'cng.sys': r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_cng.sys',
        'ntdll.dll': r'C:\Users\luji\Desktop\asdasd\share\uploaded\real_ntdll.dll',
    }
    data = None
    pth = paths.get(bn)
    if pth and os.path.exists(pth):
        data = open(pth,'rb').read()
    file_state['cache'][bn] = data
    return data

def read_ustr(addr):
    if addr == 0: return ''
    ln = read_u16(addr); mx = read_u16(addr + 2); buf = read_u64(addr + 8)
    if buf == 0 or ln == 0: return ''
    return uc.mem_read(buf, min(ln, 4096)).decode('utf-16le', 'replace')

EVENT_LOG = []
MAX_LOG = 200000
def logev(s):
    EVENT_LOG.append(s)
    if len(EVENT_LOG) <= MAX_LOG:
        print(s)

api_calls = {}
wsk_state = {'dispatch': 0}
file_state = {'next': 0x7000, 'handles': {}, 'cache': {}}
sym_state = {'next': 0x8000, 'links': {}, 'dirs': {}}
post_state = {'arm': False, 'need_hook': False, 'ring': [], 'max': 1500000, 'd6': []}
decision = {'armed': False, 'stop': False}
phase = {'post12': False, 'trace11': False, 'after_event': False, 'tag': 'init', 'tag_n': 0, 'p12_reads': [], 'p12_written': set(), 'p12_logged': set(), 'ev_reads': set()}
def new_tag(prefix):
    phase['tag_n'] += 1
    phase['tag'] = '%s#%d' % (prefix, phase['tag_n'])
    return phase['tag']
seen_targets = set()
modbuf = [0, 0]
modreads = []

def status_ret(v):
    uc.reg_write(UC_X86_REG_RAX, v & 0xffffffffffffffff)

_mmcopy_read_logs = [0]
def _mk_mmcopy_read_hook(base):
    def _cb(uc, access, address, size, value, user):
        if _mmcopy_read_logs[0] < 220:
            _mmcopy_read_logs[0] += 1
            try: v = int.from_bytes(bytes(uc.mem_read(address, size)), 'little')
            except Exception: v = 0
            rip = uc.reg_read(UC_X86_REG_RIP)
            logev('    MMCP_READ off=%#x size=%d val=%#x rip_rva=%#x' % (address-base, size, v, rip-BASE))
    return _cb

def handle_api(nm):
    orig_rax = uc.reg_read(UC_X86_REG_RAX)
    rcx = uc.reg_read(UC_X86_REG_RCX); rdx = uc.reg_read(UC_X86_REG_RDX)
    r8 = uc.reg_read(UC_X86_REG_R8); r9 = uc.reg_read(UC_X86_REG_R9)
    rsp = uc.reg_read(UC_X86_REG_RSP)
    ret = read_u64(rsp)
    api_calls[nm] = api_calls.get(nm, 0) + 1
    n = api_calls[nm]
    if n <= 12:
        logev('API %-28s #%d ret=%#x rcx=%#x rdx=%#x r8=%#x r9=%#x' % (nm, n, ret, rcx, rdx, r8, r9))
    rax = 0
    if nm in ('strlen',):
        rax = len(read_cstr(rcx))
    elif nm == 'strnlen':
        b = read_cstr(rcx, rdx) if rdx < 0x100000 else read_cstr(rcx)
        rax = len(b)
    elif nm == 'strcmp':
        a = read_cstr(rcx); b = read_cstr(rdx); rax = 0 if a == b else (-1 if a < b else 1)
    elif nm == 'strncmp':
        a = read_cstr(rcx, r8); b = read_cstr(rdx, r8)
        a = a[:r8]; b = b[:r8]; rax = 0 if a == b else (-1 if a < b else 1)
    elif nm == 'strstr':
        a = read_cstr(rcx); b = read_cstr(rdx)
        i = a.find(b); rax = (rcx + i) if i >= 0 else 0
    elif nm == 'strchr':
        a = read_cstr(rcx); c = rdx & 0xff
        i = a.find(bytes([c])); rax = (rcx + i) if i >= 0 else 0
    elif nm == 'memchr':
        b = bytes(uc.mem_read(rcx, r8)); c = rdx & 0xff
        try: i = b.index(c)
        except ValueError: i = -1
        rax = (rcx + i) if i >= 0 else 0
    elif nm == 'strcpy':
        b = read_cstr(rdx) + b'\x00'; uc.mem_write(rcx, b); rax = rcx
    elif nm == 'strncpy':
        b = read_cstr(rdx, r8)[:r8]; b = b + b'\x00' * (r8 - len(b)); uc.mem_write(rcx, b); rax = rcx
    elif nm == 'wcslen':
        rax = len(read_wstr(rcx))
    elif nm == 'wcscpy':
        s = read_wstr(rdx); uc.mem_write(rcx, s.encode('utf-16le') + b'\x00\x00'); rax = rcx
    elif nm == '_wcsicmp':
        a0 = read_wstr(rcx); b0 = read_wstr(rdx)
        a = a0.lower(); b = b0.lower(); rax = 0 if a == b else (-1 if a < b else 1)
        if a0 not in seen_targets:
            seen_targets.add(a0)
            logev('    _wcsicmp NEW TARGET %r (vs %r) -> %d' % (a0[:100], b0[:140], rax))
        elif rax == 0:
            logev('    _wcsicmp MATCH %r' % (a0[:100],))
    elif nm == 'RtlGetVersion':
        logev('    RtlGetVersion dst=%#x' % rcx)
        if rcx:
            try:
                write_u32(rcx+4, 10); write_u32(rcx+8, 0); write_u32(rcx+12, 26300); write_u32(rcx+16, 2)
            except Exception: pass
        rax = 0
    elif nm == 'MmGetSystemRoutineAddress':
        rname = read_ustr(rcx)
        addr = real_nt_name_to_addr.get(rname.lower())
        logev('    MmGetSystemRoutineAddress(%r) -> %#x' % (rname, addr or 0))
        rax = addr or 0
    elif nm == 'WskRegister':
        logev('    WskRegister reg=%#x npi=%#x' % (rcx, rdx))
        rax = 0
    elif nm == 'WskCaptureProviderNPI':
        logev('    WskCaptureProviderNPI reg=%#x wait=%#x out=%#x' % (rcx, rdx, r8))
        if not wsk_state['dispatch']:
            client = alloc(0x100)
            uc.mem_write(client, b'\x00' * 0x100)
            disp = alloc(0x200)
            uc.mem_write(disp, b'\x00' * 0x200)
            # WSK_PROVIDER_DISPATCH: Version=1, Reserved=0, Basic=+0x40, Extension=+0x80
            struct.pack_into('<HH', bytearray(4), 0, 1, 0)
            uc.mem_write(disp, struct.pack('<HH', 1, 0))
            write_u64(disp + 0x08, disp + 0x40)
            write_u64(disp + 0x10, disp + 0x80)
            for wi in range(0x10):
                write_u64(disp + 0x40 + wi*8, STUB_BASE + 0x8000 + wi*0x10)
                write_u64(disp + 0x80 + wi*8, STUB_BASE + 0x8000 + (0x10+wi)*0x10)
            wsk_state['dispatch'] = disp
            wsk_state['client'] = client
            logev('      created fake WSK client=%#x WSK_PROVIDER_DISPATCH=%#x' % (client, disp))
        if r8:
            uc.mem_write(r8, b'\x00' * 0x20)
            write_u64(r8, wsk_state.get('client', 0))
            write_u64(r8 + 8, wsk_state['dispatch'])
            logev('      WSK_PROVIDER_NPI out=%#x Client=%#x Dispatch=%#x' % (r8, wsk_state.get('client',0), wsk_state['dispatch']))
        rax = 0
    elif nm in ('WskReleaseProviderNPI','WskDeregister'):
        logev('    %s rcx=%#x' % (nm, rcx))
        rax = 0
    elif nm == 'ZwOpenFile':
        logev('    ZwOpenFile hout=%#x access=%#x oa=%#x iosb=%#x' % (rcx, rdx, r8, r9))
        oname = '?'
        try:
            if r8:
                us = read_u64(r8 + 0x10)
                oname = read_ustr(us)
        except Exception: pass
        data = get_file_data(oname)
        file_state['next'] += 4
        h = file_state['next']
        file_state['handles'][h] = {'name': oname, 'data': data, 'pos': 0}
        logev('      ZwOpenFile name=%r data_len=%s -> h=%#x' % (oname, len(data) if data is not None else None, h))
        if rcx: write_u64(rcx, h)
        if r9: write_u32(r9, 0); write_u64(r9+8, 1)
        rax = 0
    elif nm == 'ZwQueryInformationFile':
        cls = read_u32(rsp + 0x28)
        st = file_state['handles'].get(rcx)
        sz = len(st['data']) if (st and st['data'] is not None) else 0
        logev('    ZwQueryInformationFile h=%#x name=%r class=%d info=%#x len=%#x iosb=%#x' % (rcx, st['name'] if st else '?', cls, r8, r9, rdx))
        info_len = 0
        try:
            if cls == 5:  # FileStandardInformation
                uc.mem_write(r8, b'\x00' * min(r9, 24))
                write_u64(r8, (sz + 0xFFF) & ~0xFFF)
                write_u64(r8 + 8, sz)
                write_u32(r8 + 16, 1)
                info_len = 24
            elif cls == 14:  # FilePositionInformation
                write_u64(r8, st['pos'] if st else 0); info_len = 8
            elif cls == 6:  # FileInternalInformation
                write_u64(r8, 0x1234); info_len = 8
            elif cls == 4:  # FileBasicInformation
                uc.mem_write(r8, b'\x00' * min(r9, 40)); info_len = 40
            else:
                uc.mem_write(r8, b'\x00' * min(r9, 64)); info_len = min(r9, 64)
        except Exception as e:
            logev('      QIF fill err %s' % e)
        if rdx: write_u32(rdx, 0); write_u64(rdx + 8, info_len)
        rax = 0
    elif nm == 'ZwReadFile':
        iosb = read_u64(rsp + 0x28); buf = read_u64(rsp + 0x30); ln = read_u64(rsp + 0x38); poff = read_u64(rsp + 0x40)
        st = file_state['handles'].get(rcx)
        logev('    ZwReadFile h=%#x name=%r iosb=%#x buf=%#x len=%#x poff=%#x' % (rcx, st['name'] if st else '?', iosb, buf, ln, poff))
        if st is None or st['data'] is None:
            rax = 0xC0000008
        else:
            off = read_u64(poff) if poff else st['pos']
            chunk = st['data'][off:off+ln]
            if not chunk:
                if iosb: write_u32(iosb, 0xC0000011); write_u64(iosb + 8, 0)
                rax = 0xC0000011
            else:
                try: uc.mem_write(buf, chunk)
                except Exception as e: logev('      ZwReadFile write err %s' % e)
                st['pos'] = off + len(chunk)
                if iosb: write_u32(iosb, 0); write_u64(iosb + 8, len(chunk))
                rax = 0
    elif nm == 'ZwSetInformationFile':
        cls = read_u32(rsp + 0x28)
        st = file_state['handles'].get(rcx)
        logev('    ZwSetInformationFile h=%#x class=%d' % (rcx, cls))
        if st and cls == 14 and r8:
            st['pos'] = read_u64(r8)
        if rdx: write_u32(rdx, 0); write_u64(rdx + 8, 0)
        rax = 0
    elif nm in ('KeAcquireSpinLockRaiseToDpc','KeAcquireSpinLockAtDpcLevel'):
        rax = 0
    elif nm in ('KeReleaseSpinLock','KeReleaseSpinLockFromDpcLevel'):
        rax = 0
    elif nm in ('ZwOpenKeyEx', 'ZwOpenKey'):
        # rcx=PHANDLE, rdx=access, r8=OBJECT_ATTRIBUTES, r9=options
        oname = ''
        try:
            if r8:
                us = read_u64(r8 + 0x10)
                oname = read_ustr(us)
        except Exception as e:
            oname = '?'
        h = next_handle[0]; next_handle[0] += 4
        handles[h] = oname
        write_u64(rcx, h)
        logev('    ZwOpenKeyEx name=%r -> h=%#x' % (oname, h))
        rax = 0  # STATUS_SUCCESS
    elif nm == 'ZwQueryValueKey':
        # rcx=handle, rdx=PUNICODE_STRING ValueName, r8=class, r9=info, [rsp+0x28]=len, [rsp+0x30]=resultlen
        vname = read_ustr(rdx)
        length = read_u32(rsp + 0x28) if False else read_u32(rsp + 0x28)
        # note: at stub, rsp points to return address; arg5 at rsp+0x28, arg6 at rsp+0x30
        outlen = read_u64(rsp + 0x30)
        logev('    ZwQueryValueKey h=%#x (%s) name=%r class=%d len=%#x' % (rcx, handles.get(rcx, '?'), vname, r8, length))
        # return SystemRoot value for both classes (1 basic / 2 partial)
        val = None
        if vname.lower() == 'systemroot':
            val = 'C:\\WINDOWS'
        elif vname.lower() in ('productname',):
            val = 'Windows 10 Pro'
        elif vname.lower() in ('currentbuildnumber', 'currentbuild'):
            val = '26300'
        if val is None:
            rax = 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
        else:
            vb = val.encode('utf-16le') + b'\x00\x00'
            name_b = vname.encode('utf-16le')
            if r8 == 0:  # KEY_VALUE_BASIC_INFORMATION
                need = 12 + len(name_b)
                if outlen: write_u32(outlen, need)
                if length >= need:
                    write_u32(r9, 0); write_u32(r9 + 4, 1); write_u32(r9 + 8, len(name_b)); uc.mem_write(r9 + 12, name_b); rax = 0
                else:
                    rax = 0xC0000023
            elif r8 == 1:  # KEY_VALUE_FULL_INFORMATION
                data_off = 20 + len(name_b)
                need = data_off + len(vb)
                if outlen: write_u32(outlen, need)
                if length >= need:
                    write_u32(r9, 0); write_u32(r9 + 4, 1); write_u32(r9 + 8, data_off); write_u32(r9 + 12, len(vb)); write_u32(r9 + 16, len(name_b))
                    uc.mem_write(r9 + 20, name_b); uc.mem_write(r9 + data_off, vb); rax = 0
                else:
                    rax = 0xC0000023
            elif r8 == 2:  # KEY_VALUE_PARTIAL_INFORMATION
                need = 8 + len(vb)
                if outlen: write_u32(outlen, need)
                if length >= need:
                    write_u32(r9, 1); write_u32(r9 + 4, len(vb)); uc.mem_write(r9 + 8, vb); rax = 0
                else:
                    rax = 0xC0000023
            else:
                rax = 0xC0000003
    elif nm == 'ZwClose':
        rax = 0
    elif nm == 'ExAllocatePool2':
        # (Flags rcx, NumberOfBytes rdx, Tag r8)
        p = alloc(rdx)
        if n <= 12 or (n % 2000) == 0:
            logev('    ExAllocatePool2(flags=%#x tag=%#x size=%#x) -> %#x' % (rcx, r8, rdx, p))
        rax = p
    elif nm == 'ExAllocatePoolWithTag':
        p = alloc(rdx)
        rax = p
    elif nm == 'ExFreePool':
        rax = 0
    elif nm == 'MmAllocatePagesForMdl':
        total = r9
        buf = alloc(max(total, 0x1000) + 0x1000, align=0x1000)
        mdl = alloc(0x40)
        uc.mem_write(mdl, b'\x00' * 0x40)
        uc.mem_write(mdl + 8, struct.pack('<HH', 0x30, 0x0003))  # Size, MDL_MAPPED_TO_SYSTEM_VA|MDL_PAGES_LOCKED
        write_u64(mdl + 0x18, buf)   # MappedSystemVa
        write_u64(mdl + 0x20, buf)   # StartVa
        write_u32(mdl + 0x28, total) # ByteCount
        logev('    MmAllocatePagesForMdl total=%#x -> mdl=%#x buf=%#x' % (total, mdl, buf))
        rax = mdl
    elif nm in ('MmFreePagesFromMdl', 'IoFreeMdl'):
        rax = 0
    elif nm in ('MmMapLockedPagesSpecifyCache', 'MmMapLockedPages'):
        buf = read_u64(rcx + 0x18) if rcx else 0
        logev('    %s mdl=%#x -> %#x' % (nm, rcx, buf))
        rax = buf
    elif nm == 'ExFreePoolWithTag':
        rax = 0
    elif nm == 'BCryptGenRandom':
        # (hAlgorithm, pbBuffer, cbBuffer, dwFlags)
        sz = r8
        uc.mem_write(rdx, bytes([0x5a]) * sz)
        rax = 0
    elif nm == 'KeGetCurrentIrql':
        rax = 0
    elif nm == 'KfRaiseIrql':
        rax = 0
    elif nm == 'KeLowerIrql':
        rax = 0
    elif nm == 'KeInitializeEvent':
        rax = 0
    elif nm == 'KeSetEvent':
        logev('    KeSetEvent event=%#x' % rcx)
        try:
            # simulate: event1 signaled, clean anti-debug results (0,0,0), event2 signaled by worker thread
            write_u32(rcx + 4, 1)
            uc.mem_write(rcx + 0x30, b'\x00\x00\x00\x00')
            write_u32(rcx + 0x18 + 4, 1)
        except Exception as e:
            logev('      KeSetEvent ctx write err %s' % e)
        rax = 0
    elif nm == 'KeWaitForSingleObject':
        try:
            st = read_u32(rcx + 4) if rcx else -1
        except Exception:
            st = -1
        logev('    KeWaitForSingleObject obj=%#x state=%d' % (rcx, st))
        rax = 0
    elif nm == 'ObReferenceObjectByHandle':
        out_obj = read_u64(rsp + 0x28); out_hi = read_u64(rsp + 0x30)
        logev('    ObReferenceObjectByHandle h=%#x access=%#x type=%#x mode=%d out=%#x hi=%#x' % (rcx, rdx, r8, r9, out_obj, out_hi))
        obj = alloc(0x200)
        uc.mem_write(obj, b'\x00' * 0x200)
        if out_obj: write_u64(out_obj, obj)
        if out_hi: write_u32(out_hi, 0x1fffff)
        rax = 0
    elif nm == 'IoCreateDevice':
        # IoCreateDevice(DriverObject, DeviceExtensionSize, DeviceName, DeviceType, Characteristics, Exclusive, DeviceObject*)
        extsz = rdx & 0xffffffff
        dname = ''
        try: dname = read_ustr(r8) if r8 else ''
        except Exception: pass
        chars = read_u32(rsp + 0x28); excl = read_u32(rsp + 0x30); out_dev = read_u64(rsp + 0x38)
        dev = alloc(0x300 + extsz)
        uc.mem_write(dev, b'\x00' * (0x300 + extsz))
        ext = dev + 0x200
        uc.mem_write(dev, struct.pack('<HH', 3, 0x200 + extsz))
        write_u32(dev + 4, 1)                 # ReferenceCount
        write_u64(dev + 8, rcx)                # DriverObject
        write_u32(dev + 0x30, 0)               # Flags
        write_u32(dev + 0x34, chars)           # Characteristics (x64 +0x34)
        write_u64(dev + 0x38, 0)               # Vpb
        write_u64(dev + 0x40, ext)             # DeviceExtension (x64 +0x40)
        write_u32(dev + 0x48, r9 & 0xffffffff) # DeviceType (x64 +0x48)
        uc.mem_write(dev + 0x4c, bytes([1]))   # StackSize (x64 +0x4c)
        write_u32(dev + 0x60, 0)               # AlignmentRequirement
        if out_dev: write_u64(out_dev, dev)
        logev('    IoCreateDevice Driver=%#x ext=%#x name=%r type=%#x chars=%#x excl=%d out=%#x -> dev=%#x ext=%#x' % (rcx, extsz, dname, r9, chars, excl, out_dev, dev, ext))
        rax = 0
    elif nm == 'IoDeleteDevice':
        logev('    IoDeleteDevice dev=%#x' % rcx)
        rax = 0
    elif nm == 'IoCreateSymbolicLink':
        logev('    IoCreateSymbolicLink link=%r target=%r' % (read_ustr(rcx) if rcx else '', read_ustr(rdx) if rdx else ''))
        rax = 0
    elif nm in ('IoCreateUnprotectedSymbolicLink',):
        rax = 0
    elif nm == 'IoRegisterShutdownNotification':
        logev('    IoRegisterShutdownNotification dev=%#x' % rcx)
        rax = 0
    elif nm == 'IoCreateNotificationEvent':
        # [FIX] return the fake KEVENT object address in rax (not a NTSTATUS)
        try:
            un = read_ustr(rcx) if rcx else ''
        except Exception as e: un = 'ERR %s' % e
        ev = alloc(0x200); uc.mem_write(ev, b'\x00' * 0x200)
        write_u32(ev + 4, 1)   # EventType = NotificationEvent
        rax = ev
        logev('    IoCreateNotificationEvent name_ustr=%r arg2=%#x -> ev=%#x (rax=ev)' % (un, rdx, ev))
    elif nm in ('ObDereferenceObject', 'ObfDereferenceObject', 'ObDereferenceObjectDeferDelete'):
        rax = 0
    elif nm == 'PsCreateSystemThread':
        cid = read_u64(rsp + 0x28); start = read_u64(rsp + 0x30); ctx = read_u64(rsp + 0x38)
        logev('    PsCreateSystemThread out=%#x access=%#x oa=%#x proc=%#x cid=%#x start=%#x ctx=%#x' % (rcx, rdx, r8, r9, cid, start, ctx))
        CREATED_THREADS.append((start, ctx, phase['tag']))
        if rcx: write_u64(rcx, 0x9001)
        if cid: write_u64(cid, 0x1000); write_u64(cid+8, 0x2000)
        rax = 0
    elif nm == 'KeInitializeSpinLock':
        rax = 0
        if n == 1024:
            trace_on[0] = True
            print('=== TRACE ON after spinlock #1024 ===')
    elif nm in ('ExAcquireFastMutex', 'ExReleaseFastMutex'):
        rax = 0
    elif nm == 'KeQueryUnbiasedInterruptTime':
        rax = 1000000000
    elif nm in ('PsIsProtectedProcess', 'PsIsProtectedProcessLight'):
        rax = 0
    elif nm == 'RtlCompareUnicodeString':
        a = read_ustr(rcx); b = read_ustr(rdx)
        if r8:
            a2 = a.lower(); b2 = b.lower()
        else:
            a2 = a; b2 = b
        rax = 0 if a2 == b2 else (0xFFFFFFFFFFFFFFFF if a2 < b2 else 1)
        logev('    RtlCompareUnicodeString(%r, %r, ci=%d) -> %d' % (a[:80], b[:80], r8 & 0xff, -1 if rax == 0xFFFFFFFFFFFFFFFF else rax))
    elif nm == 'RtlEqualUnicodeString':
        a = read_ustr(rcx); b = read_ustr(rdx)
        if r8 & 0xff: a = a.lower(); b = b.lower()
        rax = 1 if a == b else 0
    elif nm == 'RtlTimeToSecondsSince1970':
        if rdx: write_u32(rdx, 1700000000)
        rax = 1
    elif nm == 'RtlAnsiStringToUnicodeString':
        # rcx=PUNICODE_STRING dst, rdx=PCANSI_STRING src, r8=allocate
        slen = read_u16(rdx); sbuf = read_u64(rdx + 8)
        raw = bytes(uc.mem_read(sbuf, slen)) if sbuf and slen else b''
        if False:
            logev('    RAU src hdr=%s dst hdr=%s slen=%d sbuf=%#x raw=%r alloc=%d' % (bytes(uc.mem_read(rdx,16)).hex(), bytes(uc.mem_read(rcx,16)).hex(), slen, sbuf, raw[:120], r8))
        w = raw.decode('latin1', 'replace').encode('utf-16le')
        if r8:
            p = alloc(len(w) + 2)
            uc.mem_write(p, w + b'\x00\x00')
            uc.mem_write(rcx, struct.pack('<HHIQ', len(w), len(w) + 2, 0, p))
            rax = 0
        else:
            p = read_u64(rcx + 8); mx = read_u16(rcx + 2)
            if mx >= len(w) + 2:
                uc.mem_write(p, w + b'\x00\x00')
                uc.mem_write(rcx, struct.pack('<HHIQ', len(w), mx, 0, p))
                rax = 0
            else:
                uc.mem_write(rcx, struct.pack('<HHIQ', 0, mx, 0, p))
                rax = 0x80000005  # STATUS_BUFFER_OVERFLOW
        if False:
            logev('    RAU ret=%#x dst_len=%d dst_max=%d dst_buf=%#x' % (rax, read_u16(rcx), read_u16(rcx+2), read_u64(rcx+8)))
    elif nm == 'RtlUnicodeStringToAnsiString':
        # (PANSI_STRING dst, PCUNICODE_STRING src, BOOLEAN alloc)
        ustr = read_ustr(rdx)
        s = ustr.encode('latin1', 'replace') + b'\x00'
        if r8:
            p = alloc(len(s)); uc.mem_write(p, s)
            uc.mem_write(rcx, struct.pack('<HHIQ', len(s) - 1, len(s), 0, p))
            rax = 0
        else:
            p = read_u64(rcx + 8); mx = read_u16(rcx + 2)
            if mx >= len(s):
                uc.mem_write(p, s)
                uc.mem_write(rcx, struct.pack('<HHIQ', len(s) - 1, mx, 0, p))
                rax = 0
            else:
                uc.mem_write(p, s[:mx])
                uc.mem_write(rcx, struct.pack('<HHIQ', max(0, mx - 1), mx, 0, p))
                rax = 0x80000005
        logev('    RtlUnicodeStringToAnsiString(%r, alloc=%d) -> ret=%#x' % (ustr, r8, rax))
    elif nm == 'RtlFreeAnsiString':
        rax = 0
    elif nm == 'ZwQuerySystemInformation':
        logev('    ZwQuerySystemInformation class=%d buf=%#x len=%#x retlen=%#x ret=%#x' % (rcx, rdx, r8, r9, read_u64(rsp)))
        if rcx == 11:
            mods = REAL_MODS if REAL_MODS else [(0, NT_BASE, NT_SIZE, 0x8804080, 0, 0, 1, 0x15, '\\SystemRoot\\system32\\ntoskrnl.exe')]
            req = 8 + len(mods) * 0x128
            if r9: write_u32(r9, req)
            if rdx == 0 or r8 < req:
                rax = 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
            else:
                write_u32(rdx, len(mods))
                modbuf[0] = rdx; modbuf[1] = req
                off = rdx + 8
                for i, (idx, image, size, flags, lo, io, lc, ofn, path) in enumerate(mods):
                    if idx == 0:
                        base = NT_BASE; size = 0x1450000
                    else:
                        base = MOD_REGION + idx * MOD_STRIDE
                    uc.mem_write(off, b'\x00' * 0x128)
                    write_u64(off + 0x08, base)  # MappedBase
                    write_u64(off + 0x10, base)  # ImageBase
                    write_u32(off + 0x18, size)  # ImageSize
                    write_u32(off + 0x1c, flags) # Flags
                    full = path.encode('latin1', 'replace')[:255] + b'\x00'
                    uc.mem_write(off + 0x28, full)
                    uc.mem_write(off + 0x20, struct.pack('<HHHH', lo, io, lc, ofn))
                    off += 0x128
                logev('      filled %d modules (req=%#x) tag=%s' % (len(mods), req, phase['tag']))
                if not _modbuf_hooked[0]:
                    _modbuf_hooked[0] = True
                    uc.hook_add(UC_HOOK_MEM_READ, hook_modbuf_read, begin=rdx, end=rdx+req-1)
                    print('  installed modbuf read hook %#x..%#x' % (rdx, rdx+req-1))
                new_tag('qsi11')
                rax = 0
        elif rcx == 5:
            def _mkproc(name, pid, ppid):
                nb = name.encode('utf-16le')
                ent = bytearray(0x110)
                struct.pack_into('<II', ent, 0, 0, 1)          # NextEntryOffset (fixed later), NumberOfThreads
                struct.pack_into('<Q', ent, 0x18, 1000)         # CycleTime
                struct.pack_into('<QQQ', ent, 0x20, 133000000000000000, 100, 200)  # CreateTime, UserTime, KernelTime
                struct.pack_into('<HH4xQ', ent, 0x38, len(nb), len(nb) + 2, 0)  # ImageName (buffer fixed later)
                struct.pack_into('<i', ent, 0x48, 8)            # BasePriority
                struct.pack_into('<QQ', ent, 0x50, pid, ppid)   # UniqueProcessId, InheritedFromUniqueProcessId (x64 +0x50/+0x58)
                struct.pack_into('<II', ent, 0x60, 30, 0)       # HandleCount, SessionId
                struct.pack_into('<QQ', ent, 0x70, 0x1000000, 0x1000000)  # PeakVirtualSize, VirtualSize
                struct.pack_into('<QQ', ent, 0x88, 0x200000, 0x200000)    # PeakWorkingSetSize, WorkingSetSize
                struct.pack_into('<Q', ent, 0xc8, 0x100000)     # PrivatePageCount
                return bytes(ent), nb
            req5 = 0
            bufs5 = []
            for _prq in PROCS:
                ent, nb = _mkproc(_prq['name'], _prq['pid'], _prq['ppid'])
                bufs5.append((ent, nb))
                req5 += 0x110 + len(nb) + 2
            if rdx == 0 or r8 < req5:
                if r9: write_u32(r9, req5)
                rax = 0xC0000004
            else:
                off = rdx
                for i_, (ent, nb) in enumerate(bufs5):
                    e = bytearray(ent)
                    total = 0x110 + len(nb) + 2
                    total = (total + 7) & ~7
                    if i_ < len(bufs5) - 1:
                        struct.pack_into('<I', e, 0, total)
                    else:
                        struct.pack_into('<I', e, 0, 0)
                    struct.pack_into('<Q', e, 0x38 + 8, off + 0x110)
                    uc.mem_write(off, bytes(e))
                    uc.mem_write(off + 0x110, nb + b'\x00\x00')
                    off += total
                if r9: write_u32(r9, req5)
                rax = 0
                logev('    QSI5 SysProcessInfo: returned %d procs, req=%#x' % (len(bufs5), req5))
        elif rcx == 22:
            # SystemPoolTagInformation: real required size 96368; provide real guest data if room
            required = 96368 if POOLTAGS_DATA else 8
            logev('    QSI22 PoolTag buf=%#x len=%#x required=%d' % (rdx, r8, required))
            if rdx == 0 or r8 < required:
                if r9: write_u32(r9, required)
                rax = 0xC0000004
            else:
                uc.mem_write(rdx, POOLTAGS_DATA[:required])
                if r9: write_u32(r9, required)
                rax = 0
        elif rcx == 76:
            # SystemFirmwareTableInformation: ACPI EnumSystemFirmwareTables response as on real guest
            try:
                sig=read_u32(rdx); act=read_u32(rdx+4); tid=read_u32(rdx+8); tblen=read_u32(rdx+0xc)
                raw20=bytes(uc.mem_read(rdx, min(r8, 0x30))).hex()
            except Exception as e:
                sig=act=tid=tblen=0; raw20='ERR %s' % e
            logev('    QSI76 FirmwareTable sig=%#x action=%d tableid=%#x tblen=%#x raw=%s' % (sig, act, tid, tblen, raw20))
            if sig == 0x41435049 and act == 0 and tid == 0 and rdx and r8 >= 0x28 and ACPI_ENUM_DATA:
                # enumerate ACPI table IDs
                write_u32(rdx + 0xc, 0x18)
                uc.mem_write(rdx + 0x10, ACPI_ENUM_DATA[0x10:0x28])
                if r9: write_u32(r9, 0x28)
                rax = 0
            elif sig == 0x41435049 and act == 1 and rdx:
                # fetch real ACPI table buffer captured from guest
                fn = 'C:/Users/luji/Desktop/asdasd/share/uploaded/real_acpi_%08x.bin' % tid
                try:
                    dat = open(fn,'rb').read()
                    outlen = read_u32_from(dat, 0xc) if False else struct.unpack_from('<I', dat, 0xc)[0]
                    need = 16 + outlen
                    if need > len(dat): need = len(dat)
                    if need <= r8:
                        uc.mem_write(rdx, dat[:need])
                        if r9: write_u32(r9, need)
                        rax = 0
                    else:
                        if r9: write_u32(r9, need)
                        rax = 0xC0000023
                    logev('      ACPI tbl id=%#x outlen=%d need=%d -> ret=%#x' % (tid, outlen, need, rax))
                except Exception as e:
                    logev('      ACPI tbl id=%#x missing (%s)' % (tid, e))
                    rax = 0xC0000034
            else:
                if rdx:
                    try: write_u32(rdx+0xc, 0)
                    except Exception: pass
                if r9: write_u32(r9, 16)
                rax = 0
        else:
            rax = 0xC0000003
    elif nm in ('PsSetCreateProcessNotifyRoutine', 'PsSetLoadImageNotifyRoutine', 'PsSetCreateThreadNotifyRoutine',
                'PsRemoveCreateProcessNotifyRoutine', 'PsRemoveLoadImageNotifyRoutine', 'PsRemoveCreateThreadNotifyRoutine'):
        logev('    %s rcx=%#x rdx=%#x -> 0' % (nm, rcx, rdx))
        rax = 0
    elif nm in ('ExInitializeResourceLite', 'ExDeleteResourceLite', 'ExReinitializeResourceLite'):
        logev('    %s res=%#x -> 0' % (nm, rcx))
        rax = 0
    elif nm == 'KeDelayExecutionThread':
        logev('    KeDelayExecutionThread mode=%#x alertable=%d -> 0' % (rcx, rdx & 0xff))
        rax = 0
    elif nm in ('ExAcquireResourceExclusiveLite', 'ExAcquireResourceSharedLite', 'ExReleaseResourceLite'):
        rax = 1
    elif nm == 'KeResetEvent':
        logev('    KeResetEvent ev=%#x' % rcx)
        rax = 0
    elif nm == 'KeQueryTimeIncrement':
        rax = 156250
    elif nm == 'RtlAppendUnicodeStringToString':
        # (PUNICODE_STRING Destination, PCUNICODE_STRING Source)
        try:
            dlen = read_u16(rcx); dmax = read_u16(rcx + 2); dbuf = read_u64(rcx + 8)
            slen = read_u16(rdx); sbuf = read_u64(rdx + 8)
            src = bytes(uc.mem_read(sbuf, slen)) if (slen and sbuf) else b''
            if dlen + slen > dmax or dbuf == 0:
                rax = 0xC0000023  # STATUS_BUFFER_TOO_SMALL
            else:
                if slen: uc.mem_write(dbuf + dlen, src)
                write_u16(rcx, dlen + slen)
                rax = 0
            logev('    RtlAppendUnicodeStringToString dst_len=%d max=%d + src_len=%d (%r) -> ret=%#x' % (dlen, dmax, slen, src[:60].decode('utf-16le','replace'), rax))
        except Exception as e:
            logev('    RtlAppendUnicodeStringToString err %s' % e); rax = 0xC0000001
    elif nm == 'RtlAppendUnicodeToString':
        # (PUNICODE_STRING Destination, PCWSTR Source)
        try:
            dlen = read_u16(rcx); dmax = read_u16(rcx + 2); dbuf = read_u64(rcx + 8)
            if 0xfffff78000000000 <= rdx < 0xfffff78000002000: rdx = KUSER_BASE + (rdx - 0xfffff78000000000)
            s = read_wstr(rdx) if rdx else ''
            sb = s.encode('utf-16le')
            if dlen + len(sb) > dmax or dbuf == 0:
                rax = 0xC0000023
            else:
                if sb: uc.mem_write(dbuf + dlen, sb)
                write_u16(rcx, dlen + len(sb))
                rax = 0
            logev('    RtlAppendUnicodeToString dst_len=%d max=%d + %r -> ret=%#x' % (dlen, dmax, s[:60], rax))
        except Exception as e:
            logev('    RtlAppendUnicodeToString err %s' % e); rax = 0xC0000001
    elif nm == 'RtlFreeUnicodeString':
        rax = 0
    elif nm == 'ZwOpenSymbolicLinkObject':
        # (PHANDLE LinkHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)
        nm_ = '?'
        try:
            oa = r8; us = read_u64(oa + 0x10) if oa else 0
            nm_ = read_ustr(us) if us else '?'
        except Exception as e: nm_ = 'ERR %s' % e
        h = sym_state['next']; sym_state['next'] += 4
        sym_state['links'][h] = nm_
        if rcx: write_u64(rcx, h)
        logev('    ZwOpenSymbolicLinkObject name=%r access=%#x -> h=%#x' % (nm_, rdx, h))
        rax = 0
    elif nm == 'ZwQuerySymbolicLinkObject':
        # (HANDLE LinkHandle, PUNICODE_STRING LinkTarget, PULONG ReturnedLength)
        src = sym_state['links'].get(rcx, '?')
        tgt_map = {'\\SystemRoot': '\\Device\\HarddiskVolume3', '\\??\\C:': '\\Device\\HarddiskVolume3', '\\DosDevices\\C:': '\\Device\\HarddiskVolume3'}
        tgt = tgt_map.get(src)
        if tgt is None:
            if r8: write_u32(r8, 0)
            rax = 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
            logev('    ZwQuerySymbolicLinkObject h=%#x (%r) -> NOT_FOUND' % (rcx, src))
        else:
            tb = tgt.encode('utf-16le')
            try:
                mx = read_u16(rdx + 2); buf = read_u64(rdx + 8)
                if mx < len(tb) or buf == 0:
                    rax = 0xC0000023
                else:
                    uc.mem_write(buf, tb)
                    uc.mem_write(rdx, struct.pack('<HH', len(tb), mx))
                    if r8: write_u32(r8, len(tb))
                    rax = 0
                logev('    ZwQuerySymbolicLinkObject h=%#x (%r) -> %r ret=%#x' % (rcx, src, tgt, rax))
            except Exception as e:
                logev('    ZwQuerySymbolicLinkObject err %s' % e); rax = 0xC0000001
        sym_state['links'].pop(rcx, None)
    elif nm == 'ZwOpenDirectoryObject':
        # (PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)
        dm = '?'
        try:
            oa = r8; us = read_u64(oa + 0x10) if oa else 0
            dm = read_ustr(us) if us else '?'
        except Exception as e: dm = 'ERR %s' % e
        h = sym_state['next']; sym_state['next'] += 4
        sym_state['dirs'][h] = {'name': dm, 'idx': 0, 'entries': None}
        if rcx: write_u64(rcx, h)
        logev('    ZwOpenDirectoryObject name=%r access=%#x -> h=%#x' % (dm, rdx, h))
        rax = 0
    elif nm == 'ZwQueryDirectoryObject':
        # (HANDLE DirectoryHandle, PDIRECTORY_ENTRY_INFORMATION Buffer, ULONG BufferLength,
        #  BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength)
        buf = rdx; blen = r8 & 0xffffffff; single = r9 & 0xff
        restart = read_u32(rsp + 0x28) & 0xff
        pctx = read_u64(rsp + 0x30); pretlen = read_u64(rsp + 0x38)
        d = sym_state['dirs'].get(rcx)
        if d is None:
            logev('    ZwQueryDirectoryObject invalid h=%#x' % rcx); rax = 0xC0000008
        else:
            if d['entries'] is None: d['entries'] = []
            if restart: d['idx'] = 0
            entries = d['entries']
            if d['idx'] >= len(entries):
                if pctx: write_u32(pctx, 0)
                if pretlen: write_u32(pretlen, 0)
                rax = 0x8000001A  # STATUS_NO_MORE_ENTRIES
                if api_calls[nm] <= 3: logev('    ZwQueryDirectoryObject dir=%r -> NO_MORE_ENTRIES (n_entries=%d)' % (d['name'], len(entries)))
            else:
                # write entries into buffer
                off = 0; wrote = 0; first = True
                while d['idx'] < len(entries):
                    en = entries[d['idx']]; nb = en[0].encode('utf-16le'); tb_ = en[1].encode('utf-16le')
                    need = 32 + len(nb) + 2 + len(tb_) + 2
                    if off + need > blen: break
                    base = buf + off
                    uc.mem_write(base, struct.pack('<HH4x', len(nb), len(nb) + 2) + struct.pack('<Q', base + 32))
                    uc.mem_write(base + 16, struct.pack('<HH4x', len(tb_), len(tb_) + 2) + struct.pack('<Q', base + 32 + len(nb) + 2))
                    uc.mem_write(base + 32, nb + b'\x00\x00' + tb_ + b'\x00\x00')
                    off += need; wrote += need; d['idx'] += 1
                    if single: break
                if pctx: write_u32(pctx, d['idx'])
                if pretlen: write_u32(pretlen, wrote)
                rax = 0
                if api_calls[nm] <= 3: logev('    ZwQueryDirectoryObject dir=%r -> %d bytes, idx=%d/%d' % (d['name'], wrote, d['idx'], len(entries)))
    elif nm in ('isdigit', 'iswdigit'):
        rax = 1 if (0x30 <= (rcx & 0xffff) <= 0x39) else 0
    elif nm in ('isalpha', 'iswalpha'):
        c = rcx & 0xffff; rax = 1 if (0x41 <= c <= 0x5a or 0x61 <= c <= 0x7a) else 0
    elif nm in ('isalnum', 'iswalnum'):
        c = rcx & 0xffff; rax = 1 if (0x30 <= c <= 0x39 or 0x41 <= c <= 0x5a or 0x61 <= c <= 0x7a) else 0
    elif nm in ('isspace', 'iswspace'):
        c = rcx & 0xffff; rax = 1 if c in (0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d) else 0
    elif nm in ('isxdigit', 'iswxdigit'):
        c = rcx & 0xffff; rax = 1 if (0x30 <= c <= 0x39 or 0x41 <= c <= 0x46 or 0x61 <= c <= 0x66) else 0
    elif nm in ('isupper', 'iswupper'):
        c = rcx & 0xffff; rax = 1 if 0x41 <= c <= 0x5a else 0
    elif nm in ('islower', 'iswlower'):
        c = rcx & 0xffff; rax = 1 if 0x61 <= c <= 0x7a else 0
    elif nm in ('ispunct', 'iswpunct'):
        c = rcx & 0xffff; rax = 1 if (0x21 <= c <= 0x2f or 0x3a <= c <= 0x40 or 0x5b <= c <= 0x60 or 0x7b <= c <= 0x7e) else 0
    elif nm in ('isprint', 'iswprint'):
        c = rcx & 0xffff; rax = 1 if 0x20 <= c <= 0x7e else 0
    elif nm in ('isgraph', 'iswgraph'):
        c = rcx & 0xffff; rax = 1 if 0x21 <= c <= 0x7e else 0
    elif nm in ('iscntrl', 'iswcntrl'):
        c = rcx & 0xffff; rax = 1 if (c < 0x20 or c == 0x7f) else 0
    elif nm in ('toupper', 'towupper'):
        c = rcx & 0xffff; rax = c - 0x20 if 0x61 <= c <= 0x7a else c
    elif nm in ('tolower', 'towlower'):
        c = rcx & 0xffff; rax = c + 0x20 if 0x41 <= c <= 0x5a else c
    elif nm == 'RtlTimeToTimeFields':
        try:
            ft = read_u64(rcx)
            secs = ft // 10000000 - 11644473600
            import time as _t
            tm = _t.gmtime(secs)
            ms = (ft // 10000) % 1000
            tf = struct.pack('<8H', tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, ms, (tm.tm_wday + 1) % 7)
            uc.mem_write(rdx, tf)
            logev('    RtlTimeToTimeFields ft=%#x -> %04d-%02d-%02d %02d:%02d:%02d' % (ft, tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec))
        except Exception as e:
            logev('    RtlTimeToTimeFields err %s' % e)
        rax = 0
    elif nm == 'PsGetCurrentThreadId':
        rax = 4
    elif nm == 'PsGetCurrentThreadProcessId':
        rax = 4
    elif nm == 'PsGetCurrentProcess':
        rax = PROC_BY_PID[4]['eproc']
    elif nm == 'ObGetFilterVersion':
        rax = 0x100
        logev('    ObGetFilterVersion -> 0x100 (AX=0x100)')
    elif nm == 'ObRegisterCallbacks':
        ver = read_u16(rcx) if rcx else 0
        cnt = read_u16(rcx + 2) if rcx else 0
        alt = ''
        try:
            alen = read_u16(rcx + 8); abuf = read_u64(rcx + 0x10)
            if abuf and alen: alt = bytes(uc.mem_read(abuf, alen)).decode('utf-16le', 'replace')
        except Exception: pass
        ctx = read_u64(rcx + 0x18) if rcx else 0
        ops = read_u64(rcx + 0x20) if rcx else 0
        h = next_handle[0]; next_handle[0] += 4
        if rdx: write_u64(rdx, h)
        logev('    ObRegisterCallbacks reg=%#x ver=%#x count=%d altitude=%r ctx=%#x ops=%#x out=%#x -> h=%#x ret=0' % (rcx, ver, cnt, alt, ctx, ops, rdx, h))
        for _k in range(min(cnt, 4)):
            _op = ops + _k * 0x20
            try:
                ot = read_u64(_op); oa = read_u32(_op + 8); pre = read_u64(_op + 0x10); post = read_u64(_op + 0x18)
                logev('      op[%d] ObjectType=%#x Operations=%#x Pre=%#x Post=%#x' % (_k, ot, oa, pre, post))
            except Exception: break
        rax = 0
    elif nm == 'ObUnRegisterCallbacks':
        logev('    ObUnRegisterCallbacks handle=%#x' % rcx); rax = 0
    elif nm in ('ExInitializeLookasideListEx', 'ExDeleteLookasideListEx'):
        logev('    %s ptr=%#x' % (nm, rcx)); rax = 0
    elif nm == 'PsLookupProcessByProcessId':
        _pid = rcx
        _pr = PROC_BY_PID.get(_pid)
        if _pr is not None and _pid != 0:
            if rdx: write_u64(rdx, _pr['eproc'])
            rax = 0
        else:
            if rdx: write_u64(rdx, 0)
            rax = 0xC000000B  # STATUS_INVALID_CID
        if api_calls[nm] <= 24:
            logev('    PsLookupProcessByProcessId pid=%#x out=%#x -> eproc=%#x ret=%#x' % (_pid, rdx, _pr['eproc'] if (_pr is not None and _pid != 0) else 0, rax))
    elif nm == 'ObOpenObjectByPointer':
        try: _out = read_u64(rsp + 0x38)
        except Exception: _out = 0
        _pr = EPROC2PROC.get(rcx)
        if _pr is not None:
            _h = next_handle[0]; next_handle[0] += 4
            HANDLE2PROC[_h] = _pr
            HANDLE_INFO[_h] = (_pr, rdx & 0xffffffff, r9 & 0xffffffff)
            if _out: write_u64(_out, _h)
            rax = 0
        else:
            _h = 0
            if _out: write_u64(_out, 0)
            rax = 0xC0000008  # STATUS_INVALID_HANDLE
        if api_calls[nm] <= 80:
            logev('    ObOpenObjectByPointer obj=%#x attr=%#x acc=%#x handle_out=%#x -> h=%#x ret=%#x' % (rcx, rdx, r9, _out, _h, rax))
    elif nm == 'KeStackAttachProcess':
        logev('    KeStackAttachProcess proc=%#x state=%#x' % (rcx, rdx)); rax = 0
    elif nm == 'KeUnstackDetachProcess':
        rax = 0
    elif nm == 'PsGetProcessSectionBaseAddress':
        _pr = EPROC2PROC.get(rcx)
        rax = _pr['base'] if _pr is not None else 0
        if api_calls[nm] <= 12:
            logev('    PsGetProcessSectionBaseAddress proc=%#x -> %#x' % (rcx, rax))
    elif nm in ('PsIsProtectedProcess', 'PsIsProtectedProcessLight'):
        rax = 0
    elif nm == 'RtlCopyUnicodeString':
        try:
            slen = read_u16(rdx); sbuf = read_u64(rdx + 8)
            dbuf = read_u64(rcx + 8); dmax = read_u16(rcx + 2)
            if dbuf and sbuf and slen:
                n = min(slen, dmax & ~1)
                uc.mem_write(dbuf, bytes(uc.mem_read(sbuf, n)))
                write_u16(rcx, n)
            else:
                write_u16(rcx, 0)
            rax = 0
        except Exception as e:
            logev('    RtlCopyUnicodeString err %s' % e); rax = 0
    elif nm in ('KeEnterCriticalRegion', 'KeLeaveCriticalRegion'):
        rax = 0
    elif nm == 'ZwQuerySecurityObject':
        # (HANDLE Handle, SECURITY_INFORMATION RequestedInformation, PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Length, PULONG LengthNeeded)
        _lenp = read_u64(rsp + 0x28)
        _sd = _vA6_make_sd()
        if _lenp: write_u32(_lenp, len(_sd))
        if r8 == 0 or r9 < len(_sd):
            rax = 0xC0000023  # STATUS_BUFFER_TOO_SMALL
        else:
            uc.mem_write(r8, _sd)
            rax = 0
        if api_calls[nm] <= 3:
            logev('    ZwQuerySecurityObject h=%#x info=%#x buf=%#x len=%#x -> need=%d ret=%#x' % (rcx, rdx, r8, r9, len(_sd), rax))
    elif nm == 'RtlGetOwnerSecurityDescriptor':
        try:
            off = read_u32(rcx + 4)
            owner = (rcx + off) if off else 0
            if rdx: write_u64(rdx, owner)
            if r8: uc.mem_write(r8, b'\x00')
            rax = 1
        except Exception:
            rax = 0
    elif nm == 'RtlLengthSid':
        try:
            rax = 8 + 4 * uc.mem_read(rcx + 1, 1)[0]
        except Exception:
            rax = 0
    elif nm == 'RtlCopySid':
        try:
            n = 8 + 4 * uc.mem_read(r8 + 1, 1)[0]
            if rcx >= n:
                uc.mem_write(rdx, bytes(uc.mem_read(r8, n))); rax = 1
            else:
                rax = 0
        except Exception:
            rax = 0
    elif nm == 'RtlConvertSidToUnicodeString':
        try:
            s_ = _vA6_sid_to_str(rdx).encode('utf-16le')
            if r8 & 0xff:
                buf = alloc(len(s_) + 2)
                uc.mem_write(buf, s_ + b'\x00\x00')
                uc.mem_write(rcx, struct.pack('<HH4xQ', len(s_), len(s_) + 2, buf))
                rax = 0
            else:
                bbuf = read_u64(rcx + 8); bmax = read_u16(rcx + 2)
                if bbuf and bmax >= len(s_) + 2:
                    uc.mem_write(bbuf, s_ + b'\x00\x00'); write_u16(rcx, len(s_)); rax = 0
                else:
                    rax = 0xC0000023
        except Exception:
            rax = 0xC0000001
    elif nm == 'RtlCompareMemory':
        try:
            n = r8
            a = bytes(uc.mem_read(rcx, n)); b = bytes(uc.mem_read(rdx, n))
            i = 0
            while i < n and a[i] == b[i]:
                i += 1
            rax = i
        except Exception:
            rax = 0
        if api_calls[nm] <= 3:
            logev('    RtlCompareMemory a=%#x b=%#x n=%#x -> matched=%#x' % (rcx, rdx, r8, rax))
    elif nm == 'wcscmp':
        a = ''; b = ''
        try:
            a = read_wstr(rcx); b = read_wstr(rdx)
            rax = 0 if a == b else (0xFFFFFFFFFFFFFFFF if a < b else 1)
        except Exception:
            rax = 1
        if api_calls[nm] <= 3:
            logev('    wcscmp(%r, %r) -> %d' % (a[:80], b[:80], rax))
    elif nm == 'strlen':
        try:
            n = 0
            while n < 4096 and uc.mem_read(rcx + n, 1)[0] != 0:
                n += 1
            rax = n
        except Exception:
            rax = 0
    elif nm == 'MmCopyMemory':
        # (PVOID TargetAddress, MM_COPY_ADDRESS SourceAddress, SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred)
        _out = read_u64(rsp + 0x28)
        try:
            _b = bytes(uc.mem_read(rdx, r8))
            uc.mem_write(rcx, _b)
            if _out: write_u64(_out, r8)
            rax = 0
            if r8 <= 0x100:
                logev('    MmCopyMemory data[%#x]: %s' % (rcx, _b.hex()))
                try:
                    uc.hook_add(UC_HOOK_MEM_READ, _mk_mmcopy_read_hook(rcx), begin=rcx, end=rcx + r8 - 1)
                except Exception: pass
        except Exception as e:
            if _out: write_u64(_out, 0)
            rax = 0xC000000D
        logev('    MmCopyMemory dst=%#x src=%#x len=%#x flags=%#x -> ret=%#x' % (rcx, rdx, r8, r9 & 0xffffffff, rax))
    elif nm == 'MmIsAddressValid':
        try:
            uc.mem_read(rcx, 1); rax = 1
        except Exception:
            rax = 0
        if api_calls[nm] <= 8:
            logev('    MmIsAddressValid addr=%#x -> %d' % (rcx, rax))
    elif nm == 'ZwQueryObject':
        _cls = rdx & 0xffffffff
        _buf = r8; _len = r9 & 0xffffffff
        _retl = read_u64(rsp + 0x28)
        _hi = HANDLE_INFO.get(rcx & 0xffffffff)
        _grant = (_hi[2] & 0x1ffffff) if _hi is not None else 0
        if _cls == 0:
            _need = 0x38
            if _buf == 0 or _len < _need:
                if _retl: write_u32(_retl, _need)
                rax = 0xC0000004
            else:
                _obi = struct.pack('<12IQ', 0, _grant, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                uc.mem_write(_buf, _obi)
                if _retl: write_u32(_retl, _need)
                rax = 0
        else:
            if _retl: write_u32(_retl, 0)
            rax = 0xC0000003
        logev('    ZwQueryObject h=%#x cls=%#x buf=%#x len=%#x -> ret=%#x grant=%#x' % (rcx, _cls, _buf, _len, rax, _grant))
    elif nm == 'ExEnumHandleTable':
        # [vA20] simulate callback enumeration; honor [ctx+0xc] modify flag on 2nd pass
        try:
            _ctxd = bytes(uc.mem_read(r8, 0x30)) if r8 else b''
            _tgt = read_u32(r8) & 0x7fffffff if r8 else 0
            _hi = HANDLE_INFO.get(_tgt)
            if _hi is not None:
                _prt, _hattr, _dacc = _hi
                _obj = _prt['eproc']
                _grant = _dacc & 0x1ffffff
            else:
                _prt = None; _obj = 0xfffff80010001000; _grant = 0x1fffff
            _x = (_obj - 0x30) & 0xffffffffffffffff
            _q0 = (_x << 16) & 0xffffffffffffffff
            _modflag = uc.mem_read(r8 + 0xc, 1)[0] if r8 else 0
            _ctx8 = read_u32(r8 + 8) if r8 else 0
            if r8:
                uc.mem_write(r8 + 0x0d, b'\x01')
                uc.mem_write(r8 + 0x10, struct.pack('<Q', _obj))
                uc.mem_write(r8 + 0x18, struct.pack('<I', _grant))
                uc.mem_write(r8 + 0x20, struct.pack('<Q', _q0 & 1))
            _newg = _grant
            if _modflag and _hi is not None:
                _newq = (((_grant ^ _ctx8) & 0xfe000000) ^ _ctx8) & 0xffffffff
                _newg = _newq & 0x1ffffff
                HANDLE_INFO[_tgt] = (_hi[0], _hi[1], _newg)
            logev('    ExEnumHandleTable table=%#x cb=%#x ctx=%#x ph=%#x ctxdata=%s target=%#x info=%s obj=%#x grant=%#x mod=%d ctx8=%#x newgrant=%#x -> sim match' % (rcx, rdx, r8, r9, _ctxd.hex(), _tgt, ('proc=' + _prt['name'] + ' attr=%#x dacc=%#x' % (_hattr, _dacc)) if _prt is not None else 'NONE', _obj, _grant, _modflag, _ctx8, _newg))
        except Exception as _ee:
            logev('    ExEnumHandleTable sim err %s' % _ee)
        try:
            _cr = [0]
            def _mk_ctxread(base):
                def _cb(uc2, access, address, size, value, user):
                    if _cr[0] < 48:
                        _cr[0] += 1
                        try: _v = int.from_bytes(bytes(uc2.mem_read(address, size)), 'little')
                        except Exception: _v = 0
                        _rp = uc2.reg_read(UC_X86_REG_RIP)
                        logev('    EXENUM_CTX_READ off=%#x size=%d val=%#x rip_rva=%#x' % (address - base, size, _v, _rp - BASE))
                return _cb
            if r8: uc.hook_add(UC_HOOK_MEM_READ, _mk_ctxread(r8), begin=r8, end=r8 + 0x3f)
        except Exception: pass
        rax = 0
    elif nm == 'ZwGetNextProcess':
        logev('    ZwGetNextProcess h=%#x access=%#x flags=%#x out=%#x' % (rcx, rdx, r8, r9))
        rax = 0xC0000001
    elif nm == 'ZwQueryInformationProcess':
        cls = rdx & 0xffffffff
        pbuf = r8; plen = r9 & 0xffffffff
        prelen = read_u64(rsp + 0x28)
        _pr = HANDLE2PROC.get(rcx)
        if _pr is None:
            _pr = PROC_BY_PID.get(4)
        img = _pr['devpath'] if (_pr and _pr['devpath']) else '\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe'
        if cls in (0x1b, 0x2b):
            s_ = img.encode('utf-16le'); need = 16 + len(s_) + 2
            if pbuf == 0 or plen < need:
                if prelen: write_u32(prelen, need)
                rax = 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
            else:
                uc.mem_write(pbuf, struct.pack('<HH4xQ', len(s_), len(s_) + 2, pbuf + 16))
                uc.mem_write(pbuf + 16, s_ + b'\x00\x00')
                if prelen: write_u32(prelen, need)
                rax = 0
            if api_calls[nm] <= 16:
                logev('    ZwQueryInformationProcess handle=%#x cls=%#x buf=%#x len=%#x -> %r ret=%#x need=%#x' % (rcx, cls, pbuf, plen, img, rax, need))
        elif cls == 0x00:  # ProcessBasicInformation
            _peb = _pr['peb'] if (_pr and _pr.get('peb')) else (FAKE_BASE + 0x100000)
            if pbuf and plen >= 0x30:
                pbi = struct.pack('<I4xQQQQQ', 0, _peb, 1, 8, _pr['pid'] if _pr else 4, _pr['ppid'] if _pr else 0)[:0x30]
                uc.mem_write(pbuf, pbi)
                if prelen: write_u32(prelen, 0x30)
                rax = 0
            else:
                if prelen: write_u32(prelen, 0x30)
                rax = 0xC0000004
            if api_calls[nm] <= 12:
                logev('    ZwQueryInformationProcess cls=0 handle=%#x peb=%#x pid=%d -> ret=%#x' % (rcx, _peb, _pr['pid'] if _pr else -1, rax))
        elif cls == 0x18:  # ProcessSessionInformation
            if pbuf and plen >= 4: write_u32(pbuf, 0)
            if prelen: write_u32(prelen, 4)
            rax = 0
        elif cls == 0x07:  # ProcessDebugPort
            if pbuf and plen >= 8: write_u64(pbuf, 0)
            if prelen: write_u32(prelen, 8)
            rax = 0
        elif cls == 0x1e:  # ProcessDebugObjectHandle
            if pbuf and plen >= 8: write_u64(pbuf, 0)
            if prelen: write_u32(prelen, 8)
            rax = 0xC0000353  # STATUS_PORT_NOT_SET
        elif cls == 0x1f:  # ProcessDebugFlags
            if pbuf and plen >= 4: write_u32(pbuf, 1)
            if prelen: write_u32(prelen, 4)
            rax = 0
        else:
            if prelen: write_u32(prelen, 0)
            rax = 0
    elif nm == 'ZwQueryVirtualMemory':
        # (HANDLE ProcessHandle, PVOID BaseAddress, MEMORY_INFORMATION_CLASS cls, PVOID buf, SIZE_T len, PSIZE_T retlen)
        vaddr = rdx; vcls = r8 & 0xffffffff; vbuf = r9
        vlen = read_u64(rsp + 0x28); vret = read_u64(rsp + 0x30)
        MAX_USER = 0x7ffffffeffff
        if vcls == 0:  # MemoryBasicInformation
            if vbuf == 0 or vlen < 0x30:
                if vret: write_u32(vret, 0x30)
                rax = 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
            elif vaddr > MAX_USER:
                rax = 0xC000000D  # STATUS_INVALID_PARAMETER
            else:
                if vaddr >= 0x700000000000:
                    # pretend a mapped executable image (MEM_COMMIT / PAGE_EXECUTE_READ / MEM_IMAGE)
                    mbi = struct.pack('<QQIIQIIII', vaddr, vaddr, 0x20, 0, 0x100000, 0x1000, 0x20, 0x1000000, 0)[:0x30]
                else:
                    base = vaddr & ~0xfff
                    size = (MAX_USER + 1) - base
                    mbi = struct.pack('<QQIIQIIII', base, 0, 0, 0, size, 0x10000, 0, 0, 0)[:0x30]
                uc.mem_write(vbuf, mbi)
                if vret: write_u32(vret, 0x30)
                rax = 0
            if api_calls[nm] <= 20:
                logev('    ZwQueryVirtualMemory h=%#x addr=%#x cls=%d buf=%#x len=%#x -> ret=%#x' % (rcx, vaddr, vcls, vbuf, vlen, rax))
        else:
            rax = 0xC0000003
    elif nm == 'ZwQueryDirectoryFile':
        rax = 0xC0000003
    elif nm == 'PsGetProcessImageFileName':
        _pr = EPROC2PROC.get(rcx)
        if _pr is not None and _pr.get('nameptr'):
            rax = _pr['nameptr']
        else:
            rax = FAKE_BASE + 0x30000
    elif nm == '__chkstk':
        logev('    __chkstk frame=%#x rsp=%#x' % (orig_rax, rsp))
        rax = orig_rax
    elif nm == 'KeBugCheckEx':
        logev('!!! KeBugCheckEx code=%#x a2=%#x a3=%#x a4=%#x' % (rcx, rdx, r8, r9))
        uc.emu_stop()
    else:
        logev('UNIMPL API %s' % nm)
        if n == 500:
            print('!!! UNIMPL LOOP detected: %s called 500 times; stopping' % nm)
            try: dump_regs(uc)
            except Exception: pass
            uc.emu_stop()
        rax = 0
    status_ret(rax)

# hooks
def hook_stub(uc, address, size, user):
    nm = stub_by_addr.get(address)
    if nm is None:
        if address >= STUB_BASE + 0x8000:
            idx = (address - (STUB_BASE + 0x8000)) // 0x10
            nm = 'WskProvider_%d' % idx
        else:
            idx = (address - STUB_BASE) // 0x10
            nm = imports[idx][1] if idx < len(imports) else '?'
    try:
        handle_api(nm)
    except Exception as e:
        print('API handler error', nm, e)
        traceback.print_exc()
        uc.emu_stop()

def hook_sentinel(uc, address, size, user):
    print('SENTINEL reached at %#x' % address)
    uc.emu_stop()

write_hits = []
def hook_target_write(uc, access, address, size, value, user):
    rip = uc.reg_read(UC_X86_REG_RIP)
    write_hits.append((rip, address, size, value))
    print('*** WRITE TARGET: rip=%#x (rva %#x) addr=%#x size=%d value=%#x' % (rip, rip - BASE, address, size, value))
    # print disasm around rip
    try:
        code = bytes(uc.mem_read(rip, 16))
        for ins in md.disasm(code, rip):
            print('    insn: %#x %s %s' % (ins.address, ins.mnemonic, ins.op_str))
            break
    except Exception as e:
        print('dis err', e)
    # also dump 32 bytes at target after write happens? hook is before/after? Unicorn write hook is before value written.

REGS = [('rax',UC_X86_REG_RAX),('rbx',UC_X86_REG_RBX),('rcx',UC_X86_REG_RCX),('rdx',UC_X86_REG_RDX),('rsi',UC_X86_REG_RSI),('rdi',UC_X86_REG_RDI),('rbp',UC_X86_REG_RBP),('rsp',UC_X86_REG_RSP),('r8',UC_X86_REG_R8),('r9',UC_X86_REG_R9),('r10',UC_X86_REG_R10),('r11',UC_X86_REG_R11),('r12',UC_X86_REG_R12),('r13',UC_X86_REG_R13),('r14',UC_X86_REG_R14),('r15',UC_X86_REG_R15)]
def dump_regs(uc):
    print('REGS: ' + ' '.join('%s=%#x' % (n, uc.reg_read(r)) for n, r in REGS))
    if slotlog:
        names=['rip','addr','size','val','rax','rbx','rcx','rdx','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15','rbp']
        print('SLOTLOG last %d:' % min(12,len(slotlog)))
        for rec in slotlog[-12:]:
            print('  ' + ' '.join('%s=%#x' % (n,v) for n,v in zip(names,rec)))
    if ring:
        try:
            with open(r'C:\Users\luji\AppData\Local\Temp\opencode\emu_ring.txt','w',encoding='utf-8') as f:
                for idx,aa in enumerate(ring):
                    try:
                        ins = next(md.disasm(bytes(uc.mem_read(aa, 16)), aa))
                        f.write('%5d %#x (rva %#x): %s %s\n' % (idx, aa, aa - BASE, ins.mnemonic, ins.op_str))
                    except Exception:
                        f.write('%5d %#x (rva %#x)\n' % (idx, aa, aa - BASE))
            print('RING saved %d instructions to emu_ring.txt' % len(ring))
        except Exception as e: print('ring save err', e)
def hook_unmapped(uc, access, address, size, value, user):
    rip = uc.reg_read(UC_X86_REG_RIP)
    print('!!! UNMAPPED access=%d addr=%#x size=%d value=%#x rip=%#x (rva=%#x)' % (access, address, size, value, rip, rip - BASE))
    dump_regs(uc)
    # try disasm
    try:
        for ins in md.disasm(bytes(uc.mem_read(rip, 16)), rip):
            print('    insn: %#x %s %s' % (ins.address, ins.mnemonic, ins.op_str)); break
    except Exception: pass
    return False

def hook_invalid(uc, user):
    rip = uc.reg_read(UC_X86_REG_RIP)
    print('!!! INVALID INSN at rip=%#x (rva=%#x) bytes=%s' % (rip, rip - BASE, bytes(uc.mem_read(rip, 8)).hex()))
    return False

def hook_trace(uc, address, size, user):
    if trace_on[0]:
        ring.append(address)
        if len(ring) > 60000:
            del ring[:10000]
#uc.hook_add(UC_HOOK_CODE, hook_trace)
slotlog = []
def hook_stk_write(uc, access, address, size, value, user):
    if address == 0x103fea38 or address == 0x103fea30:
        rip = uc.reg_read(UC_X86_REG_RIP)
        rec = (rip, address, size, value,
               uc.reg_read(UC_X86_REG_RAX), uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_RCX),
               uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_RSI), uc.reg_read(UC_X86_REG_RDI),
               uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9), uc.reg_read(UC_X86_REG_R10),
               uc.reg_read(UC_X86_REG_R11), uc.reg_read(UC_X86_REG_R12), uc.reg_read(UC_X86_REG_R13),
               uc.reg_read(UC_X86_REG_R14), uc.reg_read(UC_X86_REG_R15), uc.reg_read(UC_X86_REG_RBP))
        slotlog.append(rec)
        if len(slotlog) > 300: del slotlog[:100]
def hook_vmload(uc, address, size, user):
    rcxv=uc.reg_read(UC_X86_REG_RCX); rbxv=uc.reg_read(UC_X86_REG_RBX); rspv=uc.reg_read(UC_X86_REG_RSP)
    addr=(rcxv + rbxv*2) & 0xffffffffffffffff
    try: val=read_u64(addr)
    except Exception: val=-1
    print('VMLOAD at %#x rcx=%#x rbx=%#x rsp=%#x addr=%#x val=%#x' % (address, rcxv, rbxv, rspv, addr, val))
#uc.hook_add(UC_HOOK_CODE, hook_vmload, begin=0x1806f0b4b, end=0x1806f0b4b)
slot7e8 = []
def hook_slot7e8(uc, access, address, size, value, user):
    rip=uc.reg_read(UC_X86_REG_RIP)
    slot7e8.append((rip,size,value))
    if len(slot7e8)<=40 or rip < 0x180279000:
        print('W7E8 rip=%#x (rva %#x) size=%d val=%#x' % (rip, rip-BASE, size, value))
#uc.hook_add(UC_HOOK_MEM_WRITE, hook_slot7e8, begin=0x103fe7e8, end=0x103fe7ef)
poplog=[]
def hook_vmpop(uc, address, size, user):
    if trace_on[0]:
        r9v=uc.reg_read(UC_X86_REG_R9)
        try: val=read_u64(r9v)
        except Exception: val=-1
        print('VMPOP idx=%d r9=%#x val=%#x' % (len(ring), r9v, val))
#uc.hook_add(UC_HOOK_CODE, hook_vmpop, begin=0x1807d740b, end=0x1807d740b)
def hook_gs(uc, address, size, user):
    if trace_on[0]:
        rdi=uc.reg_read(UC_X86_REG_RDI); rax=uc.reg_read(UC_X86_REG_RAX); r9=uc.reg_read(UC_X86_REG_R9)
        off=(rdi+rax-0x2ffce000)&0xffffffffffffffff
        base=uc.reg_read(UC_X86_REG_GS_BASE)
        try: val=read_u64((base+off)&0xffffffffffffffff)
        except Exception as e: val=-1
        print('GSREAD idx=%d rdi=%#x rax=%#x off=%#x base=%#x val=%#x r9=%#x' % (len(ring), rdi, rax, off, base, val, r9))
#uc.hook_add(UC_HOOK_CODE, hook_gs, begin=0x180d945c0, end=0x180d945c0)

def hook_vmstkw(uc, access, address, size, value, user):
    if trace_on[0] and size==8 and (value & 0xffffffffffffffff)==0 and address >= 0x103fe900:
        rip=uc.reg_read(UC_X86_REG_RIP)
        print('VMSTKW0 idx=%d rip=%#x (rva %#x) addr=%#x' % (len(ring), rip, rip-BASE, address))
#uc.hook_add(UC_HOOK_MEM_WRITE, hook_vmstkw, begin=0x103fe900, end=0x103fecc0)
def hook_heap_read(uc, access, address, size, value, user):
    if modbuf[0] and modbuf[0] <= address < modbuf[0] + modbuf[1]:
        off = address - modbuf[0]
        modreads.append((off, size, uc.reg_read(UC_X86_REG_RIP)))
#uc.hook_add(UC_HOOK_MEM_READ, hook_heap_read, begin=HEAP_BASE, end=HEAP_BASE+HEAP_SIZE-1)
def hook_fake_read(uc, access, address, size, value, user):
    if not trace_on[0]: return
    if 0x30040000 <= address < 0x30041000 or 0x30080000 <= address < 0x30081000 or 0x000FF78000000000 <= address < 0x000FF78000002000:
        try:
            if size == 8: val=read_u64(address)
            elif size == 4: val=read_u32(address)
            elif size == 2: val=read_u16(address)
            else: val=uc.mem_read(address,size)[0]
        except Exception: val=-1
        print('FAKEREAD addr=%#x size=%d val=%#x rip=%#x (rva %#x)' % (address,size,val,uc.reg_read(UC_X86_REG_RIP), uc.reg_read(UC_X86_REG_RIP)-BASE))
#uc.hook_add(UC_HOOK_MEM_READ, hook_fake_read, begin=0x30040000, end=0x30040fff)
#uc.hook_add(UC_HOOK_MEM_READ, hook_fake_read, begin=0x30080000, end=0x30080fff)
#uc.hook_add(UC_HOOK_MEM_READ, hook_fake_read, begin=0x000FF78000000000, end=0x000FF78000001fff)
ntreads=[]
def hook_nt_read(uc, access, address, size, value, user):
    if trace_on[0]:
        ntreads.append((address-NT_BASE,size,uc.reg_read(UC_X86_REG_RIP)-BASE))
#uc.hook_add(UC_HOOK_MEM_READ, hook_nt_read, begin=NT_BASE, end=NT_BASE+NT_SIZE-1)





#uc.hook_add(UC_HOOK_MEM_WRITE, hook_stk_write, begin=0x103fea30, end=0x103fea40)
uc.hook_add(UC_HOOK_CODE, hook_stub, begin=STUB_BASE, end=STUB_BASE + STUB_SIZE - 1)
def hook_ntstub(uc, address, size, user):
    nm = ntstub_by_addr.get(address)
    if nm is None:
        idx = (address - (NT_BASE + 0x100000)) // 0x10
        nm = 'nt_export_%d' % idx
    try:
        handle_api(nm)
    except Exception as e:
        print('NT API handler error', nm, e)
        traceback.print_exc()
        uc.emu_stop()
def hook_nt_real(uc, address, size, user):
    nm = real_nt_addr_to_name.get(address)
    if nm is None:
        print('!!! NT_EXEC_UNKNOWN at %#x' % address)
        uc.emu_stop(); return
    try:
        handle_api(nm)
    except Exception as e:
        print('NT real API handler error', nm, e)
        traceback.print_exc()
        uc.emu_stop(); return
    try:
        rspv = uc.reg_read(UC_X86_REG_RSP)
        ret = read_u64(rspv)
        uc.reg_write(UC_X86_REG_RSP, rspv + 8)
        uc.reg_write(UC_X86_REG_RIP, ret)
        if post_state['arm']:
            post_state['arm'] = False; post_state['need_hook'] = True
            uc.emu_stop()
    except Exception as e:
        print('NT real ret err', nm, e); uc.emu_stop()
uc.hook_add(UC_HOOK_CODE, hook_nt_real, begin=NT_BASE, end=NT_BASE + NT_SIZE - 1)
def hook_poprax(uc, address, size, user):
    rspv = uc.reg_read(UC_X86_REG_RSP)
    try: val = read_u64(rspv)
    except Exception: val = -1
    print('POPRAX at %#x: rsp=%#x [rsp]=%#x' % (address, rspv, val))
uc.hook_add(UC_HOOK_CODE, hook_poprax, begin=0x1806b41d1, end=0x1806b41d1)
slot_writes = [0]
def hook_slot_d6(uc, access, address, size, value, user):
    slot_writes[0] += 1
    if (value & 0xffffffff) == 0xC00000D6:
        rip = uc.reg_read(UC_X86_REG_RIP)
        print('SLOT_D6_WRITE n=%d rip=%#x (rva %#x) size=%d val=%#x rsp=%#x' % (slot_writes[0], rip, rip - BASE, size, value, uc.reg_read(UC_X86_REG_RSP)))
uc.hook_add(UC_HOOK_MEM_WRITE, hook_slot_d6, begin=0x10ffeeb0, end=0x10ffeeb7)
cnt_writes = []
def _brief():
    return {k:api_calls.get(k,0) for k in ('ZwQuerySystemInformation','WskRegister','WskCaptureProviderNPI','RtlGetVersion','ZwOpenFile','ZwQueryValueKey','MmAllocatePagesForMdl','KeAcquireSpinLockRaiseToDpc')}
def hook_cnt(uc, access, address, size, value, user):
    rip=uc.reg_read(UC_X86_REG_RIP)
    cnt_writes.append((rip,address,size,value))
    if address == 0x18025e070 and (value & 0xffffffff) == 0xb and not decision['armed']:
        decision['armed'] = True; decision['stop'] = True
        print('=== DECISION STOP at count write 0xb rip=%#x ===' % rip)
        uc.emu_stop(); return
    if address == 0x18025e070 and (value & 0xffffffff) == 0xc:
        phase['post12'] = True
        print('=== PHASE12 START count=0xc rip=%#x tag=%s ===' % (rip, phase['tag']))
    if address == 0x18025e070:
        new_tag('cnt%d' % (value & 0xffffffff))
    print('CNT_WRITE #%d rip=%#x rva=%#x addr=%#x size=%d val=%#x brief=%s' % (len(cnt_writes), rip, rip-BASE, address, size, value, _brief()))
uc.hook_add(UC_HOOK_MEM_WRITE, hook_cnt, begin=0x18025e070, end=0x18025e073)
uc.hook_add(UC_HOOK_MEM_WRITE, hook_cnt, begin=0x18025e080, end=0x18025e1ef)
# --- entry-struct write hook (record entries in .data) ---
entry_w = {}
def hook_entry_w(uc, access, address, size, value, user):
    rip = uc.reg_read(UC_X86_REG_RIP)
    key = (address, size)
    d = entry_w.get(key)
    if d is None:
        d = [0, value, rip-BASE, phase['tag']]
        entry_w[key] = d
        print('ENTRY_W addr=%#x off=%#x size=%d val=%#x rip_rva=%#x tag=%s' % (address, address & 0xfffff, size, value, rip-BASE, phase['tag']))
    else:
        d[0] += 1; d[1] = value
uc.hook_add(UC_HOOK_MEM_WRITE, hook_entry_w, begin=0x180250a00, end=0x180250c9f)
uc.hook_add(UC_HOOK_MEM_WRITE, hook_entry_w, begin=0x18025ad00, end=0x18025b47f)

# --- modbase reads: log first touch per (module, tag) ---
_modbase_tagseen = set()
def hook_modbase_read2(uc, access, address, size, value, user):
    idx = (address - MOD_REGION) // MOD_STRIDE; off = (address - MOD_REGION) % MOD_STRIDE
    tg = phase['tag']
    k = (idx, tg)
    if k not in _modbase_tagseen:
        _modbase_tagseen.add(k)
        print('MODREAD tag=%s idx=%d off=%#x size=%d rip_rva=%#x' % (tg, idx, off, size, uc.reg_read(UC_X86_REG_RIP)-BASE))
# (MOD_REGION hook installed after MOD_REGION is defined below)

# --- phase12 memory read/write tracer ---
def _valat(address, size):
    try:
        if size == 8: return read_u64(address)
        if size == 4: return read_u32(address)
        if size == 2: return read_u16(address)
        return uc.mem_read(address, size)[0]
    except Exception:
        return -1
def _rd_cb(name, rlo, rhi):
    def cb(uc2, access, address, size, value, user):
        if not phase['trace11']: return
        rip = uc2.reg_read(UC_X86_REG_RIP)
        _rr = rip - BASE
        if 0xbc448 <= _rr < 0xbc59e: return
        k = (rip, address, size)
        if k in phase['p12_logged']: return
        phase['p12_logged'].add(k)
        if len(phase['p12_reads']) < 12000:
            phase['p12_reads'].append((rip-BASE, name, address, size, _valat(address, size)))
    return cb
def _install_p12_hooks():
    phase['trace11'] = True
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('DATA', 0, 0), begin=BASE+0x250000, end=BASE+0x26dd7f)
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('HEAP', 0, 0), begin=HEAP_BASE, end=HEAP_BASE+HEAP_SIZE-1)
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('NT', 0, 0), begin=NT_BASE, end=NT_BASE+NT_SIZE-1)
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('FAKE', 0, 0), begin=FAKE_BASE, end=FAKE_BASE+FAKE_SIZE-1)
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('KUSER', 0, 0), begin=KUSER_BASE, end=KUSER_BASE+KUSER_SIZE-1)
    uc.hook_add(UC_HOOK_MEM_READ, _rd_cb('MOD', 0, 0), begin=MOD_REGION, end=MOD_REGION + 168 * MOD_STRIDE - 1)
    uc.hook_add(UC_HOOK_MEM_WRITE, _wr_cb, begin=BASE+0x250000, end=BASE+0x26dd7f)
    uc.hook_add(UC_HOOK_MEM_WRITE, _wr_cb, begin=0x10ffe000, end=0x11000000)
    print('=== P12 hooks installed ===')
_p0_logged = set()
def _p0_cb(uc2, access, address, size, value, user):
    k = (address, size)
    if k in _p0_logged: return
    _p0_logged.add(k)
    v = value if access == 20 else _valat(address, size)
    print('P0_%s addr=%#x size=%d val=%#x rip_rva=%#x tag=%s' % ('WR' if access == 20 else 'RD', address, size, v, uc2.reg_read(UC_X86_REG_RIP)-BASE, phase['tag']))
uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _p0_cb, begin=0x0, end=0xffff)
def _evs_cb(uc2, access, address, size, value, user):
    if not phase['after_event']: return
    rip = uc2.reg_read(UC_X86_REG_RIP)
    k = (rip, address, size)
    if k in phase['ev_reads']: return
    phase['ev_reads'].add(k)
    if len(phase['ev_reads']) <= 400:
        print('EVSTACK rip_rva=%#x addr=%#x size=%d val=%#x' % (rip-BASE, address, size, _valat(address, size)))
uc.hook_add(UC_HOOK_MEM_READ, _evs_cb, begin=0x10ffed00, end=0x10ffefff)
def _wr_cb(uc2, access, address, size, value, user):
    if not phase['post12']: return
    k = (address, size, value, uc2.reg_read(UC_X86_REG_RIP))
    if k in phase['p12_written']: return
    phase['p12_written'].add(k)
    if len(phase['p12_written']) <= 200:
        print('P12WRITE addr=%#x size=%d val=%#x rip_rva=%#x' % (address, size, value, k[3]-BASE))

# --- module-list buffer reads (after QSI11 fills it) ---
_modbuf_reads = {}
_modbuf_hooked = [False]
def hook_modbuf_read(uc2, access, address, size, value, user):
    mb0, mblen = modbuf[0], modbuf[1]
    off = address - mb0
    if off < 8:
        fld = ('hdr', off)
    else:
        idx = (off - 8) // 0x128; foff = (off - 8) % 0x128
        fld = ('mod', idx, foff)
    tgi = phase['tag_n']
    k = (tgi, phase['tag'], fld[0], fld[1] if fld[0]=='mod' else 0)
    ent = _modbuf_reads.setdefault(k, [0, set(), set()])
    ent[0] += 1
    if fld[0] == 'mod':
        if fld[2] < 0x28 or fld[2] >= 0x128: ent[1].add(fld[2])
        else: ent[2].add(fld[2])
    else:
        ent[1].add(fld[1])
fake2_seen = {}
def hook_fake_read2(uc, access, address, size, value, user):
    key = (address, size)
    if key in fake2_seen: 
        fake2_seen[key][0] += 1; return
    rip = uc.reg_read(UC_X86_REG_RIP)
    try:
        if size == 8: val = read_u64(address)
        elif size == 4: val = read_u32(address)
        elif size == 2: val = read_u16(address)
        else: val = uc.mem_read(address, size)[0]
    except Exception: val = -1
    fake2_seen[key] = [1, val, rip - BASE]
    print('FAKE2READ addr=%#x size=%d val=%#x rip_rva=%#x' % (address, size, val, rip - BASE))
if REAL_MODS:
    pass
uc.hook_add(UC_HOOK_MEM_READ, hook_fake_read2, begin=0x000FF78000000000, end=0x000FF78000001fff)
uc.hook_add(UC_HOOK_MEM_READ, hook_fake_read2, begin=FAKE_BASE, end=FAKE_BASE + FAKE_SIZE - 1)
ctx_seen=set()
def hook_ctx_read(uc, access, address, size, value, user):
    key=(address,size,uc.reg_read(UC_X86_REG_RIP)-BASE)
    if key in ctx_seen: return
    ctx_seen.add(key)
    base0 = 0x62b79e90 if address < 0x62b7a000 else 0x62b7a0f0
    print('CTXREAD off=%#x size=%d rip_rva=%#x' % (address-base0, size, key[2]))
uc.hook_add(UC_HOOK_MEM_READ, hook_ctx_read, begin=0x62b79e90, end=0x62b79ecf)
uc.hook_add(UC_HOOK_MEM_READ, hook_ctx_read, begin=0x62b7a0f0, end=0x62b7a13f)
def _wsktop_read_cb(uc2, access, address, size, value, user):
    key=(address,size)
    if key in _wsktop_seen: return
    _wsktop_seen.add(key)
    print('WSKTOPREAD off=%#x size=%d rip_rva=%#x' % (address-0x180264588, size, uc2.reg_read(UC_X86_REG_RIP)-BASE))
_wsktop_seen=set()
uc.hook_add(UC_HOOK_MEM_READ, _wsktop_read_cb, begin=0x180264588, end=0x1802645bf)

ctxw_seen=set()
def hook_ctx_write(uc, access, address, size, value, user):
    key=(address,size,value,uc.reg_read(UC_X86_REG_RIP)-BASE)
    if key in ctxw_seen: return
    ctxw_seen.add(key)
    print('CTXWRITE off=%#x size=%d val=%#x rip_rva=%#x' % (address-0x62b79e90, size, value, key[3]))
uc.hook_add(UC_HOOK_MEM_WRITE, hook_ctx_write, begin=0x62b79e90, end=0x62b79ecf)




def hook_w19d5(uc, address, size, user):
    print('=== HIT 0x8199d5 ===')
    print('REGS ' + ' '.join('%s=%#x' % (n, uc.reg_read(r)) for n,r in REGS))
    try:
        for ins in md.disasm(bytes(uc.mem_read(address-16, 48)), address-16):
            print('   %#x: %s %s' % (ins.address, ins.mnemonic, ins.op_str))
    except Exception as e: print('dis err', e)
    print('api_calls_now=', dict(api_calls))
#uc.hook_add(UC_HOOK_CODE, hook_w19d5, begin=0x1808199d5, end=0x1808199d5)  # disabled (noisy)



#uc.hook_add(UC_HOOK_CODE, hook_ntstub, begin=NT_BASE + 0x100000, end=NT_BASE + 0x100000 + 0x40000)
def hook_halstub(uc, address, size, user):
    if 'halstub_by_addr' in globals():
        nm = halstub_by_addr.get(address)
        if nm:
            try:
                handle_api(nm)
            except Exception as e:
                print('HAL API handler error', nm, e)
                traceback.print_exc()
                uc.emu_stop()
if 'halstub_by_addr' in globals() and halstub_by_addr:
    _hal_lo = min(halstub_by_addr); _hal_hi = max(halstub_by_addr)
    uc.hook_add(UC_HOOK_CODE, hook_halstub, begin=_hal_lo, end=_hal_hi)
    print('hal stub hook %#x..%#x' % (_hal_lo, _hal_hi))


uc.hook_add(UC_HOOK_CODE, hook_sentinel, begin=SENTINEL, end=SENTINEL + 0xFFF)
uc.hook_add(UC_HOOK_MEM_WRITE, hook_target_write, begin=BASE + TARGET_RVA, end=BASE + TARGET_RVA + 31)
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook_unmapped)
uc.hook_add(UC_HOOK_INSN_INVALID, hook_invalid)

# init regs
uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 8)
uc.reg_write(UC_X86_REG_RCX, DRIVER_OBJ)
uc.reg_write(UC_X86_REG_RDX, REG_PATH)
# push return address to sentinel
uc.mem_write(STACK_TOP - 8, struct.pack('<Q', SENTINEL))
# GS base = fake KPCR
KPCR = FAKE_BASE + 0x40000
IDT_BASE = FAKE_BASE + 0x80000
IDT_TARGET = NT_BASE + 0x400000
uc.mem_map(NT_BASE, NT_SIZE)

# ---- build minimal fake ntoskrnl with PE headers + export directory ----
ntstub_by_addr = {}
nt_name_ranges = []
nt_exports = []
def build_fake_nt():
    try:
        all_names = [x.strip() for x in open(r'C:\Users\luji\AppData\Local\Temp\opencode\nt_exports.txt', encoding='latin1') if x.strip()]
    except Exception:
        all_names = []
    extra = ['BCryptGenRandom']
    names = sorted(set(all_names + extra))
    n = len(names)
    EXP_RVA = 0x2000
    funcs_rva = 0x3000
    names_rva = funcs_rva + n*4
    ords_rva = (names_rva + n*4 + 0xF) & ~0xF
    dllname_rva = (ords_rva + n*2 + 0xF) & ~0xF
    strs_rva = dllname_rva + 0x100
    # estimate strings end
    total = strs_rva + sum(len(x)+1 for x in names) + 0x100
    img = bytearray(max(0x40000, (total + 0xfff) & ~0xfff))
    img[0:2] = b'MZ'
    struct.pack_into('<I', img, 0x3c, 0x80)
    nt = 0x80
    img[nt:nt+4] = b'PE\x00\x00'
    struct.pack_into('<HHIIIHH', img, nt+4, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    opt = nt + 24
    struct.pack_into('<H', img, opt, 0x20b)
    struct.pack_into('<I', img, opt+0x10, 0x1000)
    struct.pack_into('<Q', img, opt+0x18, NT_BASE)
    struct.pack_into('<II', img, opt+0x20, 0x1000, 0x200)
    struct.pack_into('<I', img, opt+0x38, NT_SIZE)
    struct.pack_into('<I', img, opt+0x3c, 0x400)
    struct.pack_into('<I', img, opt+0x44, 1)
    struct.pack_into('<I', img, opt+0x6c, 16)
    struct.pack_into('<II', img, opt+0x70, EXP_RVA, 0x40000)
    sh = opt + 0xF0
    img[sh:sh+8] = b'.text\x00\x00\x00'
    struct.pack_into('<IIII', img, sh+8, 0x2000000, 0x1000, 0x2000000, 0x1000)
    struct.pack_into('<I', img, sh+36, 0x60000020)
    struct.pack_into('<IIHHIIIIIII', img, EXP_RVA, 0, 0, 0, 0, dllname_rva, 1, n, n, funcs_rva, names_rva, ords_rva)
    img[dllname_rva:dllname_rva+13] = b'ntoskrnl.exe\x00'
    sp = strs_rva
    for i, nm in enumerate(names):
        b = nm.encode('latin1') + b'\x00'
        img[sp:sp+len(b)] = b
        nt_name_ranges.append((sp, sp+len(b), nm))
        struct.pack_into('<I', img, funcs_rva + i*4, 0x100000 + i*0x10)
        struct.pack_into('<I', img, names_rva + i*4, sp)
        struct.pack_into('<H', img, ords_rva + i*2, i)
        sp += len(b)
    if sp > len(img): raise RuntimeError('fake nt strings overflow %#x > %#x' % (sp, len(img)))
    nt_exports[:] = names
    uc.mem_write(NT_BASE, bytes(img))
    for i, nm in enumerate(names):
        a = NT_BASE + 0x100000 + i*0x10
        uc.mem_write(a, b'\xc3')
        ntstub_by_addr[a] = nm
    print('fake nt built: exports=%d exports_size=%#x strings_end=%#x tables funcs=%#x names=%#x ords=%#x' % (n, sp-EXP_RVA, sp, funcs_rva, names_rva, ords_rva))
# ---- load the real ntoskrnl image at NT_BASE ----
real_nt_addr_to_name = {}
real_nt_name_to_addr = {}
def load_real_nt():
    import pefile
    fn = r'C:\Users\luji\Desktop\asdasd\share\uploaded\clean_ntoskrnl.exe'
    pe = pefile.PE(fn, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    raw = open(fn, 'rb').read()
    hdr_len = pe.OPTIONAL_HEADER.SizeOfHeaders
    uc.mem_write(NT_BASE, raw[:hdr_len])
    for sec in pe.sections:
        if sec.SizeOfRawData:
            cl = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
            uc.mem_write(NT_BASE + sec.VirtualAddress, raw[sec.PointerToRawData:sec.PointerToRawData + cl])
    # runtime-initialized KeServiceDescriptorTable fields (values recovered from ggcore_boot_k0.elf at nt+0xfc7400)
    uc.mem_write(NT_BASE + 0xfc7400, struct.pack('<QQQQ', NT_BASE + 0xdadc0, 0, 0x1e9, NT_BASE + 0xdb568))
    # runtime-patched kernel debugger globals / NtBuildNumber (from live boot core)
    uc.mem_write(NT_BASE + 0xf46c40, b'\x01')  # KdDebuggerNotPresent = TRUE (no debugger present)
    uc.mem_write(NT_BASE + 0xf46c78, b'\x00')  # KdDebuggerEnabled = FALSE
    uc.mem_write(NT_BASE + 0xe0a74c, struct.pack('<I', 0xF00066BC))  # NtBuildNumber = 26300 (0xF0000000 | build)
    ddir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    exp_lo = ddir.VirtualAddress; exp_hi = exp_lo + ddir.Size
    ex = pe.DIRECTORY_ENTRY_EXPORT
    cnt = 0; fwd = 0
    for sym in ex.symbols:
        if not sym.name: continue
        nm = sym.name.decode('latin1')
        rva = sym.address
        va = NT_BASE + rva
        is_fwd = exp_lo <= rva < exp_hi
        if is_fwd: fwd += 1
        if va not in real_nt_addr_to_name or not is_fwd:
            real_nt_addr_to_name[va] = nm
        real_nt_name_to_addr.setdefault(nm.lower(), va)
        cnt += 1
    print('loaded real ntoskrnl at %#x SizeOfImage=%#x exports=%d forwarded=%d addr_entries=%d' % (NT_BASE, pe.OPTIONAL_HEADER.SizeOfImage, cnt, fwd, len(real_nt_addr_to_name)))
    # hook reads of exported data symbols (non-executable RVAs)
    _exec_ranges = [(sec.VirtualAddress, sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)) for sec in pe.sections if sec.Characteristics & 0x20000000]
    def _is_exec(rva):
        return any(a <= rva < b for a, b in _exec_ranges)
    _data_seen = set()
    def _mk_dcb(nm):
        def _cb(uc2, access, address, size, value, user):
            if nm in _data_seen: return
            _data_seen.add(nm)
            try:
                if size == 8: vv = read_u64(address)
                elif size == 4: vv = read_u32(address)
                elif size == 2: vv = read_u16(address)
                else: vv = uc2.mem_read(address, size)[0]
            except Exception: vv = -1
            print('NTDATA name=%s addr=%#x off=%#x size=%d val=%#x rip_rva=%#x' % (nm, address, address-NT_BASE, size, vv, uc2.reg_read(UC_X86_REG_RIP)-BASE))
        return _cb
    _nd = 0
    for sym in ex.symbols:
        if not sym.name: continue
        rva = sym.address
        if _is_exec(rva): continue
        nm = sym.name.decode('latin1')
        if nm == 'MmSystemRangeStart': continue
        try:
            uc.hook_add(UC_HOOK_MEM_READ, _mk_dcb(nm), begin=NT_BASE+rva, end=NT_BASE+rva+7)
            _nd += 1
        except Exception: pass
load_real_nt()
# map low dummy bases for all non-ntoskrnl modules and put a minimal PE header at each
MOD_REGION = 0x0000000400000000
MOD_STRIDE = 0x200000
extstub_by_addr = {}
ext_name_to_addr = {}
real_mod_files = {'hal.dll':'clean_hal.dll','netio.sys':'real_netio.sys','tdi.sys':'real_tdi.sys','cng.sys':'real_cng.sys','fltmgr.sys':'real_fltmgr.sys'}
def build_min_pe(mb):
    buf = bytearray(0x200)
    buf[0:2] = b'MZ'
    struct.pack_into('<I', buf, 0x3c, 0x80)
    buf[0x80:0x84] = b'PE\x00\x00'
    struct.pack_into('<HHIIIHH', buf, 0x84, 0x8664, 0, 0, 0, 0, 0xF0, 0x2022)
    opt2 = 0x98
    struct.pack_into('<H', buf, opt2, 0x20b)
    struct.pack_into('<Q', buf, opt2+0x18, mb)
    struct.pack_into('<I', buf, opt2+0x38, MOD_STRIDE)
    struct.pack_into('<I', buf, opt2+0x6c, 16)
    uc.mem_write(mb, bytes(buf))
if REAL_MODS:
    import pefile as _pefile
    uc.mem_map(MOD_REGION, len(REAL_MODS) * MOD_STRIDE)
    _base_dir = 'C:/Users/luji/Desktop/asdasd/share/uploaded/'
    for mi in range(1, len(REAL_MODS)):
        mb = MOD_REGION + mi * MOD_STRIDE
        path = REAL_MODS[mi][8]
        bn = path.replace('\\','/').split('/')[-1].lower()
        if bn in real_mod_files:
            raw = open(_base_dir + real_mod_files[bn], 'rb').read()
            pe2 = _pefile.PE(data=raw, fast_load=True)
            pe2.parse_data_directories(directories=[_pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            uc.mem_write(mb, raw[:pe2.OPTIONAL_HEADER.SizeOfHeaders])
            for sec in pe2.sections:
                if sec.SizeOfRawData:
                    cl = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
                    uc.mem_write(mb + sec.VirtualAddress, raw[sec.PointerToRawData:sec.PointerToRawData + cl])
            ex = getattr(pe2, 'DIRECTORY_ENTRY_EXPORT', None)
            nexp = 0
            if ex:
                for sym in ex.symbols:
                    if not sym.name: continue
                    nm = sym.name.decode('latin1')
                    va = mb + sym.address
                    extstub_by_addr[va] = (bn, nm)
                    ext_name_to_addr.setdefault(nm.lower(), va)
                    nexp += 1
            print('loaded real module image %s at %#x exports=%d size=%#x' % (bn, mb, nexp, pe2.OPTIONAL_HEADER.SizeOfImage))
        else:
            build_min_pe(mb)
    print('mapped %d module bases at %#x stride %#x; ext real exports=%d' % (len(REAL_MODS)-1, MOD_REGION, MOD_STRIDE, len(extstub_by_addr)))
modbase_reads = {}
def hook_modbase_read(uc, access, address, size, value, user):
    idx = (address - MOD_REGION) // MOD_STRIDE; off = (address - MOD_REGION) % MOD_STRIDE
    d = modbase_reads.setdefault(idx, [0, []])
    d[0] += 1
    if len(d[1]) < 16:
        d[1].append((off, size, uc.reg_read(UC_X86_REG_RIP) - BASE))
if REAL_MODS:
    uc.hook_add(UC_HOOK_MEM_READ, hook_modbase_read, begin=MOD_REGION, end=MOD_REGION + len(REAL_MODS) * MOD_STRIDE - 1)
uc.hook_add(UC_HOOK_MEM_READ, hook_modbase_read2, begin=MOD_REGION, end=MOD_REGION + 168 * MOD_STRIDE - 1)

# ---- hook 0xbc5a0 (find PE image base containing addr) because emulator addresses are low (non-sign-extended) ----
mod_ranges = [(NT_BASE, 0x1450000), (BASE, image_size)]
for _mi in range(1, len(REAL_MODS)):
    mod_ranges.append((MOD_REGION + _mi * MOD_STRIDE, REAL_MODS[_mi][2] if REAL_MODS[_mi][2] else MOD_STRIDE))
def _imgbase(addr):
    if STUB_BASE <= addr < STUB_BASE + STUB_SIZE:
        return NT_BASE  # IAT stubs stand in for ntoskrnl exports
    for b0, sz in mod_ranges:
        if b0 <= addr < b0 + sz:
            return b0
    return 0
_bc5a0_log = {}
def hook_bc5a0(uc2, address, size, user):
    rcxv = uc2.reg_read(UC_X86_REG_RCX)
    res = _imgbase(rcxv)
    key = (rcxv, res)
    if key not in _bc5a0_log:
        _bc5a0_log[key] = 0
        print('BC5A0_IN addr=%#x -> base=%#x rip_ret=%#x tag=%s' % (rcxv, res, read_u64(uc2.reg_read(UC_X86_REG_RSP)) - BASE, phase['tag']))
    _bc5a0_log[key] += 1
    uc2.reg_write(UC_X86_REG_RAX, res)
    rspv = uc2.reg_read(UC_X86_REG_RSP)
    ret = read_u64(rspv)
    uc2.reg_write(UC_X86_REG_RSP, rspv + 8)
    uc2.reg_write(UC_X86_REG_RIP, ret)
uc.hook_add(UC_HOOK_CODE, hook_bc5a0, begin=BASE + 0xbc5a0, end=BASE + 0xbc5a0)

# ---- trace hash resolver 0xbc448 calls (entry hash, success/fail) ----
_hash_cur = [0]; _hash_log = []; _hash_seen = {}
def hook_bc448(uc2, address, size, user):
    _hash_cur[0] = uc2.reg_read(UC_X86_REG_RCX) & 0xffffffff
def hook_bc448_ok(uc2, address, size, user):
    h = _hash_cur[0]
    if h not in _hash_seen:
        _hash_seen[h] = ['ok', phase['tag']]
        print('HASHRES hash=%08x ok tag=%s' % (h, phase['tag']))
def hook_bc448_fail(uc2, address, size, user):
    h = _hash_cur[0]
    if h not in _hash_seen:
        _hash_seen[h] = ['fail', phase['tag']]
        print('HASHRES hash=%08x FAIL tag=%s' % (h, phase['tag']))
uc.hook_add(UC_HOOK_CODE, hook_bc448, begin=BASE + 0xbc448, end=BASE + 0xbc448)
uc.hook_add(UC_HOOK_CODE, hook_bc448_ok, begin=BASE + 0xbc598, end=BASE + 0xbc598)
uc.hook_add(UC_HOOK_CODE, hook_bc448_fail, begin=BASE + 0xbc589, end=BASE + 0xbc589)


# ---- rdata api-name slot writes ----
_rdslot_w = set()
def hook_rdslot_w(uc2, access, address, size, value, user):
    k = (address, size)
    if k in _rdslot_w: return
    _rdslot_w.add(k)
    print('RDSLOT_W addr=%#x off=%#x size=%d val=%#x rip_rva=%#x tag=%s' % (address, address - (BASE+0x193028), size, value, uc2.reg_read(UC_X86_REG_RIP)-BASE, phase['tag']))
uc.hook_add(UC_HOOK_MEM_WRITE, hook_rdslot_w, begin=BASE+0x193028, end=BASE+0x193167)
def hook_extstub(uc, address, size, user):
    ent = extstub_by_addr.get(address)
    if ent:
        dll, nm = ent
        try:
            handle_api(nm)
        except Exception as e:
            print('EXT API handler error', dll, nm, e)
            traceback.print_exc()
            uc.emu_stop(); return
        try:
            rspv = uc.reg_read(UC_X86_REG_RSP)
            ret = read_u64(rspv)
            uc.reg_write(UC_X86_REG_RSP, rspv + 8)
            uc.reg_write(UC_X86_REG_RIP, ret)
        except Exception as e:
            print('EXT ret err', dll, nm, e); uc.emu_stop()
    else:
        print('!!! EXT_EXEC_UNKNOWN at %#x' % address)
        uc.emu_stop()
if REAL_MODS:
    uc.hook_add(UC_HOOK_CODE, hook_extstub, begin=MOD_REGION, end=MOD_REGION + len(REAL_MODS) * MOD_STRIDE - 1)
modbase_reads = {}
def hook_modbase_read(uc, access, address, size, value, user):
    idx = (address - MOD_REGION) // MOD_STRIDE; off = (address - MOD_REGION) % MOD_STRIDE
    d = modbase_reads.setdefault(idx, [0, []])
    d[0] += 1
    if len(d[1]) < 16:
        d[1].append((off, size, uc.reg_read(UC_X86_REG_RIP) - BASE))
uc.hook_add(UC_HOOK_MEM_READ, hook_modbase_read, begin=MOD_REGION, end=MOD_REGION + len(REAL_MODS) * MOD_STRIDE - 1)


uc.reg_write(UC_X86_REG_GS_BASE, KPCR)
# KPCR basic fields
uc.mem_write(KPCR + 0x00, struct.pack('<Q', FAKE_BASE + 0x91000))  # GdtBase
uc.mem_write(KPCR + 0x08, struct.pack('<Q', FAKE_BASE + 0x92000))  # TssBase
uc.mem_write(KPCR + 0x18, struct.pack('<Q', KPCR))                  # Self
uc.mem_write(KPCR + 0x20, struct.pack('<Q', KPCR + 0x180))          # CurrentPrcb
uc.mem_write(KPCR + 0x28, struct.pack('<Q', FAKE_BASE + 0x93000))  # LockArray
uc.mem_write(KPCR + 0x30, struct.pack('<Q', FAKE_BASE))            # Used_Self
uc.mem_write(KPCR + 0x38, struct.pack('<Q', IDT_BASE))             # IdtBase
uc.mem_write(KPCR + 0x60, struct.pack('<HH', 1, 1))                # Major/MinorVersion
# fake IDT: 256 gates -> IDT_TARGET
def idt_gate(target, sel=0x10, typ=0x8e):
    return struct.pack('<HHBBHII', target & 0xffff, sel, 0, typ, (target >> 16) & 0xffff, (target >> 32) & 0xffffffff, 0)
g = idt_gate(IDT_TARGET)
uc.mem_write(IDT_BASE, g * 256)
# KPRCB: fill a few self pointers (CurrentThread etc. left 0 for now)
uc.mem_write(KPCR + 0x180 + 0x08, struct.pack('<Q', FAKE_BASE + 0x94000))  # CurrentThread fake

if len(sys.argv) > 1 and sys.argv[1] == 'entry':
    start = BASE + 0xeab1c
    count = 0
else:
    start = BASE + 0xeab1c
    count = 0

post_code_hook_state = {}
POST_REGS = [('rax',UC_X86_REG_RAX),('rbx',UC_X86_REG_RBX),('rcx',UC_X86_REG_RCX),('rdx',UC_X86_REG_RDX),('rsi',UC_X86_REG_RSI),('rdi',UC_X86_REG_RDI),('rbp',UC_X86_REG_RBP),('r8',UC_X86_REG_R8),('r9',UC_X86_REG_R9),('r10',UC_X86_REG_R10),('r11',UC_X86_REG_R11),('r12',UC_X86_REG_R12),('r13',UC_X86_REG_R13),('r14',UC_X86_REG_R14),('r15',UC_X86_REG_R15)]
def post_code_hook(uc, address, size, user):
    idx = len(post_state['ring'])
    if len(post_state['d6']) < 30 and (not post_state['d6'] or post_state['d6'][-1][0] < idx):
        for rn, rr in POST_REGS:
            if (uc.reg_read(rr) & 0xffffffff) == 0xC00000D6:
                post_state['d6'].append((idx, address, rn)); break
    tail_ring.append(address)
    if len(post_state['ring']) < post_state['max']:
        post_state['ring'].append(address)
def dump_post_ring():
    try:
        with open(r'C:\Users\luji\AppData\Local\Temp\opencode\emu_post_ring.txt','w',encoding='utf-8') as f:
            for idx, aa in enumerate(post_state['ring']):
                try:
                    ins = next(md.disasm(bytes(uc.mem_read(aa, 16)), aa))
                    f.write('%6d %#x (rva %#x): %s %s\n' % (idx, aa, aa - BASE, ins.mnemonic, ins.op_str))
                except Exception:
                    f.write('%6d %#x (rva %#x)\n' % (idx, aa, aa - BASE))
        print('POST RING saved %d insns to emu_post_ring.txt' % len(post_state['ring']))
    except Exception as e: print('post ring save err', e)
import unicorn.x86_const as _uxc
_cpuid_leaf = {}
try:
    for _ln in open(r'C:\Users\luji\AppData\Local\Temp\opencode\cpuid_table.txt'):
        _p = _ln.split()
        if len(_p) == 6:
            _cpuid_leaf[(int(_p[0],16), int(_p[1],16))] = tuple(int(x,16) for x in _p[2:6])
    print('loaded cpuid table entries', len(_cpuid_leaf))
except Exception as _e:
    print('cpuid table load failed', _e)
_cpuid_log = {}
def hook_cpuid(uc, user):
    leaf = uc.reg_read(UC_X86_REG_RAX) & 0xffffffff
    sub = uc.reg_read(UC_X86_REG_RCX) & 0xffffffff
    _rip_rva = uc.reg_read(UC_X86_REG_RIP) - BASE
    _ck = (leaf, sub, _rip_rva)
    _cpuid_log[_ck] = _cpuid_log.get(_ck, 0) + 1
    res = _cpuid_leaf.get((leaf, sub))
    if res is None:
        res = _cpuid_leaf.get((leaf, 0), (0,0,0,0))
    uc.reg_write(UC_X86_REG_RAX, res[0]); uc.reg_write(UC_X86_REG_RBX, res[1])
    uc.reg_write(UC_X86_REG_RCX, res[2]); uc.reg_write(UC_X86_REG_RDX, res[3])
    return True
uc.hook_add(UC_HOOK_HOOK_INSN if False else UC_HOOK_INSN, hook_cpuid, None, 1, 0, _uxc.UC_X86_INS_CPUID)

# virtualize RDTSC/RDTSCP instructions in .text to avoid host-TSC timing detection
_rdtsc_seen = set(); _vtsc = [0x100000000]
def _hook_rdtsc(uc2, address, size, user):
    if address not in _rdtsc_seen:
        _rdtsc_seen.add(address)
        print('RDTSC_HIT rva=%#x' % (address - BASE))
    _vtsc[0] += 1000
    v = _vtsc[0]
    uc2.reg_write(UC_X86_REG_RAX, v & 0xffffffff)
    uc2.reg_write(UC_X86_REG_RDX, (v >> 32) & 0xffffffff)
    uc2.reg_write(UC_X86_REG_RIP, address + 2)
def _hook_rdtscp(uc2, address, size, user):
    if address not in _rdtsc_seen:
        _rdtsc_seen.add(address)
        print('RDTSCP_HIT rva=%#x' % (address - BASE))
    _vtsc[0] += 1000
    v = _vtsc[0]
    uc2.reg_write(UC_X86_REG_RAX, v & 0xffffffff)
    uc2.reg_write(UC_X86_REG_RDX, (v >> 32) & 0xffffffff)
    uc2.reg_write(UC_X86_REG_RCX, 0)
    uc2.reg_write(UC_X86_REG_RIP, address + 3)
try:
    import pefile as _pe3
    _drvraw = open(r'C:\Users\luji\Desktop\asdasd\samples\acdrv_new_p1_signed.sys','rb').read()
    _pe3o = _pe3.PE(data=_drvraw, fast_load=True)
    _txt = [x for x in _pe3o.sections if x.Name.startswith(b'.text')][0]
    _tb = _drvraw[_txt.PointerToRawData:_txt.PointerToRawData+_txt.SizeOfRawData]
    _hr = 0
    _p = 0
    while True:
        _j = _tb.find(b'\x0f\x31', _p)
        if _j < 0: break
        _p = _j + 1
        _va = BASE + _txt.VirtualAddress + _j
        uc.hook_add(UC_HOOK_CODE, _hook_rdtsc, begin=_va, end=_va)
        _hr += 1
    _p = 0; _hp = 0
    while True:
        _j = _tb.find(b'\x0f\x01\xf9', _p)
        if _j < 0: break
        _p = _j + 1
        _va = BASE + _txt.VirtualAddress + _j
        uc.hook_add(UC_HOOK_CODE, _hook_rdtscp, begin=_va, end=_va)
        _hp += 1
    print('registered RDTSC hooks', _hr, 'RDTSCP hooks', _hp)
except Exception as _e:
    print('rdtsc hook setup failed', _e)

t0 = time.time()
try:
    uc.emu_start(start, 0, timeout=1200*1000000, count=count)
    if decision['stop']:
        decision['stop'] = False
        post_state['ring'] = []; post_state['d6'] = []; post_state['max'] = 800000
        print('=== DECISION STOPPED; fast continue at rip=%#x ===' % uc.reg_read(UC_X86_REG_RIP))
        uc.emu_start(uc.reg_read(UC_X86_REG_RIP), 0, timeout=1800*1000000, count=0)
        print('=== fast continue returned at rip=%#x ===' % uc.reg_read(UC_X86_REG_RIP))
    if False and post_state['need_hook']:
        post_state['need_hook'] = False
        print('=== POSTTRACE armed at rip=%#x ===' % uc.reg_read(UC_X86_REG_RIP))
        _ph = uc.hook_add(UC_HOOK_CODE, post_code_hook)
        uc.emu_start(uc.reg_read(UC_X86_REG_RIP), 0, timeout=900*1000000, count=0)
        uc.hook_del(_ph)
        if len(post_state['ring']) >= post_state['max'] and uc.reg_read(UC_X86_REG_RIP) != SENTINEL:
            uc.emu_start(uc.reg_read(UC_X86_REG_RIP), 0, timeout=900*1000000, count=0)
        dump_post_ring()
        print('D6 hits:', [(i,hex(a),rn) for i,a,rn in post_state['d6']])
    # [vA14] run created system threads after DriverEntry returned
    print('=== [vA14] CREATED_THREADS:', [(hex(_s0), hex(_c0), _t0) for _s0, _c0, _t0 in CREATED_THREADS])
    try:
        TSTACK = 0x70000000
        try: uc.mem_map(TSTACK, 0x100000)
        except Exception: pass
        for _ti, (_ts, _tc, _ttag) in (enumerate(CREATED_THREADS) if globals().get('RUN_THREADS') else []):
            if _ts == 0x18001ebc4:
                print('THREAD[%d] start=%#x ctx=%#x SKIP (anti-debug thread)' % (_ti, _ts, _tc)); continue
            _rc_before = read_u32(BASE + 0x25e070)
            _sp0 = TSTACK + 0x100000 - 0x200
            uc.mem_write(_sp0, struct.pack('<Q', SENTINEL + 0x100))
            for _r in (UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_RBP,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15):
                uc.reg_write(_r, 0)
            uc.reg_write(UC_X86_REG_RCX, _tc)
            uc.reg_write(UC_X86_REG_RSP, _sp0)
            try: uc.reg_write(UC_X86_REG_EFLAGS, 0x202)
            except Exception: pass
            print('THREAD[%d] RUN start=%#x ctx=%#x rec_before=%d' % (_ti, _ts, _tc, _rc_before))
            _terr = None
            try:
                uc.emu_start(_ts, 0, timeout=20*1000000, count=2500000)
            except UcError as _te2:
                _terr = str(_te2)
            _rip2 = uc.reg_read(UC_X86_REG_RIP)
            _rc_after = read_u32(BASE + 0x25e070)
            print('THREAD[%d] DONE rip=%#x rva=%#x rec_after=%d err=%s' % (_ti, _rip2, (_rip2 - BASE) if _rip2 >= BASE else -1, _rc_after, _terr))
    except Exception as _te:
        print('THREAD run outer err', _te)
except UcError as e:
    try:
        with open(r'C:\Users\luji\AppData\Local\Temp\opencode\emu_tail_ring.txt','w',encoding='utf-8') as _f:
            for _i, _aa in enumerate([]):
                try:
                    _ins = next(md.disasm(bytes(uc.mem_read(_aa, 16)), _aa))
                    _f.write('%6d %#x (rva %#x): %s %s\n' % (_i, _aa, _aa - BASE, _ins.mnemonic, _ins.op_str))
                except Exception:
                    _f.write('%6d %#x (rva %#x)\n' % (_i, _aa, _aa - BASE))
        print('TAIL RING saved %d insns' % len(tail_ring))
    except Exception as _e2: print('tail save err', _e2)
    rip = uc.reg_read(UC_X86_REG_RIP)
    print('UcError', e, 'rip=%#x rva=%#x' % (rip, rip - BASE))
    dump_regs(uc)
    try:
        for ins in md.disasm(bytes(uc.mem_read(rip, 16)), rip):
            print('    insn: %#x %s %s' % (ins.address, ins.mnemonic, ins.op_str)); break
    except Exception: pass
try:
    open(r'C:\Users\luji\AppData\Local\Temp\opencode\emu_drv_data.bin','wb').write(bytes(uc.mem_read(BASE + 0x250000, 0x1dd80)))
    print('dumped emu_drv_data.bin; reg_count=%d' % read_u32(BASE + 0x25e070))
except Exception as e:
    print('dump drv data err', e)
try:
    print('=== TRACE11 READS (%d unique) ===' % len(phase['p12_reads']))
    for pr in phase['p12_reads'][:6000]:
        print('P12READ rip_rva=%#x reg=%s addr=%#x size=%d val=%#x' % pr)
    print('=== MODBUF READ SUMMARY (tag_n>=18) ===')
    for (tgi, tg, f0, fi), ent in _modbuf_reads.items():
        if tgi >= 18:
            hdr_fields = sorted(x for x in ent[1] if x < 0x100)
            path_lo = min([x for x in ent[2] if x < 0x80], default=None)
            path_hi = max([x for x in ent[2] if x < 0x80], default=None)
            print('MODBUFSUM tgn=%d tag=%s kind=%s idx=%d total=%d hdr=%s pathchars=%d..%d pathcount=%d' % (tgi, tg, f0, fi, ent[0], hdr_fields, path_lo if path_lo is not None else -1, path_hi if path_hi is not None else -1, len(ent[2])))
except Exception as e:
    print('trace11 dump err', e)
try:
    with open(r'C:\Users\luji\AppData\Local\Temp\opencode\emu_tail_ring.txt','w',encoding='utf-8') as _f:
        for _i, _aa in enumerate([]):
            try:
                _ins = next(md.disasm(bytes(uc.mem_read(_aa, 16)), _aa))
                _f.write('%6d %#x (rva %#x): %s %s\n' % (_i, _aa, _aa - BASE, _ins.mnemonic, _ins.op_str))
            except Exception:
                _f.write('%6d %#x (rva %#x)\n' % (_i, _aa, _aa - BASE))
    print('TAIL RING saved %d insns (normal end)' % len(tail_ring))
except Exception as _e2: print('tail save err', _e2)
try:
    _rc = read_u32(BASE + 0x25e070)
    print('=== RECORDS at end: count=%d flag[0x25f07c]=%d ===' % (_rc, uc.mem_read(BASE + 0x25f07c, 1)[0]))
    for _ri in range(min(_rc, 40)):
        _rp = read_u64(BASE + 0x25e080 + _ri * 8)
        _rr = _rp - BASE if _rp > BASE else _rp
        print('REC[%2d] ptr=%#x rva=%#x' % (_ri, _rp, _rr))
    print('K0 cell:', bytes(uc.mem_read(BASE + 0x25f3f8, 32)).hex())
except Exception as _e: print('records dump err', _e)
print('=== 0x193028 API slots at end ===')
for _si in range(40):
    _sa = BASE + 0x193028 + _si*8
    try: _sv = read_u64(_sa)
    except Exception: _sv = -1
    print('SLOT %2d addr=%#x val=%#x' % (_si, 0x193028 + _si*8, _sv))
print('=== BC5A0 summary ===', len(_bc5a0_log), 'unique; total calls', sum(_bc5a0_log.values()))
for (a, r), c in list(_bc5a0_log.items())[-60:]:
    print('BC5A0_SUM addr=%#x -> %#x x%d' % (a, r, c))
print('CPUID_LOG:', sorted((hex(a),hex(b),hex(c),n) for (a,b,c),n in _cpuid_log.items()))
print('done elapsed=%.2fs rip=%#x rva=%#x rax=%#x writes=%d' % (time.time() - t0, uc.reg_read(UC_X86_REG_RIP), uc.reg_read(UC_X86_REG_RIP) - BASE, uc.reg_read(UC_X86_REG_RAX), len(write_hits)))

# [vA6] scan driver image for stored pointers into ext real modules (FLTMGR etc.)
try:
    print('VA6EXT_SCAN start')
    _img = bytes(uc.mem_read(BASE, image_size))
    _ranges = []
    for _mi in range(1, len(REAL_MODS)):
        _mb = MOD_REGION + _mi * MOD_STRIDE
        _sz = REAL_MODS[_mi][2] if REAL_MODS[_mi][2] else MOD_STRIDE
        _ranges.append((_mb, _mb + max(_sz, 0x1000), _mi))
    _hits = []
    for _off in range(0, len(_img) - 7, 8):
        _v = struct.unpack_from('<Q', _img, _off)[0]
        if _v >= MOD_REGION:
            for _lo, _hi, _mi in _ranges:
                if _lo <= _v < _hi:
                    _ent = extstub_by_addr.get(_v)
                    _hits.append((_mi, BASE + _off, _v, _ent[1] if _ent else '?'))
                    break
            if len(_hits) >= 120:
                break
    print('VA6EXT_PTRS hits=%d' % len(_hits))
    for _mi, _loc, _v, _nm in _hits[:120]:
        print('  VA6EXT_PTR mod=%s loc_rva=%#x val=%#x name=%s' % (REAL_MODS[_mi][8] if _mi < len(REAL_MODS) else '?', _loc - BASE, _v, _nm))
except Exception as _e:
    print('VA6EXT_SCAN err', _e)
print('api calls:', api_calls)
if modbase_reads:
    for idx,(cnt,first) in sorted(modbase_reads.items()):
        print('MODBASE read idx=%d name=%s count=%d first=%s' % (idx, REAL_MODS[idx][8] if idx < len(REAL_MODS) else '?', cnt, [(hex(o),sz,hex(r)) for o,sz,r in first]))

if ntreads:
    hdr=[(o,sz,r) for o,sz,r in ntreads if o < 0x3000]
    print('ntreads total', len(ntreads), 'hdr/table count', len(hdr))
    print('  hdr/table:', [(hex(o),sz,hex(r)) for o,sz,r in hdr[:160]])
    seq=[]
    for o,sz,r in ntreads:
        if o >= 0x3000:
            nm=None
            for st,en,n in nt_name_ranges:
                if st <= o < en: nm=n; break
            if nm:
                if seq and seq[-1][0]==nm: seq[-1][1]+=1
                else: seq.append([nm,1])
            else:
                if seq and seq[-1][0]=='?': seq[-1][1]+=1
                else: seq.append(['?',1])
    print('  name-read seq (%d groups):' % len(seq), ' '.join('%s:%d' % (n,c) for n,c in seq[:220]))
if modreads:
    print('modreads total', len(modreads), 'first 60:', [(hex(o),s,hex(r-BASE)) for o,s,r in modreads[:60]])