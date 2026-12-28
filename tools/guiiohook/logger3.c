#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>

extern uint32_t g_ssn;
extern void NtDioHook(void);
extern int atomic_patch16(void *dst16, const unsigned char *src16);

/* Replace the 16-byte prolog without exposing a torn instruction stream.
 * Preferred path: CMPXCHG16B on a 16-byte-aligned ntdll stub.  Fallback for an
 * unaligned stub: suspend the process's other threads while writing. */
static void patch_prolog_safe(unsigned char *q, const unsigned char *patch) {
    if ((((uintptr_t)q) & 0xF) == 0 && atomic_patch16(q, patch)) return;

    HANDLE hThreads[512];
    int nThreads = 0;
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (snap != INVALID_HANDLE_VALUE && Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != tid && nThreads < 512) {
                HANDLE th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (th) {
                    if (SuspendThread(th) != (DWORD)-1) hThreads[nThreads++] = th;
                    else CloseHandle(th);
                }
            }
        } while (Thread32Next(snap, &te));
    }
    for (int i = 0; i < 16; i++) q[i] = patch[i];
    for (int i = 0; i < nThreads; i++) {
        ResumeThread(hThreads[i]);
        CloseHandle(hThreads[i]);
    }
    if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
}

typedef struct {
    uint64_t handle;
    uint64_t event;
    uint64_t apc;
    uint64_t apcctx;
    uint64_t iostatus;
    uint64_t code;
    uint64_t inbuf;
    uint64_t inlen;
    uint64_t outbuf;
    uint64_t outlen;
    uint64_t status;
    uint64_t pad;
} CTX;

extern int __cdecl wsprintfA(char *, const char *, ...);

uint32_t g_ssn = 0;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_inited = 0;
static volatile LONG g_count = 0;
static const LONG g_maxrec = 60000;
static volatile LONG g_dump_in[4096];
static volatile LONG g_dump_out[4096];
static const uint32_t g_dump_max = 0x800000; /* 8 MB */

static const char HEXD[] = "0123456789ABCDEF";

static char *app_bytes(char *p, const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) {
        *p++ = HEXD[(b[i] >> 4) & 0xF];
        *p++ = HEXD[b[i] & 0xF];
    }
    return p;
}

static int ptr_ok(uint64_t ptr, uint64_t len) {
    if (!ptr || !len) return 0;
    if (ptr < 0x10000) return 0;
    uint64_t end = ptr + len;
    if (end < ptr) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t cur = ptr & ~(uint64_t)0xFFF;
    int pages = 0;
    while (cur < end && pages < 256) {
        if (VirtualQuery((LPCVOID)cur, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
        uint64_t next = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= cur) return 0;
        cur = next;
        pages++;
    }
    return cur >= end;
}

static void wr_line(const char *b, int n) {
    if (g_log == INVALID_HANDLE_VALUE || n <= 0) return;
    DWORD wr = 0;
    WriteFile(g_log, b, (DWORD)n, &wr, NULL);
}

static void do_dump(uint32_t code, const char *suffix, uint64_t ptr, uint64_t len) {
    if (len == 0 || len > g_dump_max) return;
    if (!ptr_ok(ptr, len)) return;
    char path[160];
    wsprintfA(path, "C:\\gglab\\ggdump_%u_%04X_%s.bin",
              (unsigned)GetCurrentProcessId(), (unsigned)(code & 0xFFFF), suffix);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    uint64_t off = 0;
    while (off < len) {
        uint32_t chunk = (uint32_t)((len - off) > 0x100000 ? 0x100000 : (len - off));
        DWORD wr = 0;
        if (!WriteFile(h, (const void *)(uintptr_t)(ptr + off), chunk, &wr, NULL)) break;
        off += chunk;
    }
    CloseHandle(h);
}

void hook_pre(CTX *c) {
    if (!g_inited) return;
    LONG n = InterlockedIncrement(&g_count);
    if (n > g_maxrec) return;
    uint32_t code = (uint32_t)c->code;
    uint32_t inlen = (uint32_t)c->inlen;
    uint32_t outlen = (uint32_t)c->outlen;
    char buf[1024];
    char *p = buf;
    p += wsprintfA(p, "PRE pid=%u n=%u tid=%u tick=%u h=%08X code=0x%04X inlen=%u outlen=%u inptr=%08X%08X in=",
                   (unsigned)GetCurrentProcessId(), (unsigned)n, (unsigned)GetCurrentThreadId(), (unsigned)GetTickCount(),
                   (unsigned)(uint32_t)c->handle, (unsigned)code, (unsigned)inlen, (unsigned)outlen,
                   (unsigned)(c->inbuf >> 32), (unsigned)(uint32_t)c->inbuf);
    uint32_t ncopy = inlen;
    if (ncopy > 96) ncopy = 96;
    if (ncopy && ptr_ok(c->inbuf, ncopy)) {
        p = app_bytes(p, (const unsigned char *)(uintptr_t)c->inbuf, (int)ncopy);
    }
    *p++ = '\n';
    EnterCriticalSection(&g_cs);
    wr_line(buf, (int)(p - buf));
    LeaveCriticalSection(&g_cs);
    uint32_t idx = code & 0xFFF;
    if (inlen > 0 && InterlockedCompareExchange(&g_dump_in[idx], 1, 0) == 0) {
        do_dump(code, "in", c->inbuf, inlen);
    }
}

void hook_post(CTX *c, uint32_t status) {
    if (!g_inited) return;
    if (g_count > g_maxrec) return;
    uint32_t code = (uint32_t)c->code;
    uint32_t outlen = (uint32_t)c->outlen;
    uint64_t info = 0;
    if (ptr_ok(c->iostatus, 16)) {
        info = *(volatile uint64_t *)(uintptr_t)(c->iostatus + 8);
    }
    char buf[1024];
    char *p = buf;
    p += wsprintfA(p, "POST pid=%u tid=%u code=0x%04X status=0x%08X info=%u outlen=%u outptr=%08X%08X out=",
                   (unsigned)GetCurrentProcessId(), (unsigned)GetCurrentThreadId(), (unsigned)code,
                   (unsigned)status, (unsigned)(uint32_t)info, (unsigned)outlen,
                   (unsigned)(c->outbuf >> 32), (unsigned)(uint32_t)c->outbuf);
    uint32_t ncopy = outlen;
    if (info > 0 && info < ncopy) ncopy = (uint32_t)info;
    if (ncopy > 128) ncopy = 128;
    if (ncopy && ptr_ok(c->outbuf, ncopy)) {
        p = app_bytes(p, (const unsigned char *)(uintptr_t)c->outbuf, (int)ncopy);
    }
    *p++ = '\n';
    EnterCriticalSection(&g_cs);
    wr_line(buf, (int)(p - buf));
    LeaveCriticalSection(&g_cs);
    uint32_t idx = code & 0xFFF;
    uint64_t realn = (info > 0) ? (info < outlen ? info : outlen) : 0;
    if (realn > 0 && InterlockedCompareExchange(&g_dump_out[idx], 1, 0) == 0) {
        do_dump(code, "out", c->outbuf, realn);
    }
}

static DWORD WINAPI init_thread(LPVOID param) {
    (void)param;
    Sleep(20);
    g_log = CreateFileW(L"C:\\gglab\\guiio2.log", FILE_APPEND_DATA | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    InitializeCriticalSection(&g_cs);
    g_inited = 1;
    {
        wchar_t wpath[600];
        if (GetModuleFileNameW(NULL, wpath, 600) == 0) wpath[0] = 0;
        char b[900];
        int n = wsprintfA(b, "=== guiiohook2 attached pid=%u tid=%u tick=%u image=%ws log=%p ===\n",
                          (unsigned)GetCurrentProcessId(), (unsigned)GetCurrentThreadId(),
                          (unsigned)GetTickCount(), wpath, (void *)g_log);
        EnterCriticalSection(&g_cs);
        wr_line(b, n);
        LeaveCriticalSection(&g_cs);
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *f = (void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    if (!f) {
        char b[160];
        int n = wsprintfA(b, "!!! NtDeviceIoControlFile export not found\n");
        EnterCriticalSection(&g_cs);
        wr_line(b, n);
        LeaveCriticalSection(&g_cs);
        return 0;
    }
    unsigned char *q = (unsigned char *)f;
    uint32_t ssn = 0;
    for (int i = 0; i < 16; i++) {
        if (q[i] == 0xB8) {
            uint32_t v = *(uint32_t *)(q + i + 1);
            if (v > 0 && v < 0x2000) { ssn = v; break; }
        }
    }
    g_ssn = ssn;
    DWORD oldp = 0;
    VirtualProtect(f, 16, PAGE_EXECUTE_READWRITE, &oldp);
    unsigned char patch[16];
    patch[0] = 0xFF; patch[1] = 0x25;
    *(uint32_t *)(patch + 2) = 0;
    *(uint64_t *)(patch + 6) = (uint64_t)(uintptr_t)&NtDioHook;
    patch[14] = 0x90; patch[15] = 0x90;
    patch_prolog_safe(q, patch);
    FlushInstructionCache(GetCurrentProcess(), f, 16);
    DWORD tmp = 0;
    VirtualProtect(f, 16, oldp, &tmp);
    {
        char b[256];
        int n = wsprintfA(b, "=== hooked NtDeviceIoControlFile target=%p hook=%p ssn=0x%X ===\n",
                          f, (void *)&NtDioHook, (unsigned)ssn);
        EnterCriticalSection(&g_cs);
        wr_line(b, n);
        LeaveCriticalSection(&g_cs);
    }
    return 0;
}

static int wcs_contains_ci(const wchar_t *s, const wchar_t *needle) {
    wchar_t a[600]; int i = 0; size_t j = 0;
    while (s[i] && i < 599) { wchar_t c = s[i]; if (c >= 'A' && c <= 'Z') c += 32; a[i] = c; i++; }
    a[i] = 0;
    wchar_t n[64];
    while (needle[j] && j < 63) { wchar_t c = needle[j]; if (c >= 'A' && c <= 'Z') c += 32; n[j] = c; j++; }
    n[j] = 0;
    for (int k = 0; a[k]; k++) { int m = 0; while (n[m] && a[k+m] == n[m]) m++; if (!n[m]) return 1; }
    return 0;
}

static int wcs_prefix_ci(const wchar_t *s, const wchar_t *p) {
    while (*p) {
        wchar_t a = *s++;
        wchar_t b = *p++;
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return 0;
    }
    return 1;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID p) {
    (void)p;
    if (reason == DLL_PROCESS_ATTACH) {
        wchar_t path[600];
        DWORD n = GetModuleFileNameW(NULL, path, 600);
        int match = 0;
        if (n > 0 && n < 600) {
            if (wcs_prefix_ci(path, L"C:\\Program Files\\GameGuard\\")) match = 1;
            else if (wcs_contains_ci(path, L"\\steam")) match = 1;
        }
        if (match) {
            DisableThreadLibraryCalls(h);
            HANDLE t = CreateThread(NULL, 0, init_thread, NULL, 0, NULL);
            if (t) CloseHandle(t);
        }
    }
    return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE h, DWORD reason, LPVOID p) {
    return DllMain(h, reason, p);
}

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}
