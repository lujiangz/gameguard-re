// rea decompile_all
// name: FUN_140024dcc
// address: 0x140024dcc
// body: available
// range: 0x140024dcc-0x14002513f inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


bool FUN_140024dcc(longlong param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  bool bVar3;
  int iVar4;
  DWORD DVar5;
  BOOL BVar6;
  int iVar7;
  int iVar8;
  ulonglong uVar9;
  LPWSTR lpString1;
  LPWSTR pWVar10;
  LPWSTR lpString1_00;
  uint uVar11;
  HANDLE hToken;
  LPCWSTR lpString;
  bool bVar12;
  uint local_res18 [2];
  HANDLE local_res20;
  LPVOID local_2d8;
  longlong local_2d0;
  HANDLE local_2c8;
  _PROCESS_INFORMATION local_2c0;
  _STARTUPINFOW local_2a8;
  undefined1 local_238 [528];
  
  bVar12 = false;
  lpString1 = (LPWSTR)0x0;
  FUN_1400612f0((undefined1 (*) [32])&local_2a8,0,0x68);
  local_2c0.dwProcessId = 0;
  local_2c0.dwThreadId = 0;
  local_2d8 = (LPVOID)0x0;
  local_2d0 = 0;
  local_res18[0] = 0;
  local_res20 = (HANDLE)0x0;
  local_2c8 = (HANDLE)0x0;
  hToken = (HANDLE)0x0;
  bVar3 = false;
  local_2c0.hProcess = (HANDLE)0x0;
  local_2c0.hThread = (HANDLE)0x0;
  iVar4 = WTSEnumerateSessionsW(0,0,1,&local_2d0,local_res18);
  if (iVar4 != 0) {
    uVar9 = 0;
    if (local_res18[0] != 0) {
      do {
        if (*(int *)(local_2d0 + 0x10 + uVar9 * 0x18) == 0) {
          DVar5 = *(DWORD *)(local_2d0 + uVar9 * 0x18);
          if (DVar5 != 0xffffffff) goto LAB_140024e8e;
          break;
        }
        uVar11 = (int)uVar9 + 1;
        uVar9 = (ulonglong)uVar11;
      } while (uVar11 < local_res18[0]);
    }
    DVar5 = WTSGetActiveConsoleSessionId();
LAB_140024e8e:
    iVar4 = WTSQueryUserToken(DVar5,&local_res20);
    if ((iVar4 != 0) &&
       (BVar6 = DuplicateTokenEx(local_res20,0x2000000,(LPSECURITY_ATTRIBUTES)0x0,
                                 SecurityImpersonation,TokenPrimary,&local_2c8), BVar6 != 0)) {
      bVar3 = true;
      hToken = local_2c8;
    }
  }
  if (local_res20 != (HANDLE)0x0) {
    CloseHandle(local_res20);
  }
  if ((bVar3) && (iVar4 = CreateEnvironmentBlock(&local_2d8,hToken,0), iVar4 != 0)) {
    lpString1_00 = (LPCWSTR)0x0;
    lpString = (LPCWSTR)(param_1 + 8);
    if (7 < *(ulonglong *)(param_1 + 0x20)) {
      lpString = *(LPCWSTR *)lpString;
    }
    FUN_1400612f0((undefined1 (*) [32])local_238,0,0x20a);
    if (lpString != (LPCWSTR)0x0) {
      GetModuleFileNameW((HMODULE)0x0,(LPWSTR)local_238,0x104);
      iVar4 = lstrlenW(lpString);
      iVar7 = lstrlenW((LPCWSTR)local_238);
      iVar8 = lstrlenW(L"--run=\"");
      auVar1._8_8_ = 0;
      auVar1._0_8_ = (longlong)(iVar8 + 3 + iVar4 + iVar7) * 2;
      uVar9 = SUB168(ZEXT816(2) * auVar1,0);
      if (SUB168(ZEXT816(2) * auVar1,8) != 0) {
        uVar9 = 0xffffffffffffffff;
      }
      lpString1 = (LPWSTR)thunk_FUN_14003c6a0(uVar9);
      lstrcpyW(lpString1,(LPCWSTR)local_238);
      lstrcatW(lpString1,L" ");
      lstrcatW(lpString1,L"--run=\"");
      lstrcatW(lpString1,lpString);
      lstrcatW(lpString1,L"\"");
    }
    FUN_1400612f0((undefined1 (*) [32])local_238,0,0x20a);
    GetModuleFileNameW((HMODULE)0x0,(LPWSTR)local_238,0x104);
    pWVar10 = StrRStrIW((LPCWSTR)local_238,(LPCWSTR)0x0,L"\\");
    if (pWVar10 != (LPWSTR)0x0) {
      *pWVar10 = L'\0';
      iVar4 = lstrlenW((LPCWSTR)local_238);
      auVar2._8_8_ = 0;
      auVar2._0_8_ = (longlong)(iVar4 + 1);
      uVar9 = SUB168(ZEXT816(2) * auVar2,0);
      if (SUB168(ZEXT816(2) * auVar2,8) != 0) {
        uVar9 = 0xffffffffffffffff;
      }
      lpString1_00 = (LPWSTR)thunk_FUN_14003c6a0(uVar9);
      lstrcpyW(lpString1_00,(LPCWSTR)local_238);
    }
    local_2a8.cb = 0x68;
    local_2a8.wShowWindow = 5;
    local_2a8.dwFlags = 0x81;
    local_2a8.lpDesktop = L"winsta0\\default";
    BVar6 = CreateProcessAsUserW
                      (hToken,(LPCWSTR)0x0,lpString1,(LPSECURITY_ATTRIBUTES)0x0,
                       (LPSECURITY_ATTRIBUTES)0x0,0,0x410,local_2d8,lpString1_00,&local_2a8,
                       &local_2c0);
    bVar12 = BVar6 != 0;
    if (bVar12) {
      CloseHandle(local_2c0.hThread);
      CloseHandle(local_2c0.hProcess);
    }
    if (lpString1_00 != (LPCWSTR)0x0) {
      thunk_FUN_14003c6f0(lpString1_00);
    }
  }
  thunk_FUN_14003c6f0(lpString1);
  if (hToken != (HANDLE)0x0) {
    CloseHandle(hToken);
  }
  if (local_2d8 != (LPVOID)0x0) {
    DestroyEnvironmentBlock();
  }
  return bVar12;
}

