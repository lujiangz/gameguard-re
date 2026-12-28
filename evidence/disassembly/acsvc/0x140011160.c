// rea decompile_all
// name: FUN_140011160
// address: 0x140011160
// body: available
// range: 0x140011160-0x1400112b0 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_140011160(undefined8 param_1,undefined8 param_2,LPCWSTR param_3,undefined8 param_4)

{
  undefined1 auVar1 [16];
  LPWSTR pWVar2;
  LPWSTR pWVar3;
  ulonglong uVar4;
  HWND hwnd;
  wchar_t *lpWSAData;
  int iMaxLength;
  LPCWSTR pWVar5;
  SERVICE_TABLE_ENTRYW local_368;
  undefined8 local_358;
  undefined8 local_350;
  LPWSTR **local_348 [3];
  ulonglong local_330;
  WSADATA local_1c8;
  
  lpWSAData = (wchar_t *)&local_1c8;
  pWVar5 = param_3;
  WSAStartup(0x202,(LPWSADATA)lpWSAData);
  if (param_3 != (LPCWSTR)0x0) {
    lpWSAData = L"--run=\"";
    pWVar2 = StrStrW(param_3,L"--run=\"");
    if (pWVar2 != (LPWSTR)0x0) {
      lpWSAData = (wchar_t *)&DAT_140088110;
      pWVar3 = StrStrW(pWVar2 + 7,L"\"");
      if (pWVar3 != (LPWSTR)0x0) {
        iMaxLength = (int)((longlong)pWVar3 - (longlong)pWVar2 >> 1) + -6;
        auVar1._8_8_ = 0;
        auVar1._0_8_ = (longlong)iMaxLength;
        uVar4 = SUB168(ZEXT816(2) * auVar1,0);
        if (SUB168(ZEXT816(2) * auVar1,8) != 0) {
          uVar4 = 0xffffffffffffffff;
        }
        pWVar3 = (LPWSTR)thunk_FUN_14003c6a0(uVar4);
        lstrcpynW(pWVar3,pWVar2 + 7,iMaxLength);
        hwnd = GetForegroundWindow();
        ShellExecuteW(hwnd,L"runas",pWVar3,(LPCWSTR)0x0,(LPCWSTR)0x0,1);
        thunk_FUN_14003c6f0(pWVar3);
        goto LAB_14001129d;
      }
    }
  }
  FUN_14002379c(local_348);
  DAT_140097ae8 = (LPWSTR **)local_348;
  local_368.lpServiceName = (LPWSTR)local_348;
  if (7 < local_330) {
    local_368.lpServiceName = (LPWSTR)local_348[0];
  }
  local_368.lpServiceProc = FUN_140023298;
  local_358 = 0;
  local_350 = 0;
  StartServiceCtrlDispatcherW(&local_368);
  FUN_1400112b4((longlong *)local_348,lpWSAData,pWVar5,param_4);
LAB_14001129d:
  WSACleanup();
  return 0;
}

