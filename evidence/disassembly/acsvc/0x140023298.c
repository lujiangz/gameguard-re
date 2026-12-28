// rea decompile_all
// name: FUN_140023298
// address: 0x140023298
// body: available
// range: 0x140023298-0x140023470 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


void FUN_140023298(void)

{
  LPSERVICE_STATUS p_Var1;
  SOCKET s;
  DWORD DVar2;
  SERVICE_STATUS_HANDLE pSVar3;
  HANDLE pvVar4;
  undefined8 uVar5;
  LPCWSTR pWVar6;
  
  pWVar6 = DAT_140097ae8;
  if (7 < *(ulonglong *)(DAT_140097ae8 + 0xc)) {
    pWVar6 = *(LPCWSTR *)DAT_140097ae8;
  }
  pSVar3 = RegisterServiceCtrlHandlerW(pWVar6,FUN_140023474);
  pWVar6 = DAT_140097ae8;
  *(SERVICE_STATUS_HANDLE *)(DAT_140097ae8 + 0x10) = pSVar3;
  if (pSVar3 == (SERVICE_STATUS_HANDLE)0x0) {
    return;
  }
  p_Var1 = (LPSERVICE_STATUS)(pWVar6 + 0x14);
  pWVar6[0x16] = L'\x02';
  pWVar6[0x17] = L'\0';
  pWVar6[0x18] = L'\0';
  pWVar6[0x19] = L'\0';
  pWVar6[0x1a] = L'\0';
  pWVar6[0x1b] = L'\0';
  pWVar6[0x1c] = L'\0';
  pWVar6[0x1d] = L'\0';
  pWVar6[0x1e] = L'\0';
  pWVar6[0x1f] = L'\0';
  p_Var1->dwServiceType = 0x10;
  SetServiceStatus(pSVar3,p_Var1);
  pvVar4 = CreateEventW((LPSECURITY_ATTRIBUTES)0x0,0,0,(LPCWSTR)0x0);
  *(HANDLE *)(DAT_140097ae8 + 0x24) = pvVar4;
  if (pvVar4 != (HANDLE)0x0) {
    pvVar4 = CreateThread((LPSECURITY_ATTRIBUTES)0x0,0,FUN_1400234d0,(LPVOID)0x0,0,(LPDWORD)0x0);
    pWVar6 = DAT_140097ae8;
    *(HANDLE *)(DAT_140097ae8 + 0x28) = pvVar4;
    if ((pvVar4 != (HANDLE)0x0) &&
       (uVar5 = FUN_140011aec((u_short *)(pWVar6 + 0x2c)), pWVar6 = DAT_140097ae8, (int)uVar5 != 0))
    {
      DVar2 = 0;
      p_Var1 = (LPSERVICE_STATUS)(DAT_140097ae8 + 0x14);
      pWVar6[0x18] = L'\x05';
      pWVar6[0x19] = L'\0';
      pWVar6[0x16] = L'\x04';
      pWVar6[0x17] = L'\0';
      pWVar6[0x1a] = L'\0';
      pWVar6[0x1b] = L'\0';
      pWVar6[0x1c] = L'\0';
      pWVar6[0x1d] = L'\0';
      pWVar6[0x1e] = L'\x01';
      pWVar6[0x1f] = L'\0';
      pSVar3 = *(SERVICE_STATUS_HANDLE *)(pWVar6 + 0x10);
      p_Var1->dwServiceType = 0x10;
      SetServiceStatus(pSVar3,p_Var1);
      WaitForSingleObject(*(HANDLE *)(DAT_140097ae8 + 0x28),0xffffffff);
      pWVar6 = DAT_140097ae8;
      s = *(SOCKET *)(DAT_140097ae8 + 0x40);
      pWVar6[0x44] = L'\x01';
      pWVar6[0x45] = L'\0';
      closesocket(s);
      while (*(int *)(pWVar6 + 0x46) != 0) {
        Sleep(1000);
      }
      if (*(longlong *)(pWVar6 + 0xb8) != 0) {
        SetEvent(*(HANDLE *)(pWVar6 + 0xb4));
        WaitForSingleObject(*(HANDLE *)(pWVar6 + 0xb8),0xffffffff);
        CloseHandle(*(HANDLE *)(pWVar6 + 0xb8));
        pWVar6[0xb8] = L'\0';
        pWVar6[0xb9] = L'\0';
        pWVar6[0xba] = L'\0';
        pWVar6[0xbb] = L'\0';
      }
      CloseHandle(*(HANDLE *)(pWVar6 + 0xb4));
      pWVar6[0xb4] = L'\0';
      pWVar6[0xb5] = L'\0';
      pWVar6[0xb6] = L'\0';
      pWVar6[0xb7] = L'\0';
      goto LAB_140023437;
    }
  }
  DVar2 = GetLastError();
  if (DVar2 == 0) {
    return;
  }
LAB_140023437:
  pWVar6 = DAT_140097ae8;
  p_Var1 = (LPSERVICE_STATUS)(DAT_140097ae8 + 0x14);
  pWVar6[0x16] = L'\x01';
  pWVar6[0x17] = L'\0';
  pWVar6[0x18] = L'\0';
  pWVar6[0x19] = L'\0';
  *(DWORD *)(pWVar6 + 0x1a) = DVar2;
  pWVar6[0x1c] = L'\0';
  pWVar6[0x1d] = L'\0';
  pWVar6[0x1e] = L'\0';
  pWVar6[0x1f] = L'\0';
  pSVar3 = *(SERVICE_STATUS_HANDLE *)(pWVar6 + 0x10);
  p_Var1->dwServiceType = 0x10;
  SetServiceStatus(pSVar3,p_Var1);
  return;
}

