// rea decompile_all
// name: FUN_140024ca4
// address: 0x140024ca4
// body: available
// range: 0x140024ca4-0x140024d63 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_140024ca4(longlong param_1)

{
  LPCWSTR pWVar1;
  BOOL BVar2;
  DWORD DVar3;
  LPCWSTR lpNewFileName;
  LPCWSTR pWVar4;
  uint uVar5;
  undefined8 uVar6;
  
  uVar6 = 0;
  lpNewFileName = (LPCWSTR)thunk_FUN_14003c6a0(0x20a);
  GetTickCount();
  pWVar1 = (LPCWSTR)(param_1 + 8);
  wsprintfW(lpNewFileName,L"%s_%d");
  pWVar4 = pWVar1;
  if (7 < *(ulonglong *)(param_1 + 0x20)) {
    pWVar4 = *(LPCWSTR *)pWVar1;
  }
  BVar2 = MoveFileW(pWVar4,lpNewFileName);
  pWVar4 = lpNewFileName;
  if (BVar2 == 0) {
    if (*(ulonglong *)(param_1 + 0x20) < 8) {
      pWVar4 = pWVar1;
    }
    else {
      pWVar4 = *(LPCWSTR *)pWVar1;
    }
  }
  BVar2 = DeleteFileW(pWVar4);
  if (BVar2 != 0) {
    uVar5 = 0;
    uVar6 = 1;
    do {
      GetFileAttributesW(pWVar4);
      DVar3 = GetLastError();
      if (DVar3 == 2) break;
      Sleep(100);
      uVar5 = uVar5 + 1;
    } while (uVar5 < 0x32);
  }
  thunk_FUN_14003c6f0(lpNewFileName);
  return uVar6;
}

