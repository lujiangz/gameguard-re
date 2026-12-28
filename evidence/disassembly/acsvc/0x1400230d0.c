// rea decompile_all
// name: FUN_1400230d0
// address: 0x1400230d0
// body: available
// range: 0x1400230d0-0x1400231db inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 * FUN_1400230d0(undefined8 *param_1,LPVOID param_2,LPCWSTR param_3,LPVOID *param_4)

{
  LPVOID pvVar1;
  bool bVar2;
  LSTATUS LVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  LPVOID pvVar6;
  uint uVar7;
  LPVOID local_res10;
  uint local_res20 [2];
  HKEY local_40;
  LPVOID local_38 [2];
  
  pvVar6 = (LPVOID)0x0;
  uVar7 = 0;
  *param_1 = 0;
  bVar2 = false;
  local_40 = (HKEY)0x0;
  local_res10 = param_2;
  LVar3 = RegOpenKeyW((HKEY)0xffffffff80000002,L"SOFTWARE\\Gameguard",&local_40);
  if (LVar3 == 0) {
    local_res10 = (LPVOID)((ulonglong)local_res10 & 0xffffffff00000000);
    local_res20[0] = 0;
    local_38[0] = (LPVOID)0x0;
    param_4 = local_38;
    uVar4 = FUN_140023b8c(local_40,param_3,(DWORD *)&local_res10,param_4,local_res20);
    if (((int)uVar4 != 0) && ((int)local_res10 == 3)) {
      bVar2 = true;
      pvVar6 = local_38[0];
      uVar7 = local_res20[0];
    }
  }
  if (local_40 != (HKEY)0x0) {
    RegCloseKey(local_40);
  }
  if (bVar2) {
    puVar5 = FUN_140022fbc(&local_res10,(longlong)pvVar6,(ulonglong)uVar7,(ulonglong)param_4);
    if (param_1 != puVar5) {
      uVar4 = *puVar5;
      *puVar5 = 0;
      pvVar1 = (LPVOID)*param_1;
      *param_1 = uVar4;
      if (pvVar1 != (LPVOID)0x0) {
        thunk_FUN_14003c6f0(pvVar1);
      }
    }
    if (local_res10 != (LPVOID)0x0) {
      thunk_FUN_14003c6f0(local_res10);
    }
  }
  if (pvVar6 != (LPVOID)0x0) {
    FUN_140023ae8(pvVar6);
  }
  return param_1;
}

