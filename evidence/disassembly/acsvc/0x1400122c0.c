// rea decompile_all
// name: FUN_1400122c0
// address: 0x1400122c0
// body: available
// range: 0x1400122c0-0x140012321 inclusive
// range: 0x14001232d-0x140012346 inclusive
// range: 0x140012352-0x140012370 inclusive
// range: 0x140012373-0x1400123a3 inclusive
// non_contiguous: true
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined4
FUN_1400122c0(longlong param_1,LPVOID param_2,LPCSTR param_3,LPVOID *param_4,int *param_5)

{
  int iVar1;
  undefined8 uVar2;
  LPCSTR pCVar3;
  LPVOID *ppvVar4;
  undefined4 local_res8;
  LPCSTR local_10;
  
  local_res8 = 0;
  if ((((param_1 != 0) && ((int)param_2 != 0)) && (param_3 != (LPCSTR)0x0)) &&
     ((param_4 != (LPVOID *)0x0 && (param_5 != (int *)0x0)))) {
    pCVar3 = param_3;
    ppvVar4 = param_4;
    uVar2 = FUN_1400231e0(param_1,param_2,param_3,param_4);
    local_10 = (LPCSTR)0x0;
    FUN_140023228(&local_10,param_2,pCVar3,ppvVar4);
    pCVar3 = local_10;
    local_10 = (LPCSTR)0x0;
    FUN_1400120f0((int)uVar2,(longlong)pCVar3,param_3,&local_10);
    if (local_10 != (LPCSTR)0x0) {
      *param_4 = local_10;
      iVar1 = lstrlenA(local_10);
      *param_5 = iVar1;
      local_res8 = 1;
    }
  }
  return local_res8;
}

