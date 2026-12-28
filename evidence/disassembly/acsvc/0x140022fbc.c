// rea decompile_all
// name: FUN_140022fbc
// address: 0x140022fbc
// body: available
// range: 0x140022fbc-0x1400230cd inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 * FUN_140022fbc(undefined8 *param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong local_res10;
  ulonglong local_50;
  longlong lStack_48;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_28;
  undefined4 local_24;
  
  local_40 = 0x7d801c11;
  local_3c = 0x31c00cbb;
  local_38 = 0x39e1201f;
  local_34 = 0xd7086df1;
  local_30 = 0xfd3c957;
  local_2c = 0x837cbeee;
  local_28 = 0x96243b2;
  local_24 = 0x461d6e24;
  if ((param_2 != 0) && (0x10 < param_3)) {
    uVar2 = param_3;
    lVar3 = param_2;
    puVar1 = (ulonglong *)thunk_FUN_14003c6a0(param_3);
    local_res10 = 0;
    FUN_140001150(uVar2,lVar3,(longlong)&local_40,param_4,param_2,param_3,puVar1,&local_res10);
    local_50 = 0;
    lStack_48 = 0;
    FUN_1400010a0(uVar2,puVar1,param_3 - 0x10,0x10,&local_50);
    if ((local_50 == *(ulonglong *)((longlong)puVar1 + (param_3 - 0x10))) &&
       (lStack_48 == *(longlong *)((longlong)puVar1 + (param_3 - 8)))) {
      *param_1 = puVar1;
      return param_1;
    }
    thunk_FUN_14003c6f0(puVar1);
  }
  *param_1 = 0;
  return param_1;
}

