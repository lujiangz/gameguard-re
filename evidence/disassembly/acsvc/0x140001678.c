// rea decompile_all
// name: FUN_140001678
// address: 0x140001678
// body: available
// range: 0x140001678-0x14000181b inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_140001678(LPCRITICAL_SECTION param_1,undefined4 *param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  undefined1 (*pauVar2) [32];
  undefined1 (*pauVar3) [32];
  undefined8 uVar4;
  undefined1 (*local_res8) [32];
  undefined4 *local_res10;
  
  pauVar2 = (undefined1 (*) [32])FUN_14003c6a0(0x70);
  local_res8 = pauVar2;
  if (pauVar2 == (undefined1 (*) [32])0x0) {
    pauVar2 = (undefined1 (*) [32])0x0;
  }
  else {
    param_3 = 0x70;
    FUN_1400612f0(pauVar2,0,0x70);
    local_res10 = (undefined4 *)(*pauVar2 + 8);
    *(undefined8 *)(*pauVar2 + 0x10) = 0;
    *(undefined8 *)(*pauVar2 + 0x18) = 0;
    *(undefined8 *)pauVar2[1] = 0;
    *(undefined8 *)(pauVar2[1] + 8) = 0xf;
    (*pauVar2)[0x10] = 0;
    *(undefined8 *)(pauVar2[1] + 0x18) = 0;
    *(undefined8 *)pauVar2[2] = 0;
    *(undefined8 *)(pauVar2[2] + 8) = 0;
    *(undefined8 *)(pauVar2[2] + 0x10) = 0xf;
    pauVar2[1][0x18] = 0;
    *(undefined8 *)(pauVar2[2] + 0x18) = 0;
    *(undefined8 *)pauVar2[3] = 0;
    *(undefined8 *)(pauVar2[3] + 8) = 0;
  }
  *(LPCRITICAL_SECTION *)*pauVar2 = param_1;
  *(undefined4 *)(*pauVar2 + 8) = *param_2;
  FUN_140001da8((longlong *)(*pauVar2 + 0x10),(longlong *)(param_2 + 2),param_3);
  *(undefined2 *)(pauVar2[1] + 0x10) = *(undefined2 *)(param_2 + 10);
  FUN_140001da8((longlong *)(pauVar2[1] + 0x18),(longlong *)(param_2 + 0xc),param_3);
  if (pauVar2 != (undefined1 (*) [32])(param_2 + -2)) {
    FUN_140001e20((longlong *)(pauVar2[2] + 0x18),*(longlong **)(param_2 + 0x14),
                  *(longlong *)(param_2 + 0x16) - (longlong)*(longlong **)(param_2 + 0x14) >> 5);
  }
  pauVar3 = CreateThread((LPSECURITY_ATTRIBUTES)0x0,0,FUN_14000184c,pauVar2,0,(LPDWORD)0x0);
  if (pauVar3 == (undefined1 (*) [32])0x0) {
    if (pauVar2 != (undefined1 (*) [32])0x0) {
      local_res8 = pauVar2;
      local_res10 = (undefined4 *)(*pauVar2 + 8);
      FUN_14000202c((longlong *)(pauVar2[2] + 0x18));
      FUN_1400020c4((longlong *)(pauVar2[1] + 0x18));
      FUN_1400020c4((longlong *)(*pauVar2 + 0x10));
      thunk_FUN_14003c6f0(pauVar2);
    }
    uVar4 = 0;
  }
  else {
    local_res8 = pauVar3;
    EnterCriticalSection(param_1);
    puVar1 = *(undefined8 **)&param_1[1].LockCount;
    if (puVar1 == param_1[1].OwningThread) {
      FUN_140002134((longlong *)(param_1 + 1),puVar1,&local_res8);
    }
    else {
      *puVar1 = pauVar3;
      *(longlong *)&param_1[1].LockCount = *(longlong *)&param_1[1].LockCount + 8;
    }
    LeaveCriticalSection(param_1);
    uVar4 = 1;
  }
  return uVar4;
}

