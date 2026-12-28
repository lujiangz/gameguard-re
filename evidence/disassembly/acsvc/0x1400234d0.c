// rea decompile_all
// name: FUN_1400234d0
// address: 0x1400234d0
// body: available
// range: 0x1400234d0-0x14002379a inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Ghidra Listing reports a terminal call at 0x14002379a with no resolved callee; its no-return basis is unknown.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_1400234d0(void)

{
  undefined8 *puVar1;
  code *pcVar2;
  longlong *plVar3;
  longlong lVar4;
  int *piVar5;
  int iVar6;
  DWORD DVar7;
  ulonglong uVar8;
  longlong *lpParameter;
  longlong *plVar9;
  longlong *plVar10;
  undefined8 uVar11;
  longlong *local_res10;
  uint local_res18 [2];
  undefined4 local_res20 [2];
  longlong *local_a8;
  longlong *plStack_a0;
  longlong local_98;
  undefined4 local_90 [2];
  longlong *local_88;
  int *local_80;
  _RTL_CRITICAL_SECTION local_78;
  longlong local_50;
  undefined8 *local_48;
  undefined8 *puStack_40;
  HANDLE local_38;
  
  local_res10 = (longlong *)FUN_14003c6a0(8);
  if (local_res10 == (longlong *)0x0) {
    local_88 = (longlong *)0x0;
  }
  else {
    *local_res10 = 0;
    local_88 = local_res10;
  }
  local_50 = 0;
  local_48 = (undefined8 *)0x0;
  puStack_40 = (undefined8 *)0x0;
  InitializeCriticalSection(&local_78);
  local_38 = CreateEventW((LPSECURITY_ATTRIBUTES)0x0,0,0,(LPCWSTR)0x0);
  iVar6 = FUN_140025140();
  if (iVar6 != 0) {
LAB_140023773:
    while( true ) {
      uVar11 = 0;
      DVar7 = WaitForSingleObject(*(HANDLE *)(DAT_140097ae8 + 0x48),0);
      if (DVar7 == 0) break;
      local_a8 = (longlong *)0x0;
      plStack_a0 = (longlong *)0x0;
      local_98 = 0;
      local_res10 = (longlong *)((ulonglong)local_res10 & 0xffffffff00000000);
      local_90[0] = 0;
      local_res20[0] = 0;
      local_80 = (int *)0x0;
      local_res18[0] = 0;
      iVar6 = FUN_140025478(*local_88,uVar11,(uint *)&local_res10,local_90,local_res20,
                            (longlong *)&local_80,local_res18);
      piVar5 = local_80;
      if (((iVar6 == 0) && ((int)local_res10 == 0)) || ((int)local_res10 != 0)) goto LAB_140023703;
      uVar8 = FUN_140023d18(0,local_80,local_res18[0],(longlong *)&local_a8);
      if (piVar5 != (int *)0x0) {
        FUN_140023ae8(piVar5);
      }
      if ((int)uVar8 == 0) goto LAB_140023703;
      lpParameter = (longlong *)FUN_14003c6a0(0x10);
      *lpParameter = 0;
      lpParameter[1] = 0;
      plVar9 = (longlong *)FUN_14003c6a0(0x18);
      lVar4 = local_98;
      plVar3 = plStack_a0;
      plVar10 = local_a8;
      local_98 = 0;
      plStack_a0 = (longlong *)0x0;
      local_a8 = (longlong *)0x0;
      *plVar9 = (longlong)plVar10;
      plVar9[1] = (longlong)plVar3;
      plVar9[2] = lVar4;
      *lpParameter = (longlong)&local_78;
      lpParameter[1] = (longlong)plVar9;
      plVar10 = CreateThread((LPSECURITY_ATTRIBUTES)0x0,0,FUN_140002a88,lpParameter,0,(LPDWORD)0x0);
      local_res10 = plVar10;
      if (plVar10 == (longlong *)0x0) {
        FUN_140002b04(plVar9);
        thunk_FUN_14003c6f0(plVar9);
        thunk_FUN_14003c6f0(lpParameter);
      }
      else {
        EnterCriticalSection(&local_78);
        if (local_48 == puStack_40) {
          FUN_140002134(&local_50,local_48,&local_res10);
        }
        else {
          *local_48 = plVar10;
          local_48 = local_48 + 1;
        }
        LeaveCriticalSection(&local_78);
      }
      plVar3 = plStack_a0;
      plVar10 = local_a8;
      if (local_a8 != (longlong *)0x0) {
        for (; plVar10 != plVar3; plVar10 = plVar10 + 1) {
          puVar1 = (undefined8 *)*plVar10;
          if (puVar1 != (undefined8 *)0x0) {
            (**(code **)*puVar1)(puVar1,1);
          }
        }
        goto LAB_140023734;
      }
    }
  }
  FUN_1400015b4(&local_78);
  FUN_140023c3c(&local_88);
  return 0;
LAB_140023703:
  plVar3 = plStack_a0;
  plVar10 = local_a8;
  if (local_a8 != (longlong *)0x0) {
    for (; plVar10 != plVar3; plVar10 = plVar10 + 1) {
      puVar1 = (undefined8 *)*plVar10;
      if (puVar1 != (undefined8 *)0x0) {
        (**(code **)*puVar1)(puVar1,1);
      }
    }
LAB_140023734:
    if ((local_98 - (longlong)local_a8 & 0xfffffffffffffff8U) < 0x1000) {
      plVar10 = local_a8;
    }
    else {
      plVar10 = (longlong *)local_a8[-1];
      if (0x1f < (ulonglong)((longlong)local_a8 + (-8 - (longlong)plVar10))) {
        pcVar2 = (code *)swi(0x29);
        (*pcVar2)(5);
        pcVar2 = (code *)swi(3);
        uVar11 = (*pcVar2)();
        return uVar11;
      }
    }
    thunk_FUN_14003c6f0(plVar10);
    local_a8 = (longlong *)0x0;
    plStack_a0 = (longlong *)0x0;
    local_98 = 0;
  }
  goto LAB_140023773;
}

