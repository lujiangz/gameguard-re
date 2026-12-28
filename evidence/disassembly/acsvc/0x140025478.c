// rea decompile_all
// name: FUN_140025478
// address: 0x140025478
// body: available
// range: 0x140025478-0x140025708 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


int FUN_140025478(longlong param_1,undefined8 param_2,uint *param_3,undefined4 *param_4,
                 undefined4 *param_5,longlong *param_6,uint *param_7)

{
  HANDLE hHandle;
  bool bVar1;
  uint uVar2;
  DWORD DVar3;
  undefined8 uVar4;
  LPVOID pvVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint local_res8;
  uint local_res10;
  int local_88;
  uint local_84;
  HANDLE local_80;
  uint local_78;
  undefined4 local_74;
  undefined4 local_70;
  int local_6c;
  uint local_68;
  undefined4 local_60;
  undefined4 local_5c;
  uint local_58;
  
  local_78 = 0;
  iVar8 = 0;
  uVar9 = 0;
  if ((param_1 != 0) && (param_6 != (longlong *)0x0)) {
    hHandle = *(HANDLE *)(param_1 + 0x18);
    local_74 = 0;
    uVar10 = 0;
    local_70 = 0;
    pvVar5 = (LPVOID)0x0;
    local_res10 = 0;
    local_res8 = 0;
    local_6c = 0;
    local_84 = 0;
    local_68 = 0;
    if (hHandle != (HANDLE)0x0) {
      WaitForSingleObject(hHandle,0xffffffff);
    }
    local_68 = (uint)(hHandle != (HANDLE)0x0);
    if (*(int *)(param_1 + 0x20) != 0) {
      EnterCriticalSection((LPCRITICAL_SECTION)(param_1 + 0x28));
      local_6c = 1;
    }
    do {
      bVar1 = false;
      local_80 = (HANDLE)0x0;
      local_88 = 0;
      uVar9 = 0;
      uVar4 = FUN_14002539c(param_1,(longlong *)&local_80,&local_88);
      if (((int)uVar4 != 0) &&
         ((DVar3 = WaitForSingleObject(local_80,100), DVar3 == 0 || (DVar3 == 0x102)))) {
        bVar1 = true;
        uVar9 = (uint)(DVar3 == 0x102);
      }
      if (local_88 != 0) {
        CloseHandle(local_80);
      }
      if ((!bVar1) || (uVar9 != 0)) goto LAB_1400256b3;
      uVar4 = FUN_14002570c((int *)(param_1 + 0x50),0,4,(undefined8 *)&local_78,4);
      uVar2 = local_78;
      if ((int)uVar4 == 0) goto LAB_1400256b3;
      uVar6 = 4;
      if ((local_78 & 1) == 0) {
        if (pvVar5 != (LPVOID)0x0) goto LAB_1400255fd;
      }
      else {
        uVar4 = FUN_14002570c((int *)(param_1 + 0x50),4,0xc,(undefined8 *)&local_60,0xc);
        uVar10 = local_58;
        if (((int)uVar4 == 0) ||
           (pvVar5 = (LPVOID)FUN_140023ac0((ulonglong)local_58), pvVar5 == (LPVOID)0x0))
        goto LAB_1400256b3;
        uVar6 = 0x10;
        local_74 = local_60;
        local_70 = local_5c;
        local_res10 = uVar10;
        local_res8 = uVar10;
LAB_1400255fd:
        if (local_res10 != 0) {
          uVar7 = *(int *)(param_1 + 0x68) - uVar6;
          if (local_res10 <= uVar7) {
            uVar7 = local_res10;
          }
          uVar4 = FUN_14002570c((int *)(param_1 + 0x50),uVar6,uVar7,
                                (undefined8 *)((ulonglong)local_84 + (longlong)pvVar5),local_res8);
          if ((int)uVar4 == 0) goto LAB_1400256b3;
          local_res10 = local_res10 - uVar7;
          local_res8 = local_res8 - uVar7;
          local_84 = local_84 + uVar7;
        }
      }
      local_80 = (HANDLE)0x0;
      local_88 = 0;
      uVar4 = FUN_140025408(param_1,(longlong *)&local_80,&local_88);
      if ((int)uVar4 != 0) {
        SetEvent(local_80);
      }
      if (local_88 != 0) {
        CloseHandle(local_80);
      }
    } while ((uVar2 & 2) == 0);
    *param_6 = (longlong)pvVar5;
    if (param_4 != (undefined4 *)0x0) {
      *param_4 = local_74;
    }
    if (param_7 != (uint *)0x0) {
      *param_7 = uVar10;
    }
    if (param_5 != (undefined4 *)0x0) {
      *param_5 = local_70;
    }
    iVar8 = 1;
LAB_1400256b3:
    if (local_6c != 0) {
      LeaveCriticalSection((LPCRITICAL_SECTION)(param_1 + 0x28));
    }
    if ((local_68 != 0) && (*(HANDLE *)(param_1 + 0x18) != (HANDLE)0x0)) {
      ReleaseMutex(*(HANDLE *)(param_1 + 0x18));
    }
    if ((iVar8 == 0) && (pvVar5 != (LPVOID)0x0)) {
      FUN_140023ae8(pvVar5);
    }
  }
  if (param_3 != (uint *)0x0) {
    *param_3 = uVar9;
  }
  return iVar8;
}

