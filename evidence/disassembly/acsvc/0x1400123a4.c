// rea decompile_all
// name: FUN_1400123a4
// address: 0x1400123a4
// body: available
// range: 0x1400123a4-0x140012bd4 inclusive
// range: 0x140012bdb-0x140012c56 inclusive
// range: 0x140012c58-0x140012c6d inclusive
// non_contiguous: true
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; A terminal call in this function targets a callee that Ghidra's Non-Returning Functions - Discovered analyzer inferred cannot return, so Ghidra excluded that call's fall-through from the analyzed body and from the pseudocode and facts derived from it. If the callee returns, code reachable only through that fall-through is missing from this result. To compare, analyze a fresh import with REA_GHIDRA_DISABLED_ANALYZERS='Non-Returning Functions - Discovered'.; Ghidra Listing reports a terminal call at 0x140012c52 to 0x14003fc30 FUN_14003fc30 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x140012c6d with no resolved callee; its no-return basis is unknown.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


/* WARNING: Removing unreachable block (ram,0x0001400124c8) */
/* WARNING: Removing unreachable block (ram,0x0001400124d3) */
/* WARNING: Removing unreachable block (ram,0x0001400124e6) */

undefined8 FUN_1400123a4(longlong param_1,char *param_2,int param_3,undefined8 *****param_4)

{
  int *piVar1;
  char cVar2;
  code *pcVar3;
  longlong lVar4;
  size_t sVar5;
  char *pcVar6;
  char *pcVar7;
  int *******pppppppiVar8;
  longlong *plVar9;
  undefined8 uVar10;
  int iVar11;
  LPVOID pvVar12;
  longlong *plVar13;
  longlong *plVar14;
  undefined1 *puVar15;
  ushort uVar16;
  undefined1 auStack_2c8 [8];
  undefined1 auStack_2c0 [24];
  undefined4 local_2a8;
  undefined1 *local_2a0;
  longlong local_298;
  LPVOID local_290;
  undefined8 uStack_288;
  undefined8 local_280;
  ulonglong local_278;
  LPVOID local_270;
  undefined8 uStack_268;
  undefined8 local_260;
  ulonglong local_258;
  LPVOID local_250;
  undefined8 uStack_248;
  undefined8 local_240;
  ulonglong local_238;
  LPVOID local_230;
  undefined8 uStack_228;
  undefined8 local_220;
  ulonglong local_218;
  longlong local_210 [4];
  longlong *local_1f0;
  longlong *local_1e8;
  undefined4 local_1d8 [2];
  longlong local_1d0 [4];
  ushort local_1b0;
  longlong local_1a8 [5];
  undefined8 *local_180;
  undefined8 *local_178;
  ulonglong local_168;
  ulonglong local_160;
  ulonglong local_158;
  ulonglong local_150;
  longlong *local_148;
  int *******local_140 [2];
  longlong local_130;
  longlong *local_128;
  undefined8 local_120;
  undefined8 uStack_118;
  longlong *local_100;
  longlong *local_f8;
  longlong local_e0 [4];
  longlong local_c0 [11];
  longlong local_68 [7];
  undefined8 local_30;
  
  local_2a8 = 0;
  if (param_2 == (char *)0x0) {
    return 0;
  }
  if (param_3 == 0) {
    return 0;
  }
  plVar9 = local_68;
  local_30 = 0;
  sVar5 = strlen(param_2);
  local_1e8 = (longlong *)FUN_14003c6a0(0x28);
  if (local_1e8 == (longlong *)0x0) {
    local_1e8 = (longlong *)0x0;
  }
  else {
    *local_1e8 = 0;
    local_1e8[1] = 0;
    *(undefined4 *)(local_1e8 + 1) = 1;
    *(undefined4 *)((longlong)local_1e8 + 0xc) = 1;
    *local_1e8 = (longlong)&PTR_FUN_140089cb8;
    local_1e8[2] = (longlong)&PTR_FUN_140089ca8;
    local_1e8[2] = (longlong)&PTR_FUN_140089cd8;
    local_1e8[3] = (longlong)param_2;
    local_1e8[4] = (longlong)(param_2 + sVar5);
  }
  local_1f0 = local_1e8 + 2;
  uStack_118 = 0;
  local_120 = 0;
  local_2a8 = 0;
  FUN_140013440(&local_2a0,(wchar_t *)&local_1f0,plVar9,param_4);
  plVar14 = local_1e8;
  if (local_1e8 != (longlong *)0x0) {
    LOCK();
    plVar13 = local_1e8 + 1;
    lVar4 = *plVar13;
    *(int *)plVar13 = (int)*plVar13 + -1;
    UNLOCK();
    if ((int)lVar4 == 1) {
      (**(code **)*local_1e8)(local_1e8);
      LOCK();
      piVar1 = (int *)((longlong)plVar14 + 0xc);
      iVar11 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar11 == 1) {
        (**(code **)(*plVar14 + 8))(plVar14);
      }
    }
  }
  uStack_228 = 0;
  local_220 = 3;
  local_218 = 0xf;
  local_230 = (LPVOID)0x646d63;
  pcVar6 = (char *)FUN_1400136a8((char *)&local_2a0,&local_230,plVar9,param_4);
  FUN_1400132e4(pcVar6,(longlong *)local_140,plVar9,param_4);
  if (0xf < local_218) {
    local_168 = local_218 + 1;
    if (local_168 < 0x1000) {
      pvVar12 = local_230;
    }
    else {
      local_168 = local_218 + 0x28;
      pvVar12 = *(LPVOID *)((longlong)local_230 + -8);
      if (0x1f < (ulonglong)((longlong)local_230 + (-8 - (longlong)pvVar12))) {
        pcVar3 = (code *)swi(0x29);
        pcVar6 = (char *)(*pcVar3)(5);
        puVar15 = auStack_2c0;
        goto LAB_140012c00;
      }
    }
    thunk_FUN_14003c6f0(pvVar12);
  }
  local_220 = 0;
  local_218 = 0xf;
  local_230 = (LPVOID)((ulonglong)local_230 & 0xffffffffffffff00);
  local_210[2] = 0xd;
  local_210[3] = 0xf;
  local_210[0] = 0x6b6361626c6c6163;
  local_210[1] = 0x74736f685f;
  pcVar6 = (char *)FUN_1400136a8((char *)&local_2a0,local_210,plVar9,param_4);
  FUN_1400132e4(pcVar6,local_c0,plVar9,param_4);
  FUN_1400020c4(local_210);
  local_280 = 0xd;
  local_278 = 0xf;
  local_290 = (LPVOID)0x6b6361626c6c6163;
  uStack_288 = 0x74726f705f;
  pcVar6 = (char *)FUN_1400136a8((char *)&local_2a0,&local_290,plVar9,param_4);
  puVar15 = auStack_2c8;
  cVar2 = *pcVar6;
  if (cVar2 == '\x04') {
    uVar16 = (ushort)(byte)pcVar6[8];
  }
  else if (cVar2 == '\x05') {
    uVar16 = *(ushort *)(pcVar6 + 8);
  }
  else if (cVar2 == '\x06') {
    uVar16 = *(ushort *)(pcVar6 + 8);
  }
  else {
    if (cVar2 != '\a') {
LAB_140012c00:
      *(undefined8 *)(puVar15 + -8) = 0x140012c08;
      pcVar6 = FUN_14000904c(pcVar6);
      *(undefined8 *)(puVar15 + -8) = 0x140012c15;
      plVar9 = FUN_140007b74((undefined8 *)(puVar15 + 0x78),pcVar6);
      *(undefined8 *)(puVar15 + -8) = 0x140012c2d;
      plVar9 = FUN_1400068e8((longlong *)(puVar15 + 0x1a8),
                             (longlong *)"type must be number, but is ",plVar9,param_4);
      *(undefined8 *)(puVar15 + -8) = 0x140012c43;
      FUN_1400048a4((undefined8 *)(puVar15 + 0x228),0x12e,plVar9);
                    /* WARNING: Subroutine does not return */
      *(undefined8 *)(puVar15 + -8) = 0x140012c57;
      FUN_14003fc30((longlong *)(puVar15 + 0x228),&DAT_140091c98);
    }
    uVar16 = (ushort)(int)*(double *)(pcVar6 + 8);
  }
  if (0xf < local_278) {
    local_160 = local_278 + 1;
    if (local_160 < 0x1000) {
      pvVar12 = local_290;
LAB_1400127c8:
      thunk_FUN_14003c6f0(pvVar12);
      goto LAB_1400127cd;
    }
    local_160 = local_278 + 0x28;
    pvVar12 = *(LPVOID *)((longlong)local_290 + -8);
    if ((ulonglong)((longlong)local_290 + (-8 - (longlong)pvVar12)) < 0x20) goto LAB_1400127c8;
    pcVar3 = (code *)swi(0x29);
    (*pcVar3)(5);
LAB_140012c5f:
    pcVar3 = (code *)swi(0x29);
    (*pcVar3)(5);
LAB_140012c66:
    pcVar3 = (code *)swi(0x29);
    (*pcVar3)(5);
    pcVar3 = (code *)swi(3);
    uVar10 = (*pcVar3)();
    return uVar10;
  }
LAB_1400127cd:
  local_280 = 0;
  local_278 = 0xf;
  local_290 = (LPVOID)((ulonglong)local_290 & 0xffffffffffffff00);
  local_260 = 0xd;
  local_258 = 0xf;
  local_270 = (LPVOID)0x6b6361626c6c6163;
  uStack_268 = 0x687461705f;
  pcVar7 = (char *)FUN_1400136a8((char *)&local_2a0,&local_270,pcVar6,param_4);
  FUN_1400132e4(pcVar7,local_e0,pcVar6,param_4);
  if (0xf < local_258) {
    local_158 = local_258 + 1;
    if (local_158 < 0x1000) {
      pvVar12 = local_270;
    }
    else {
      local_158 = local_258 + 0x28;
      pvVar12 = *(LPVOID *)((longlong)local_270 + -8);
      if (0x1f < (ulonglong)((longlong)local_270 + (-8 - (longlong)pvVar12))) goto LAB_140012c5f;
    }
    thunk_FUN_14003c6f0(pvVar12);
  }
  local_260 = 0;
  local_258 = 0xf;
  local_270 = (LPVOID)((ulonglong)local_270 & 0xffffffffffffff00);
  local_240 = 9;
  local_238 = 0xf;
  local_250 = (LPVOID)0x73696c5f74736f68;
  uStack_248 = 0x74;
  pcVar7 = (char *)FUN_1400136a8((char *)&local_2a0,&local_250,pcVar6,param_4);
  FUN_140013384(pcVar7,&local_100,pcVar6,param_4);
  if (0xf < local_238) {
    local_150 = local_238 + 1;
    if (local_150 < 0x1000) {
      pvVar12 = local_250;
    }
    else {
      local_150 = local_238 + 0x28;
      pvVar12 = *(LPVOID *)((longlong)local_250 + -8);
      if (0x1f < (ulonglong)((longlong)local_250 + (-8 - (longlong)pvVar12))) goto LAB_140012c66;
    }
    thunk_FUN_14003c6f0(pvVar12);
  }
  local_240 = 0;
  local_238 = 0xf;
  local_250 = (LPVOID)((ulonglong)local_250 & 0xffffffffffffff00);
  local_1d0[1] = 0;
  local_1d0[2] = 0;
  local_1d0[3] = 0xf;
  local_1d0[0] = 0;
  local_1a8[1] = 0;
  local_1a8[2] = 0;
  local_1a8[3] = 0xf;
  local_1a8[0] = 0;
  local_1a8[4] = 0;
  local_180 = (undefined8 *)0x0;
  local_178 = (undefined8 *)0x0;
  pppppppiVar8 = (int *******)local_140;
  if ((longlong *)0xf < local_128) {
    pppppppiVar8 = local_140[0];
  }
  if ((local_130 != 4) || (*(int *)pppppppiVar8 != 0x676e6970)) {
    pppppppiVar8 = (int *******)local_140;
    if ((longlong *)0xf < local_128) {
      pppppppiVar8 = local_140[0];
    }
    if (local_130 != 5) goto LAB_140012b58;
    iVar11 = *(int *)pppppppiVar8 + -0x63617274;
    if (iVar11 == 0) {
      iVar11 = *(byte *)((longlong)pppppppiVar8 + 4) - 0x65;
    }
    if (iVar11 != 0) goto LAB_140012b58;
  }
  pppppppiVar8 = (int *******)local_140;
  if ((longlong *)0xf < local_128) {
    pppppppiVar8 = local_140[0];
  }
  if ((local_130 != 4) || (local_1d8[0] = 0, *(int *)pppppppiVar8 != 0x676e6970)) {
    local_1d8[0] = 1;
  }
  FUN_140001da8(local_1d0,local_c0,local_128);
  local_1b0 = uVar16;
  FUN_140001da8(local_1a8,local_e0,local_128);
  plVar9 = local_128;
  for (plVar14 = local_100; local_148 = plVar14, plVar14 != local_f8; plVar14 = plVar14 + 4) {
    if (local_180 == local_178) {
      plVar9 = plVar14;
      FUN_14001409c(local_1a8 + 4,local_180,plVar14);
    }
    else {
      *local_180 = 0;
      local_180[1] = 0;
      local_180[2] = 0;
      local_180[3] = 0;
      if ((ulonglong)plVar14[3] < 0x10) {
        plVar13 = plVar14;
      }
      else {
        plVar13 = (longlong *)*plVar14;
      }
      plVar9 = (longlong *)plVar14[2];
      FUN_140001f98(local_180,plVar13,(ulonglong)plVar9);
      local_180 = local_180 + 4;
    }
  }
  FUN_140001678((LPCRITICAL_SECTION)(param_1 + 0x38),local_1d8,plVar9);
LAB_140012b58:
  FUN_14000202c(local_1a8 + 4);
  FUN_1400020c4(local_1a8);
  FUN_1400020c4(local_1d0);
  FUN_14000202c((longlong *)&local_100);
  FUN_1400020c4(local_e0);
  FUN_1400020c4(local_c0);
  FUN_1400020c4((longlong *)local_140);
  FUN_1400090a4((char *)&local_2a0);
  FUN_14000805c(&local_298,(char)local_2a0);
  return 1;
}

