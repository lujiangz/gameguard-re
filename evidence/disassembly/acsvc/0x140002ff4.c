// rea decompile_all
// name: FUN_140002ff4
// address: 0x140002ff4
// body: available
// range: 0x140002ff4-0x140003396 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined1 FUN_140002ff4(undefined8 *param_1,longlong *param_2,undefined1 (**param_3) [32])

{
  undefined4 *puVar1;
  undefined8 *puVar2;
  char cVar3;
  int iVar4;
  ulong uVar5;
  HANDLE IcmpHandle;
  undefined1 (*pauVar6) [32];
  char ****ppppcVar7;
  hostent *phVar8;
  undefined8 uVar9;
  longlong *plVar10;
  undefined8 *puVar11;
  undefined4 *puVar12;
  undefined1 (*pauVar13) [32];
  undefined1 (**ppauVar14) [32];
  int iVar15;
  undefined1 uVar16;
  int local_108 [2];
  undefined1 (*local_100) [32];
  undefined8 *local_f8;
  undefined8 *puStack_f0;
  undefined8 *local_e8;
  undefined4 local_e0;
  char ****local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  ulonglong local_c0;
  undefined4 local_b8;
  undefined1 (*local_a8) [32];
  longlong local_a0 [4];
  undefined4 local_80;
  longlong local_78;
  longlong *plStack_70;
  longlong *local_68;
  HANDLE local_58;
  undefined1 (*local_50) [32];
  undefined1 (**local_48) [32];
  longlong local_40;
  
  uVar16 = 0;
  ppauVar14 = param_3;
  IcmpHandle = IcmpCreateFile();
  if (IcmpHandle != (HANDLE)0xffffffffffffffff) {
    local_f8 = (undefined8 *)0x0;
    puStack_f0 = (undefined8 *)0x0;
    local_e8 = (undefined8 *)0x0;
    local_108[0] = 0;
    puVar12 = (undefined4 *)*param_1;
    puVar1 = (undefined4 *)param_1[1];
    puVar11 = local_f8;
    puVar2 = puStack_f0;
    local_58 = IcmpHandle;
    if (puVar12 != puVar1) {
      iVar15 = 0;
      do {
        pauVar13 = (undefined1 (*) [32])0x0;
        local_e0 = *puVar12;
        puVar11 = (undefined8 *)(puVar12 + 2);
        local_d8 = (char ****)0x0;
        uStack_d0 = 0;
        local_c8 = 0;
        local_c0 = 0;
        if (0xf < *(ulonglong *)(puVar12 + 8)) {
          puVar11 = (undefined8 *)*puVar11;
        }
        ppauVar14 = *(undefined1 (***) [32])(puVar12 + 6);
        FUN_140001f98(&local_d8,puVar11,(ulonglong)ppauVar14);
        local_b8 = puVar12[10];
        pauVar6 = (undefined1 (*) [32])FUN_14003c6a0(0x80);
        local_50 = pauVar6;
        if (pauVar6 != (undefined1 (*) [32])0x0) {
          ppauVar14 = (undefined1 (**) [32])0x80;
          FUN_1400612f0(pauVar6,0,0x80);
          local_48 = (undefined1 (**) [32])(*pauVar6 + 0x10);
          *(undefined8 *)(*pauVar6 + 0x18) = 0;
          *(undefined8 *)pauVar6[1] = 0;
          *(undefined8 *)(pauVar6[1] + 8) = 0;
          *(undefined8 *)(pauVar6[1] + 0x10) = 0xf;
          (*pauVar6)[0x18] = 0;
          *(undefined8 *)pauVar6[3] = 0;
          *(undefined8 *)(pauVar6[3] + 8) = 0;
          *(undefined8 *)(pauVar6[3] + 0x10) = 0;
          pauVar13 = pauVar6;
        }
        ppppcVar7 = (char ****)&local_d8;
        if (0xf < local_c0) {
          ppppcVar7 = local_d8;
        }
        local_100 = pauVar13;
        iVar4 = isalpha((int)*(char *)ppppcVar7);
        if (iVar4 == 0) {
          ppppcVar7 = (char ****)&local_d8;
          if (0xf < local_c0) {
            ppppcVar7 = local_d8;
          }
          uVar5 = inet_addr((char *)ppppcVar7);
          *(ulong *)(pauVar13[2] + 8) = uVar5;
          if (uVar5 != 0xffffffff) goto LAB_140003148;
        }
        else {
          ppppcVar7 = (char ****)&local_d8;
          if (0xf < local_c0) {
            ppppcVar7 = local_d8;
          }
          phVar8 = gethostbyname((char *)ppppcVar7);
          if (phVar8 != (hostent *)0x0) {
            *(undefined4 *)(pauVar13[2] + 8) = *(undefined4 *)*phVar8->h_addr_list;
LAB_140003148:
            LOCK();
            local_108[0] = local_108[0] + 1;
            UNLOCK();
            iVar15 = iVar15 + 1;
            *(int *)(*pauVar13 + 4) = iVar15;
            *(int **)(*pauVar13 + 8) = local_108;
            *(HANDLE *)pauVar13[2] = IcmpHandle;
            *(undefined4 *)(pauVar13[2] + 0xc) = 1;
            *(undefined4 *)(pauVar13[2] + 0x18) = 0x3d;
            uVar9 = thunk_FUN_14003c6a0(0x3d);
            *(undefined8 *)(pauVar13[2] + 0x10) = uVar9;
            *(undefined4 *)(*pauVar13 + 0x10) = local_e0;
            FUN_140001da8((longlong *)(*pauVar13 + 0x18),(longlong *)&local_d8,ppauVar14);
            *(undefined4 *)(pauVar13[1] + 0x18) = local_b8;
            *(undefined1 (***) [32])(pauVar13[3] + 0x18) = param_3;
            cVar3 = FUN_140002bc0(pauVar13);
            if (cVar3 == '\0') {
              LOCK();
              local_108[0] = local_108[0] + -1;
              UNLOCK();
            }
            else {
              *(undefined4 *)*pauVar13 = 1;
              if (puStack_f0 == local_e8) {
                ppauVar14 = &local_100;
                FUN_140002134((longlong *)&local_f8,puStack_f0,ppauVar14);
              }
              else {
                *puStack_f0 = pauVar13;
                puStack_f0 = puStack_f0 + 1;
              }
            }
          }
        }
        FUN_1400020c4((longlong *)&local_d8);
        puVar12 = puVar12 + 0xc;
        puVar11 = local_f8;
        puVar2 = puStack_f0;
      } while (puVar12 != puVar1);
    }
    while( true ) {
      local_f8 = puVar11;
      puStack_f0 = puVar2;
      if (local_108[0] == 0) break;
      SleepEx(0xffffffff,1);
      puVar11 = local_f8;
      puVar2 = puStack_f0;
    }
    local_108[0] = 0;
    if (puVar11 != puVar2) {
      do {
        plVar10 = local_a0;
        pauVar13 = (undefined1 (*) [32])*puVar11;
        if (*(int *)*pauVar13 != 4) {
          local_48 = &local_a8;
          local_a0[1] = 0;
          local_a0[2] = 0;
          local_a0[3] = 0xf;
          local_a0[0] = 0;
          local_78 = 0;
          plStack_70 = (longlong *)0x0;
          local_68 = (longlong *)0x0;
          local_a8._0_4_ = *(undefined4 *)((longlong)*pauVar13 + 0x10);
          FUN_140001da8(plVar10,(longlong *)((longlong)*pauVar13 + 0x18),ppauVar14);
          local_80 = *(undefined4 *)(pauVar13[1] + 0x18);
          puVar1 = *(undefined4 **)(pauVar13[3] + 8);
          for (puVar12 = *(undefined4 **)pauVar13[3]; puVar12 != puVar1; puVar12 = puVar12 + 0x14) {
            if (plStack_70 == local_68) {
              plVar10 = &local_78;
              FUN_1400035d0(plVar10,(undefined4 *)plStack_70,puVar12);
            }
            else {
              plVar10 = plStack_70;
              FUN_140003c98((undefined4 *)plStack_70,puVar12);
              plStack_70 = plStack_70 + 10;
            }
          }
          puVar12 = (undefined4 *)param_2[1];
          ppauVar14 = &local_a8;
          if (puVar12 == (undefined4 *)param_2[2]) {
            FUN_1400033a8(param_2,puVar12,(undefined4 *)ppauVar14);
          }
          else {
            FUN_140003808(plVar10,puVar12,(undefined4 *)ppauVar14);
            param_2[1] = param_2[1] + 0x48;
          }
          FUN_14000299c(&local_78);
          local_50 = (undefined1 (*) [32])&local_a8;
          FUN_1400020c4(local_a0);
        }
        thunk_FUN_14003c6f0(*(LPVOID *)(pauVar13[2] + 0x10));
        local_100 = pauVar13;
        FUN_14000299c((longlong *)(pauVar13 + 3));
        local_40 = (longlong)*pauVar13 + 0x10;
        FUN_1400020c4((longlong *)((longlong)*pauVar13 + 0x18));
        thunk_FUN_14003c6f0(pauVar13);
        puVar11 = puVar11 + 1;
      } while (puVar11 != puVar2);
      IcmpHandle = local_58;
    }
    uVar16 = 1;
    FUN_140001bb8((longlong *)&local_f8);
    IcmpCloseHandle(IcmpHandle);
  }
  return uVar16;
}

