// rea decompile_all
// name: FUN_140023d18
// address: 0x140023d18
// body: available
// range: 0x140023d18-0x14002463b inclusive
// range: 0x14002463d-0x140024641 inclusive
// range: 0x140024643-0x140024647 inclusive
// range: 0x140024649-0x14002464d inclusive
// range: 0x14002464f-0x140024653 inclusive
// range: 0x140024655-0x140024659 inclusive
// range: 0x14002465b-0x14002465f inclusive
// range: 0x140024661-0x140024665 inclusive
// range: 0x140024667-0x14002466e inclusive
// non_contiguous: true
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; A terminal call in this function targets a callee that Ghidra's Non-Returning Functions - Discovered analyzer inferred cannot return, so Ghidra excluded that call's fall-through from the analyzed body and from the pseudocode and facts derived from it. If the callee returns, code reachable only through that fall-through is missing from this result. To compare, analyze a fresh import with REA_GHIDRA_DISABLED_ANALYZERS='Non-Returning Functions - Discovered'.; Ghidra Listing reports a terminal call at 0x140024637 to 0x1400014f0 FUN_1400014f0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x14002463d to 0x1400015a0 FUN_1400015a0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x140024643 to 0x1400014f0 FUN_1400014f0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x140024649 to 0x1400015a0 FUN_1400015a0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x14002464f to 0x1400014f0 FUN_1400014f0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x140024655 to 0x1400015a0 FUN_1400015a0 (external=false, thunk=false, hasNoReturn=true); fallthrough is excluded by Ghidra's flow model. Ghidra's Non-Returning Functions - Discovered analyzer bookmarked this callee as a non-returning function it found; the flag is an analysis inference, not an independent verification that the callee cannot return.; Ghidra Listing reports a terminal call at 0x14002465b to 0x1400014f0 FUN_1400014f0 (external=false, thunk=false, ha
// limitations_truncated: true; decompile-index.json keeps the complete list
// pseudocode: provider-specific; not original source


ulonglong FUN_140023d18(undefined8 param_1,int *param_2,uint param_3,longlong *param_4)

{
  uint uVar1;
  longlong *plVar2;
  code *pcVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined8 ***pppuVar7;
  bool bVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint *puVar13;
  uint *puVar14;
  longlong *plVar15;
  undefined1 *puVar16;
  uint uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  undefined8 ****ppppuVar20;
  uint *puVar21;
  undefined8 ****ppppuVar22;
  undefined8 ****ppppuVar23;
  int local_res10;
  undefined1 auStack_138 [8];
  undefined1 auStack_130 [24];
  uint local_118;
  undefined8 *local_110;
  undefined8 *local_108;
  uint *local_100;
  undefined8 *local_f8;
  uint *local_f0;
  undefined8 *local_e8;
  undefined8 ****local_e0;
  undefined8 uStack_d8;
  ulonglong local_d0;
  ulonglong local_c8;
  undefined8 ****local_c0;
  undefined8 uStack_b8;
  ulonglong local_b0;
  ulonglong local_a8;
  undefined8 ****local_a0;
  undefined8 uStack_98;
  ulonglong local_90;
  ulonglong local_88;
  undefined8 ****local_80;
  undefined8 uStack_78;
  ulonglong local_70;
  ulonglong local_68;
  undefined8 *local_60;
  undefined8 *local_58;
  undefined8 *local_50;
  undefined8 *local_48;
  
  puVar16 = auStack_138;
  local_118 = 0;
  uVar17 = 0;
  if ((param_2 != (int *)0x0) && (3 < param_3)) {
    local_res10 = *param_2;
    if (local_res10 != 0) {
      bVar8 = false;
      uVar17 = param_3 - 4;
      puVar13 = (uint *)(param_2 + 1);
      do {
        puVar9 = (undefined8 *)0x0;
        if (uVar17 < 8) break;
        uVar17 = uVar17 - 8;
        puVar21 = puVar13 + 1;
        local_f0 = puVar21;
        if (uVar17 < *puVar21) break;
        uVar1 = *puVar13;
        puVar14 = puVar13 + 2;
        local_100 = puVar13;
        if (uVar1 == 0) {
          if (*puVar21 < 4) goto LAB_14002452e;
          local_48 = (undefined8 *)FUN_14003c6a0(0x10);
          if (local_48 != (undefined8 *)0x0) {
            uVar1 = *puVar14;
            *local_48 = &PTR_FUN_140089ea8;
            *local_48 = &PTR_FUN_140089f08;
            *(uint *)(local_48 + 1) = uVar1;
            puVar9 = local_48;
          }
          puVar10 = (undefined8 *)param_4[1];
          if (puVar10 == (undefined8 *)param_4[2]) {
            local_e8 = puVar9;
            FUN_140024670(param_4,puVar10,&local_e8);
          }
          else {
            local_e8 = (undefined8 *)0x0;
            *puVar10 = puVar9;
            param_4[1] = param_4[1] + 8;
          }
          puVar14 = (uint *)((ulonglong)*puVar21 + 8 + (longlong)puVar13);
          uVar17 = uVar17 - *puVar21;
          if (local_e8 != (undefined8 *)0x0) {
            (**(code **)*local_e8)(local_e8,1);
          }
        }
        else {
          if (uVar1 == 1) {
            if (0xf < *puVar21) {
              if ((puVar13[3] + *puVar14 <= *puVar21) && (puVar13[5] + puVar13[4] <= *puVar21)) {
                local_c0 = (undefined8 ****)0x0;
                uStack_b8 = 0;
                local_b0 = 0;
                local_a8 = 0;
                FUN_1400239d0(&local_c0,(undefined8 *)((ulonglong)*puVar14 + 8 + (longlong)puVar13),
                              (ulonglong)puVar13[3]);
                local_e0 = (undefined8 ****)0x0;
                uStack_d8 = 0;
                local_d0 = 0;
                local_c8 = 0;
                FUN_1400239d0(&local_e0,
                              (undefined8 *)((ulonglong)puVar13[4] + 8 + (longlong)puVar13),
                              (ulonglong)puVar13[5]);
                puVar9 = (undefined8 *)FUN_14003c6a0(0x48);
                uVar11 = local_b0;
                ppppuVar20 = local_c0;
                ppppuVar22 = local_e0;
                local_50 = puVar9;
                if (puVar9 == (undefined8 *)0x0) {
                  puVar9 = (undefined8 *)0x0;
                }
                else {
                  *puVar9 = &PTR_FUN_140089ea8;
                  *puVar9 = &PTR_FUN_140089ee8;
                  puVar9[1] = 0;
                  puVar9[2] = 0;
                  puVar9[3] = 0;
                  puVar9[4] = 0;
                  ppppuVar23 = &local_c0;
                  if (7 < local_a8) {
                    ppppuVar23 = local_c0;
                  }
                  if (0x7ffffffffffffffe < local_b0) {
                    /* WARNING: Subroutine does not return */
                    FUN_1400015a0();
                  }
                  if (local_b0 < 8) {
                    puVar9[3] = local_b0;
                    puVar9[4] = 7;
                    pppuVar7 = ppppuVar23[1];
                    puVar9[1] = *ppppuVar23;
                    puVar9[2] = pppuVar7;
                  }
                  else {
                    uVar19 = local_b0 | 7;
                    if (uVar19 < 0x7fffffffffffffff) {
                      if (uVar19 < 10) {
                        uVar19 = 10;
                      }
                      if (0x7fffffffffffffff < uVar19 + 1) {
                    /* WARNING: Subroutine does not return */
                        FUN_1400014f0();
                      }
                      uVar18 = (uVar19 + 1) * 2;
                      if (uVar18 == 0) {
                        puVar10 = (undefined8 *)0x0;
                      }
                      else {
                        if (0xfff < uVar18) goto LAB_14002431b;
                        puVar10 = (undefined8 *)FUN_14003c6a0(uVar18);
                      }
                    }
                    else {
                      uVar19 = 0x7ffffffffffffffe;
                      uVar18 = 0xfffffffffffffffe;
LAB_14002431b:
                      puVar10 = (undefined8 *)FUN_140002960(uVar18);
                    }
                    puVar9[1] = puVar10;
                    puVar9[3] = uVar11;
                    puVar9[4] = uVar19;
                    FUN_140061790(puVar10,ppppuVar23,uVar11 * 2 + 2);
                  }
                  uVar11 = local_d0;
                  puVar9[5] = 0;
                  puVar9[6] = 0;
                  puVar9[7] = 0;
                  puVar9[8] = 0;
                  ppppuVar23 = &local_e0;
                  if (7 < local_c8) {
                    ppppuVar23 = ppppuVar22;
                  }
                  if (0x7ffffffffffffffe < local_d0) {
                    /* WARNING: Subroutine does not return */
                    FUN_1400015a0();
                  }
                  if (local_d0 < 8) {
                    puVar9[7] = local_d0;
                    puVar9[8] = 7;
                    uVar4 = *(undefined4 *)((longlong)ppppuVar23 + 4);
                    uVar5 = *(undefined4 *)(ppppuVar23 + 1);
                    uVar6 = *(undefined4 *)((longlong)ppppuVar23 + 0xc);
                    *(undefined4 *)(puVar9 + 5) = *(undefined4 *)ppppuVar23;
                    *(undefined4 *)((longlong)puVar9 + 0x2c) = uVar4;
                    *(undefined4 *)(puVar9 + 6) = uVar5;
                    *(undefined4 *)((longlong)puVar9 + 0x34) = uVar6;
                  }
                  else {
                    uVar19 = local_d0 | 7;
                    if (uVar19 < 0x7fffffffffffffff) {
                      if (uVar19 < 10) {
                        uVar19 = 10;
                      }
                      if (0x7fffffffffffffff < uVar19 + 1) {
                    /* WARNING: Subroutine does not return */
                        FUN_1400014f0();
                      }
                      uVar18 = (uVar19 + 1) * 2;
                      if (uVar18 == 0) {
                        puVar10 = (undefined8 *)0x0;
                      }
                      else {
                        if (0xfff < uVar18) goto LAB_1400243ea;
                        puVar10 = (undefined8 *)FUN_14003c6a0(uVar18);
                      }
                    }
                    else {
                      uVar19 = 0x7ffffffffffffffe;
                      uVar18 = 0xfffffffffffffffe;
LAB_1400243ea:
                      puVar10 = (undefined8 *)FUN_140002960(uVar18);
                    }
                    puVar9[5] = puVar10;
                    puVar9[7] = uVar11;
                    puVar9[8] = uVar19;
                    FUN_140061790(puVar10,ppppuVar23,uVar11 * 2 + 2);
                  }
                  puVar13 = local_100;
                }
                puVar10 = (undefined8 *)param_4[1];
                if (puVar10 == (undefined8 *)param_4[2]) {
                  local_f8 = puVar9;
                  FUN_140024670(param_4,puVar10,&local_f8);
                }
                else {
                  local_f8 = (undefined8 *)0x0;
                  *puVar10 = puVar9;
                  param_4[1] = param_4[1] + 8;
                }
                uVar1 = *local_f0;
                if (local_f8 != (undefined8 *)0x0) {
                  (**(code **)*local_f8)(local_f8,1);
                }
                if (7 < local_c8) {
                  ppppuVar23 = ppppuVar22;
                  if ((0xfff < local_c8 * 2 + 2) &&
                     (ppppuVar23 = (undefined8 ****)ppppuVar22[-1],
                     0x1f < (ulonglong)((longlong)ppppuVar22 + (-8 - (longlong)ppppuVar23)))) {
                    pcVar3 = (code *)swi(0x29);
                    (*pcVar3)(5);
                    pcVar3 = (code *)swi(3);
                    uVar11 = (*pcVar3)();
                    return uVar11;
                  }
                  thunk_FUN_14003c6f0(ppppuVar23);
                }
                local_d0 = 0;
                local_c8 = 7;
                local_e0 = (undefined8 ****)((ulonglong)local_e0 & 0xffffffffffff0000);
                if (7 < local_a8) {
                  ppppuVar22 = ppppuVar20;
                  if ((0xfff < local_a8 * 2 + 2) &&
                     (ppppuVar22 = (undefined8 ****)ppppuVar20[-1],
                     0x1f < (ulonglong)((longlong)ppppuVar20 + (-8 - (longlong)ppppuVar22)))) {
LAB_140024630:
                    pcVar3 = (code *)swi(0x29);
                    (*pcVar3)(5);
                    puVar16 = auStack_130;
LAB_140024637:
                    /* WARNING: Subroutine does not return */
                    *(undefined8 *)(puVar16 + -8) = 0x14002463c;
                    FUN_1400014f0();
                  }
                  thunk_FUN_14003c6f0(ppppuVar22);
                }
                puVar14 = (uint *)((ulonglong)uVar1 + 8 + (longlong)puVar13);
                uVar17 = uVar17 - uVar1;
                local_b0 = 0;
                local_a8 = 7;
                local_c0 = (undefined8 ****)((ulonglong)local_c0 & 0xffffffffffff0000);
                goto LAB_1400245c4;
              }
            }
          }
          else if (uVar1 == 2) {
            if (7 < *puVar21) {
              if (puVar13[3] + *puVar14 <= *puVar21) {
                local_80 = (undefined8 ****)0x0;
                uStack_78 = 0;
                local_70 = 0;
                local_68 = 0;
                FUN_1400239d0(&local_80,(undefined8 *)((longlong)puVar13 + (ulonglong)*puVar14 + 8),
                              (ulonglong)puVar13[3]);
                puVar9 = (undefined8 *)FUN_14003c6a0(0x28);
                uVar19 = local_68;
                uVar11 = local_70;
                ppppuVar22 = local_80;
                local_58 = puVar9;
                if (puVar9 == (undefined8 *)0x0) {
                  puVar9 = (undefined8 *)0x0;
                }
                else {
                  *puVar9 = &PTR_FUN_140089ea8;
                  *puVar9 = &PTR_FUN_140089f28;
                  puVar9[1] = 0;
                  puVar9[2] = 0;
                  puVar9[3] = 0;
                  puVar9[4] = 0;
                  ppppuVar20 = &local_80;
                  if (7 < local_68) {
                    ppppuVar20 = local_80;
                  }
                  if (0x7ffffffffffffffe < local_70) {
                    /* WARNING: Subroutine does not return */
                    FUN_1400015a0();
                  }
                  if (local_70 < 8) {
                    puVar9[3] = local_70;
                    puVar9[4] = 7;
                    uVar4 = *(undefined4 *)((longlong)ppppuVar20 + 4);
                    uVar5 = *(undefined4 *)(ppppuVar20 + 1);
                    uVar6 = *(undefined4 *)((longlong)ppppuVar20 + 0xc);
                    *(undefined4 *)(puVar9 + 1) = *(undefined4 *)ppppuVar20;
                    *(undefined4 *)((longlong)puVar9 + 0xc) = uVar4;
                    *(undefined4 *)(puVar9 + 2) = uVar5;
                    *(undefined4 *)((longlong)puVar9 + 0x14) = uVar6;
                  }
                  else {
                    uVar18 = local_70 | 7;
                    if (uVar18 < 0x7fffffffffffffff) {
                      if (uVar18 < 10) {
                        uVar18 = 10;
                      }
                      if (0x7fffffffffffffff < uVar18 + 1) {
                    /* WARNING: Subroutine does not return */
                        FUN_1400014f0();
                      }
                      uVar12 = (uVar18 + 1) * 2;
                      if (uVar12 == 0) {
                        puVar10 = (undefined8 *)0x0;
                      }
                      else {
                        if (0xfff < uVar12) goto LAB_1400240e1;
                        puVar10 = (undefined8 *)FUN_14003c6a0(uVar12);
                      }
                    }
                    else {
                      uVar18 = 0x7ffffffffffffffe;
                      uVar12 = 0xfffffffffffffffe;
LAB_1400240e1:
                      puVar10 = (undefined8 *)FUN_140002960(uVar12);
                    }
                    puVar9[1] = puVar10;
                    puVar9[3] = uVar11;
                    puVar9[4] = uVar18;
                    FUN_140061790(puVar10,ppppuVar20,uVar11 * 2 + 2);
                  }
                  puVar21 = local_f0;
                }
                puVar10 = (undefined8 *)param_4[1];
                if (puVar10 == (undefined8 *)param_4[2]) {
                  local_108 = puVar9;
                  FUN_140024670(param_4,puVar10,&local_108);
                }
                else {
                  local_108 = (undefined8 *)0x0;
                  *puVar10 = puVar9;
                  param_4[1] = param_4[1] + 8;
                }
                uVar1 = *puVar21;
                if (local_108 != (undefined8 *)0x0) {
                  (**(code **)*local_108)(local_108,1);
                }
                if (7 < uVar19) {
                  ppppuVar20 = ppppuVar22;
                  if ((0xfff < uVar19 * 2 + 2) &&
                     (ppppuVar20 = (undefined8 ****)ppppuVar22[-1],
                     0x1f < (ulonglong)((longlong)ppppuVar22 + (-8 - (longlong)ppppuVar20))))
                  goto LAB_140024630;
                  thunk_FUN_14003c6f0(ppppuVar20);
                }
                puVar14 = (uint *)((longlong)local_100 + (ulonglong)uVar1 + 8);
                uVar17 = uVar17 - uVar1;
                local_70 = 0;
                local_68 = 7;
                local_80 = (undefined8 ****)((ulonglong)local_80 & 0xffffffffffff0000);
                goto LAB_1400245c4;
              }
            }
          }
          else {
            if (uVar1 != 3) goto LAB_1400245c4;
            if (7 < *puVar21) {
              if (puVar13[3] + *puVar14 <= *puVar21) {
                local_a0 = (undefined8 ****)0x0;
                uStack_98 = 0;
                local_90 = 0;
                local_88 = 0;
                FUN_1400239d0(&local_a0,(undefined8 *)((longlong)puVar13 + (ulonglong)*puVar14 + 8),
                              (ulonglong)puVar13[3]);
                puVar9 = (undefined8 *)FUN_14003c6a0(0x28);
                uVar19 = local_88;
                uVar11 = local_90;
                ppppuVar22 = local_a0;
                local_60 = puVar9;
                if (puVar9 == (undefined8 *)0x0) {
                  puVar9 = (undefined8 *)0x0;
                }
                else {
                  *puVar9 = &PTR_FUN_140089ea8;
                  *puVar9 = &PTR_FUN_140089ec8;
                  puVar9[1] = 0;
                  puVar9[2] = 0;
                  puVar9[3] = 0;
                  puVar9[4] = 0;
                  ppppuVar20 = &local_a0;
                  if (7 < local_88) {
                    ppppuVar20 = local_a0;
                  }
                  if (0x7ffffffffffffffe < local_90) {
                    /* WARNING: Subroutine does not return */
                    FUN_1400015a0();
                  }
                  if (local_90 < 8) {
                    puVar9[3] = local_90;
                    puVar9[4] = 7;
                    uVar4 = *(undefined4 *)((longlong)ppppuVar20 + 4);
                    uVar5 = *(undefined4 *)(ppppuVar20 + 1);
                    uVar6 = *(undefined4 *)((longlong)ppppuVar20 + 0xc);
                    *(undefined4 *)(puVar9 + 1) = *(undefined4 *)ppppuVar20;
                    *(undefined4 *)((longlong)puVar9 + 0xc) = uVar4;
                    *(undefined4 *)(puVar9 + 2) = uVar5;
                    *(undefined4 *)((longlong)puVar9 + 0x14) = uVar6;
                  }
                  else {
                    uVar18 = local_90 | 7;
                    if (uVar18 < 0x7fffffffffffffff) {
                      if (uVar18 < 10) {
                        uVar18 = 10;
                      }
                      if (0x7fffffffffffffff < uVar18 + 1) goto LAB_140024637;
                      uVar12 = (uVar18 + 1) * 2;
                      if (uVar12 == 0) {
                        puVar10 = (undefined8 *)0x0;
                      }
                      else {
                        if (0xfff < uVar12) goto LAB_140023ee4;
                        puVar10 = (undefined8 *)FUN_14003c6a0(uVar12);
                      }
                    }
                    else {
                      uVar18 = 0x7ffffffffffffffe;
                      uVar12 = 0xfffffffffffffffe;
LAB_140023ee4:
                      puVar10 = (undefined8 *)FUN_140002960(uVar12);
                    }
                    puVar9[1] = puVar10;
                    puVar9[3] = uVar11;
                    puVar9[4] = uVar18;
                    FUN_140061790(puVar10,ppppuVar20,uVar11 * 2 + 2);
                  }
                  puVar21 = local_f0;
                }
                puVar10 = (undefined8 *)param_4[1];
                if (puVar10 == (undefined8 *)param_4[2]) {
                  local_110 = puVar9;
                  FUN_140024670(param_4,puVar10,&local_110);
                }
                else {
                  local_110 = (undefined8 *)0x0;
                  *puVar10 = puVar9;
                  param_4[1] = param_4[1] + 8;
                }
                uVar1 = *puVar21;
                if (local_110 != (undefined8 *)0x0) {
                  (**(code **)*local_110)(local_110,1);
                }
                if (7 < uVar19) {
                  ppppuVar20 = ppppuVar22;
                  if ((0xfff < uVar19 * 2 + 2) &&
                     (ppppuVar20 = (undefined8 ****)ppppuVar22[-1],
                     0x1f < (ulonglong)((longlong)ppppuVar22 + (-8 - (longlong)ppppuVar20))))
                  goto LAB_140024630;
                  thunk_FUN_14003c6f0(ppppuVar20);
                }
                puVar14 = (uint *)((longlong)local_100 + (ulonglong)uVar1 + 8);
                uVar17 = uVar17 - uVar1;
                local_90 = 0;
                local_88 = 7;
                local_a0 = (undefined8 ****)((ulonglong)local_a0 & 0xffffffffffff0000);
                goto LAB_1400245c4;
              }
            }
          }
LAB_14002452e:
          bVar8 = true;
        }
LAB_1400245c4:
        local_res10 = local_res10 + -1;
        puVar13 = puVar14;
      } while (local_res10 != 0);
      if (bVar8) {
        plVar15 = (longlong *)*param_4;
        plVar2 = (longlong *)param_4[1];
        if (plVar15 != plVar2) {
          do {
            puVar9 = (undefined8 *)*plVar15;
            if (puVar9 != (undefined8 *)0x0) {
              (**(code **)*puVar9)(puVar9,1);
            }
            plVar15 = plVar15 + 1;
          } while (plVar15 != plVar2);
          param_4[1] = *param_4;
        }
        uVar17 = local_118;
        goto LAB_14002460a;
      }
    }
    uVar17 = 1;
  }
LAB_14002460a:
  return (ulonglong)uVar17;
}

