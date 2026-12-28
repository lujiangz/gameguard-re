// rea decompile_all
// name: FUN_140012c70
// address: 0x140012c70
// body: available
// range: 0x140012c70-0x1400132e1 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Ghidra Listing reports a terminal call at 0x1400132e1 with no resolved callee; its no-return basis is unknown.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

undefined8 FUN_140012c70(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 uVar1;
  code *pcVar2;
  bool bVar3;
  undefined1 (*_Buf2) [16];
  LPCSTR pCVar4;
  bool bVar5;
  int iVar6;
  undefined4 uVar7;
  int iVar8;
  uint uVar9;
  LPCSTR pCVar10;
  undefined1 (*pauVar11) [16];
  undefined8 *puVar12;
  size_t sVar13;
  LPCSTR lpString;
  char *pcVar14;
  undefined8 uVar15;
  undefined8 ****ppppuVar16;
  char *pcVar17;
  undefined4 uVar18;
  undefined *puVar19;
  undefined1 (*_Str) [16];
  ulonglong uVar20;
  longlong *plVar21;
  undefined8 *****pppppuVar22;
  undefined1 (*local_res8) [16];
  int local_res10 [2];
  undefined1 (*local_res18) [16];
  LPCSTR local_res20;
  undefined1 in_stack_ffffffffffffee40;
  undefined8 ****local_11b8;
  undefined8 uStack_11b0;
  longlong local_11a8;
  ulonglong local_11a0;
  LPCSTR local_1198;
  LPCSTR local_1190;
  undefined1 (*local_1188) [16];
  LPCSTR local_1180;
  undefined8 *local_1178;
  undefined8 ****local_1170 [5];
  longlong local_1148;
  undefined8 local_1140;
  undefined8 local_1098;
  ulonglong local_1088;
  undefined8 local_1078;
  char local_1056;
  undefined8 local_1048 [512];
  undefined8 uStack_48;
  
  uStack_48 = 0x140012c8f;
  local_res8 = (undefined1 (*) [16])0x0;
  local_res18 = (undefined1 (*) [16])((ulonglong)local_res18 & 0xffffffff00000000);
  local_1198 = (LPCSTR)thunk_FUN_14003c6a0(0x100);
  pCVar10 = (LPCSTR)thunk_FUN_14003c6a0(0x100);
  local_1180 = pCVar10;
  local_1190 = (LPCSTR)thunk_FUN_14003c6a0(0x100);
  bVar3 = true;
  *(int *)(*param_1 + 0x34) = *(int *)(*param_1 + 0x34) + 1;
  plVar21 = (longlong *)(*param_1 + 8);
  if (0xf < *(ulonglong *)(*param_1 + 0x20)) {
    plVar21 = (longlong *)*plVar21;
  }
  FUN_140025810(local_1198,0x140088510,plVar21,param_4);
  plVar21 = (longlong *)(*param_1 + 8);
  if (0xf < *(ulonglong *)(*param_1 + 0x20)) {
    plVar21 = (longlong *)*plVar21;
  }
  FUN_140025810(pCVar10,0x140088528,plVar21,param_4);
  plVar21 = (longlong *)(*param_1 + 8);
  if (0xf < *(ulonglong *)(*param_1 + 0x20)) {
    plVar21 = (longlong *)*plVar21;
  }
  FUN_140025810(local_1190,0x140088540,plVar21,param_4);
  iVar6 = FUN_140006458(param_1[1],2,&local_res8,(int *)&local_res18);
  _Buf2 = local_res8;
  if (iVar6 == 0) goto LAB_14001327d;
  pCVar10 = (LPCSTR)0x0;
  local_res20 = (LPCSTR)0x0;
  local_res10[0] = 0;
  pcVar14 = (char *)(*param_1 + 0xf0);
  if (0xf < *(ulonglong *)(*param_1 + 0x108)) {
    pcVar14 = *(char **)pcVar14;
  }
  if (((local_res8 == (undefined1 (*) [16])0x0) || (pcVar14 == (char *)0x0)) ||
     (pauVar11 = FUN_14003fd20(local_res8,(undefined1 (*) [16])"Origin: "),
     pauVar11 == (undefined1 (*) [16])0x0)) {
LAB_140013231:
    FUN_140012208("403 Forbidden",(char *)0x0,&local_res20,local_res10);
    pCVar10 = local_res20;
  }
  else {
    _Str = (undefined1 (*) [16])(*pauVar11 + 8);
    pauVar11 = FUN_14003fd20(_Str,(undefined1 (*) [16])&DAT_140086c24);
    local_1188 = pauVar11;
    if (pauVar11 == (undefined1 (*) [16])0x0) goto LAB_140013231;
    local_res8 = (undefined1 (*) [16])CONCAT71(local_res8._1_7_,(*pauVar11)[0]);
    (*pauVar11)[0] = 0;
    local_11b8 = (undefined8 ****)0x0;
    uStack_11b0 = 0;
    local_11a8 = 0;
    local_11a0 = 0;
    puVar12 = (undefined8 *)strlen((char *)_Str);
    FUN_140007fbc(&local_11b8,(undefined8 *)_Str,(ulonglong)puVar12);
    FUN_1400078b4((longlong *)&local_1178,pcVar14,puVar12);
    ppppuVar16 = &local_11b8;
    if (0xf < local_11a0) {
      ppppuVar16 = local_11b8;
    }
    if (local_1178 == (undefined8 *)0x0) {
LAB_1400131c3:
      (*pauVar11)[0] = local_res8._0_1_;
      FUN_140007830((longlong *)&local_1178);
      if (0xf < local_11a0) {
        if (local_11a0 + 1 < 0x1000) {
          ppppuVar16 = local_11b8;
        }
        else {
          if (0x1f < (ulonglong)((longlong)local_11b8 + (-8 - (longlong)local_11b8[-1]))) {
LAB_1400132da:
            pcVar2 = (code *)swi(0x29);
            (*pcVar2)(5);
            pcVar2 = (code *)swi(3);
            uVar15 = (*pcVar2)();
            return uVar15;
          }
          ppppuVar16 = (undefined8 ****)local_11b8[-1];
        }
        thunk_FUN_14003c6f0(ppppuVar16);
      }
      local_11a8 = 0;
      local_11a0 = 0xf;
      local_11b8 = (undefined8 ****)((ulonglong)local_11b8 & 0xffffffffffffff00);
      goto LAB_140013231;
    }
    if (local_1178 == (undefined8 *)0x0) {
      uVar18 = 0;
      uVar7 = 1;
    }
    else {
      uVar18 = *(undefined4 *)(local_1178 + 4);
      uVar7 = *(undefined4 *)(local_1178 + 5);
    }
    pppppuVar22 = local_1170;
    FUN_140009338(&local_1148,(longlong)ppppuVar16,local_11a8 + (longlong)ppppuVar16,
                  (longlong)pppppuVar22,local_1178,uVar7,uVar18,0x10,local_1048,
                  in_stack_ffffffffffffee40);
    local_1140 = local_1078;
    local_1098 = 0;
    local_1056 = '\0';
    bVar5 = FUN_14000a6f8(&local_1148,local_1088);
    if ((bVar5) || (local_1056 != '\0')) {
      bVar5 = true;
    }
    else {
      bVar5 = false;
    }
    FUN_140009124((longlong)&local_1148);
    if (!bVar5) goto LAB_1400131c3;
    sVar13 = strlen((char *)_Str);
    lpString = (LPCSTR)thunk_FUN_14003c6a0(sVar13 + 1);
    FUN_1400620a0((longlong)lpString,(ulonglong *)_Str);
    (*local_1188)[0] = local_res8._0_1_;
    FUN_140007830((longlong *)&local_1178);
    if (0xf < local_11a0) {
      if (local_11a0 + 1 < 0x1000) {
        ppppuVar16 = local_11b8;
      }
      else {
        ppppuVar16 = (undefined8 ****)local_11b8[-1];
        if (0x1f < (ulonglong)((longlong)local_11b8 + (-8 - (longlong)ppppuVar16)))
        goto LAB_1400132da;
      }
      thunk_FUN_14003c6f0(ppppuVar16);
    }
    pCVar4 = local_1198;
    local_11a8 = 0;
    local_11a0 = 0xf;
    local_11b8 = (undefined8 ****)((ulonglong)local_11b8 & 0xffffffffffffff00);
    iVar8 = lstrlenA(local_1198);
    pauVar11 = local_res18;
    iVar6 = (int)local_res18;
    if ((int)local_res18 < iVar8) {
      iVar8 = (int)local_res18;
    }
    iVar8 = memcmp(pCVar4,_Buf2,(longlong)iVar8);
    pCVar4 = local_1180;
    if (iVar8 == 0) {
      FUN_1400122c0((longlong)_Buf2,(LPVOID)((ulonglong)pauVar11 & 0xffffffff),lpString,&local_res20
                    ,local_res10);
LAB_140012fc5:
      pCVar10 = local_res20;
LAB_1400131a8:
      if (lpString != (LPCSTR)0x0) {
LAB_1400131ad:
        thunk_FUN_14003c6f0(lpString);
      }
      if (!bVar3) goto LAB_14001327d;
    }
    else {
      iVar8 = lstrlenA(local_1180);
      if (iVar6 < iVar8) {
        iVar8 = iVar6;
      }
      sVar13 = (size_t)iVar8;
      iVar8 = memcmp(pCVar4,_Buf2,sVar13);
      pCVar4 = local_1190;
      if (iVar8 == 0) {
        local_1188 = (undefined1 (*) [16])*param_1;
        if (((local_1188 == (undefined1 (*) [16])0x0) || (_Buf2 == (undefined1 (*) [16])0x0)) ||
           (iVar6 == 0)) goto LAB_1400131a8;
        pcVar14 = (char *)0x0;
        pauVar11 = FUN_14003fd20(_Buf2,(undefined1 (*) [16])"Content-Length: ");
        if (pauVar11 == (undefined1 (*) [16])0x0) {
LAB_1400130ec:
          pcVar17 = "500 Internal Server Error";
        }
        else {
          local_res8 = pauVar11 + 1;
          puVar19 = &DAT_140086c24;
          local_res18 = FUN_14003fd20(local_res8,(undefined1 (*) [16])&DAT_140086c24);
          if (local_res18 == (undefined1 (*) [16])0x0) goto LAB_1400130ec;
          uVar1 = (*local_res18)[0];
          (*local_res18)[0] = 0;
          uVar9 = FUN_140045050((longlong)local_res8,puVar19,sVar13,(int)pppppuVar22);
          local_res8 = (undefined1 (*) [16])CONCAT44(local_res8._4_4_,uVar9);
          (*local_res18)[0] = uVar1;
          pauVar11 = FUN_14003fd20(_Buf2,(undefined1 (*) [16])&DAT_1400884e0);
          if (pauVar11 == (undefined1 (*) [16])0x0) goto LAB_1400130ec;
          local_res18 = (undefined1 (*) [16])(*pauVar11 + 4);
          iVar8 = (int)local_res8;
          uVar20 = (ulonglong)(int)local_res8;
          if (((int)_Buf2 - (int)local_res18) + iVar6 != (int)local_res8) goto LAB_1400130ec;
          pcVar14 = (char *)thunk_FUN_14003c6a0(uVar20 + 1);
          FUN_140061790((undefined8 *)pcVar14,(undefined8 *)local_res18,uVar20);
          pcVar14[uVar20] = '\0';
          uVar15 = FUN_1400123a4((longlong)local_1188,pcVar14,iVar8,pppppuVar22);
          pcVar17 = "200 OK";
          if ((int)uVar15 == 0) goto LAB_1400130ec;
        }
        FUN_140012208(pcVar17,lpString,&local_res20,local_res10);
        if (pcVar14 != (char *)0x0) {
          thunk_FUN_14003c6f0(pcVar14);
        }
        goto LAB_140012fc5;
      }
      iVar8 = lstrlenA(local_1190);
      if (iVar6 < iVar8) {
        iVar8 = iVar6;
      }
      iVar8 = memcmp(pCVar4,_Buf2,(longlong)iVar8);
      if (iVar8 != 0) {
        bVar3 = false;
        goto LAB_1400131a8;
      }
      if ((_Buf2 == (undefined1 (*) [16])0x0) || (iVar6 == 0)) goto LAB_1400131a8;
      if (lpString != (LPCSTR)0x0) {
        iVar6 = lstrlenA(lpString);
        iVar8 = lstrlenA(
                        "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: %s\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Private-Network: true\r\nAccess-Control-Max-Age: 86400\r\n\r\n"
                        );
        pCVar10 = (LPCSTR)thunk_FUN_14003c6a0((longlong)(iVar8 + 1 + iVar6));
        wsprintfA(pCVar10,
                  "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: %s\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Private-Network: true\r\nAccess-Control-Max-Age: 86400\r\n\r\n"
                 );
        local_res10[0] = lstrlenA(pCVar10);
        goto LAB_1400131ad;
      }
    }
  }
  if ((pCVar10 != (char *)0x0) && (local_res10[0] != 0)) {
    send(param_1[1],pCVar10,local_res10[0],0);
    thunk_FUN_14003c6f0(pCVar10);
  }
LAB_14001327d:
  closesocket(param_1[1]);
  *(int *)(*param_1 + 0x34) = *(int *)(*param_1 + 0x34) + -1;
  thunk_FUN_14003c6f0(local_1198);
  thunk_FUN_14003c6f0(local_1180);
  thunk_FUN_14003c6f0(local_1190);
  if (_Buf2 != (undefined1 (*) [16])0x0) {
    thunk_FUN_14003c6f0(_Buf2);
  }
  thunk_FUN_14003c6f0(param_1);
  return 0;
}

