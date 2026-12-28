// rea decompile_all
// name: FUN_14000184c
// address: 0x14000184c
// body: available
// range: 0x14000184c-0x140001b9d inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_14000184c(longlong *param_1,undefined8 param_2,uint *param_3,char *param_4)

{
  uint *puVar1;
  uint *puVar2;
  u_short uVar3;
  int iVar4;
  ulong uVar5;
  size_t sVar6;
  size_t sVar7;
  SOCKET s;
  hostent *phVar8;
  undefined8 ****ppppuVar9;
  longlong *plVar10;
  longlong *plVar11;
  undefined1 (**ppauVar12) [32];
  char *_Str;
  longlong *plVar13;
  longlong *_Str_00;
  longlong *local_res8;
  longlong *local_res10;
  uint *local_res18;
  sockaddr local_a8;
  longlong local_98;
  uint *puStack_90;
  uint *local_88;
  longlong local_80;
  longlong lStack_78;
  undefined8 local_70;
  uint local_68 [2];
  undefined8 ****local_60;
  undefined8 uStack_58;
  uint *local_50;
  ulonglong local_48;
  uint local_40;
  
  if (param_1 == (longlong *)0x0) {
    return 0;
  }
  plVar11 = param_1 + 1;
  iVar4 = (int)*plVar11;
  local_res10 = (longlong *)CONCAT44(local_res10._4_4_,iVar4);
  local_98 = 0;
  puStack_90 = (uint *)0x0;
  local_88 = (uint *)0x0;
  local_80 = 0;
  lStack_78 = 0;
  local_70 = 0;
  plVar10 = (longlong *)param_1[0xb];
  plVar13 = (longlong *)param_1[0xc];
  local_res8 = param_1;
  if (plVar10 != plVar13) {
    do {
      uStack_58 = 0;
      local_50 = (uint *)0x0;
      local_48 = 0xf;
      local_60 = (undefined8 ****)0x0;
      local_68[0] = (uint)(iVar4 != 0);
      FUN_140001da8((longlong *)&local_60,plVar10,param_3);
      puVar2 = puStack_90;
      local_40 = 5000;
      if (puStack_90 == local_88) {
        param_3 = local_68;
        FUN_1400022d8(&local_98,puStack_90,param_3);
      }
      else {
        local_res18 = puStack_90;
        *puStack_90 = local_68[0];
        puVar1 = puStack_90 + 2;
        puVar1[0] = 0;
        puVar1[1] = 0;
        puStack_90[4] = 0;
        puStack_90[5] = 0;
        puStack_90[6] = 0;
        puStack_90[7] = 0;
        puStack_90[8] = 0;
        puStack_90[9] = 0;
        ppppuVar9 = &local_60;
        if (0xf < local_48) {
          ppppuVar9 = local_60;
        }
        param_3 = local_50;
        FUN_140001f98((undefined8 *)puVar1,ppppuVar9,(ulonglong)local_50);
        puVar2[10] = local_40;
        puStack_90 = puStack_90 + 0xc;
      }
      FUN_1400020c4((longlong *)&local_60);
      plVar10 = plVar10 + 4;
    } while (plVar10 != plVar13);
    plVar11 = local_res8 + 1;
    iVar4 = (int)local_res10;
  }
  plVar10 = local_res8;
  ppauVar12 = *(undefined1 (***) [32])(*local_res8 + 0x40);
  FUN_140002ff4(&local_98,&local_80,ppauVar12);
  plVar13 = (longlong *)0x0;
  local_res8 = (longlong *)0x0;
  _Str = (char *)0x0;
  if (local_80 == lStack_78) goto LAB_140001b21;
  if (iVar4 == 0) {
    FUN_140005648(&local_80,&local_res8,ppauVar12,param_4);
  }
  else {
    FUN_140005cb4(&local_80,&local_res8,ppauVar12,param_4);
  }
  plVar13 = local_res8;
  if (local_res8 == (longlong *)0x0) goto LAB_140001b3c;
  _Str_00 = plVar10 + 7;
  if (0xf < (ulonglong)plVar10[10]) {
    _Str_00 = (longlong *)*_Str_00;
  }
  if (_Str_00 == (longlong *)0x0) {
LAB_140001b21:
    if (plVar13 != (longlong *)0x0) {
      thunk_FUN_14003c6f0(plVar13);
    }
  }
  else if (local_res8 != (longlong *)0x0) {
    sVar6 = strlen((char *)_Str_00);
    sVar7 = strlen((char *)plVar13);
    _Str = (char *)thunk_FUN_14003c6a0(sVar7 + 0x8b + sVar6);
    FUN_140025810(_Str,0x140086bc0,_Str_00,sVar7 & 0xffffffff);
    sVar6 = strlen(_Str);
    plVar11 = plVar10 + 2;
    if (0xf < (ulonglong)plVar10[5]) {
      plVar11 = (longlong *)*plVar11;
    }
    if ((((plVar11 != (longlong *)0x0) && (uVar3 = *(u_short *)(plVar10 + 6), uVar3 != 0)) &&
        (_Str != (char *)0x0)) &&
       (((int)sVar6 != 0 && (s = socket(2,1,6), s != 0xffffffffffffffff)))) {
      iVar4 = isalpha((int)(char)*plVar11);
      if (iVar4 == 0) {
        uVar5 = inet_addr((char *)plVar11);
        if (uVar5 != 0xffffffff) goto LAB_140001abc;
      }
      else {
        phVar8 = gethostbyname((char *)plVar11);
        if (phVar8 != (hostent *)0x0) {
          uVar5 = *(ulong *)*phVar8->h_addr_list;
LAB_140001abc:
          local_a8.sa_data[6] = '\0';
          local_a8.sa_data[7] = '\0';
          local_a8.sa_data[8] = '\0';
          local_a8.sa_data[9] = '\0';
          local_a8.sa_data[10] = '\0';
          local_a8.sa_data[0xb] = '\0';
          local_a8.sa_data[0xc] = '\0';
          local_a8.sa_data[0xd] = '\0';
          local_a8.sa_data[2] = (char)uVar5;
          local_a8.sa_data[3] = (char)(uVar5 >> 8);
          local_a8.sa_data[4] = (char)(uVar5 >> 0x10);
          local_a8.sa_data[5] = (char)(uVar5 >> 0x18);
          local_a8.sa_family = 2;
          local_a8.sa_data[0] = '\0';
          local_a8.sa_data[1] = '\0';
          uVar3 = htons(uVar3);
          local_a8.sa_data[0] = (char)uVar3;
          local_a8.sa_data[1] = (char)(uVar3 >> 8);
          iVar4 = connect(s,&local_a8,0x10);
          if (iVar4 == 0) {
            send(s,_Str,(int)sVar6,0);
            shutdown(s,1);
          }
        }
      }
      closesocket(s);
    }
    plVar11 = plVar10 + 1;
    goto LAB_140001b21;
  }
  if (_Str != (char *)0x0) {
    thunk_FUN_14003c6f0(_Str);
  }
LAB_140001b3c:
  FUN_140001c20(&local_80);
  FUN_140001ce8(&local_98);
  local_res8 = plVar10;
  local_res10 = plVar11;
  FUN_14000202c(plVar10 + 0xb);
  FUN_1400020c4(plVar10 + 7);
  FUN_1400020c4(plVar10 + 2);
  thunk_FUN_14003c6f0(plVar10);
  return 0;
}

