// rea decompile_all
// name: FUN_140011aec
// address: 0x140011aec
// body: available
// range: 0x140011aec-0x140011d06 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_140011aec(u_short *param_1)

{
  u_short uVar1;
  u_long uVar2;
  int iVar3;
  SOCKET SVar4;
  HANDLE pvVar5;
  undefined1 (*lpParameter) [32];
  undefined8 uVar6;
  sockaddr local_28;
  
  SVar4 = socket(2,1,6);
  *(SOCKET *)(param_1 + 0x14) = SVar4;
  if (SVar4 != 0xffffffffffffffff) {
    local_28.sa_data[6] = '\0';
    local_28.sa_data[7] = '\0';
    local_28.sa_data[8] = '\0';
    local_28.sa_data[9] = '\0';
    local_28.sa_data[10] = '\0';
    local_28.sa_data[0xb] = '\0';
    local_28.sa_data[0xc] = '\0';
    local_28.sa_data[0xd] = '\0';
    local_28.sa_family = 2;
    local_28.sa_data[0] = '\0';
    local_28.sa_data[1] = '\0';
    local_28.sa_data[2] = '\0';
    local_28.sa_data[3] = '\0';
    local_28.sa_data[4] = '\0';
    local_28.sa_data[5] = '\0';
    uVar2 = htonl(0x7f000001);
    local_28.sa_data[2] = (char)uVar2;
    local_28.sa_data[3] = (char)(uVar2 >> 8);
    local_28.sa_data[4] = (char)(uVar2 >> 0x10);
    local_28.sa_data[5] = (char)(uVar2 >> 0x18);
    uVar1 = htons(*param_1);
    local_28.sa_data[0] = (char)uVar1;
    local_28.sa_data[1] = (char)(uVar1 >> 8);
    iVar3 = bind(*(SOCKET *)(param_1 + 0x14),&local_28,0x10);
    if (((iVar3 != -1) && (iVar3 = listen(*(SOCKET *)(param_1 + 0x14),5), iVar3 != -1)) &&
       (pvVar5 = CreateThread((LPSECURITY_ATTRIBUTES)0x0,0,FUN_140011d08,param_1,0,(LPDWORD)0x0),
       pvVar5 != (HANDLE)0x0)) {
      CloseHandle(pvVar5);
      uVar6 = 0;
      pvVar5 = CreateEventW((LPSECURITY_ATTRIBUTES)0x0,0,0,(LPCWSTR)0x0);
      *(HANDLE *)(param_1 + 0x88) = pvVar5;
      if ((pvVar5 != (HANDLE)0x0) && (*(longlong *)(param_1 + 0x8c) == 0)) {
        iVar3 = *(int *)(param_1 + 0x40);
        uVar1 = param_1[0x54];
        lpParameter = (undefined1 (*) [32])FUN_14003c6a0(0x80);
        if (lpParameter == (undefined1 (*) [32])0x0) {
          lpParameter = (undefined1 (*) [32])0x0;
        }
        else {
          uVar6 = 0x80;
          FUN_1400612f0(lpParameter,0,0x80);
          *(undefined8 *)(*lpParameter + 0x18) = 0;
          *(undefined8 *)lpParameter[1] = 0;
          *(undefined8 *)(lpParameter[1] + 8) = 0;
          *(undefined8 *)(lpParameter[1] + 0x10) = 0xf;
          (*lpParameter)[0x18] = 0;
          *(undefined8 *)lpParameter[2] = 0;
          *(undefined8 *)(lpParameter[2] + 8) = 0;
          *(undefined8 *)(lpParameter[2] + 0x10) = 0;
          *(undefined8 *)(lpParameter[2] + 0x18) = 0xf;
          lpParameter[2][0] = 0;
          *(undefined8 *)lpParameter[3] = 0;
          *(undefined8 *)(lpParameter[3] + 8) = 0;
          *(undefined8 *)(lpParameter[3] + 0x10) = 0;
          *(undefined8 *)(lpParameter[3] + 0x18) = 0xf;
          lpParameter[3][0] = 0;
        }
        *(u_short **)*lpParameter = param_1;
        *(undefined8 *)(*lpParameter + 8) = *(undefined8 *)(param_1 + 0x88);
        *(int *)(*lpParameter + 0x10) = iVar3 * 60000;
        FUN_140001da8((longlong *)(*lpParameter + 0x18),(longlong *)(param_1 + 0x44),uVar6);
        *(u_short *)(lpParameter[1] + 0x18) = uVar1;
        FUN_140001da8((longlong *)(lpParameter + 2),(longlong *)(param_1 + 0x58),uVar6);
        FUN_140001da8((longlong *)(lpParameter + 3),(longlong *)(param_1 + 0x68),uVar6);
        pvVar5 = CreateThread((LPSECURITY_ATTRIBUTES)0x0,0,FUN_140011da4,lpParameter,0,(LPDWORD)0x0)
        ;
        *(HANDLE *)(param_1 + 0x8c) = pvVar5;
        if (pvVar5 != (HANDLE)0x0) {
          return 1;
        }
      }
    }
  }
  if (*(SOCKET *)(param_1 + 0x14) != 0xffffffffffffffff) {
    closesocket(*(SOCKET *)(param_1 + 0x14));
    param_1[0x14] = 0xffff;
    param_1[0x15] = 0xffff;
    param_1[0x16] = 0xffff;
    param_1[0x17] = 0xffff;
  }
  return 0;
}

