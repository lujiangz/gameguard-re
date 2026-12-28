// rea decompile_all
// name: FUN_140025140
// address: 0x140025140
// body: available
// range: 0x140025140-0x140025398 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


int FUN_140025140(void)

{
  BOOL BVar1;
  undefined4 *puVar2;
  LPVOID pSecurityDescriptor;
  HANDLE pvVar3;
  LPVOID pvVar4;
  int iVar5;
  LPCWSTR in_stack_00000030;
  undefined8 *in_stack_00000048;
  _SECURITY_ATTRIBUTES local_58;
  
  iVar5 = 0;
  local_58._16_8_ = 0;
  local_58.nLength = 0;
  local_58._4_4_ = 0;
  local_58.lpSecurityDescriptor = (LPVOID)0x0;
  if (in_stack_00000048 == (undefined8 *)0x0) {
    return 0;
  }
  puVar2 = (undefined4 *)FUN_140023ac0(0x270);
  if (puVar2 == (undefined4 *)0x0) {
    return 0;
  }
  pSecurityDescriptor = (LPVOID)FUN_140023ac0(0x28);
  if (pSecurityDescriptor == (LPVOID)0x0) goto LAB_140025337;
  BVar1 = InitializeSecurityDescriptor(pSecurityDescriptor,1);
  if ((BVar1 == 0) ||
     (BVar1 = SetSecurityDescriptorDacl(pSecurityDescriptor,1,(PACL)0x0,0), BVar1 == 0)) {
    FUN_140023ae8(pSecurityDescriptor);
    goto LAB_140025337;
  }
  lstrcpynW((LPWSTR)(puVar2 + 0x1c),L"Global\\GGSvcMsgReadyEvent",0x3f);
  lstrcpynW((LPWSTR)(puVar2 + 0x3c),L"Global\\GGSvcMsgReadEvent",0x3f);
  lstrcpynW((LPWSTR)(puVar2 + 0x7c),L"Global\\GGSvcSharedMem",0x3f);
  local_58.nLength = 0x18;
  local_58._16_8_ = local_58._16_8_ & 0xffffffff00000000;
  local_58.lpSecurityDescriptor = pSecurityDescriptor;
  pvVar3 = CreateEventW(&local_58,0,0,L"Global\\GGSvcMsgReadyEvent");
  *(HANDLE *)(puVar2 + 2) = pvVar3;
  if (pvVar3 != (HANDLE)0x0) {
    pvVar3 = CreateEventW(&local_58,0,0,L"Global\\GGSvcMsgReadEvent");
    *(HANDLE *)(puVar2 + 4) = pvVar3;
    if (pvVar3 != (HANDLE)0x0) {
      puVar2[0x14] = 0;
      pvVar3 = CreateFileMappingW((HANDLE)0xffffffffffffffff,&local_58,4,0,0x400,
                                  L"Global\\GGSvcSharedMem");
      if (pvVar3 != (HANDLE)0x0) {
        pvVar4 = MapViewOfFile(pvVar3,0xf001f,0,0,0x400);
        if (pvVar4 == (LPVOID)0x0) {
          CloseHandle(pvVar3);
        }
        else {
          *(HANDLE *)(puVar2 + 0x16) = pvVar3;
          *(LPVOID *)(puVar2 + 0x18) = pvVar4;
          puVar2[0x1a] = 0x400;
          puVar2[0x14] = 1;
          if (in_stack_00000030 != (LPCWSTR)0x0) {
            lstrcpynW((LPWSTR)(puVar2 + 0x5c),in_stack_00000030,0x3f);
            pvVar3 = CreateMutexW(&local_58,0,(LPCWSTR)(puVar2 + 0x5c));
            *(HANDLE *)(puVar2 + 6) = pvVar3;
            if (pvVar3 == (HANDLE)0x0) goto LAB_140025321;
          }
          *puVar2 = 1;
          iVar5 = 1;
          *in_stack_00000048 = puVar2;
        }
      }
    }
  }
LAB_140025321:
  FUN_140023ae8(pSecurityDescriptor);
  if (iVar5 != 0) {
    return iVar5;
  }
LAB_140025337:
  if (puVar2[8] != 0) {
    DeleteCriticalSection((LPCRITICAL_SECTION)(puVar2 + 10));
  }
  if (*(HANDLE *)(puVar2 + 2) != (HANDLE)0x0) {
    CloseHandle(*(HANDLE *)(puVar2 + 2));
  }
  if (*(HANDLE *)(puVar2 + 4) != (HANDLE)0x0) {
    CloseHandle(*(HANDLE *)(puVar2 + 4));
  }
  if (puVar2[0x14] != 0) {
    UnmapViewOfFile(*(LPCVOID *)(puVar2 + 0x18));
    CloseHandle(*(HANDLE *)(puVar2 + 0x16));
    *(undefined8 *)(puVar2 + 0x14) = 0;
    *(undefined8 *)(puVar2 + 0x16) = 0;
    *(undefined8 *)(puVar2 + 0x18) = 0;
    *(undefined8 *)(puVar2 + 0x1a) = 0;
  }
  return 0;
}

