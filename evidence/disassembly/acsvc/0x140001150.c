// rea decompile_all
// name: FUN_140001150
// address: 0x140001150
// body: available
// range: 0x140001150-0x140001325 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined1
FUN_140001150(undefined8 param_1,undefined8 param_2,longlong param_3,ulonglong param_4,
             longlong param_5,ulonglong param_6,undefined8 *param_7,longlong *param_8)

{
  longlong lVar1;
  undefined8 uVar2;
  ulonglong *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  undefined8 *puVar7;
  undefined1 local_res10;
  ulonglong local_res20;
  longlong local_98 [12];
  
  local_res10 = 0;
  puVar3 = (ulonglong *)0x0;
  local_res20 = param_4;
  FUN_140027310(local_98);
  if ((((param_3 != 0) && (param_5 != 0)) && (param_7 != (undefined8 *)0x0)) &&
     (param_8 != (longlong *)0x0)) {
    *param_8 = 0;
    lVar1 = FUN_140027240(0x49);
    if (lVar1 != 0) {
      uVar2 = FUN_140027560(local_98,lVar1);
      if ((int)uVar2 == 0) {
        uVar6 = 0;
        if (local_98[0] != 0) {
          uVar6 = *(uint *)(local_98[0] + 8) & 0x1f;
        }
        puVar3 = (ulonglong *)FUN_140023ac0((ulonglong)uVar6);
        if (puVar3 != (ulonglong *)0x0) {
          if ((local_98[0] == 0) || ((*(uint *)(local_98[0] + 8) >> 8 & 0xf) != 4)) {
            DebugBreak();
          }
          else {
            uVar2 = FUN_1400274a0(local_98,param_3,0x100,0);
            if ((int)uVar2 == 0) {
              uVar4 = FUN_140027350(local_98,puVar3,(ulonglong)uVar6);
              if ((int)uVar4 == 0) {
                uVar2 = FUN_140027330(local_98);
                if ((int)uVar2 == 0) {
                  local_res20 = 0;
                  if (param_6 != 0) {
                    lVar1 = 0;
                    puVar7 = param_7;
                    do {
                      uVar4 = param_6;
                      if (uVar6 << 0x10 < param_6) {
                        uVar4 = (ulonglong)(uVar6 << 0x10);
                      }
                      uVar5 = FUN_1400275f0(local_98,(undefined8 *)(param_5 + lVar1),uVar4,puVar7,
                                            &local_res20);
                      if ((int)uVar5 != 0) goto LAB_1400012ee;
                      lVar1 = lVar1 + uVar4;
                      *param_8 = *param_8 + local_res20;
                      puVar7 = (undefined8 *)((longlong)puVar7 + local_res20);
                      param_6 = param_6 - uVar4;
                    } while (param_6 != 0);
                  }
                  uVar2 = FUN_140026fc0(local_98,*param_8 + (longlong)param_7,&local_res20);
                  if ((int)uVar2 == 0) {
                    local_res10 = 1;
                    goto LAB_1400012f2;
                  }
                }
              }
            }
          }
        }
LAB_1400012ee:
        local_res10 = 0;
      }
    }
  }
LAB_1400012f2:
  FUN_1400271e0(local_98);
  if (puVar3 != (ulonglong *)0x0) {
    FUN_140023ae8(puVar3);
  }
  return local_res10;
}

