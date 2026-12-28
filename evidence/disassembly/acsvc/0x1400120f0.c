// rea decompile_all
// name: FUN_1400120f0
// address: 0x1400120f0
// body: available
// range: 0x1400120f0-0x140012205 inclusive
// non_contiguous: false
// provider: Ghidra 12.2 (ghidra)
// analysis_profile: 1775b456a684d5e5c3489cf482a25002af09d970b98dbb833fcb111c1e8dde4a
// limitations: The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.; Ghidra Program checkpoint mode is disabled: closing discards metadata edits; original executable bytes are unchanged. For stock ELF/PE/Mach-O on Linux/macOS, set REA_GHIDRA_CHECKPOINT_DIR to a private absolute directory before starting REA (restart MCP after changing its startup environment).; Cancelling an active Ghidra read request stops only that request when Ghidra answers it within 2000 ms, as a decompilation does (REA_GHIDRA_CANCEL_GRACE_MS, default). Cancelling an active edit (annotate_native_function, define_native_data_types, set_address_name, set_addresses_names), or a read Ghidra does not answer in time, terminates the ephemeral database and discards session annotations; the selected target remains open and the next provider query imports the original artifact again.; Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.; Windows Ghidra P0 accepts native x86, x86-64, ARMNT (Thumb-2) and ARM64 PE applications and DLLs, DOS MZ images, and explicitly selected raw 6502 images; managed, hostile, sensitive, and mutable-path targets are unsupported.; The Windows bridge uses authenticated IPv4 loopback because Node path-based IPC does not expose Java AF_UNIX sockets; the endpoint file contains no bearer token.; Windows sessions require the matching packaged Windows x64 native addon, local NTFS/ReFS targets and runtimes, and Windows 10 or later. Native handles enforce path admission, private DACLs, and Job Object ownership automatically.; Known provider defect ghidra-9996 (jump-table-flow-references-omitted): Ghidra 12.2 can omit jump-table flow references and emit incorrect decompiler output for clang -O0 x86-64 switches whose case labels start above zero. Upstream issue https://github.com/NationalSecurityAgency/ghidra/issues/9996 is closed by c93917a622211349998f641de54cfdbe0e0e5bee, milestone 12.2.1, which is not yet released. This limitation is recorded for parsed 12.2 releases whose patch is below 12.2.1, including a zero patch and a suffix, and clears on 12.2.1. REA's verified switch lane compiles with -O2 and does not cover this shape.; Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.; External functions and functions without an analyzable body return null; other decompiler failures remain explicit.
// pseudocode: provider-specific; not original source


undefined8 FUN_1400120f0(int param_1,longlong param_2,LPCSTR param_3,undefined8 *param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  LPSTR lpString1;
  LPCSTR lpString;
  undefined1 *puVar5;
  undefined8 uVar6;
  char *pcVar7;
  undefined8 *puVar8;
  
  uVar6 = 0;
  puVar8 = param_4;
  lpString1 = (LPSTR)thunk_FUN_14003c6a0(0x100);
  lpString = (LPCSTR)thunk_FUN_14003c6a0(0x80);
  if (param_4 != (undefined8 *)0x0) {
    if (param_2 == 0) {
      lstrcpyA(lpString1,"null");
    }
    else {
      FUN_140025810(lpString1,0x140088350,param_2 + -0x110000100000000,puVar8);
    }
    pcVar7 = "false";
    if (param_1 != 0) {
      pcVar7 = "true";
    }
    FUN_140025810(lpString,0x140088330,pcVar7,lpString1);
    iVar1 = lstrlenA(lpString);
    iVar2 = lstrlenA(param_3);
    iVar3 = lstrlenA(
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: Closed\r\n\r\n%s"
                    );
    puVar5 = (undefined1 *)thunk_FUN_14003c6a0((longlong)(iVar3 + 0x21 + iVar1 + iVar2));
    uVar4 = lstrlenA(lpString);
    FUN_140025810(puVar5,0x1400882b0,param_3,(ulonglong)uVar4);
    *param_4 = puVar5;
    uVar6 = 1;
  }
  thunk_FUN_14003c6f0(lpString);
  thunk_FUN_14003c6f0(lpString1);
  return uVar6;
}

