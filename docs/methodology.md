# Methodology, Lab Environment and Verification Approach

How each part of GameGuard was analyzed and cross-checked, and why specific evidence files can be trusted.

---

## 1. Analysis Environments

Two complementary environments were used:

1. **Static analysis workstation (Windows x64)**
   - Original vendor binaries were hashed, checked with `Get-AuthenticodeSignature`, parsed with PE tools and disassembled/decompiled without executing or loading them.
   - Tools:
     - **REA 7.1.0** (`rea-agents` CLI over Node v24.x) with **Ghidra 12.2** headless (`GHIDRA_INSTALL_DIR` set to Ghidra 12.2, JDK 26). Ghidra 12.0.4 already installed was rejected by REA (`>=12.2` required), so Ghidra 12.2 was installed separately.
     - **Capstone** (`cs` disassembler via Python scripts `newdrv_tools.py`, `newdrv_switch_map.py`, `olddrv_ioctl_map.py`) for precise `.text` disassembly and switch-tree simulation.
     - **pefile** / pure-Python PE header parsers for sections, imports and `SizeOfImage`.

2. **Isolated dynamic laboratory — VirtualBox VM `ggtestlab`**
   - **Guest OS:** Windows 11 Pro x64.
   - **VM network & automation:** Host-only VirtualBox network (`192.168.56.1` host, HTTP job server on **`192.168.56.1:8080`**: `share_server.py` and a compiled `share_server.exe` — C# host job server was written after Python host processes were interfered with/killed during instability tests). Guest agent `revagent.ps1` polled jobs, executed PowerShell jobs from `share/jobfiles/` and uploaded results.
   - **Memory dumps:** `VBoxManage debugvm dumpvmcore` produced full VM ELF memory cores (`ggcore_p14_s1b.elf`, `p15`, `p16`, `p17`, boot cores like `ggcore_boot_k0.elf`) — read with `tools/core_mem.py` (ELF program headers + CR3 page table walk) and `tools/core_revmap.py` (physical page → virtual address reverse mapping).
   - **Kernel debugging bridge:** ~90 Python scripts (`kd_bridge.py`, `kd_bridge_pty_serial.py`, `kd_cmd*.py`, `kd_trace_*.py`, `kd_pwrite_*.py`) bridged host scripts to **WinDbg kernel debugging** over VirtualBox serial port to inspect memory, set breakpoints and trace kernel calls during early analysis stages.

### Lab vs Production Configuration (Crucial Context)

To run the WHQL driver inside the VM:
- `testsigning` was enabled in the VM BCD (`bcdedit /set testsigning on`).
- Secure Boot user-mode checks in `gguard.exe` and the VM/port-I/O environment check in the driver were relaxed for a **lab-only driver copy** (`acdrv_new_p1.sys`, test-signed as `acdrv_new_p1_signed.sys` with `SHA-256 d5042075…5403`).
- The official driver binary (`5f463463…3bbe`, WHQL-signed) was retained untouched on disk as reference, and **Unicorn `DriverEntry` emulation** ran the original driver code so initialization conclusions do not depend on patches.
- On a production machine with Secure Boot + HVCI + WHQL enabled, the lab test-signed driver cannot load.

---

## 2. Analysis Pipeline (Six Stages)

```mermaid
flowchart LR
    A["Stage 1 — Static triage & decompile<br/>Hashes, signatures, services, registry<br/>REA + Ghidra 12.2 on acsvc.exe<br/>(1,355 functions pseudo-C)"] -->
    B["Stage 2 — Kernel plain .text mapping<br/>Capstone on 0xb9474 dispatcher<br/>Switch tree simulation (45 codes)<br/>IoctlGate & NBS parsers disassembly"] -->
    C["Stage 3 — VM core extraction & G-tree<br/>Core physical→virtual mapping<br/>G-tree AES-256-GCM decryption<br/>AES-256-OFB config blob extraction"] -->
    D["Stage 4 — Live IOCTL capture<br/>guiiohook (NtDeviceIoControlFile hook)<br/>AppInit self-loading (process protection)<br/>rawsend / ggsend replay tests"] -->
    E["Stage 5 — GUI memory unpacking<br/>dump_gui_image.ps1 (161 ms / 1305 ms)<br/>gui_analyze.py on 31.6 MB image<br/>C048 / C05C / C018 analysis"] -->
    F["Stage 6 — Unicorn emulation &<br/>cross-verification<br/>emu_gc.py (registry crypto)<br/>emu_vA.py (DriverEntry 22/22)<br/>Packet decryption cross-checks"]
```

### Stage 2 — Switch Tree Simulation (Why 45 Codes Is Exact)

`tools/newdrv_switch_map.py` and `tools/olddrv_ioctl_map.py` do not guess IOCTL numbers. They symbolically/concretely simulate the conditional jumps of the binary-search switch tree in `.text` (`0xb9611` for current driver, `0xb6430`/`0xb65e0` for earlier driver) over 128 candidate code slots, recording the target handler RVA for each slot:
- `evidence/newdrv_ioctl_handlers.pkl`: 128 slots → **45 distinct non-default handler RVAs**, default reject slot `0xba8a0` (83 slots point to `0xba8a0`).
- Cross-checked with live enumeration from `ggio_enum.exe`: scanning 4-step codes returned `ERROR_INVALID_FUNCTION (1)` on codes outside the 45-code set — exact match between simulated switch and live kernel behavior.

### Stage 3 — G-Tree Decryption and Core Config Extraction

1. **G-tree (`tools/decrypt_g_maps.py`):**
   - Walks red-black trees `map1` and `map2` in a boot core (`ggcore_loaded_after_init.elf`, base `0xfffff8022aa60000`, G structure `0xffffc4057925f4d0`).
   - Reads master key from `BASE + 0x1ec5c8` (32 bytes).
   - Each node `0x60` bytes: reads ciphertext pointer range `[cptr, cend)`; buffer is `nonce[12] || ct[plen] || tag[16]`; decrypts with `AESGCM(key).decrypt(nonce, ct+tag, AAD=node_bytes[0x28:0x30])`.
   - Output: `evidence/g_maps_decrypted.json` (`4,532 + 185 = 4,717` nodes decrypted, failures only on non-string/boundary nodes skipped).
2. **Named config blobs (`tools/gg_find_records2.py` + `tools/gg_extract_full.py`):**
   - Scans core memory for TLV records with pattern `name\0 + u32 type` (type 1 = `u32`, type 3 = ASCII NUL-terminated, type 5 = `u64 len` + bytes).
   - Uses CR3 page tables (`CR3 = 0x1dd31000` for GUI process address space in `p14` core; driver kernel CR3 `0x1ac000`) to map physical pages back to virtual addresses (`gg_extract_full.py` `revmap`) and read full large blobs via `CoreMem.read_virt` (small records spanning page boundaries could otherwise be partial in physical-only reads).
   - Decrypts binary blobs with `BlobDecryptKey` (`5d9365a3…`) using AES-256-OFB `IV=0` and decompresses `pciIdBlob` (422,736 B → 2,765,799 B) and `devClassesBlob` (2,291 B → 10,063 B) with `zlib.decompress` — both inflated sizes matched the expected `*InflatedSize` integers.
3. **Repeatability & negative controls on cores:**
   - `p14` (GUI live) and `p16` (fresh boot, GUI live, no game): identical 31 named-blob records.
   - `p17` (CS 1.6 `hl.exe` + Steam overlay + GUI all running simultaneously): identical 31 named-blob records — launching CS 1.6 added no new named-blob records.
   - `p15` (failed chain where GUI did not stay alive): **zero TLV config records** (only static `.rdata` string copies). This negative control proved config population depends on the GUI running, not just driver load.

### Stage 4 — Live IOCTL Hooking with `guiiohook`

- Source code in `tools/guiiohook/`:
  - `hook.S` — x64 assembly syscall trampoline and prolog patch stub
  - `logger.c` → `guiiohook.dll` (initial version, girdim/out ≤96–128 byte hex previews in `C:\gglab\guiio.log`)
  - `logger2.c` → `guiiohook2.dll` (adds PID tags, path filter and full first-call payload dump — produced `.pt` payloads and clean chain logs)
  - `logger3.c` → hardened logger (`atomic_patch16` + Toolhelp fallback) and Steam variant (`guiiohook_steam.dll`) used to trace `steam.exe` injected module traffic.
- **Why `AppInit_DLLs` was used:** Standard injection (`OpenProcess` + `VirtualAllocEx` + `CreateRemoteThread(LoadLibraryW)`) returned **`ACCESS_DENIED` (error 5)** from an elevated PowerShell with `SeDebugPrivilege` enabled — live confirmation of `ObRegisterCallbacks` handle stripping. With `AppInit_DLLs` (and `RequireSignedAppInit_DLLs=0` inside isolated test VM only), Windows loaded the DLL into GUI processes at process startup inside their own context. Registry values were cleaned up after experiments.

#### Instrumentation Error and Fix (Transparent Attribution)

The first `hook.S` stub moved `rsp` before executing `syscall`. Windows x64 syscalls pass arguments **5–10** on the stack (`IoStatusBlock`, `IoControlCode`, `InputBuffer`, `InputBufferLength`, `OutputBuffer`, `OutputBufferLength`); moving `rsp` shifted where the kernel read them, sending a malformed IRP to the driver and causing the VM to bugcheck `0xA (IRQL_NOT_LESS_OR_EQUAL)` at 13:02. Fixing the stub to restore original `rsp` (`lea rsp,[rbp+8]`) eliminated those crashes. Later analysis confirmed subsequent crashes attributed to hook sessions were separate from this bug, and no crashes were carelessly blamed on anti-cheat logic.

#### `guiiohook3` Hardening (Compiled, Not Separately Live-Tested)

`hook.S` + `logger3.c` (`guiiohook3.dll`, 25,092 B) added two fixes:
- **Sentinel syscall stack (`SYSRSP = rbp - 0xf8`):** Keeps saved context (`CTX`) **above** `SYSRSP` so kernel-delivered APC/exception frames pushed below `SYSRSP` cannot overwrite saved handle/buffer/status variables. Copies stack args 5–10 into `[SYSRSP+0x28..0x50]` and preserves `8 mod 16` stack alignment.
- **Atomic prolog patch (`atomic_patch16`):** Uses `lock cmpxchg16b` for 16-byte aligned `FF 25 …` jump patches (avoiding torn 16-byte writes by byte-by-byte loops); falls back to suspending other threads via Toolhelp32 when target is unaligned, plus `FlushInstructionCache`.

`guiiohook3.dll` compiled cleanly with `gcc -nostdlib` (only `wsprintfA` redeclaration warning). **Live payloads in this repository were captured by `guiiohook` / `guiiohook2` / `guiiohook_steam` runs; `guiiohook3.dll` itself was not run in a separate live GUI capture.**

### Dynamic Replay Tests (`rawsend` and `ggsend`)

Small test clients compiled for Windows:
- **`rawsend.exe`:** Sends raw pre-encrypted bytes to an IOCTL code without re-wrapping. On a fresh boot, sending the captured 137-byte raw `C028` ciphertext returned `ok=True, err=0`; immediately afterward `ioctlKey`-wrapped `C078`/`C024`/`C0A0`/`C02C` all succeeded (`ok=True`), and sending the same raw `C028` again failed (`err=31`). This experimentally proved the `K0` → `ioctlKey` key rotation on a live kernel driver.
- **`ggsend.exe`:** Sends valid-envelope IOCTLs from a foreign SYSTEM process while GUI is running — proving `IoctlGate` report-only behavior (`C078`, `C024`, `C0A0` accepted with `status=0`, `C02C` failing on one-shot guard).

### Stage 5 — GUI Memory Unpacking

`tools/dump_gui_image.ps1` launched the GUI in Session 1 and read its memory with `ReadProcessMemory` at two timestamps:
- **161 ms:** `.text`/`.rdata`/`.data`/`.pdata`/`.jbo0` still zero/unpacked (packed state).
- **1305 ms:** Full 31,596,544-byte unpacked image (`gui_image_1305ms.bin`, `failPages=0`).

`tools/gui_analyze.py` parsed unwind `.pdata` (4,431 functions), IAT copies (430 resolved imports) and Capstone disassembly to recover the `C048` IOCP loop, `C05C` verification worker and `C074` handshake structure.

### Stage 6 — Unicorn Emulation

1. **Registry crypto emulation (`tools/emu_gc.py` + `tools/decrypt_reg.py`):**
   - Uses `pefile` + `unicorn` to map `samples/acsvc.exe` (base `0x140000000`), patch IAT entries to magic stub addresses and emulate heap allocation (`HeapAlloc`/`GetProcessHeap`/`HeapFree`) and API returns.
   - Calls `FUN_140001150` and `FUN_140022fbc` with raw `status` and `steam_id` registry blobs. Output matched AES-256-OFB reference byte-for-byte, and MD5 tags verified.
   - To run these two scripts locally, place a copy of `acsvc.exe` at `samples/acsvc.exe` relative to working directory (install `unicorn` and `pefile`).
2. **Full `DriverEntry` emulation (`tools/emu_vA.py`):**
   - ~2,424 lines configuring Unicorn x64 memory maps for the driver and real system modules, CPUID hook, MSR/port-I/O hooks, memory-write watch hooks (`WRITE TARGET`), instruction trace ring buffer and Windows kernel API handlers (`handle_api`).
   - Produces `emu_vA.log` (committed as UTF-8 `evidence/driver_entry_emulation/emu_vA_utf8.log`), ending at the return-address sentinel `0x50000000` with `rax=0x0`.
   - The script expects original lab binaries/modules and files (paths in script). The repo provides `tools/summarize_driver_entry_log.py` to verify the recorded run log and 22/22 match without re-running 165 seconds of CPU emulation.

---

## 3. Cross-Validation Principles Used

1. **Static + dynamic pairs for every core claim:**
   - `K0`: computed in Python (`tools/verify_k0_and_c028.py`), traced in Unicorn byte-by-byte (`0x138a4f` write trace), and matched to `0x25F3F8` in real boot core.
   - `IoctlGate`: full Capstone disassembly showing `al=1` everywhere + live `ggsend` from foreign PID accepted with `status=0`.
   - Config lists: decrypted **independently** from core dumps (`tools/gg_extract_full.py` → `core_extracted/`) and from live captured GUI `C078` wire ciphertext (`tools/extract_gui_config_blobs.py` → `live_c078_extracted/`). Result: **13/13 text lists identical item-for-item in exact order** (`comparison_with_core.txt`).
2. **Negative controls:**
   - `p15` core (GUI dead) had zero config records while `p14`/`p16`/`p17` had the full set.
   - `acsvc.exe` and `gameguard.exe` hooked for `NtDeviceIoControlFile` produced **zero** GameGuard device IOCTL calls (disproving the early assumption that `acsvc` drives `acdrv` over IOCTLs).
3. **Exact byte accounting instead of loose matching:**
   - NBS parser checks `offset == len(message)` (zero trailing bytes).
   - `C034` parser checks `offset + der_len == 673` (exact consumption) and verifies certificate SHA-256.
   - `C024` count verified as `81 + 0 + 9 + 3 + 6 = 99` records = **98 parameters + `paramsList` meta record** (correcting earlier 102-line faulty parse).

---

## 4. Major Early Hypotheses Corrected by Later Evidence

For readers who compare older notes (`report.md` early chapters) with this repository:

| Topic | Early hypothesis (incorrect) | Verified final fact |
|---|---|---|
| Envelope tag position | `OFB(msg)` with cleartext SHA-256 appended | Tag is inside encryption: `OFB(msg \|\| SHA-256(msg))` |
| Boot flag state | `flag[0x25F07C] == 0` until `C028` | `flag == 1` already from init step 11 with `K0` in `0x25F3F8`; boot-time `ioctlKey` envelopes fail on tag mismatch |
| `K0` origin | Embedded TLV or plaintext in `.data` | Computed from two immediates via AES-256-OFB in `0x4c960` |
| `ioctlKey` writer | `0x428bc` (`C078` helper) | `0x445f4` (`C028` parser) writes `0x25F3F8`; `0x428bc` builds `GGGP` `Protected`/`Logged` lists |
| `IoctlGate` | Blocks foreign callers with `0xC0000022` | Report-only (`al=1` on all paths); `0xC0000022` branch is dead |
| Envelope-less codes | `C0B8` and `C02C` (older build) | `C0B4` and `C0C4` in current driver |
| Switch RVAs `C00C`/`C010` | `C00C→0xb9a74`, `C010→0xb9a8c` (transposed in an early summary table) | Ground-truth pickle: **`C00C → 0xb9a8c`**, **`C010 → 0xb9a74`** |
| NBS count header | Five `u32` counts grouped before all records | Each list has its own inline `u32 count` preceding that list's records (`C028` just happens to have 4 consecutive zero counts for empty lists 1–4) |
| `C034` format | Treated under generic NBS | Dedicated `u32 count` + `u32 string_count` + strings + `u32 der_len` + DER format (673 B inner) |
| `ProtectedProcesses` / `LoggedProcesses` | Only names of keys + 13 static default strings known | Now decrypted directly from `gguard` `C078`: 10 policy blocks and 11 `(name, flag)` entries recovered in full |
| `C05C` input | `32 zeros + hash` as inner plaintext | Inner message is the **32-byte hash** itself (`32 B hash + 32 B envelope tag = 64 B` wire buffer) |
| `acsvc.exe` service role | Manages `acdrv` via SCM imports and talks to driver | IAT + full decompile + live hook: **no** `OpenSCManagerW`/`DeviceIoControl` imports, no `GGDev11`/`acdrv` strings, 0 live IOCTLs; SCM operations belong to `gguard.exe`/`gameguard.exe` |
| `13` default names | `explorer.exe`/`Discord` table is whitelist | Default **logged processes** table (`LoggedProcesses` category); real lists come from config |
| Lab `0xA` BSODs | All caused by anti-cheat countermeasures | First `0xA` was caused by analysis hook stub shifting `rsp` (our own instrumentation bug) |
