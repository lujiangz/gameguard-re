# Evidence Index — Which Tool Found / Produced Which File

This document maps every evidence artifact in `evidence/` back to the **script, tool or command** that produced or collected it, and states the **method** and **what it proves**.

There are three categories of files here:

1. **Self-contained derived files — rebuildable inside this repo.** Produced by Python scripts in `tools/` from raw inputs committed in `evidence/`. You can regenerate all of them with:
   ```bash
   pip install pycryptodome
   python tools/run_all_checks.py
   ```
2. **Original research tool outputs — copied directly from the lab.** Produced by original scripts (also copied in `tools/`) from vendor binaries or VM memory cores (vendor `.sys`/`.exe` binaries and multi-megabyte `.elf` cores are not redistributed here).
3. **Raw captures and decompiler/disassembler listings** collected with `guiiohook` DLLs, REA/Ghidra and Capstone.

---

## 1. Self-Contained Derived Evidence (`script.py` → `output.txt`)

### 1.1 IOCTL Payload Decryption and Parsing Chain

Raw inputs: **19 raw IOCTL wire buffers** in [`live_payloads/raw/`](./live_payloads/raw/) (copied byte-for-byte from lab captures; how they were captured is explained in §3.1).

Generator script: **[`../tools/decrypt_ioctl_payloads.py`](../tools/decrypt_ioctl_payloads.py)** (uses shared parser **[`../tools/nbs.py`](../tools/nbs.py)**).

Run:
```bash
python tools/decrypt_ioctl_payloads.py
```

| Produced file (`xx.txt` / `.json` / `.bin`) | Found / generated with which script | Input file(s) and how it was produced | What it proves |
|---|---|---|---|
| **[`live_payloads/C024_params_parsed.txt`](./live_payloads/C024_params_parsed.txt)** (5,824 B, 99 lines) | **`tools/decrypt_ioctl_payloads.py`** (via `tools/nbs.py` `parse_nbs` and `format_nbs_lines`) | Decrypts raw `ggdump_10092_C024_in.bin` with `ioctlKey` (`AES-256-OFB`, `IV=0`), verifies 32-byte `SHA-256` tag, strips tag (`6,040 → 6,008 B`), verifies inner SHA-256 and parses T1–T5 lists | Complete live `paramsList` contents: **99 NBS records = 98 parameters + 1 `paramsList` meta record** (`81 T1 + 0 T2 + 9 T3 + 3 T4 + 6 T5`). Values verified bit-for-bit (exact byte consumption). |
| **[`live_payloads/C028_bootstrap.txt`](./live_payloads/C028_bootstrap.txt)** | **`tools/decrypt_ioctl_payloads.py`** | Decrypts raw `ggdump_3948_C028_in.bin` (`137 B`, starts `d968acec…`) using boot key `K0` (`552c97…`), verifies outer and inner SHA-256, parses 1-record NBS | Proves `C028` payload is a type-5 record named `"ioctlKey"` carrying the 32-byte session key `f550cabb…41cb` — the `K0` → `ioctlKey` transition in real captured bytes. |
| **[`live_payloads/C034_summary.txt`](./live_payloads/C034_summary.txt)** | **`tools/decrypt_ioctl_payloads.py`** | Decrypts raw `ggdump_10092_C034_in.bin` (`705 B` wire) with `ioctlKey` → `673 B` inner message; parses `u32 cert_count(1)`, `u32 str_count(3)`, 3 strings, `u32 der_len(525)`, DER bytes | Proves `C034` has a dedicated `SendCertsIoctl` binary layout (not NBS) and extracts exact subject/issuer strings (`GTS Root R4`) and byte offsets. |
| **[`live_payloads/C034_root_cert.der`](./live_payloads/C034_root_cert.der)** (525 B DER) | **`tools/decrypt_ioctl_payloads.py`** (`C034` slice `offset 148, length 525`) | Byte slice of decrypted `C034` inner message | Extracted X.509 DER certificate. SHA-256 = `349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d` (`GTS Root R4`, matches `TrustedCerts` row 440). |
| **[`live_payloads/C05C_exchange.txt`](./live_payloads/C05C_exchange.txt)** | **`tools/decrypt_ioctl_payloads.py`** | Decrypts `ggdump_10092_C05C_in.bin` and `ggdump_10092_C05C_out.bin` with `ioctlKey` and strips tags | Shows `C05C` inner request is a **32-byte hash** and inner response is **130 bytes** containing header marker `0x468`, path offset `40` (`+0x08`) and path byte length `56` (`+0x0C`) resolving to `C:\Windows\System32\smss.exe`. |
| **[`live_payloads/C018_extracted_strings.txt`](./live_payloads/C018_extracted_strings.txt)** | **`tools/decrypt_ioctl_payloads.py`** | Decrypts `ggdump_10092_C018_in.bin` (`139,807 B` wire) with `ioctlKey` → `139,775 B` inner message; extracts type-5 hash records and printable strings | Proves `C018` carries batched process/signer metadata: header `u32=125` + 32 zeros, process descriptions (`Windows Session Manager`, `Local Security Authority Process`, `Microsoft Defender Antimalware Service`, `Steam`…), account names (`TrustedInstaller`, `SYSTEM`, `Administrators`, `ggtestlab`) and signer strings (`GlobalSign GCC R45…`, `DigiCert Trusted G4…`). |
| **[`live_payloads/decryption_log.txt`](./live_payloads/decryption_log.txt)** | **`tools/decrypt_ioctl_payloads.py`** | Iterates all 19 raw files in `live_payloads/raw/`, tries `ioctlKey` and `K0`, records key and tag result | **18/18 non-`C028` files decrypt with `ioctlKey` (`SHA-256` tag OK); `C028` files decrypt with `K0` (`SHA-256` tag OK)** — 19/19 tag-verified. Lists SHA-256 of every raw buffer. |
| `live_payloads/decrypted/*.msg.bin` (19 files) | **`tools/decrypt_ioctl_payloads.py`** (`out_bin.write_bytes(msg)`) | Inner message (`envelope_plaintext[:-32]`, envelope SHA-256 tag removed) of each decrypted raw capture | Direct plaintext inputs for further offline analysis (e.g. `C02C` 425,312 B, `C008` 612,026 B, `C078` 31,761 B / 2,297 B). |

### 1.2 Process Policy Decryption (`ProtectedProcesses` / `LoggedProcesses`)

Generator script: **[`../tools/decrypt_process_policies.py`](../tools/decrypt_process_policies.py)**

Run:
```bash
python tools/decrypt_process_policies.py
```

| Produced file | Found with which script | Input and method | What it proves |
|---|---|---|---|
| **[`live_payloads/ProtectedProcesses.txt`](./live_payloads/ProtectedProcesses.txt)** | **`tools/decrypt_process_policies.py`** | Reads raw `live_payloads/raw/ggdump_3948_C078_in.bin`, decrypts outer envelope (`ioctlKey`), parses NBS (`BlobNamesList = ProtectedProcesses;LoggedProcesses`), decrypts `ProtectedProcesses` T5 blob with packet `BlobDecryptKey` (`8c93941c…9a219`), decodes UTF-16LE token blocks | **10 complete `ProtectedProcesses` policy blocks** with real option flags (`check_path`, `check_parent`, `strip_vm_access`, `vm_access_hook`, `handle_dup_source/target`, `set_info_only`, `read_only`, `check_for_appinfo_dll`, `game_access`, `anticheat_access`) on `lsass.exe`, `csrss.exe`, `svchost.exe`, `steam.exe`, `taskmgr.exe`, `procexp.exe`, `explorer.exe` etc. |
| **[`live_payloads/LoggedProcesses.txt`](./live_payloads/LoggedProcesses.txt)** | **`tools/decrypt_process_policies.py`** | Same `C078` packet; decrypts `LoggedProcesses` T5 blob with packet `BlobDecryptKey`, parses `[UTF-16 name\0][u16 flag]` records | **11 monitored processes** with exact 2-byte flags: `chrome.exe`(1), `amigo.exe`(1), `browser.exe`(1), `lsass.exe`(0), `svchost.exe`(0), `wmiprvse.exe`(1), `werfault.exe`(0), `esrv_svc.exe`(1), `auepmaster.exe`(1), `msmpeng.exe`(1), `beservice.exe`(1) (Defender and BattlEye explicitly included). |
| **[`live_payloads/ProtectedProcesses_decrypted_utf16.txt`](./live_payloads/ProtectedProcesses_decrypted_utf16.txt)** | **`tools/decrypt_process_policies.py`** | Raw decoded UTF-16LE token stream (`\x00` rendered as `\|`) | Direct token sequence for verifying the `exe + (key, value)*` block grammar without interpretation. |

### 1.3 Live `C078` Blob Extraction & Cross-Verification with Memory Cores

Generator script: **[`../tools/extract_gui_config_blobs.py`](../tools/extract_gui_config_blobs.py)**

Run:
```bash
python tools/extract_gui_config_blobs.py
```

| Produced file(s) | Found with which script | Input and method | What it proves |
|---|---|---|---|
| `config_blobs/live_c078_extracted/AllowedSteam.txt`, `AllowedCS16.txt`, `AllowedCSGO.txt`, `AllowedCS2.txt`, `AllowedCommon.txt`, `AllowedSystemCS2.txt` | **`tools/extract_gui_config_blobs.py`** | Decrypts raw GUI `C078` (`ggdump_10092_C078_in.bin`) with `ioctlKey`, parses NBS, decrypts each named T5 blob with packet `BlobDecryptKey` (`5d9365a3…`), splits UTF-16 strings | Exact live module allow lists (`11`, `34`, `60`, `100`, `105`, `1` items) received by driver from GUI over IOCTL. |
| `.../BlockedSystem.txt`, `.../VMTBlacklist.txt`, `.../VMTWhitelist.txt`, `.../ImageInfoSendOnce.txt`, `.../CS16Models.txt`, `.../CS16ModelsHD.txt`, `.../InvasiveSuspend.txt` | **`tools/extract_gui_config_blobs.py`** | Same `C078` NBS parse + per-blob AES-256-OFB decryption | Exact block lists (`13` blocked DLL patterns, `16` VMT patterns, `0` whitelist, `53` report-once EXEs, `9+9` model SHA-256 lines, empty `InvasiveSuspend`). |
| `.../SignFiltersSend_strings.txt`, `.../SignFiltersNotSend_strings.txt` | **`tools/extract_gui_config_blobs.py`** | Decrypts binary `SignFiltersSend` / `SignFiltersNotSend` blobs and extracts UTF-16 / ASCII strings | Recovers signature filter patterns (`invalid`, `ENE Technology Inc.`, `Inspect Element Ltd`, `Hangzhou Shunwang Technology Co.,Ltd`, `Microsoft Windows Third Party*`, `3300000*`, `Microsoft Time-Stamp PCA*`). |
| **[`config_blobs/live_c078_extracted/comparison_with_core.txt`](./config_blobs/live_c078_extracted/comparison_with_core.txt)** | **`tools/extract_gui_config_blobs.py`** | Compares the lists decrypted from the live IOCTL capture against `config_blobs/core_extracted/` (extracted independently from memory cores) | **13/13 text lists match core-extracted lists item-for-item in exact order.** Proves live wire config and runtime kernel memory store match. |

### 1.4 Cryptographic Verification Files

| Produced file | Generated with which script | Method | What it proves |
|---|---|---|---|
| **[`crypto_verification/k0_derivation.txt`](./crypto_verification/k0_derivation.txt)** | **`tools/verify_k0_and_c028.py`** (run `python tools/verify_k0_and_c028.py`) | Computes `AES-256-ECB(key, 0)` first block and `AES-256-OFB` decrypt of embedded `key`/`ct` immediates; decrypts raw `C028` from `live_payloads/raw/ggdump_3948_C028_in.bin` with derived `K0` | `K0 = 552c97…44c3cd` matches exactly; `C028` outer + inner SHA-256 both valid; extracted `ioctlKey = f550…41cb`; round-trip re-encryption reproduces raw ciphertext byte-for-byte; decrypting boot `C028` with `ioctlKey` fails tag check. |
| **[`crypto_verification/registry_crypto.txt`](./crypto_verification/registry_crypto.txt)** | **`tools/verify_registry_crypto.py`** (run `python tools/verify_registry_crypto.py`) | Reads `evidence/registry_export.reg`, decrypts `status` and `steam_id` with `acsvc` 8-DWORD key (`111c807d…`) and checks MD5. Also runs negative candidate-key tests on unresolved value `"1"` | `status` (`state=1` → `online=false`) and `steam_id` (`Steam64=0`) pass MD5 verification. Value `"1"` (752 B) has **0 matches** across tested `hiddenIdKey`/other-key AES modes — honest open item, not assumed to be `hiddenId`. |

### 1.5 Symbol & IOCTL Map Exports and Summaries

| Produced file | Generated with which script | Input & method | What it proves |
|---|---|---|---|
| **[`ioctl_switch_45.json`](./ioctl_switch_45.json)** | **`tools/export_ioctl_switch_json.py`** | Reads `evidence/newdrv_ioctl_handlers.pkl` (produced by `tools/newdrv_switch_map.py` switch-tree simulation) and filters out default reject handler `0xba8a0` | Exact **45 valid IOCTL codes** and handler RVAs for current driver. Used to build the 45-code table. |
| **[`olddrv_ioctl_switch.json`](./olddrv_ioctl_switch.json)** | **`tools/export_ioctl_switch_json.py`** | Reads `evidence/olddrv_ioctl_handlers.pkl` (produced by `tools/olddrv_ioctl_map.py`) | Earlier build's switch map — shows IOCTL codes/handlers shifted between builds. |
| **[`g_maps_strings.txt`](./g_maps_strings.txt)** (4,717 lines) | **`tools/export_gmaps_strings.py`** | Reads `evidence/g_maps_decrypted.json` (produced by `tools/decrypt_g_maps.py` AES-256-GCM G-tree decryption from core), decodes `pt_hex` to UTF-8/UTF-16 strings, escapes newlines (`<map>\t<string>`) | Flat searchable list of **all 4,717 decrypted G-tree strings** (`map1` 4,532 + `map2` 185), one entry per line. |
| **[`g_maps_summary.json`](./g_maps_summary.json)** | **`tools/export_gmaps_strings.py`** | Counts symbol prefixes over decoded strings | Machine-checked family counts: `MF*` = **75**, `DataFlow*` = **74**, `GameProt*` = **25**, `ACClient::Send*` = **56**, `HandleMasterCommand*` = **18**, `CliCmdAdd*` = **26**. |
| **[`hidden_id_symbols.txt`](./hidden_id_symbols.txt)** | **`tools/query_hwid_hiddenid_symbols.py`** | Queries `g_maps_decrypted.json` for `HiddenId*`, `DPWHiddenIdKey`, `hidden_id*`, `HwInfo*`, `CommandHwScan*` and disk/serial helpers | Complete verified list of the 12 `HiddenId*` functions, `DPWHiddenIdKey`, `hidden_id.cpp/.h/_ms`, and `HwInfo`/`ReportHwInfo`/disk-hash function names backing the `hiddenIdKey` explanation. |
| **[`hwid_json_fields.txt`](./hwid_json_fields.txt)** | **`tools/query_hwid_hiddenid_symbols.py`** | Checks each hardware/reporting/ChannelV2 JSON field name for membership in decrypted G-tree string set | Verified field names: `stored_disk_id`, `stored_reg_id`, `dhash`, `dhash0`, `hw_profile_guid`, `report_hw_info`, `wmi_bios_sn`, `wmi_board_sn`, `bios_uuids`, `neighbor_ip_*`, `upnp_device_*`, and ChannelV2 handshake fields `channel_hello`, `c_nonce`, `s_nonce`, `c_eph_pub`, `s_eph_pub`. |
| **[`driver_entry_emulation/run20_summary.txt`](./driver_entry_emulation/run20_summary.txt)** | **`tools/summarize_driver_entry_log.py`** | Parses `driver_entry_emulation/emu_vA_utf8.log` (emulator log), extracts K0 write hooks, callback logs, `ExEnumHandleTable`/`ZwQueryObject` traces, REC array and compares against reference 22 boot-core RVAs | Confirms `rax=0x0` at return sentinel, `flag=1`, `K0` value in cell, callback addresses, handle access change `0x101000 → 0x1000`, and **22/22 records matching real boot core**. |
| **[`verification_report.txt`](./verification_report.txt)** | **`tools/run_all_checks.py`** | Runs all 9 self-contained scripts above via subprocess and checks 11 invariant groups on their outputs | One-file audit certificate that all evidence files were regenerated and passed all checks. |
| **[`binary_hashes.json`](./binary_hashes.json)** | **`tools/collect_binary_hashes.py`** (with PE timestamp reader + SHA-256 on local binaries; binary files not redistributed) | Computed SHA-256, exact size and PE timestamp of local vendor and lab binaries (`--file label=path`) | Ground-truth binary identity table (including full SHA-256 of unpacked GUI RAM image `d797dc67…ebf1`). |

---

## 2. Direct Outputs of Original Research Scripts (Copied)

These files were generated during the lab analysis by the original scripts listed below (copies in `tools/`). Their inputs were vendor binaries or full VM memory cores which are **not** committed to this repository for size/copyright reasons — SHA-256 hashes of those binaries are in `binary_hashes.json`.

| Evidence file in `evidence/` | Generated by script / tool (in `tools/`) | Input file(s) and method | Notes |
|---|---|---|---|
| **[`g_maps_decrypted.json`](./g_maps_decrypted.json)** (858 KB) | **`tools/decrypt_g_maps.py`** | Input: VM core `ggcore_loaded_after_init.elf` (driver base `0xfffff8022aa60000`). Walks `map1`/`map2` red-black trees, decrypts each `0x60`-byte node payload with **AES-256-GCM** (master key from `base+0x1ec5c8`, nonce `C[:12]`, tag last 16 B, AAD = 8 bytes at `node+0x28`) | Output has `pt_hex` for 4,532 (`map1`) + 185 (`map2`) nodes. Feed into `export_gmaps_strings.py` to get text. |
| **[`newdrv_ioctl_handlers.pkl`](./newdrv_ioctl_handlers.pkl)** (976 B) | **`tools/newdrv_switch_map.py`** | Input: current `acdrv_new_embedded.sys` (`5f463463…3bbe`). Simulates binary-search IOCTL switch tree at `0xb9611` over 128 slots with Capstone | Dict `code -> handler RVA` (83 slots = default `0xba8a0`, 45 valid handlers). |
| **[`olddrv_ioctl_handlers.pkl`](./olddrv_ioctl_handlers.pkl)** (368 B) | **`tools/olddrv_ioctl_map.py`** | Input: earlier `acdrv.sys` (`798ae497…72f1`, 25,595,584 B). Simulates older switch tree (`0xb6430` region) | Dict of 45 older-build switch entries (different code set from current driver). |
| `config_blobs/core_extracted/AllowedSteam.txt`, `AllowedCS16.txt`, `AllowedCSGO.txt`, `AllowedCS2.txt`, `AllowedCommon.txt`, `AllowedSystemCS2.txt` | **`tools/gg_extract_full.py`** (inputs discovered by **`tools/gg_find_records2.py`**, read via **`tools/core_mem.py`** and **`tools/core_revmap.py`**) | Input: VM core `ggcore_p14_s1b.elf` + record list `p14_records_full.pkl`. Decrypts T5 named blobs with AES-256-OFB `IV=0` (`BlobDecryptKey` from core), splits UTF-16 text on `\x00` and writes UTF-8 lines | Module allow lists from driver named-blob store in memory. Compared with live `C078` lists (13/13 match). |
| `config_blobs/core_extracted/BlockedSystem.txt`, `VMTBlacklist.txt`, `VMTWhitelist.txt`, `ImageInfoSendOnce.txt`, `CS16Models.txt`, `CS16ModelsHD.txt`, `InvasiveSuspend.txt` | **`tools/gg_extract_full.py`** (same pipeline) | Same `p14` core blobs, AES-256-OFB decrypted and decoded | Blacklists, VMT rules, model hashes and behavior values from runtime store. |
| **`config_blobs/core_extracted/TrustedCerts.txt`** (52,369 B, 759 lines) | **`tools/gg_extract_full.py`** (same pipeline) | `TrustedCerts` ASCII blob decrypted with AES-256-OFB(IV=0) (`51,613` chars) and split on NUL/CRLF into lines | **759 lines** of `<3 Y/N flags><64 hex SHA-256>`. Delivered in a second `C078` wave from server/GUI config. |
| **`config_blobs/core_extracted/pciIdBlob.inflated`** (2,765,799 B) | **`tools/gg_extract_full.py`** | `pciIdBlob` AES-256-OFB decrypted (422,736 B) then `zlib.decompress` | Inflated byte size matches `pciIdBlobInflatedSize` (`0x2A33E7` = 2,765,799) exactly. PCI vendor/device database. |
| **`config_blobs/core_extracted/devClassesBlob.inflated`** (10,063 B) | **`tools/gg_extract_full.py`** | `devClassesBlob` AES-256-OFB decrypted (2,291 B) then `zlib.decompress` | Inflated size matches `devClassesBlobInflatedSize` (`0x274F` = 10,063). Device class table. |
| **[`driver_entry_emulation/emu_vA_utf8.log`](./driver_entry_emulation/emu_vA_utf8.log)** (305 KB) | **`tools/emu_vA.py`** (run20 Unicorn x64 emulation; encoding converted from original UTF-16LE `emu_vA.log` to UTF-8 without altering text content) | Runs original `acdrv` `DriverEntry` under Unicorn x64 with mapped real system module images, CPUID, ACPI, PoolTag and NT API stubs. ~165 s emulated time, ends at sentinel `0x50000000` with `rax=0` | Full execution log proving K0 derivation/writes, callback registration and 22 record writes. Summarized by `summarize_driver_entry_log.py` → `run20_summary.txt`. |

---

## 3. Raw Captures, Disassembly and Decompiler Output

### 3.1 Raw IOCTL Captures (`live_payloads/raw/ggdump_*.bin`, 19 files)

**How they were found:**
- Captured on the guest VM by injecting our research DLL into user-mode processes via `AppInit_DLLs` (because direct `VirtualAllocEx`/`CreateRemoteThread` injection was blocked by `ObRegisterCallbacks`).
- Hook code: **`tools/guiiohook/hook.S`** + **`tools/guiiohook/logger.c` / `logger2.c` / `logger3.c`** (compiled into `guiiohook.dll`, `guiiohook2.dll`, `guiiohook_steam.dll`).
- Method: inline 16-byte `FF 25 …` hook on `ntdll!NtDeviceIoControlFile`; before syscall (`hook_pre`) it saves raw `InputBuffer` bytes when handle path matches `\\.\GGDev11` (and for `logger2`/`logger3` filters by GameGuard processes/PIDs) into `ggdump_<pid>_<CODE>_in.bin`; after syscall (`hook_post`) it saves returned `OutputBuffer` bytes into `ggdump_<pid>_<CODE>_out.bin`.
- Those raw `.bin` buffers are **ciphertext** (outer envelope AES-256-OFB). Feeding them to `tools/decrypt_ioctl_payloads.py` with `K0`/`ioctlKey` verifies their SHA-256 tags and decrypts them — proving both the capture integrity and envelope model.

### 3.2 Driver `.text` Disassembly Listings (`disassembly/driver_text/*.txt`)

Generator script: **[`../tools/disassemble_key_functions.py`](../tools/disassemble_key_functions.py)** (Capstone 5.x, x86-64; requires `--driver` pointing to current `acdrv.sys` image `SHA-256 5f463463…3bbe`). All 9 `.txt` files in this folder were generated by running that exact script. Original function inspection also used **`tools/newdrv_tools.py`** (`dis`/`refs`/`callers` helpers).

| File (`xx.txt`) | Generated by | Driver RVA range | Function and what it shows |
|---|---|---|---|
| `k0_generator_0x4c960.txt` | `tools/disassemble_key_functions.py` | `0x4C960..0x4CA20` (34 instructions) | `K0` generator — immediate key/ct writes to stack and call into crypto wrapper |
| `ioctl_dispatcher_0xb9474.txt` | `tools/disassemble_key_functions.py` | `0xB9474..0xB9694` (131 instructions) | `IRP_MJ_DEVICE_CONTROL` dispatcher — `C0B4`/`C0C4` exception checks, `inlen==0` check, OFB call, `SHA-256` check, `0xb8760`/`0xb9230` gate calls |
| `ioctl_gate_0xb9230.txt` | `tools/disassemble_key_functions.py` | `0xB9230..0xB9368` (98 instructions) | `IoctlGate` — proves all exits converge on `0xb935a` (`mov al, 1`), 7 gated codes and slot logic |
| `ioctl_category_ownership_0xb9368.txt` | `tools/disassemble_key_functions.py` | `0xB9368..0xB94B0` (106 instructions) | Category ownership check — name comparisons and report path returning `al=1` |
| `foreign_caller_0xb8760.txt` | `tools/disassemble_key_functions.py` | `0xB8760..0xB88A0` (82 instructions) | Foreign-caller first-seen telemetry routine |
| `c028_tlv_parser_0x445f4.txt` | `tools/disassemble_key_functions.py` | `0x445F4..0x44BD4` (406 instructions) | `C028` NBS parser — inner SHA-256 verification, `"ioctlKey"` string compare, 32-byte key copy to `0x25F3F8` and `flag[0x25F07C]=1` |
| `c078_config_parser_entry_0x41030.txt` | `tools/disassemble_key_functions.py` | `0x41030..0x41330` (197 instructions) | `C078` 18-key parser entry region |
| `c024_params_parser_0x430fc.txt` | `tools/disassemble_key_functions.py` | `0x430FC..0x433FC` (196 instructions) | `C024` `paramsList` NBS parser entry |
| `c02c_blob_parser_0x43b90.txt` | `tools/disassemble_key_functions.py` | `0x43B90..0x43EB0` (200 instructions) | `C02C` parser — entry checks `[0x25F398]`/`[0x25F380]` for one-shot guard |

### 3.3 `acsvc.exe` Ghidra Decompilations (`disassembly/acsvc/*.c` and `acsvc_analyze.json`)

**Tool chain that produced them:** REA 7.1.0 (`npx rea-agents`) + **Ghidra 12.2** headless decompiler on original `samples/acsvc.exe` (image base `0x140000000`).

- `evidence/acsvc_analyze.json` ← produced by `rea analyze samples/acsvc.exe --provider ghidra --format json` (reported `1502` procedures, `1088` strings, Ghidra provider `12.2`).
- `evidence/disassembly/acsvc/0x<address>.c` ← 25 selected files copied from full `decompile-all` pseudo-C output (1,355 functions total decompiled with 0 failures). Each filename is the function's exact virtual address.

See **[`disassembly/README.md`](./disassembly/README.md)** for a table mapping each of the 25 `.c` files to its exact verified role (entry `--run=`, service main, NULL DACL shared memory creator, HTTP parser with `Origin:`/`403 Forbidden` strings, JSON callback handler, ICMP worker, registry AES/MD5 chain and `CreateProcessAsUserW` launcher).
