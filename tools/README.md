# Tools Directory Guide

This directory contains two kinds of tools:
1. **Self-contained verification and extraction scripts** written to run directly against evidence files committed in this repository.
2. **Original analysis scripts** copied byte-for-byte from the lab (`shutil.copy2`, originals untouched) so their exact logic is preserved.

All script names and contents are in English.

---

## 1. Self-Contained Scripts (Run Inside a Fresh Clone)

All scripts below use `Path(__file__).resolve().parents[1]` to locate the repository root — they work from any working directory after cloning.

### Run Everything at Once

```bash
pip install pycryptodome
python tools/run_all_checks.py
```

`tools/run_all_checks.py` runs 9 scripts in order and verifies 11 invariant groups, exiting `0` and writing [`../evidence/verification_report.txt`](../evidence/verification_report.txt) on success.

| Script | Dependencies | Input (inside repo) | What it outputs | Re-runnable standalone? |
|---|---|---|---|---|
| `nbs.py` (library) | `pycryptodome` | Imported by other scripts | NBS/TLV parser (`parse_nbs`, `format_nbs_lines`) and AES-256-OFB envelope helper (`decrypt_envelope`) plus `K0` and `IOCTL_KEY` constants | Library module |
| `decrypt_ioctl_payloads.py` | `pycryptodome` | `evidence/live_payloads/raw/ggdump_*.bin` (19 raw captured IOCTL buffers) | `live_payloads/C024_params_parsed.txt`, `C028_bootstrap.txt`, `C034_summary.txt`, `C034_root_cert.der`, `C05C_exchange.txt`, `C018_extracted_strings.txt`, `decryption_log.txt`, and `decrypted/*.msg.bin` | Yes (`python tools/decrypt_ioctl_payloads.py`) |
| `decrypt_process_policies.py` | `pycryptodome` | Raw `ggdump_3948_C078_in.bin` (`gguard` `C078` packet) | `live_payloads/ProtectedProcesses.txt` (10 blocks), `LoggedProcesses.txt` (11 items), `ProtectedProcesses_decrypted_utf16.txt` | Yes |
| `extract_gui_config_blobs.py` | `pycryptodome` | Raw `ggdump_10092_C078_in.bin` + `evidence/config_blobs/core_extracted/` | `config_blobs/live_c078_extracted/*.txt` (13 live lists + 2 filter string summaries + `comparison_with_core.txt`) | Yes |
| `verify_k0_and_c028.py` | `pycryptodome` | Embedded `0x4c960` key/ct immediates + raw `ggdump_3948_C028_in.bin` | `crypto_verification/k0_derivation.txt` (asserts all checks pass) | Yes |
| `verify_registry_crypto.py` | `pycryptodome` | `evidence/registry_export.reg` | `crypto_verification/registry_crypto.txt` (verifies `status`/`steam_id` MD5 and logs negative tests on value `"1"`) | Yes |
| `export_ioctl_switch_json.py` | Python stdlib | `evidence/newdrv_ioctl_handlers.pkl` and `olddrv_ioctl_handlers.pkl` | `evidence/ioctl_switch_45.json` (45 valid codes) and `olddrv_ioctl_switch.json` | Yes |
| `export_gmaps_strings.py` | Python stdlib | `evidence/g_maps_decrypted.json` | `evidence/g_maps_strings.txt` (4,717 lines) and `g_maps_summary.json` (family counts) | Yes |
| `query_hwid_hiddenid_symbols.py` | Python stdlib | `evidence/g_maps_decrypted.json` | `evidence/hidden_id_symbols.txt` and `evidence/hwid_json_fields.txt` | Yes |
| `summarize_driver_entry_log.py` | Python stdlib | `evidence/driver_entry_emulation/emu_vA_utf8.log` | `driver_entry_emulation/run20_summary.txt` (parses run log and verifies 22/22 boot-core match, `rax=0`, K0 cell) | Yes |
| `run_all_checks.py` | `pycryptodome` (for subprocesses) | Runs the scripts above | `evidence/verification_report.txt` | Yes |
| `disassemble_key_functions.py` | `capstone`, `pefile` | Requires `--driver path/to/acdrv_new_embedded.sys` (driver binary not in repo) | Writes `evidence/disassembly/driver_text/*.txt` (already generated and committed by this script) | Yes, if you supply the matching `.sys` file (SHA-256 `5f463463…3bbe`) |
| `collect_binary_hashes.py` | Python stdlib | Local binary file paths via `--file label=path` | JSON with size, SHA-256, PE timestamp and optional metadata | Yes |

---

## 2. Original Lab Analysis Scripts (Reference Copies)

These scripts were copied unchanged from the lab so readers can audit the exact code that produced original evidence files. **Because they were written for live lab sessions, they contain hardcoded lab paths** (for example `C:\Users\luji\Desktop\asdasd\...` or `D:\sanal\gglab\*.elf`) and expect vendor binaries or multi-megabyte VM memory cores that are **not** included in this repository.

If you adapt them to your own environment, update their path constants at the top of each file.

| Script / source | Dependencies | Original purpose & lab inputs |
|---|---|---|
| `core_mem.py` | Python stdlib | Reads ELF VM core dumps (`VBoxManage debugvm dumpvmcore`): maps ELF physical segments and walks x64 page tables (`CR3`) to read virtual memory (`CoreMem.read_phys`, `CoreMem.read_virt`). Imported by other core scripts. |
| `core_revmap.py` | `core_mem.py` | Reverse-maps physical pages to virtual addresses using page-table entries. |
| `decrypt_g_maps.py` | `core_mem.py`, `cryptography` (`AESGCM`) | Decrypts G-tree string maps (`map1`/`map2`) from a boot VM core (`ggcore_loaded_after_init.elf` via hardcoded `CORE` path and `BASE`) with AES-256-GCM. **Produced `evidence/g_maps_decrypted.json`.** |
| `gg_find_records2.py` | Python stdlib | Scans core memory for NBS TLV named-blob records (`name\0` + `u32 type`). **Produced record `.pkl` lists such as `p14_records_full.pkl`** (consumed by `gg_extract_full.py`). |
| `gg_extract_full.py` | `core_mem.py`, `pycryptodome` | Maps records to VAs using CR3, decrypts named blobs with AES-256-OFB (`BlobDecryptKey`), inflates zlib blobs (`pciIdBlob`, `devClassesBlob`) and writes text lists. **Produced the `config_blobs/core_extracted/` files.** |
| `newdrv_switch_map.py` | `capstone` | Simulates current driver IOCTL switch tree (`0xb9611`) and writes `newdrv_ioctl_handlers.pkl` (`evidence/newdrv_ioctl_handlers.pkl`). |
| `olddrv_ioctl_map.py` | `capstone` | Simulates earlier driver IOCTL switch tree and writes `olddrv_ioctl_handlers.pkl` (`evidence/olddrv_ioctl_handlers.pkl`). |
| `newdrv_tools.py` | `capstone` | Interactive/batch `.text` disassembler, cross-reference finder (`refs`) and caller finder (`callers`) used on `samples/acdrv_new_embedded.sys` for gate and parser analysis. |
| `emu_vA.py` | `unicorn`, `capstone`, `pefile` (and local module images) | Full Unicorn x64 emulation of `acdrv.sys` `DriverEntry` with realistic kernel API stubs, CPUID/ACPI/PoolTag data, module images, handle tables and `ZwQueryObject`. **Produced run20 log (`emu_vA.log`).** Requires lab kernel images/core paths configured in script. |
| `emu_gc.py` | `unicorn`, `pefile` | Unicorn x64 emulator for `acsvc.exe` (expects `samples/acsvc.exe` relative to cwd). Patches IAT with stubs and emulates heap APIs to run `FUN_140001150` / `decrypt_blob`. |
| `decrypt_reg.py` | `emu_gc.py`, `pycryptodome` (reference check) | Loads `artifacts\Gameguard_registry.reg` (path relative to cwd), decrypts registry values with `emu_gc.decrypt_blob` and prints MD5 tag match. Independently proved AES-256-OFB+MD5. |
| `dump_gui_image.ps1` | PowerShell (`ReadProcessMemory` P/Invoke) | Runs in guest Session 1; dumps target GUI process memory at timed snapshots (packed 161 ms and unpacked 1305 ms) to produce the 31.6 MB unpacked GUI image. |
| `gui_analyze.py` | `capstone` | Analyzes unpacked GUI memory image: parses IAT copy and unwind functions, locates `DeviceIoControl` callers and disassembles `C048`/`C05C` flows. |

### `tools/guiiohook/` — Live IOCTL Hook Sources (C and x64 Assembly)

Sources used to build the research DLLs injected via `AppInit_DLLs` on the test VM (build with MinGW `gcc`, `-nostdlib` / `-shared`):

| File | Built into | Notes |
|---|---|---|
| `hook.S` | All `guiiohook*` DLLs | x64 `NtDeviceIoControlFile` hook entry/exit assembly, syscall stub and `atomic_patch16` (`lock cmpxchg16b`). Latest copy in repo includes the synthetic syscall stack (`SYSRSP`) hardening — see `docs/methodology.md` for version differences. |
| `logger.c` | `guiiohook.dll` | Initial logger: hex previews of buffers (in ≤96 B, out ≤128 B) and codes, logged to `C:\gglab\guiio.log`. |
| `logger2.c` | `guiiohook2.dll` | Improved logger with PID annotations, path filtering and full payload dumps (produced most chain logs). |
| `logger3.c` | `guiiohook_steam.dll` / `guiiohook3.dll` | Hardened logger (`patch_prolog_safe` with `atomic_patch16` and Toolhelp thread-suspend fallback); variant compiled for tracing `steam.exe` as well as GUI/`gguard`. |

> **Historical version note:** `hook.S` and `logger3.c` in this folder are the final hardened versions; earlier live capture runs used earlier `hook.S`/`logger.c` and `logger2.c` builds (as documented in `docs/methodology.md`). Live evidence payloads in `evidence/live_payloads/raw/` came from those earlier live runs.

---

## 3. Dependencies Summary

| Package | Needed for |
|---|---|
| Python 3.10+ standard library | `export_ioctl_switch_json.py`, `export_gmaps_strings.py`, `query_hwid_hiddenid_symbols.py`, `summarize_driver_entry_log.py`, `collect_binary_hashes.py`, `core_mem.py`, `core_revmap.py` |
| `pycryptodome` (`pip install pycryptodome`) | All envelope/NBS/blob decryption and verification scripts (`nbs.py`, `decrypt_ioctl_payloads.py`, `decrypt_process_policies.py`, `extract_gui_config_blobs.py`, `verify_k0_and_c028.py`, `verify_registry_crypto.py`, `gg_extract_full.py`) |
| `cryptography` | Original `decrypt_g_maps.py` (`AESGCM`) |
| `capstone` (and `pefile` for PE loading) | Disassembly scripts (`newdrv_tools.py`, `newdrv_switch_map.py`, `olddrv_ioctl_map.py`, `disassemble_key_functions.py`) |
| `unicorn` (and `pefile`, `capstone`) | Full CPU emulators `emu_vA.py` and `emu_gc.py` |
| PowerShell 5.1+ (Windows guest) | `dump_gui_image.ps1` |
| MinGW `gcc` / `as` (x64 Windows) | Building `guiiohook` DLLs from `hook.S` and `logger*.c` |
