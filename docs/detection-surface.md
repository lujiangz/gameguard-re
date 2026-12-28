# Detection and Monitoring Surface — What GameGuard Checks and What It Does NOT Check

This document separates three things that are often conflated:
1. **Capabilities confirmed active in the live policy (`C024` flags = 1)** or directly observed live.
2. **Capabilities present in code/symbols or policy-enabled, but whose specific data packet was not captured live.**
3. **Capabilities that exist in code but are disabled (`0`) in the live policy — and features that do not exist in the symbol/string map at all.**

Evidence labels:
- **[Live Confirmed]** — directly observed on wire, in decrypted payloads, core dumps or emulation.
- **[Live Config: ON]** — flag value `1` in decrypted `C024` (`evidence/live_payloads/C024_params_parsed.txt`).
- **[Live Config: OFF]** — flag value `0` in decrypted `C024` (code exists, policy disables it).
- **[Symbol Present]** — symbol/field/string in decrypted G-tree map (`evidence/g_maps_strings.txt`), not separately proven live-triggered.

---

## 1. Summary Matrix — What It Checks vs What It Does NOT Check

| Area | What GameGuard checks / monitors | What it does NOT check or has disabled (in this policy) |
|---|---|---|
| **Boot & environment** | Secure Boot (`SecureBoot` UEFI variable from both `gguard` and driver), hypervisor/VM (`CPUID` hypervisor bits, VMX/SVM, port I/O `in eax,dx`, RDMSR, KVA shadow, ACPI tables, PoolTags, PCI IDs), TPM/PCR boot log, `lastSupportedWin10Build=19044` | Does **not** allow unsigned/test-signed drivers in production (WHQL enforced); VM lab only ran because environment gates were patched for analysis. |
| **Anti-debug** | `int3`, `int 0x2d`, `int1`/ICEBP traps in SEH worker thread, `KdDebuggerEnabled`, `KdDebuggerNotPresent`, `KUSER_SHARED_DATA+0x2D4`, debug port (`disableAntiDebug=0` → **ON**) | Does not merely warn: returns `0x80000007` (Win32 `675`) on debugger detection. |
| **Kernel integrity** | `ntoskrnl.exe`, `FLTMGR.SYS`, `ntdll.dll` disk-vs-memory comparison, `MmCopyMemory` code scan (`nt+0x6fc000`), BigPool imports (`bigpoolImportsCheckEnabled=1`, every 120 s, non-paged pool, skips tag `"Io  "`), PatchGuard telemetry, hidden modules (`hiddenModulesScanIntervalSec=300`), callback removal checks (`threadNotifyCallbackRemovalCheckIntervalSec=1`), active 2-pass handle-table mutation test, `\Driver`/`\Device` object directories, symbolic links | `bigpoolImportsCheckInspectPagedPool=0` (**OFF**) → paged pool is **not** inspected by BigPool import check. |
| **Signature verification hijacks** | Registry `CryptSIPDllGetSignedDataMsg` and `CryptSIPDllVerifyIndirectData` (64-bit and `WOW6432Node`, GUID `{C689AAB8-8E78-11D0-8C47-00C04FC295EE}`), `AppInit_DLLs` strings, `check_for_appinfo_dll` and `check_for_wer_svc_dll`, EFI boot files (`bootmgfw.efi`, `*.efi`), Secure Boot `db` summary | Although it checks `AppInit_DLLs` in policy/strings, in lab an `AppInit_DLLs` DLL still **loaded into GUI** via OS loader (see `process-policies`/`threats`) — it detects/monitors the surface rather than blocking OS loading outright. |
| **Windows Firewall rules** | `FirewallPolicy\FirewallRules` registry key with suspension/punish intervals (`activeGamesSuspensionIntervalOnFwRuleSec=5`, `IgnoreInterval=10`, `PunishInterval=600`) — watches firewall rule interference with active games | — |
| **Process & thread handles** | `ObRegisterCallbacks` on Process (`320520`) and Thread (`320521`), Create + Duplicate operations; per-PID policy registry (`GameProt`); handle enumeration (`enumHandleThreadIntervalSec=30`); protected process rules against `handle_dup_source`/`handle_dup_target` | Does not strip rights indiscriminately from all allowed trusted callers: `game_access`, `anticheat_access`, `read_only`, `set_info_only` flags define granular rules. |
| **Memory & injection** | VAD scanning (`vad_scan`), injected non-image executable memory (`ExecScanIsModuleInjectedImage`), PEB LDR link consistency (`ExecScanCheckWin32LdrLinks`), manually mapped images (`manually_mapped_image`), reflective PE header parsing (`PeModGetModulePeInfoFromMem`), `um_alloc_track` events (`OpenProcess`, `OpenThread`, `CreateThread`, `AllocMemory`, `ProtectMemory`, `WriteMemory` notifications) | `enableProcessProtection=1` and `enableAntiInjectProtection=1` (**ON**). |
| **Code hooks & patches** | Inline hooks (`CheckForInlineHooks`), IAT/import hooks (`hw_imports_check`, `hwDllHooksCheckIntervalSec=60`), code-section SHA-256 (`CalcSha256ForCodeSections`, `image_patch_check`), internal kernel function pointer integrity (`CodeSearchFind*`, `FindIopXxxControlFilePtr`) | — |
| **Windows global hooks** | Mouse/keyboard hook inspection every `12 s` (`winhooksCheckIntervalSec=12`), reports foreign hooks (`winhooksSendForeignHooksNotification=1` **ON**), `WH_KEYBOARD_LL`/`WH_MOUSE_LL` strings, raw/virtual input (`ACClient::SendVirtualInput`) | **Automatic removal OFF:** `winhooksRemoveNonAcMouse=0` and `winhooksRemoveNonAcKeyboard=0`. It reports hooks by default, though reset commands (`CliCmdAddResetKbWinhook`/`ResetMouseWinhook`) exist. |
| **Suspended threads** | GUI thread suspension check every `1 s` (`guiThreadSuspendCheckIntervalSec=1`), thread suspension notifications every `3 s` | `InvasiveSuspend` config blob decrypted to empty (`0x0000`). |
| **Storage spoofing** | `enableAntiStorageSpoofingProtection=1` (**ON**), `SrbShimHookDeviceControl` (SRB SCSI pass-through spoofing detection), storage driver watch list (`storahci.sys`, `stornvme.sys`, `ataport.sys`, `atapi.sys`, `classpnp.sys`, `storport.sys`, `disk.sys`, `LSI_SAS.sys`, `LSI_SCSI.sys`) | `storageDriversPatchCheck=0` (**OFF**) — storage driver code-patch check flag disabled (while hook/spoof checks remain enabled). |
| **Module path lists** | `MF*` path/wildcard allow/block rules (`AllowedSteam` 11, `AllowedCS16` 34, `AllowedCSGO` 60, `AllowedCS2` 100, `AllowedCommon` 105, `AllowedSystemCS2` 1, `BlockedSystem` 13) applied at file create and section mapping (`MFPreOpAcquireForSectionSync`) | Path lists contain **no hashes** and **no certificates** — those are a separate layer (`TrustedCerts`, `PlistPeHash*`, `C05C`). |
| **Signatures, certificates & hashes** | `TrustedCerts` (759 SHA-256 digests with 3 `Y/N` flags each), `CertStore` roots from `C034`, `SignCheckIoctlOpenFileByHash` (opens files by hash!), `PlistPeHash*` worker pool, `PeGetPeauthWinCertPtr` / `VerifyPeauthDigestForPath`, GUI `WinVerifyTrust` + `VerQueryValueW` + `LsaLookupSids` via `C05C`, batched `C018` process/signer/SID reports | `sendSigScanNotifications=0` (**OFF** — detailed scan-start notifications off; detections still go via `SendScanMatch`/`SendSecurityNotification`), `dumpDriverOnMissedSignature=0` (**OFF** — unsigned-driver auto-dump disabled). |
| **Game assets** | Player model SHA-256 (`CS16Models` 9, `CS16ModelsHD` 9), model **reparse point** checks (`MFCheckForSWReparse`, reparse path creation), VPK archive content parsing (`minifilterVpkMode=2`), `VMTBlacklist` (16 `.vmt` patterns), CS 1.6 `particleman`/`gas_puff` load checks (`SendParticlemanNotLoadedNotification`, `SendGasPuffNotLoadedNotification`) | `VMTWhitelist` is **empty** (0 entries). |
| **Game launch context** | Game executables `hl.exe` (CS 1.6), `csgo.exe`, `cs2.exe` and GoldSrc `hw.dll`/`sw.dll`; Steam parent/path check (`GameProtCheckSteamPathForPid`, `check_parent`, `check_path`) — `hl.exe` launched directly outside Steam got `Access is denied` live while `steam.exe -applaunch 10` worked | Name/path rule had limits: an identical binary copied to another filename (`hlcopy.exe`) was not blocked by that specific path rule (other detection layers still apply). |
| **Hardware fingerprint (HWID)** | PCI IDs (`pciIdBlob`), SMBIOS/BIOS UUID (`parseSMBIOSTable=1`, `bios_uuids`), disk serials via AHCI/IDE (`readInfoFromAhciController=1`, `readInfoFromIdeController=1`), WMI (`wmi_bios_sn`, `wmi_board_sn`, `wmi_cpu_sn`, `wmi_mem_sn`), TPM WBCL (`dumpTpmLog=1`), monitor EDID hash, NIC/MAC/gateway/DNS, LAN neighbors/UPnP fields (symbol level), CPU/OS identifiers, UEFI variables | **NVMe controller read OFF** (`readInfoFromNvmeController=0`); **RAM SPD read OFF** (`retrieveSPDInfo=0`, `spdLogs=0`); raw **SMBIOS table full dump OFF** (`dumpSMBIOSTable=0` — parsed fields are collected instead); TPM log read from file **OFF** (`loadTpmLogFromFile=0`). |

---

## 2. Signature Result Filters (`SignFiltersSend` / `SignFiltersNotSend`) — Decrypted Content

Both binary filter blobs were decrypted from the live GUI `C078` (`tools/extract_gui_config_blobs.py`, outputs `SignFiltersSend_strings.txt` and `SignFiltersNotSend_strings.txt`):

### `SignFiltersSend` (444 B ciphertext → 444 B decrypted)

Binary records starting with UTF-16 `flt` containing these patterns/strings:

| Filter field value found | Type |
|---|---|
| `invalid` | Invalid-signature state filter tag |
| `ENE Technology Inc.` | Publisher / certificate subject pattern |
| `Inspect Element Ltd` | Publisher / certificate subject pattern |
| `Hangzhou Shunwang Technology Co.,Ltd` | Publisher / certificate subject pattern |
| `Microsoft Windows Third Party*` | Wildcard publisher pattern |

### `SignFiltersNotSend` (174 B ciphertext → 174 B decrypted)

| Filter field value found | Type |
|---|---|
| `3300000*` (ASCII, appears twice) | Numeric/status-code pattern filter |
| `Microsoft Time-Stamp PCA*` | Timestamp countersignature authority name pattern |
| Timestamp/date bytes `df 07 01 01` (`0x07df` = 2015, month `01`, day `01`) | Date threshold fields inside binary filter record (exact record bitfield layout in `.tkz`) |

These filters control **which signature-check results are reported or suppressed when sending to the server** — e.g., well-known Windows third-party/timestamp chains versus specific publisher names. They are separate from the 759-entry `TrustedCerts` list.

---

## 3. Privacy-Sensitive Surfaces — Capability vs Live Policy

| Surface | Evidence level | Symbol / IOCTL chain | Honest limitation |
|---|---|---|---|
| **`notepad.exe` text capture** | **[Live Config: ON]** (`notepadTextCapture=1`) + **[Symbol Present]** | `notepad.exe` → `CliCmdAddNotepadProcessStarted` → **`TextIoctlNotepadText`** → `DataFlowCmdAddNotepadText` → `ACClient::SendNotepadText` (`notepad_text_capture`, `notepad_text`, `DPWNotepadTextCapture`) | `TextIoctl` name shows text travels from user mode into driver via IOCTL before being queued to server. A populated Notepad text packet was **not captured live**, so exact trigger scope (focused window vs all Notepad windows, character cap) is unverified. |
| **Screenshots** | **[Live Config: ON]** + **[Symbol Present]** | `ssTimerMinSec=15`, `ssTimerMaxSec=25`, `ssQuality=99`, `encryptScreenshots=1` → `UploadScreenShot` / `UploadScreenShotPacked` → `acweb33deb…gameguard.ac:443`; instant via `HandleMasterCommandScreenshot` | `inactiveGameSs=0` disables timer screenshots when game is inactive. Encrypted upload bytes were not intercepted in lab. |
| **Console / terminal tracking & GIF screenshots** | **[Live Config: ON]** + **[Symbol Present]** | `consoleGifSs=1`, `consSendIntervalSec=2`, `CliCmdAddConsoleProcessStarted`, `WindowsTerminal.exe` string, `player_console`, `console_gif_sceenshots`, `DataFlowCmdAddPlayerConsoleMsgs`, `ACClient::SendPlayerConsole` | `WindowsTerminal.exe` symbol exists alongside player console symbols, but a live console capture packet was not captured to confirm whether non-game terminal windows are read or only game console state. |
| **Steam cookies from `steamwebhelper` memory** | **[Symbol Present]** | `steam_cookies.cpp` module (`SteamCookiesCollectFromWebHelper`, `SteamCookiesGetWebHelper`, `SteamCookiesSearchMemBlock`, `SteamCookiesGetCookieFromMemBlock`, `SteamCookiesSelectTopCookieForName`, `SteamCookiesSearchCookiesForVal`) | Dedicated module to scan Steam's CEF helper process memory for Steam session cookies. Not observed firing live. |
| **Steam auth codes** | **[Symbol Present]** (+ `steam_auth_codes` parameters) | `steam_auth_codes.cpp`, `ACClient::SendSteamAuthCodes`, `DataFlowCmdAddSteamAuthCodes`, `ACClient::SendSteamRequest` | Used to bind anti-cheat session to a genuine Steam login token. |
| **LAN neighbors & UPnP device inventory** | **[Symbol Present]** | Fields `neighbor_ip_devs`, `neighbor_ip_device_ip_addr`, `neighbor_ip_device_mac_addr`, `neighbor_ip_device_hostname`, `neighbor_ip_device_vendor`, plus `upnp_devices`, `upnp_device_serial_num`, `upnp_device_model_name`, `upnp_device_manuf`, `ssid` (Wi-Fi SSID field) | Schema for collecting local-network neighbor devices, UPnP device serials/models and Wi-Fi SSID. Live transmission not separately captured. |
| **File / user memory / kernel memory dumps** | **[Symbol Present]** (capability) + **server command gated** | `HandleMasterCommandDump` → `Memdump*` queue & `DumperThread` → `DumpUserMemory(WithChecks)` / `DumpKernelMemory` / `MiDumpPageByPfn` / `MasterCommandDumpFileWithNextDumpId` → `SendDumpHeader`/`Part`/`SendDump` (`dump_base64`) | Client can dump arbitrary user-mode memory, kernel memory (by virtual or physical page frame) and files on disk when instructed (or on configured detection match). Not triggered by server during our live runs. |
| **System process & signer metadata reports** | **[Live Confirmed]** (`C05C`, `C018` decrypted) | `C05C` `WinVerifyTrust`/`VerQueryValueW`/`LsaLookupSids` + `C018` batched descriptions, owner names, certificate strings, hashes | Confirmed live: metadata of running processes (e.g. `smss.exe`, `lsass.exe`, Defender services, `Steam`) and their owners/signers is reported. |

---
