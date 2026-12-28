# HWID Fingerprinting and How HWID Bans Work

GameGuard combines **account identity**, **Steam identity**, **network/session context** and **hardware fingerprinting (HWID)** to enforce bans beyond a single username. This document explains which signals are collected, how the hardware profile is built inside the driver, how it is protected against spoofing, how `hiddenIdKey` fits into it, and how the ban is actually applied.

**Evidence note on server-side logic:** Everything collected and transmitted by the client/driver is verifiable in this repository (symbols, decrypted `C024` config, JSON field names, `HwInfo*` functions). The **final ban decision** (how much weight each signal has, ban duration, how many matching HWID components trigger a match) is computed on `gameguard.ac` servers — server code was not part of this analysis and is not claimed to be known.

---

## 1. Big Picture: Four Identifiers Bound Together

A ban in GameGuard is not a single string check. The client supplies four linked identity planes to the server:

| Identity plane | Main data sources | Symbols / fields |
|---|---|---|
| **GameGuard / platform account** | Session IDs, auth state, player status, session continuity | `session_id`, `last_connected`, `ACClient::SendPlayerStatus*` |
| **Steam identity** | Steam64 ID (registry + live Steam query), Steam auth codes, Steam cookies from `steamwebhelper`, Steam IPC pipes | `KSteamGetId`, `steam_id_kernel`, `steam_id_user`, `steam_auth_codes` / `SendSteamAuthCodes`, `SteamCookies*`, `steam_pipe_1_*` |
| **Hardware fingerprint (HWID)** | Disk IDs & serials, SMBIOS/UUID, BIOS/board/CPU/RAM serials via WMI, PCI device IDs, GPU IDs, TPM/PCR/WBCL, UEFI variables, monitor EDID hash | `ACClient::ReportHwInfo`, `HwInfoFill`, `report_hw_info`, `hw_profile_guid`, `bios_uuids`, `wmi_bios_sn`, `dhash` |
| **Network & environment fingerprint** | MAC addresses, gateways, DNS servers, local IPs, Wi-Fi SSID, LAN neighbor devices (ARP), UPnP device serials/models | `adapter_mac`, `gateway_address`, `net_adapters`, `neighbor_ip_devs`, `upnp_device_serial_num`, `ssid` |

---

## 2. The Hardware Profiling Pipeline Inside the Kernel Driver

Decrypted symbols show a dedicated **multi-threaded hardware scan pipeline** that runs independently of a single IOCTL call:

- **Orchestration:** `CommandHwScanStart` → `CommandHwScanThread` → `CommandHwScanWait` / `CommandHwScanJoin` — a worker thread (`CommandHwScanThread`) is spawned to gather hardware data, with join/wait synchronization and timeout tracking (`hw_scan_wait_ms`).
- **Profile assembly:**
  - `HwInfoInit` — initializes hardware profile structure
  - `HwInfoFill` / `FillACHwInfoDrive` — fills profile fields from collectors
  - `HwInfoCreateLegacyDrivesInfo` — builds drive information records
  - `HwInfoFillGameInfo` — attaches game/build context to the profile
  - `HwInfoCreateConfirmPacket` — embeds hardware identity context into confirmation packets as well (tying server confirmations to machine identity)
  - `HwInfoDestroy` — frees structures
- **Telemetry dispatch & profiling:**
  - `ACClient::ReportHwInfo` — sends the hardware profile report to the server
  - JSON command/type name: **`report_hw_info`**
  - Hardware profile GUID field: **`hw_profile_guid`**
  - `ACClient::writeHwScanProfiling` — records per-phase timing breakdown fields (`hw_scan_ms`, `hw_fill_ms`, `hw_disks_ms`, `hw_pci_ms`, `hw_wmi_ms`, `hw_edid_ms`, `hw_smbus_ms`, `hw_spd_ms`, `hw_total_ms`, `hw_fingerprint_ms`)

```mermaid
flowchart TB
    subgraph COLLECT["Hardware / Firmware / OS Collectors (Ring 0)"]
        D1["Disk ID sectors & ports<br/>DiskGetIdSector, AhciReadIdSectors,<br/>IdeReadIdSectors, ParseIdSector"]
        D2["SMBIOS & BIOS UUID<br/>SmbiosGetDataByType, BiosUuidCollectInfo,<br/>SMBIOSCollectMemoryDeviceInfo"]
        D3["WMI queries (kwmi.cpp / wmi.cpp)<br/>BIOS SN, Board SN, CPU SN, RAM SN<br/>wmi_bios_sn, wmi_board_sn, wmi_cpu_sn"]
        D4["PCI config space & bus scan<br/>EnumPCIDevices, CreatePCIFingerprint<br/>pciIdBlob lookup (2.77 MB DB)"]
        D5["TPM / WBCL / UEFI<br/>wbcl_parse, PCR values, UEFI variables<br/>CommandReadEfiVariable"]
        D6["EDID & network<br/>edid_reg hash, MAC/gateway/DNS<br/>LAN neighbors / UPnP / SSID fields"]
    end

    COLLECT --> SCAN["CommandHwScanStart → CommandHwScanThread<br/>Hardware profiling worker + timing metrics (hw_*_ms)"]
    SCAN --> BUILD["HwInfoInit + HwInfoFill + HwInfoCreateLegacyDrivesInfo<br/>Profile assembly (bios_uuids, drives, serials, hw_profile_guid)"]
    BUILD --> HID["hidden_id subsystem (hidden_id.cpp)<br/>Reads/regenerates persistent encrypted machine ID<br/>fields stored_disk_id and stored_reg_id + dhash"]
    HID --> SEND["ACClient::ReportHwInfo (report_hw_info)<br/>ChannelV2SealJson → AES-256-GCM → TLS → Server"]
    SEND --> SRV{"Server-side correlation<br/>(server logic outside client binaries)"}
    SRV -->|"Match with banned profile / policy"| BAN["Account Ban · Temporary Restriction ·<br/>HWID-based Ban / Device Block"]
    SRV -->|"Anomaly / new hardware signals"| MON["Additional scrutiny, MasterCommands<br/>or step-up checks (steam auth codes, screenshots)"]
```

---

## 3. Exact Hardware Signals Collected (Verified Field Names and Flags)

The field names below were verified present in the decrypted G-tree map by `tools/query_hwid_hiddenid_symbols.py` (see [`../evidence/hwid_json_fields.txt`](../evidence/hwid_json_fields.txt)).

### 3.1 Storage / Disk Identity — the Core of HWID and `hidden_id`

| Signal | Source functions / fields | Live policy state |
|---|---|---|
| Disk IDENTIFY / ID sectors | `AhciReadIdSectorFromPort`/`AhciReadIdSectors`, `IdeReadIdSectorFromBus`/`IdeReadIdSectors`, `DiskGetIdSectorFromPort`, `ParseIdSector`, `AddIdSectorToList`, `CreateDeviceInfoFromIdSector` | `readInfoFromAhciController=1` (**ON**), `readInfoFromIdeController=1` (**ON**) |
| NVMe identity structures | `CreateDeviceInfoFromNVMeIdInfo`, `nvme_express_ns` | `readInfoFromNvmeController=0` (**OFF** in live policy for controller read path; code exists) |
| Disk serials & drive layout | `serial_num`, `serial_number`, `serials`, `CreateSerialsHashString`, `DiskGetWindowsDiskLayout`, `DiskGetNumberForSystemVolume`, `root_partition`, `drive_size`, `disk_instance`, `windows_disk_style`, `windows_disk_esp`, `mbr`, `gpt` | Used to distinguish physical drives and volume layouts |
| System disk hash | `HiddenIdGetDiskHash`, fields **`dhash`**, **`dhash0`** (`dhash`/`dhash0` plus `dlen`/`dlen0` length fields) | **Present** — persistent hash bound to disk characteristics (see `hiddenIdKey` section) |
| Unmarked / unallocated disk space | Symbol `DiskGetUnmarkedSpace` | **Symbol present** — used to inspect non-filesystem/unpartitioned space (classic persistent marker location) |

### 3.2 SMBIOS, BIOS, CPU and Memory

| Signal | Verified field names / symbols | Live policy state |
|---|---|---|
| SMBIOS structure fields | `SmbiosGetDataByType`, `SMBIOSCollectInfoFromFirmwareTable`, `smbios_memory_devices` | `parseSMBIOSTable=1` (**ON**) |
| Raw SMBIOS dump | `dumpSMBIOSTable` flag / symbol | `dumpSMBIOSTable=0` (**OFF**) — parsed fields collected, full raw table not dumped |
| BIOS / system UUIDs | `bios_uuid.cpp` (`BiosUuidCollectInfo`, `BiosUuidCreateInfo`), **`bios_uuids`** | Active |
| Motherboard / BIOS / CPU serials (WMI) | **`wmi_bios_sn`**, **`wmi_board_sn`**, **`wmi_cpu_sn`**, `wmi_bios_name`, `wmi_cpu_name`, `kwmi.cpp` (`KWMICreateGuidData`, `KWMIGetAllDataForGuid`, `WmiSmbiosGetRawData`) | Active via WMI collection |
| Memory module serials | **`wmi_mem_sn`**, `mem_sn`, `SMBIOSCollectMemoryDeviceInfo` | Collected via WMI/SMBIOS paths |
| RAM SPD EEPROM info | `spd.cpp`, `smbus.cpp` (`SPDReadData`, `SPDParse`) | `retrieveSPDInfo=0` (**OFF**) and `spdLogs=0` (**OFF**) |
| CPU identity & count | `cpu_processor_id`, `cpu_family`, `cpu_caption`, `cpu_count`, `cpu_number_of_cores`, `CommandReadCpuIdentity` | Active |

### 3.3 PCI, GPU and Peripheral Devices

- **PCI database matching:** `pciIdBlob` (2.77 MB inflated vendor/device/subsystem strings, delivered via `C02C` and inflated in driver memory) plus live PCI bus enumeration (`pci.cpp`, `EnumPCIDevices`, `FillConfigSpaceInfoPciToPci`).
- **Per-device fields:** `pci_dev_vendor_id`, `pci_dev_device_id`, `pci_dev_subsystem_id`, `pci_dev_hw_id`, `pci_dev_pnp_device_id`, `pci_dev_status`, `pci_dev_problem_string`, `pci_bus_number`, `pci_dev_count` — detects specific hardware (VM PCI devices, DMA cards, spoofed PCI IDs) against the PCI database.
- **PCI fingerprint:** function `CreatePCIFingerprint` builds a combined PCI profile identifier.
- **GPU fields:** `gpu_caption`, `gpu_drv_version`, `gpu_pnp_dev_id`, `gpu_video_processor`, `gpu_video_mode_desc` (driver version, adapter PNP ID and device name).
- **PnP & new devices:** `dev_check.cpp`, `pnp_device.cpp`, `ACClient::SendNewDevices` (`deviceCheckIntervalSec=600` — 10-minute periodic device re-check plus event-driven additions, and `pauseBeforeDeviceCheckSec=0`).

### 3.4 Monitor EDID, TPM, UEFI and DMA Security Posture

| Area | Symbols / fields | Live policy state |
|---|---|---|
| Monitor EDID hash | `edid_reg.cpp` (`EdidRegCollectDataForDisplay`, `EdidRegCalculateHash`), registry `Enum\Display`, `EdidStorAdd`, `hw_edid_ms` | Active |
| TPM presence & state | `tpm_present`, `tpm_enabled`, `tpm_activated`, `tpm_status`, `tpm_heuristics` | Active fields |
| TPM boot log (WBCL) & PCR values | `wbcl.cpp`, `wbcl_parse.cpp` (`WBCLSendTpmDataDump`, `TPMActiveLogFormat`, `WBCLParseMessagingDevicePathSD`, `DoTpmImageLoadEventHeuristics`), `tpm_logs`, **`pcr_value`**, `pcr_count` | `dumpTpmLog=1` (**ON**), `loadTpmLogFromFile=0` (**OFF** — reads live in-memory WBCL rather than file path `tpmLogFilePath` which is empty) |
| UEFI variables & signature DB | `UefiGetVariableByName`, `CommandReadEfiVariable`, `CommandSummarizeEfiSignatureDb`, `uefi.cpp` (`ACClient::SendUefiMemoryInfo`) | Active |
| DMA protection / IOMMU / VT-d | `kernel_dma_protection`, `kernel_dma_protection_error`, `iommu`, `dmar_flags`, `ivrs_ivinfo`, `CommandReadKernelDmaProtection`, `CommandReadAcpiDmaTable` | Monitors Windows Kernel DMA Protection and IOMMU status — relevant to external PCIe DMA hardware countermeasures |

### 3.5 Network, LAN, UPnP and Steam Identifiers

- **Network adapters:** `net_adapters`, `adapter_mac`/`mac_address`, `adapter_ip`, `adapter_gateway`/`gateway_address`, `adapter_dns`, `dns`/`dns_count`, `Tcpip\Parameters` `NameServer`/`DHCPNameServer` read from registry; sanity check string `"Network card with fake or not present gateway"`.
- **Wi-Fi and Bluetooth:** fields `wifi`, `ssid`, `bluetooth`, `bluetooth_le`.
- **LAN neighbor devices:** `neighbor_ip_devs`, `neighbor_ip_device_count`, `neighbor_ip_device_ip_addr`, `neighbor_ip_device_mac_addr`, `neighbor_ip_device_hostname`, `neighbor_ip_device_vendor` (ARP table neighbors — IP, MAC, hostname, NIC vendor).
- **UPnP devices on LAN:** fields `upnp_device_count`, `upnp_device_serial_num`, `upnp_device_model_name`, `upnp_device_manuf`, `upnp_device_friendly_name`, `upnp_device_type` — discovers UPnP-capable devices (routers, smart hardware) on the local network. **[Symbol Present]** — live upload not captured.
- **Internet reachability:** `inetCheckPingAddresses = google.com, yandex.ru` (live `C024`) and `ACClient::SendPingResults`, plus `MeasureSpeed` bandwidth tests (`SendMeasureSpeedResult`).
- **Steam identifiers:** `steam_id` (registry & kernel/user fields `steam_id_kernel`, `steam_id_user`), Steam3 format `[U:1:%lld]` (`Steam64 - 0x110000100000000`), `steam_auth_codes`, Steam cookies from `steamwebhelper`.

---

## 4. `hiddenIdKey` and the Persistent "Hidden Machine ID" — Why It Defeats Simple HWID Spoofers

Ordinary HWID spoofing changes what the OS reports (MAC address, SMBIOS serials, disk serial strings) on each boot. GameGuard counters this with a **persistently stored, encrypted local identifier** handled by **`hidden_id.cpp`**.

### Confirmed Components of `hidden_id`

From `evidence/hidden_id_symbols.txt` and `evidence/hwid_json_fields.txt`:

| Role | Verified symbols / fields |
|---|---|
| Module & config key | `hidden_id.cpp`, `hidden_id.h`, `hidden_idKey` (`C024` T5, 16 bytes), wrapper `DPWHiddenIdKey` |
| Compute disk hash | `HiddenIdGetDiskHash`, `HiddenIdCreateHash`, JSON fields `dhash` / `dhash0` |
| Encrypt & decrypt locally | `HiddenIdCreateEncryptedHash`, `HiddenIdDecryptHash` (symmetric — decrypt function exists for the same local key) |
| Storage path 1 — **System disk** | `HiddenIdStoreHash`, `HiddenIdGetFromSystemDisk`, JSON field **`stored_disk_id`** |
| Storage path 2 — **Registry** | `HiddenIdStoreHashToReg`, `HiddenIdRetrieveHashFromReg`, `HiddenIdGetFromRegistry`, JSON field **`stored_reg_id`** |
| Unified retrieval | `HiddenIdRetrieveHash` |

### Step-by-Step Hidden ID Logic (Model Derived from Verified Symbols)

```mermaid
flowchart TB
    A["GameGuard session starts / HW scan runs"] --> B["HiddenIdRetrieveHash (hidden_id.cpp)"]
    B --> C{"Try reading persisted records"}
    C --> D1["HiddenIdGetFromSystemDisk<br/>read stored_disk_id from disk"]
    C --> D2["HiddenIdGetFromRegistry<br/>HiddenIdRetrieveHashFromReg → stored_reg_id"]
    D1 & D2 --> E["HiddenIdDecryptHash<br/>decrypt with hiddenIdKey (128-bit key from C024 paramsList)"]
    E --> F{"Persisted ID valid & consistent?"}
    F -->|"Missing / new install / mismatch"| G["Regenerate:<br/>HiddenIdGetDiskHash + HiddenIdCreateHash<br/>→ HiddenIdCreateEncryptedHash (hiddenIdKey)"]
    G --> H1["HiddenIdStoreHash<br/>persist encrypted record to system disk"]
    G --> H2["HiddenIdStoreHashToReg<br/>persist encrypted record to registry"]
    F -->|"Valid existing hidden ID"| I["Use persisted machine identity"]
    H1 & H2 --> I
    I --> J["Included in hardware reporting<br/>stored_disk_id, stored_reg_id, dhash<br/>sent via ACClient::ReportHwInfo over ChannelV2"]
    J --> K["Server compares stored_disk_id / stored_reg_id / dhash<br/>against known banned machine profiles<br/>even if visible SMBIOS/MAC strings were spoofed"]
```

**Key insight for HWID bans:**
- A user who resets visible serials (MAC/SMBIOS/registry strings) or installs a spoofer still has `stored_disk_id` and `stored_reg_id` — the **encrypted copies of the machine identifier previously stored on their own disk and in their registry** — and a disk-derived hash (`dhash`).
- Because the local driver keeps both a **disk-stored** and a **registry-stored** copy, deleting or editing only one location is inconsistent with the other (`stored_disk_id` vs `stored_reg_id` both exist as report fields).
- `hiddenIdKey` protects these stored values from being casually read or forged by users — it is **not** the main network session key (network sessions use `ChannelV2` with X25519 and AES-256-GCM). Exact symmetric cipher mode inside `HiddenIdCreateEncryptedHash` (e.g. AES-128-OFB vs AES-128-GCM family — driver has both `CryptoAesOfb128*` and `CryptoAesGcm128*` primitives) is inside `.tkz` and was not devirtualized.

> **What we explicitly tested and did not claim:** We tested whether the unexplained 752-byte `HKLM\SOFTWARE\Gameguard` value `"1"` (`evidence/registry_export.reg`) is encrypted with `hiddenIdKey`. Testing ECB, CBC(IV=0), OFB(IV=0), CTR and GCM layouts with `hiddenIdKey` (and the other candidate keys) produced **0 matches** (`evidence/crypto_verification/registry_crypto.txt`). Therefore value `"1"` is listed as open rather than asserted to be the `hiddenId` store.

---

## 5. Anti-Spoofing Defenses Built Around HWID Collection

GameGuard does not blindly trust Windows API strings for HWID — it cross-checks them at lower levels:

| Spoofing technique | GameGuard countermeasure (verified) |
|---|---|
| Spoofing disk serial via SRB/SCSI pass-through hooks or filter drivers | `enableAntiStorageSpoofingProtection=1` (**ON**); `storage_hooks_check.cpp` and **`SrbShimHookDeviceControl`** monitor storage drivers (`storahci`, `stornvme`, `ataport`, `atapi`, `classpnp`, `storport`, `disk.sys`, `LSI_SAS`, `LSI_SCSI`); direct **port-level ID sector reads** (`AhciReadIdSectorFromPort`, `IdeReadIdSectorFromBus`) bypass some volume/filesystem-level spoofers. |
| Replacing MAC address / fake gateway | Adapter MAC/gateway fields (`adapter_mac`, `mac_address`, `gateway_address`) plus explicit detection string `"Network card with fake or not present gateway"` and gateway reachability checks (`ping.cpp`, `ACClient::SendPingResults`). |
| Altering EDID in user-mode buffers | Driver reads EDID from **kernel registry path** `\Registry\Machine\SYSTEM\ControlSet001\Enum\Display` (`edid_reg.cpp`, `EdidRegCalculateHash`). |
| Faking firmware/SMBIOS tables | Direct physical/firmware table access (`UtilGetSystemFirmwareTable`, `SMBIOSCollectInfoFromFirmwareTable`) and cross-checking against **TPM WBCL boot measurements (`tpm_logs`, `pcr_value`)** — a spoofed SMBIOS string won't match recorded boot measurements (`DoTpmImageLoadEventHeuristics`, `AddTpmBootLogsNotFoundHeuristicMsg`). |
| Spoofing hardware IDs only | Persistent encrypted `hidden_id` records on disk & registry (`stored_disk_id`, `stored_reg_id`) + disk hash `dhash` survive changes to displayed serial strings. |
| Feeding fake answers from spoofing DLLs | `AppInit_DLLs` / `CryptSIP` registry monitoring, GUI `C05C` file verification via hash (`SignCheckIoctlOpenFileByHash` resolves file by hash rather than trusting path), driver runs collectors in Ring 0 directly rather than calling user-mode WMI in the GUI. |

---

## 6. How a Ban Actually Happens — Two Stages

### Stage 1 — Client-Side Immediate Enforcement (No Server Delay)

When a detection fires locally (signature hit, hook, VM/debug check, model mismatch, `MF*` violation, protection failure):

- **Game drop / termination:** `MFDropGameByPid` (minifilter drop by PID with reason `MFGetDropGameReason` and `MFCreateDropGameSecurityNotification`), `CommandTerminateActiveGameProcesses`, `CommandTerminateAndRestartGameProcesses`, `PlayerStatusIoctlTerminateGames`.
- **Driver blocking:** `DrvBlockQueue*` queue (`DrvBlockQueueBlockAllInGame` / `DrvBlockQueueCommand`) blocks known cheat drivers by name or image base; server command `BlockDriver` sets `driverBlockDelayMs = 30000` (30 s live parameter).
- **Refuse to start game under bad environment:** VM detection `0xC00000D6` (Win32 240, GUI message `"cannot run under a Virtual Machine"`), Secure Boot failure `0xC00000D7`, debugger detection `0x80000007` (Win32 `675`), non-Steam-parent `hl.exe` `Access is denied`.
- **Protection-failure bugcheck:** `bsodOnProtectionFail=1` (**ON** in live `C024` — protection-compromised flag `CliCmdAddProtectionCompromised`, `KeBugCheckEx` strings present).

### Stage 2 — Server-Side Correlation and Ban Decision (Account & HWID)

```mermaid
sequenceDiagram
    autonumber
    participant DET as Kernel detectors (GameProt/MF*/Scanners/HW)
    participant DF as DataFlow queues (High/Mid/Low)
    participant AC as ACClient + ChannelV2 (Ring 0)
    participant SRV as gameguard.ac Server
    participant CLI as Client Enforcement

    DET->>DF: SecurityNotification / MemscanDetections / HooksInfo / ScanMatch / HW profile
    DF->>AC: Pack & encrypt JSON (DataFlowPackAndEncryptJsonData)
    AC->>SRV: ACClient::SendSecurityNotification / ReportHwInfo / UploadScreenShot
    Note over AC,SRV: ChannelV2: X25519 session + pinned server key + AES-256-GCM
    SRV->>SRV: Correlate account ID + Steam ID + hw_profile_guid +<br/>stored_disk_id / stored_reg_id / dhash / serials / BIOS UUIDs
    alt Server issues immediate command
        SRV-->>AC: MasterCommand (TerminateProcess / BlockDriver / Dump / Screenshot / Bsod)
        AC->>CLI: Execute in kernel (or CliCmdAdd* to GUI) + SendConfirm barrier
    end
    SRV->>SRV: Apply ban policy:
    SRV->>SRV: Account ban · Timed restriction · HWID ban
    Note over SRV: On next login from same machine/identity,<br/>hardware report matches banned profile → rejected again
```

**Why HWID bans keep working after reinstalling or making a new account:**
1. **Multiple independent anchors:** Even if a user changes one identifier (e.g. MAC address), the server sees `bios_uuids`, `wmi_board_sn`, `wmi_bios_sn`, `wmi_mem_sn`/`serials`, `dhash`, `stored_disk_id` and `stored_reg_id` together (`hw_profile_guid` profile context). A single changed field does not erase the rest of the profile.
2. **Persistent local state:** `hidden_id` records stored on the **system disk** and in the **registry** persist across account changes and often across OS user profile changes.
3. **Spoof detection telemetry itself flags the machine:** Storage hooking (`SrbShim`), fake gateway strings, inconsistent TPM logs and spoofed drivers generate their own `SecurityNotification` reports to the server — running a HWID spoofer can itself be reported as a policy violation.
4. **Steam binding adds a second axis:** Steam ID, auth codes and `steamwebhelper` cookie context tie hardware identity to the Steam account (`steam_auth_codes`, `steam_id_kernel`/`steam_id_user`), so switching only the platform username while keeping the same Steam account or machine fingerprint does not separate identities.

**What is NOT client-side:** How long a ban lasts (days vs permanent), exact tolerance rules (how many HWID components must match to trigger a hardware ban vs false-positive threshold), and whether HWID bans are hashed/salted before storage are determined by server logic and not present in `acdrv.sys` strings or binaries.
