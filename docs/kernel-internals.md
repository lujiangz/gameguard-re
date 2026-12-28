# Kernel Driver Internals (`acdrv.sys`) — Subsystems and Engines

This document details the internal structure of `acdrv.sys`, how its protected code and encrypted strings are organized, and the internal engines (queues, thread pools, callbacks, minifilter operations and scanners) that implement GameGuard's protection.

---

## 1. PE Layout and Protection Architecture

Reference image: `acdrv_new_embedded.sys` (`SHA-256: 5f46346382ae84116f419ceb293532b86528ea91f188a18461fbb2fd3d133bbe`, size `30,460,096` bytes, `SizeOfImage = 0x1D22000`).

| Section | RVA | Virtual size | Raw size (bytes) | Flags | Entropy | Role |
|---|---:|---:|---:|---|---:|---|
| `.text` | `0x001000` | `0x1915C7` | 1,644,032 | `0x60000020` (RX) | 6.905 | **Plain compiled code.** `DriverEntry` trampoline (`0xeab1c`), `K0` generator (`0x4c960`), IOCTL dispatcher (`0xb9474`), NBS parsers (`0x445f4`, `0x41030`, `0x430fc`, `0x43b90`), gates (`0xb9230`, `0xb8760`, `0xb9368`), crypto wrappers (`0x1364`, `0x138960`, `0x12b4`) and hash import resolver (`0xbc448`). |
| `.rdata` | `0x193000` | `0x0BC3DE` | 771,072 | `0x40000040` (R) | 6.683 | Plain strings, paths, 18-entry config name table (`0x1d5ea0`), and **G-tree descriptors** (`0x18`-byte entries) referencing encrypted string nodes in `.tkz`. |
| `.data` | `0x250000` | `0x01DD80` | 46,592 (`0xB600`) | `0xC0000040` (RW) | 3.568 | Initialized globals plus **BSS tail** (`0x25B600`–`0x26DD80`) holding key cell `0x25F3F8`, flag `0x25F07C`, owner PID `0x25EDF8`, dedup tables and record array `0x25E080`. |
| `.pdata` | `0x26E000` | `0x00A050` | 41,472 | `0x40000040` (R) | **7.929** | **Encrypted exception table** — 3,420 theoretical `RUNTIME_FUNCTION` entries of which only 5 decode plausibly. Blocks static function-boundary recovery. |
| `.tkz` | `0x279000` | `0x1AA410C` | 27,935,232 | `0x68000020` (RX, non-paged) | 7.634 | Protected code body: **statically mutated native x86-64**, VM-protected functions and encrypted G-tree string storage. |
| `.rsrc` | `0x1D1E000` | `0x485` | 1,536 | R | 3.452 | Version metadata (`GameGuard AntiCheat Driver`, `acdev.sys`, `50.0.0.0` PE ProductVersion). |
| `.reloc` | `0x1D1F000` | `0x213C` | 8,704 | R (discardable) | 5.411 | Base relocations. |

### Key Insight: `.tkz` Is Mutated Code, Not a Runtime-Decrypted Stub

In memory core `ggcore_p17_cs16run.elf` (driver base `0xFFFFF80462200000`, CR3 `0x1ac000`), `.tkz` pages were compared with disk bytes and found **byte-identical apart from relocations** (and lab gate patch). Full Capstone sweep decoded ~8.83M instructions in `.tkz` and found **4,475 direct `.tkz → .text` calls** and **4,503 direct `.tkz → .tkz` calls**. Therefore static function boundaries cannot rely on `.pdata`; instead, analysis used plain `.text` anchors plus **decrypted G-tree symbols**.

---

## 2. Encrypted G-Tree String Store — Exact Cryptography

From `tools/decrypt_g_maps.py` (verified against source code and decrypted JSON):

- Two red-black trees (`map1` and `map2`) are rooted from a global structure in `.data` (`G = base + …`, headers at `G+0x18` and `G+0x48`).
- Each node is `0x60` bytes:
  - `+0x00` right, `+0x08` left, `+0x10` parent, `+0x18` color
  - `+0x20` key/hash 1, `+0x28` key/nonce 2 (also used as **8-byte AAD**)
  - `+0x30` plaintext length (`dword`) and `+0x34` flag (`dword`)
  - `+0x38` key pointer, `+0x40` key length (`0x20`), `+0x48` flag, `+0x50` ciphertext start pointer, `+0x58` ciphertext end pointer
- **Cipher:** `C = nonce[12] || ciphertext[plen] || tag[16]` — **AES-256-GCM** with:
  - Master key = 32 bytes read from `base + 0x1ec5c8` (in memory)
  - Nonce = `C[:12]`
  - AAD = 8-byte qword at `node+0x28`
- `tools/decrypt_g_maps.py` decrypted **4,532 entries in `map1`** and **185 in `map2`** = **4,717 total entries** (`evidence/g_maps_decrypted.json`), producing `evidence/g_maps_strings.txt` (`tools/export_gmaps_strings.py`). Because some format strings contain embedded newlines, raw multi-line text files had more lines than entries; the repo exporter escapes newlines so there is exactly 1 line per entry (4,717 lines).

**Computed family counts from decrypted strings** (verified by `tools/run_all_checks.py` in `evidence/g_maps_summary.json`):

| Symbol family | Count | Role |
|---|---:|---|
| `MF*` | **75** | Module filter / minifilter engine |
| `DataFlow*` | **74** | Asynchronous multi-priority telemetry queues and threads |
| `GameProt*` | **25** | Per-process protection policy registry |
| `ACClient::Send*` | **56** | Distinct telemetry/network messages sent to server |
| `HandleMasterCommand*` | **18** | Root command dispatcher (`HandleMasterCommand`) + 17 concrete command handlers |
| `CliCmdAdd*` | **26** | Kernel-to-GUI commands |

---

## 3. Import Hiding and Dynamic API Resolution

- Static IAT is minimal: in the earlier build only **37 `ntoskrnl` functions** plus `cng.sys!BCryptGenRandom`.
- At runtime the driver resolves additional kernel functions with a **custom FNV-1a hash** implemented at `0xbc448`:
  `h = 0x60ef9f44; for byte c: h = ((c ^ h) * 0x01000193) & 0xFFFFFFFF`.
- `0xbc5a0` locates PE image base from an address by scanning pages downward; helper `0xe6664` verifies `ntoskrnl` identity via function prolog constants at `nt+0x44d040`.
- Verified hashes resolve file/device I/O and callback APIs: `NtDeviceIoControlFile`, `ZwClose`, `ZwCreateFile`, `ZwDeviceIoControlFile`, `ZwQueryDirectoryFile`, `ZwQueryInformationFile`, `ZwReadFile`, `ZwQueryInformationProcess`, `IoCreateFile`, `IoGetDeviceObjectPointer`, `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `IoGetAttachedDeviceReference`, `IoGetLowerDeviceObject`, `ExGetPreviousMode`, `KeAddSystemServiceTable` etc.
  - **Meaning:** `IoBuildDeviceIoControlRequest` + `IofCallDriver` lets the driver synthesize IRPs and send direct IOCTLs down device stacks (storage, disk and hardware drivers) without importing high-level APIs.
- Undocumented/internal routines are resolved through `MmGetSystemRoutineAddress` (observed in emulation: `ExEnumHandleTable`, `ZwGetNextProcess`, `PsAcquireProcessExitSynchronization`, `PsReleaseProcessExitSynchronization`, `PsGetProcessDebugPort`, `ZwQueryVirtualMemory`, `PsGetProcessSectionBaseAddress`, `MmCopyMemory`, `ZwProtectVirtualMemory`, `ObReferenceObjectByName`, etc.).

### Key Plain `.text` Function Map

| RVA | Role |
|---|---|
| `0xeab1c` | `DriverEntry` entry trampoline (`→ 0xb7404 → .tkz 0x5e14e9`) |
| `0x4c960` | `K0` generator (two immediate blocks → AES-256-OFB via `0x1364`/`0x138960`) |
| `0x1364` / `0x138960` | AES-OFB provider wrapper (`0x49` algorithm ID) and byte XOR loop (`0x138a44..0x138a4f`); block cipher `0x1352c0` (AES-NI `aesenc`/`aesenclast`) |
| `0x12b4` | SHA-256 computation |
| `0xb9474` | `IRP_MJ_DEVICE_CONTROL` dispatcher |
| `0xb9611` | 45-code binary-search switch tree (default reject branch `0xba8a0` → `0xC0000001`) |
| `0xb9230` / `0xb8760` / `0xb9368` | `IoctlGate` / foreign-caller report / category ownership — all return `al=1` |
| `0xb8c78` | `config_ioctl_gate_notification` JSON emitter (64-slot dedup at `0x264740`) |
| `0x445f4` | `C028` NBS parser and `ioctlKey` writer (`0x44942` name lookup, `0x4498e–0x449ad` 32-byte copy to `0x25F3F8`) |
| `0x41030` | `C078` configuration parser (calls category ownership `0xb9368` per key and decrypt helper `0x72f68`) |
| `0x72f68` | AES-OFB blob decrypt helper `(value_ptr, len, key_ptr, key_len, &out)` |
| `0x428bc` | `ProtectedProcesses` / `LoggedProcesses` list builder (`GGGP` tagged pool objects) |
| `0x430fc` / `0x43b90` | `C024` (`paramsList`) parser / `C02C` (`pciIdBlob` + `devClassesBlob`) parser with one-shot guard |
| `0x44aa4` | `C094` (`jsonData` / `jsonDataPriority`) handler |
| `0xba327` / `0xba2bd` / `0xba8f0` / `0xba61e` | IOCTL handlers for `C048` (command queue), `C05C` (hash→file query), `C0A0` (`IoctlSetGuiInfo`), `C078` (config TLV) |
| `0xba695` → `0xbc618` | `C0B0` owner PID setter (verifies 20-byte token at `0x25EC88` written by `C0A0`, writes owner PID `0x25EDF8`) |
| `0xbc448` / `0xbc5a0` | Hash export resolver / PE base finder |
| `0x18001ebc4` | Anti-debug system thread |

---

## 4. Internal Engines (Discovered from Decrypted Symbol Families)

### 4.1 `DataFlow*` — Three-Priority Telemetry Uplink (74 Symbols)

Callbacks and minifilter operations run at sensitive IRQLs where network I/O is unsafe. GameGuard decouples detection from transmission using **`DataFlow*`**:

```mermaid
flowchart LR
    subgraph PROD["Producers (IRQL-safe)"]
        A1["Ob / Ps callbacks<br/>Registry filter"]
        A2["MF* minifilter & VPK<br/>GameProt & MF DropGame"]
        A3["Memory / hook / BigPool /<br/>VM / debug / HWID scanners"]
        A4["GUI reports arriving via<br/>C018 / C05C / TextIoctl"]
    end

    A1 & A2 & A3 & A4 --> API["DataFlowCmdAdd* API<br/>e.g. DataFlowCmdAddSecurityNotification<br/>DataFlowCmdAddSecurityNotificationHighPriority"]

    API --> HQ["High queue pair<br/>HandleData High + SendData High<br/>Head ptr + HeadLock + Event"]
    API --> MQ["Mid queue pair<br/>HandleData Mid + SendData Mid<br/>Head ptr + HeadLock + Event"]
    API --> LQ["Low queue pair<br/>HandleData Low + SendData Low<br/>Head ptr + HeadLock + Event"]

    HQ --> T1["DataFlowQueueHighDataThreadEntry"]
    MQ --> T2["DataFlowQueueMidDataThreadEntry"]
    LQ --> T3["DataFlowQueueLowDataThreadEntry"]

    T1 & T2 & T3 --> PACK["DataFlowPackAndEncryptJsonData<br/>DataFlowPackAndQueueJsonData<br/>DataFlowCmdQueueDump / QueueModule"]
    PACK --> NET["ACClient::Send* / SendPackedV2<br/>ChannelV2SealJson (AES-256-GCM)<br/>WebSocket → TLS → WSK/TDI"]
```

Key structural symbols:
- `DataFlowInit`, `DataFlowStartThreads`, `DataFlowStopThreads`, `DataFlowDestroy`
- Queue accessors for High/Mid/Low `Head`, `HeadLock` and `Event` pairs (`DataFlowGetHandleDataHighHead`, `...HeadLock`, `...Event`, etc.), plus `DataFlowSetHandleData{High,Mid,Low}EventIfPending` conditional signaling
- Batching/coalescing controls: `DataFlowCmdSetLowDataEvent`, `DataFlowCmdSetLowMidDataEvent`
- Send-data queue entry API: `DataFlowAddSendDataEntry`, `DataFlowGetSendDataEntry` and `DataFlowGetSendData{High,Mid,Low}Event`
- Over 40 specific `DataFlowCmdAdd*` event constructors (security notifications, hook info, memory patch, scan results, open-process/write-memory notifications, Notepad text, player console, Steam auth codes, new devices, UEFI info, ping results, confirmation packets, game resources, etc.).

> Priority of individual `DataFlowCmdAdd*` calls other than the explicit `...HighPriority` variant is inside `.tkz` VM bodies and was not devirtualized instruction by instruction.

---

### 4.2 `CliCmd*` / `CliStatus*` / `CliConfig*` — Downlink Command & Status Plane

This family explains **why `C048` behaves as a blocking IOCP queue** and how kernel events turn into GUI actions:

| Function symbol | Role |
|---|---|
| `CliCmdInit` / `CliCmdDestroy` | Command queue and IRP table lifecycle |
| `CliCmdLockCommands` / `CliCmdUnlockCommands` | Mutual exclusion for multi-threaded producers |
| `CliCmdQueueCmdOrCompleteIrp` | Central dispatch: if a waiting GUI IRP exists, complete it with the command; otherwise enqueue the command |
| `CliCmdIoctlGetCommand` / `CliCmdGetCommand` / `CliCmdGetCommandSize` | `C048` handler side: queries queued command size (small output buffer → `122` error so GUI doubles buffer) and copies command |
| `CliCmdStoreIrp` | **Parks (stores) the IRP when command queue is empty** — the direct cause of `STATUS_PENDING` and IOCP blocking |
| `CliCmdCompleteStoredIrps` / `CliCmdIoctlCancelIrps` | Flushes stored IRPs on `C040` session close or IRP cancellation |
| `CliCmdJSONFromServer` | Converts incoming server JSON into a queued GUI command |
| `CliCmdAdd*` (26 functions) | Typed constructors for commands destined to GUI (full list in `telemetry-and-commands.md`) |
| `CliStatusInit` / `ChangeStatus` / `GetStatus` / `IoctlGetStatus` / `IoctlGetClientSteamId` | Tracks driver-side client state (`Protected`/`Logged`/online state) and Steam ID for status getters (`C038` etc.) |
| `CliConfigInit` / `SetConfig` / `GetConfig` / `IoctlGetConfig` / `SetDefaultClientConfig` | Stores local `ClientConfig` mirror (also updated from server `ClientConfig` MasterCommand) |

---

### 4.3 `GameProt*` — Process Policy Registry (25 Symbols)

`GameProt` is the per-process policy engine fed by `ProtectedProcesses` and `LoggedProcesses` blobs (decrypted in `process-policies.md`):

| Group | Symbols |
|---|---|
| Blob & option parsing | `GameProtParseProtectedProcessesBlob`, `GameProtParseProtectedProcessOptions`, `GameProtCreateParsedOption`, `GameProtCopyParsedOption`, `GameProtAddFlagsFromParsedOption`, `GameProtGetFlagsFromInternalFlags`, `GameProtAddProtectedProcessesFromBlob` |
| Path & Steam checks | `GameProtExpandPathString` (expands `%SYSROOT%` / `%SYSROOT_SYS32%`), `GameProtCheckSteamPathForPid`, `GameProtAddAllowedProcessByName`, `GameProtAddAlowedProcessId` *(symbol spelling)*, `GameProtRemoveAllowedProcessByPid` |
| PID state tracking | `GameProtInit`, `GameProtUninit`, `GameProtCreateParsedProcess`, `GameProtGetProcessDataByPid`, `GameProtSetProcessDataByPid`, `GameProtIsProcessIdRegistered`, `GameProtFreeParsedProcess`, `GameProtFreeDataByNameList` |
| Access decisions & logging | `GameProtIsProcessAllowed`, `GameProtIsProcessAllowedById`, `GameProtAddLoggedProcessesFromBlob`, `GameProtFindLoggedProcessByName`, `GameProtSetRequiredDllFound` |

`PsSetCreateProcessNotifyRoutine` and `ObRegisterCallbacks` pre-operation callbacks consult this registry to apply handle stripping, path/parent checks and process logging.

---

### 4.4 `MF*` Minifilter Operations, Model Reparse and VPK Archive Parsing

#### Filesystem Operation Callbacks

| Callback symbol | Filesystem IRP / operation | Role |
|---|---|---|
| `MFPreOpCreate` / `MFPostOpCreate` | `IRP_MJ_CREATE` | Module path checks, opening VPK path capture (`MFCaptureOpenedVpkPath`, `MFGameFileOpenedPath`) |
| `MFPreOpRead` / `MFPostOpRead` | `IRP_MJ_READ` | VPK content read tracking (`MFHandleVPKFileReadPost`) |
| `MFPreOpSetInformation` | `IRP_MJ_SET_INFORMATION` | Rename/delete/link protection; `MFIsCloudPlaceholderMetadataChange` distinguishes OneDrive/cloud placeholder metadata changes |
| `MFPreOpFsControl` | `IRP_MJ_FILE_SYSTEM_CONTROL` | FSCTL/reparse operations (`MFHandleVPKLinkFsControlPre`) |
| `MFPreOpAcquireForSectionSync` | `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` | Intercepts section mapping **before a DLL image is mapped into memory** — pre-`LoadImageNotify` gatekeeping |

#### Module Path Admission and Enforcement Flow

```mermaid
flowchart TD
    A["File access / module mapping<br/>MFPreOpCreate · MFPreOpAcquireForSectionSync · LoadImageNotify"] -->
    B["Context classification<br/>MFCheckGameListForProcess · MFIsProcessCS16<br/>MFGetFileTypeFromPath · MFExtractShortFileNameAndLowercase"]
    B --> C{"MF* path pattern check<br/>MFIsModuleAllowed / ByPath / ForGame<br/>MFCheckIfPathMatch + UtilWildcardMatchWide + MFIsPathInDir"}
    C -->|"Matches Allowed*"| D["Additional context checks<br/>MFIsModuleSideloadedForGUI · MFIsModuleHW<br/>GameProtCheckSteamPathForPid"]
    C -->|"BlockedSystem or no match"| E["Enforcement & reporting"]
    D --> F["Separate signature & hash plane<br/>SignCheckIoctl* · PlistPeHash* · TrustedCerts<br/>PeGetPeauthWinCertPtr · VerifyPeauthDigestForPath"]
    F -->|"Signature/hash accepted"| G["Allow & record<br/>MFAddModule / MFAddExport"]
    F -->|"Policy violation"| E
    E --> E1["MFDropGameByPid + MFGetDropGameReason<br/>(drops game process by PID with reason code)"]
    E --> E2["MFCreateDropGameSecurityNotification<br/>MFCreateAndShowAlertMsg"]
    E --> E3["DataFlow security notifications to server"]
```

`MF*` helper functions include `MFIsPathInDir`, `MFIsModuleAllowedByPath`, `MFMatchModuleByString`, `UtilWildcardMatchWide`, `UtilIsStringWildcardWide`, `SuspendProcessesByWildcard`.

#### CS 1.6 Model Integrity + Reparse Point Checking

- Models in policy: `leet`, `gign`, `arctic`, `gsg9`, `guerilla`, `sas`, `terror`, `urban`, `vip` (`.mdl`), both standard (`CS16Models`, 9 entries) and HD (`CS16ModelsHD`, 9 entries, under `cstrike_hd\...`).
- Functions: `MFAddCS16ModelsFromBlob` / `MFAddCS16HDModelsFromBlob`, `MFAddModel`, `MFCheckCS16Model(s)`, `MFCheckCS16HDModel`, `MFCompareSHA256ForModel`, `MFUtilsCalcSHA256ForFile`.
- **Reparse point handling:** `MFCheckForSWReparse`, **`MFCreateReparsePathForCS16HDModel`**, **`MFCreateModelReparseSecurityNotification`**. GameGuard explicitly checks NTFS reparse/junction redirects on model paths so altered models cannot be substituted via filesystem redirection.

#### VPK Archive Content Engine (`minifilterVpkMode = 2`)

GameGuard runs an **in-kernel VPK parser thread** (`VpkParserThread`) that inspects CS2/CS:GO VPK archive contents (defeating material/model modifications packaged inside VPK archives):

- Minifilter capture: `MFCaptureOpenedVpkPath`, `MFHandleVPKFileCreatePost`, `MFHandleVPKFileReadPost`, `MFHandleVPKFileSetInfoPre`, `MFHandleVPKLinkFsControlPre`, `MFValidateVPKFilePath`, `MFCheckVPKExtention`, `MFCheckForCSGOVMT`.
- Parser queue & worker: `VpkParserInit`, `VpkStartParserThread`, `VpkParserQueueFile`, `VpkParserHandleArchiveFile`, `VpkParserHandleDirectoryFile`, `VpkParseDirectoryData`, `VpkReadArchiveFilePartForFilter`.
- Per-PID state: `VpkClearDataForPid`, `VpkParserClearHandledFilesForPid`, `VpkParserIsFileAlreadyParsed`.
- Upload: `VpkParserSendCompletedResources`, `VpkParserSendMetaDataOnlyResources` → `DataFlowCmdAddGameResources(FromBuffer)` → `ACClient::SendLoadedResource` / `SendLoadedResourcesList`.

---

### 4.5 Separate Signature, Hash and Certificate Verification Plane

`Allowed*` lists contain only path/wildcard text (zero hashes inside the lists). Signature and hash verification is a separate engine:

| Subsystem | Verified symbols | Function |
|---|---|---|
| **`SignCheckIoctl*` (5 symbols)** | `SignCheckIoctlOpenFileByHash`, `SignCheckIoctlHashOpenFile`, `SignCheckIoctlFindCheckedSha256`, `SignCheckIoctlValidateSignle` *(symbol spelling)*, `SignCheckIoctlCheckResult` | Opens files by **SHA-256 hash rather than trusting a path string** (anti-path-spoofing), caches previously verified hashes. Matches `C05C` behavior where driver resolves the path from the hash. |
| **PE hash worker pool** | `PlistPeHashInit`, `PlistPeHashStart`, `PlistPeHashRun`, `PlistPeHashThread`, `PlistPeHashJob`, `PlistPeHashWaitFor`, `PlistPeHashStop` | Dedicated multi-threaded SHA-256 hashing of PE image sections (`pe_hash_jobs`, `pe_hash_kb` metrics). |
| **PE structure & memory image hashing** | `PeModGetPeInfoFromFile`, `PeModGetProcessPeInfoFromMem`, `PeModGetModulePeInfoFromMem(Ex)`, `PeModHashModuleCodeSections` | Hashes code sections of on-disk modules and **memory-mapped/reflectively loaded PE images** (`manually_mapped_image` field exists in JSON fields). |
| **Authenticode digest** | `PeGetPeauthWinCertPtr`, `VerifyPeauthDigestForPath`, `CheckSigsHash` | PE Authenticode security directory and PEAuth digest verification. |
| **Certificate store & trust** | `CertStore*`, `CertStoreAddCerts`, `CommandSetTrustedCertsBlob`, `CommandIsCertTrusted`, `CommandSslCertVerifyCb`, `CommandSSLRootCAFingerprintVerifyCb` | Stores `TrustedCerts` (759 SHA-256 rows + 3 `Y/N` flags) and X.509 roots added via `C034`. |
| **Signature result filters** | `SignFiltersSend`, `SignFiltersNotSend` (decrypted in live `C078`) | Binary filter records starting with `flt` filtering signature report submission by patterns (`invalid`, publisher patterns, status patterns). Details in `detection-surface.md`. |

### 4.6 Other Specialized Detection Subsystems Found in Symbols/Strings

- **`DrvBlockQueue*` (driver blocking queue):** `DrvBlockQueueCommand`, `DrvBlockQueueBlockAllInGame`, `DrvBlockQueueUnblockAllInGame`, `DrvBlockUnblockAllInGame` — queued driver block/unblock operations used by `BlockDriver` commands.
- **`Memdump*` / `memdump.cpp` subsystem:** `MemdumpQueueDumpRequest`, `MemdumpHandleDumpRequest`, `MemdumpStartDumperThread` → `DumperThread` / `DumperThread2`, `DumpUserMemory(WithChecks)`, `DumpKernelMemory`, `DumpImageWithChecks`, `MiDumpPageByPfn`, `MemdumpIsDumpSent` (dedup), with context-specific comment builders `CreateMemdumpOnMatchComment`, `CreateHookMemoryDumpComment`, `CreateProblemPciDevConfigSpaceDumpComment`, `CreateBigPoolAllocDumpComment`. Supports **both server-requested dumps and detection-triggered dumps** (`dump_on_match`).
- **`HostWatch*` (host process access monitoring):** `HostWatchIsHost`, `HostWatchOnModuleLoad` and JSON template `{"cmd":"host_process_access_notification","pid":%u,"target_pid":%u,"access":"0x%.8x","image":` — tracks handle access between host/utility processes and protected targets.
- **Code-search / anti-hook introspection:** symbols like `CodeSearchFindPspLoadImageNotifyRoutine`, `CodeSearchFindStorportStorpRegisterShimWin10`, `CodeSearchFindAtapiIdePortDispatchDeviceControl`, `FindIopXxxControlFilePtr` show the driver locates unexported internal kernel function pointers to verify their integrity (inline hook detection).
