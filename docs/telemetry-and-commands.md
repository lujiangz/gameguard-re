# Telemetry Messages and Remote Commands

GameGuard's communication with `gameguard.ac` servers is bidirectional and multiplexed over `ChannelV2` (kernel-resident `ACClient`), plus dedicated screenshot and error-report channels. This document lists the complete message families recovered from symbols and traces how commands and telemetry flow.

---

## 1. End-to-End Telemetry & Command Topology

```mermaid
flowchart LR
    subgraph UP["Uplink — Kernel to Server"]
        U1["Kernel detections<br/>Security / hooks / memscan / VM / TPM"] --> DFP["DataFlowCmdAdd*<br/>(High / Mid / Low queues)"]
        U2["HW scan thread<br/>HwInfoFill + hidden_id"] --> DFP
        U3["GUI results<br/>C018 process reports<br/>C05C signatures<br/>Notepad / console data"] --> DFP
        DFP --> PACK["DataFlowPackAndEncryptJsonData<br/>ACClient::Send* (56 functions)<br/>SendPackedV2 batching"]
        PACK --> CV2["ChannelV2SealJson<br/>AES-256-GCM + counter"]
    end

    subgraph DOWN["Downlink — Server to Client"]
        SRV["Server JSON MasterCommands<br/>Parsed via ACClient::ParseJsonObject<br/>GetMasterCommand / GetMasterCommandCode"]
        SRV --> HMC["HandleMasterCommand<br/>(root dispatcher + 17 concrete handlers)"]
        HMC --> DIRECT["Direct kernel execution:<br/>TerminateProcess, BlockDriver,<br/>HiddenModuleScan, SignatureScan,<br/>Dump, MeasureSpeed, Bsod, ClientConfig"]
        HMC --> GUIQ["CliCmdQueueCmdOrCompleteIrp<br/>CliCmdAdd* (26 command types)<br/>CliCmdJSONFromServer"]
        GUIQ --> IRP["C048 IRP delivery<br/>(completes parked IRP or stores IRP)"]
        IRP --> GUIX["GUI .jbo0 command parser<br/>0x2b7d8 → 0xacd495<br/>WinVerifyTrust, Screenshot, Alert,<br/>Console command, Notepad handling"]
        GUIX --> RES["Results back via C05C / C018 /<br/>C074 / C094 / screenshot upload"]
    end

    CV2 --> WS["WebSocket + mbedTLS TLS<br/>acwcoordinator.gameguard.ac:443"]
    WS <--> SRV
```

---

## 2. All 56 `ACClient::Send*` Telemetry Functions (Complete, Verified Count)

`tools/export_gmaps_strings.py` computes this count directly from `g_maps_decrypted.json` (`evidence/g_maps_summary.json` → count = **56**).

| Category | Count | Function names |
|---|---:|---|
| **Identity, session and channel control** | 9 | `ACClient::SendChannelHello`, `ACClient::SendClientVersion`, `ACClient::SendConfirm`, `ACClient::SendLastPacket`, `ACClient::SendNop`, `ACClient::SendPackedV2`, `ACClient::SendLogoffNotification`, `ACClient::SendShutdownNotification`, `ACClient::SendErrorReport` |
| **Player / game state and Steam** | 10 | `ACClient::SendPlayerStatusConnectedToSrv`, `ACClient::SendPlayerStatusInGame`, `ACClient::SendPlayerStatusNotInGame`, `ACClient::SendPlayerConsole`, `ACClient::SendSteamAuthCodes`, `ACClient::SendSteamRequest`, `ACClient::SendLoadedResource`, `ACClient::SendLoadedResourcesList`, `ACClient::SendGasPuffNotLoadedNotification`, `ACClient::SendParticlemanNotLoadedNotification` |
| **Content capture, screenshots, dumps, strings, input** | 8 | `ACClient::SendNotepadText`, `ACClient::SendScreenShotMetaInfo`, `ACClient::SendScreenshotUploadErrorNotification`, `ACClient::SendDump`, `ACClient::SendDumpHeader`, `ACClient::SendDumpPart`, `ACClient::SendStrings`, `ACClient::SendVirtualInput` |
| **Security, hooks, memory & kernel integrity** | 10 | `ACClient::SendSecurityNotification`, `ACClient::SendSoftHeur`, `ACClient::SendHooksNotification`, `ACClient::SendMemoryPatchNotification`, `ACClient::SendMemscanDetections`, `ACClient::SendHiddenModuleNotification`, `ACClient::SendBigPoolImportCheck`, `ACClient::SendPatchGuardInfo`, `ACClient::SendHypervisorNotification`, `ACClient::SendGPANotification` |
| **Process, handle, memory-access and module events** | 10 | `ACClient::SendOpenProcessNotification`, `ACClient::SendOpenThreadNotification`, `ACClient::SendCreateThreadNotification`, `ACClient::SendAllocMemoryNotification`, `ACClient::SendProtectMemoryNotification`, `ACClient::SendWriteMemoryNotification`, `ACClient::SendImageListInfo`, `ACClient::SendImageLoadedOrBlockedInfo`, `ACClient::SendImageUnloadedInfo`, `ACClient::SendSymLinkInfo` |
| **Signature / memory scan reports** | 4 | `ACClient::SendScanMatch`, `ACClient::SendScanReport`, `ACClient::SendScanReportDrv`, `ACClient::SendScanSuccessNotification` |
| **Hardware and network measurements** | 5 | `ACClient::SendNewDevices`, `ACClient::SendUefiMemoryInfo`, `ACClient::SendPingResults`, `ACClient::SendMeasureSpeedRequest`, `ACClient::SendMeasureSpeedResult` |
| **Total** | **56** | *(Total: 9 + 10 + 8 + 10 + 10 + 4 + 5 = 56)* |

**Additional related network functions (not counted in the 56 `Send*` prefix):**
- Hardware info report: **`ACClient::ReportHwInfo`** (uses `report_hw_info` message name; HW profile structure from `HwInfo*`).
- Screenshot binary uploads: **`UploadScreenShot`** / **`UploadScreenShotPacked`** (plus metadata `SendScreenShotMetaInfo`).

---

## 3. Server-to-Driver Commands (`HandleMasterCommand*` — Root Dispatcher + 17 Handlers)

Symbol map has **18** symbols starting with `HandleMasterCommand`: **1 root dispatcher (`HandleMasterCommand`)** and **17 concrete command handlers**. In addition `MasterCommandHandleArray` and `MasterCommandHandleMultiple` process **batched arrays of commands** (`GetAvailableMasterCommands` advertises supported command codes).

| # | Handler symbol | Supporting symbols / parameters | What it does | Where executed |
|---:|---|---|---|---|
| (root) | `HandleMasterCommand` | `GetMasterCommand`, `GetMasterCommandCode`, `ACClient::ParseJsonObject`, `MasterCommandHandleArray`, `MasterCommandHandleMultiple` | Parses incoming JSON command(s) and dispatches by code/type; supports command arrays | Kernel `ACClient` thread |
| 1 | `HandleMasterCommandTerminateProcess` | `MasterCommandTerminateProcess`, `CommandTerminateActiveGameProcesses`, `CommandTerminateAndRestartGameProcesses`, `PlayerStatusIoctlTerminateGames` | Terminates specified process or terminates/restarts active game processes | Kernel |
| 2 | `HandleMasterCommandBlockDriver` | `MasterCommandBlockDriver`, `MasterCommandBlockDriverByName`, `MasterCommandBlockDriverByImageBase`, `DrvBlockQueueCommand` / `BlockAllInGame` / `UnblockAllInGame`, `driverBlockDelayMs=30000` | Blocks drivers by name or `ImageBase` (queued via `DrvBlockQueue*`), with live delay parameter 30 s; supports block-all/unblock-all during game | Kernel |
| 3 | `HandleMasterCommandBsod` | `Bsod` command code, string **`BsodWithRandomCode`**, `KeBugCheckEx` | Crashes client machine with a bugcheck (BSOD); string name indicates randomized/varied bugcheck codes | Kernel |
| 4 | `HandleMasterCommandDump` | `ACClient::ParseDumpCommand`, `MasterCommandDumpFileWithNextDumpId`, `MemdumpQueueDumpRequest`/`HandleDumpRequest`, `DumperThread`, `DumpUserMemory(WithChecks)`, `DumpKernelMemory` / `MemdumpCopyKernelMemory` / `MiDumpPageByPfn`, `SendDumpHeader`/`Part`/`SendDump`, `MemdumpIsDumpSent` | Dumps files on disk, user-mode process memory or kernel memory (down to physical pages); runs through `Memdump` queue and dumper threads with dedup and chunked base64 upload | Kernel (file/memory read) + network upload |
| 5 | `HandleMasterCommandScreenshot` | `Screenshot` code, `CliCmdAddScreenshot` | Captures an immediate screenshot via GUI desktop access and uploads it over screenshot channel | Delegated to GUI capture, network upload |
| 6 | `HandleMasterCommandHiddenModuleScan` | `HandleMasterCommandHiddenModuleScan` / `ACClient::ParseHiddenModuleScanCommand`, string `"Following system modules are probably hidden: %s"` | Scans for hidden kernel/user modules (unlinked from module lists) on demand | Kernel |
| 7 | `HandleMasterCommandSignatureScan` | `SignatureScan`, `CommandSignatureScan` | Triggers on-demand signature scan across processes/drivers; results via `SendScanMatch`/`SendScanReport` | Kernel |
| 8 | `HandleMasterCommandGameConsoleCommands` | `GameConsoleCommands`, `ACClient::ParseGameConsoleCommands`, `CliCmdAddGameConsoleCommands` / `BlockGameConsoleCommands` / `UnblockGameConsoleCommands` | Sends game console commands or blocks/unblocks specific game console commands | Kernel parses, GUI/game executes via `CliCmd` |
| 9 | `HandleMasterCommandClientConfig` | `MasterCommandClientConfig`, `MasterCommandAddConfig`, `ACClient::ParseClientConfig`, `ACClient::GetClientConfig`, `CliConfigSetConfig`, `CliCmdAddClientConfig` | Updates runtime `ClientConfig` policy dynamically from server | Kernel + synced to GUI config |
| 10 | `HandleMasterCommandGetPlayerStatus` | `GetPlayerStatus`, `SendPlayerStatusConnectedToSrv` / `InGame` / `NotInGame`, `PlayerStatusIoctlSet` | Queries and reports player/game state (`ConnectedToSrv`, `InGame`, `NotInGame`) | Kernel + GUI status |
| 11 | `HandleMasterCommandMeasureSpeed` | `MeasureSpeed`, `CommandMeasureSpeed`, `CommandSetMeasureSpeedRequestEvent`, `ACClient::MeasureUploadDownloadSpeed`, `SendMeasureSpeedRequest`/`Result` | Runs upload/download bandwidth speed test against server | Kernel network stack |
| 12 | `HandleMasterCommandPing` | `Ping` | Application-level keepalive/round-trip ping (distinct from ICMP trace in `acsvc`) | Kernel |
| 13 | `HandleMasterCommandShowMessage` | `ShowMessage`, `CliCmdAddShowMsg` | Displays message to user on screen | Delegated via `CliCmd` to GUI |
| 14 | `HandleMasterCommandAlert` | `Alert`, `CliCmdAddAlert`, `MFCreateAndShowAlertMsg` | Displays security alert / warning | GUI / minifilter alert UI |
| 15 | `HandleMasterCommandConfirm` | `Confirm`, `ParseConfirmCommand` | Processes server confirmation response for command barrier | Kernel |
| 16 | `HandleMasterCommandDisconnect` | `Disconnect`, `CommandDisconnectClient`, `CommandThreadOnServerDisconnect` | Disconnects session from server | Kernel |
| 17 | `HandleMasterCommandUpdateRequired` | `UpdateRequired`, `CliCmdAddUpdateRequired` | Forces client update state; notifies GUI | Kernel → GUI |

---

## 4. `ConfirmRequired` Command Confirmation Barrier

Critical server commands use a reliability/duplicate-execution barrier (`MasterCommandConfirm*` symbols):

1. `ACClient::ConfirmRequired` checks policy whether command requires confirmation.
2. `MasterCommandConfirmInit` → `MasterCommandConfirmCreateWaitEntry` → `AddWaitEntry` / **`AddWaitHash`** (`GenerateHashString` hashes command): **deduplicates by command hash** so a retransmitted command after reconnect does not execute twice.
3. `QueueBarrier` / `GetBarrierEvent` coordinates execution with barrier gates; `CommandThreadOnConfirmBarrier` runs inside the command event loop.
4. Timeout and polling timers: `packetConfirmationWaitTimeoutSec = 5` (5 s timeout) and `packetConfirmationTimerIntervalSec = 1` (1 s check interval), handled by `CommandThreadOnConfirmWaitTimer`.
5. On passage: `BarrierPassed` → `RemoveWaitEntryByHash` → confirmation sent back via `ACClient::SendConfirm`, `DataFlowCmdAddConfirmation` and `HwInfoCreateConfirmPacket` (hardware identity context attached to confirmation packet).
6. Log strings confirming this mechanism: `"Confirm barrier passed"`, `"Confirm wait timer"`, `"Packet confirmation timeout occurred"`.

---

## 5. Kernel-to-GUI Commands (`CliCmdAdd*` — All 26)

`tools/run_all_checks.py` verifies `CliCmdAdd*` count = **26**. Delivered to GUI over `C048` (backed by `CliCmdStoreIrp` / `CliCmdQueueCmdOrCompleteIrp` IRP mechanism).

| Group | Commands (all 26) | Purpose on GUI |
|---|---|---|
| **UI, alerts & lifecycle (4)** | `CliCmdAddAlert`, `CliCmdAddShowMsg`, `CliCmdAddShutdown`, `CliCmdAddUpdateRequired` | Display alert/message box, shut down client UI, notify required update |
| **Screenshot (1)** | `CliCmdAddScreenshot` | Capture screenshot from user session desktop |
| **Signatures & certificates (4)** | `CliCmdAddGetSignInfo`, `CliCmdAddGetSignInfoSingle`, `CliCmdAddFindCertsBySubject`, `CliCmdAddCertsNotFound` | Request signature info (batch or single — feeds `C05C`/`C018` verification worker), find certificates by subject, report missing certificates |
| **Game lifecycle, config, console & CVars (8)** | `CliCmdAddGameStarted`, `CliCmdAddGameExited`, `CliCmdAddGameEngineLoaded`, `CliCmdAddGameConfig`, `CliCmdAddGameConsoleCommands`, `CliCmdAddBlockGameConsoleCommands`, `CliCmdAddUnblockGameConsoleCommands`, `CliCmdAddCVars` | Notify/handle game start, exit, engine load; apply game config; execute or block/unblock game console commands; query game console variables (`CommandAddCvarsCliCmd`) |
| **Notepad & console process triggers (2)** | `CliCmdAddNotepadProcessStarted`, `CliCmdAddConsoleProcessStarted` | Notify GUI that `notepad.exe` or console process started (ties to `notepadTextCapture` and `consoleGifSs` policy flags) |
| **Steam & hypervisor data (3)** | `CliCmdAddStartSteamApp`, `CliCmdAddSteamIdFail`, `CliCmdAddHvCheckData` | Launch specified Steam app, report Steam ID retrieval failure, pass hypervisor check data |
| **Policy, protection state & winhooks (4)** | `CliCmdAddClientConfig`, `CliCmdAddProtectionCompromised`, `CliCmdAddResetKbWinhook`, `CliCmdAddResetMouseWinhook` | Push updated client config to GUI, notify protection compromise state, reset keyboard/mouse Windows hooks (exists even though auto-removal flags are `0` in live config) |

---

## 6. Dedicated Secondary Channels

### Screenshot Channel (Port 443, TLS)

- **Target:** `ssServerHost = acweb33deb4281026791647e9af67dbb5a2ed5aa78f.gameguard.ac`, port `443`, path `/` (parameter defaults from `C024`).
- **Live policy parameters:** `ssFormat=jpg`, `ssQuality=99`, `encryptScreenshots=1`, `ssTimerMinSec=15`, `ssTimerMaxSec=25`, `inactiveGameSs=0`, `ssBandwidthLimitKbps=0`.
- **Upload & integrity symbols:** `UploadScreenShot` / `UploadScreenShotPacked`, `ACClient::SendScreenShotMetaInfo`, `ACClient::SendScreenshotUploadErrorNotification` (and `DataFlowCmdAddScreenshotUploadErrorNotification`), `CalcSha256ForScreenshot`, `ScreenshotIoctlUpload`, and dedicated TLS verification callback `ScreenshotSslCertVerifyCb`.
- `antiscreen16.cpp` module name is present (anti-screenshot-evasion checks).

### Error Report Channel (Port 80)

- **Target:** `errServerHost = acperror-report.gameguard.ac`, **`errServerPort = 80`**, `errServerPath = /lijehdnjgwtzdrgsxghoqfybusbjmu`.
- **Functions/params:** `ACClient::SendErrorReport`, `CommandFillPlatformErrors`, `CommandSendVMDetectedErrorReport` (reports VM detection error details), plus 16-byte `errServerKey`.
- Port `80` is plain HTTP by port convention; payload-level encryption via `errServerKey` is likely but exact wire framing inside `.tkz` was not devirtualized.

### Command Thread Reconnection and Keepalive State Machine

The kernel `CommandThread*` family (~45 symbols) runs an event-driven loop:
- `CommandThreadInit` → `CommandThreadReadConfig` / `CommandThreadApplyStartInfo` → `CommandThreadConnect` / `CommandThreadCreateClient` → `CommandThreadEventLoop`
- Timers inside event loop: `CommandThreadOnNopTimer` (`ACClient::SendNop` keepalive, parameter `nopSendIntervalSec=10`), `CommandThreadOnCachedImagesTimer`, `CommandThreadOnMeasureSpeedRequests`, `CommandThreadOnConfirmWaitTimer`
- Reconnect handling: `CommandThreadOnReconnect`, `CommandReconnectClient`/`Failed`/`Reported`, `CommandReconnectMs` (backoff interval), `CommandReconnectStateLoad` / `CommandFillReconnect` — restores session state and resumes after network interruptions.
