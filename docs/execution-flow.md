# Step-by-Step Working Logic: From Boot to Enforcement

This document explains **exactly what GameGuard does, in order**, at both the general (system-wide) level and the detailed (function / IOCTL / data-structure) level.

---

## 1. General Lifecycle at a Glance

```mermaid
flowchart TB
    S1["Step 1 — Boot & Service Startup<br/>ggsvc (acsvc.exe) auto-starts as SYSTEM<br/>Tray client gameguard.exe runs in user session"] -->
    S2["Step 2 — Loader Gates (gguard.exe)<br/>Secure Boot check (QSE + QSI 0x91)<br/>Writes embedded acdrv.sys and starts service"] -->
    S3["Step 3 — DriverEntry (Ring 0)<br/>22 init records · K0 derived and written to 0x25f3f8<br/>Device GGDev11 · Ob/Ps callbacks · Handle-table test"] -->
    S4["Step 4 — Key Bootstrap (C028)<br/>gguard sends 137-byte C028 encrypted with K0<br/>Driver writes ioctlKey (f550…41cb) into 0x25f3f8"] -->
    S5["Step 5 — Initial Loader Config<br/>C008 (612 KB) → C078 (Protected/Logged lists)<br/>C0AC poll loop until GUI ready → C0A0 GUI path + token"] -->
    S6["Step 6 — Protected GUI Launch<br/>Random gg<8 letters>.exe extracted and started<br/>ObRegisterCallbacks shields GUI handle access<br/>0x0044 starts kernel command/network thread"] -->
    S7["Step 7 — Policy and Trust Loading (GUI)<br/>C074 handshake → C078 Allowed*/Model lists + TrustedCerts wave<br/>C024 paramsList (98 params) · C02C PCI/DevClasses · C034 GTS Root R4"] -->
    S8["Step 8 — ChannelV2 Connect (Ring 0)<br/>Kernel DNS (1.1.1.1 / 8.8.8.8) → TCP TDI/WSK → mbedTLS TLS<br/>WebSocket upgrade → X25519 + pinned server key handshake"] -->
    S9["Step 9 — Active Protection Loops<br/>Callbacks + minifilter + scanners run continuously<br/>DataFlow (High/Mid/Low) uploads telemetry via ChannelV2<br/>C048 IOCP + C05C + C018 handle local verification tasks"] -->
    S10["Step 10 — Enforcement & Ban<br/>Client drops/terminates game or blocks drivers locally<br/>MasterCommands from server (Terminate/Dump/BSOD/BlockDriver)<br/>Server correlates account + Steam + HWID for account or HWID ban"]

    S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7 --> S8 --> S9 --> S10
```

---

## 2. Detailed End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant OS as Windows SCM / User Session
    participant SVC as acsvc.exe (ggsvc)
    participant GG as gameguard.exe
    participant LD as gguard.exe
    participant DRV as acdrv.sys (Ring 0)
    participant GUI as GUI (ggRANDOM.exe)
    participant STM as steam.exe
    participant ACS as GameGuard Server (ChannelV2)

    OS->>SVC: Auto-start service (LocalSystem)
    SVC->>GG: Session launch / local IPC support
    GG->>LD: Launch gguard.exe from cache package (gqumqk.cache)
    LD->>LD: Check Secure Boot (GetFirmwareEnvironmentVariable / QSI 0x91)
    LD->>DRV: Write embedded acdrv.sys (30,460,096 B) and start acdrv service
    Note over DRV: DriverEntry runs 22 phases (see Section 3).<br/>K0 computed and written to 0x25f3f8, flag=1.
    LD->>DRV: C028 (137 B, encrypted with K0) containing "ioctlKey"
    Note over DRV: Parser 0x445f4 writes ioctlKey (f550…41cb) to 0x25f3f8.
    LD->>DRV: C008 (612,058 B) + C078 (2,329 B: ProtectedProcesses + LoggedProcesses)
    loop Until GUI is ready
        LD->>DRV: C0AC (0 B input → 40 B status output, ~1 Hz)
    end
    LD->>DRV: C0A0 IoctlSetGuiInfo (GUI UTF-16 path + 20-byte token)
    LD->>GUI: Extract gg<random>.exe and CreateProcess
    Note over GUI: Process protected by ObRegisterCallbacks (altitude 320520).
    LD->>DRV: 0x0044 (command thread start, ~12.8 KB payload)
    GUI->>DRV: C074 handshake (PID + ioctlKey, client_version JSON, gui_build 15.8.2)
    Note over GUI,STM: Steam session becomes ready (in lab took ~2 min after chain start)
    STM->>DRV: Envelope-less C0B4 (16 B) and C0C4 (48 B → 12 B)
    GUI->>DRV: C078 (31,793 B: 15 module/VMT/model lists) and second C078 (~51.8 KB: TrustedCerts)
    GUI->>DRV: C024 (6,040 B wire: paramsList 98 parameters) + C02C (425,344 B: PCI/DevClasses DBs)
    GUI->>DRV: C034 (705 B wire: GTS Root R4 X.509 root certificate)
    DRV->>DRV: Build CertStore, TrustedCerts (759 entries), MF* tables, DrvParams, GameProt rules
    DRV->>ACS: DNS → WSK/TDI TCP → mbedTLS TLS → WebSocket → ChannelV2 Hello (c_nonce, c_eph_pub)
    ACS-->>DRV: ChannelHelloReply (s_nonce, s_eph_pub) → pinned key verified → AES-GCM records active
    loop While game session is active
        DRV->>DRV: Ps/Ob callbacks, MF* minifilter ops, memscan, hook, VAD, handle, TPM, PCI scans
        DRV->>ACS: DataFlow queues → ACClient::Send* (56 types) → ChannelV2SealJson
        GUI->>DRV: C048 overlapped DeviceIoControl (1 MB buffer, pends when queue empty)
        DRV-->>GUI: CliCmdAdd* commands (26 command types) via IOCP completion
        GUI->>DRV: C05C (hash lookup, 64 B wire) + C018 (batched signature/process report)
        GUI->>DRV: C038 (~1 Hz status, 36 B wire) and C030 (36 B)
        opt Violation or server intervention
            ACS-->>DRV: MasterCommand JSON (TerminateProcess / BlockDriver / Dump / Screenshot / Bsod / ClientConfig)
            DRV->>DRV: Execute in kernel or delegate to GUI via CliCmdAdd*
            DRV->>ACS: SendConfirm (if ConfirmRequired) + SecurityNotification telemetry
        end
    end
    GUI->>DRV: C040 session close (on GUI exit)
    LD->>DRV: C068 cleanup / stop command thread (loader teardown + file cleanup)
    DRV->>ACS: SendLogoffNotification / SendShutdownNotification (Se/Io callback triggered)
```

---

## 3. Step-by-Step Kernel Initialization (`DriverEntry` — 22/22 Verified)

### Execution Chain and Emulator Setup

- Entry chain: **`0xeab1c` → `0xb7404` → `.tkz 0x5e14e9`** (`.text` trampoline handing off to protected code).
- Unicorn x64 emulator `tools/emu_vA.py` (run recorded in `evidence/driver_entry_emulation/emu_vA_utf8.log`) mapped:
  - Real images of `ntoskrnl.exe`, `hal.dll`, `netio.sys`, `tdi.sys`, `cng.sys` and `fltmgr.sys`
  - 168-entry `SystemModuleInformation` (class 11), 114-leaf CPUID table, `SystemPoolTagInformation` (class 22, ~2,409 tags), ACPI class 76 tables, real `KUSER_SHARED_DATA`, `KiServiceTable` mapping
  - Realistic process, handle table, security descriptor and `ZwQueryObject` emulation.
- Result from log (`evidence/driver_entry_emulation/run20_summary.txt`):
  - `SENTINEL reached at 0x50000000` with **`rax=0x0` (`STATUS_SUCCESS`)** after ~165 s of emulated instructions
  - `flag[0x25f07c] = 1`
  - `K0 cell: 552c976f67b70a32ddc5f407ec30a953054cbbd11a63a71d1a86a9f98144c3cd`
  - **All 22 `REC[0..21]` records identical to `ggcore_boot_k0.elf`**.

### Initialization Phases

```mermaid
flowchart TD
    DE["DriverEntry 0xeab1c → 0xb7404 → .tkz 0x5e14e9"] --> P1["1. Base environment<br/>SystemRoot registry read, 1024 spinlocks, 7 MDLs<br/>WskRegister + HAL/NETIO/TDI/FLTMGR export resolution"]
    P1 --> P2["2. K0 derivation (Init counter = 6)<br/>VM calls plain .text 0x4c960<br/>Key & CT immediates → AES-256-OFB(IV=0) → K0 buffer"]
    P2 --> P3["3. Environment, integrity & anti-debug<br/>CPUID / PoolTag (class 22) / ACPI (class 76) checks<br/>ntoskrnl & FLTMGR & ntdll disk-vs-memory compare<br/>Anti-debug system thread 0x18001ebc4 (int3 / int 2d / int1)"]
    P3 --> P4["4. Device, symlink and events (step 11 area)<br/>25 APIs resolved by custom FNV-1a hash (0xbc448)<br/>IoCreateDevice \\Device\\GGDev11 (ext=0x30)<br/>IoCreateSymbolicLink \\DosDevices\\GGDev11<br/>IoRegisterShutdownNotification + Se logon callback<br/>ACProtectionEvent1 / ACProtectionEvent2 + KeResetEvent"]
    P4 --> P5["5. K0 activation and system enumeration<br/>C: / SystemRoot symlink resolution, ntdll read & service scan<br/>\\GLOBAL?? directory scan, registry windir read<br/>movups at 0x2adb94 and 0xe04d35 write K0 to 0x25f3f8<br/>flag[0x25f07c] = 1 → REC[11] = 0x250ad0"]
    P5 --> P6["6. Locks, threads and callbacks (steps 12–17)<br/>ExInitializeResourceLite ×5 · PsCreateSystemThread ×6<br/>ObGetFilterVersion == 0x100 → ObRegisterCallbacks ×2<br/>PsSetLoadImageNotify ×2, CreateProcess, CreateThread<br/>MmCopyMemory(nt+0x6fc000, 0x45c660 bytes)"]
    P6 --> P7["7. Active handle-table self-test (steps 18–21)<br/>EPROCESS+0x300 ObjectTable (0x80 B) sanity checks<br/>Pass 1: ExEnumHandleTable + ZwQueryObject (0x101000)<br/>Pass 2: modify GrantedAccess 0x101000 → 0x1000 in table<br/>Verify via ZwQueryObject #2 → no warning record 0x250c98"]
    P7 --> OK["Finalizer REC[21] = 0x25b3d0<br/>DriverEntry returns STATUS_SUCCESS (22/22 match)"]
```

### `K0` Derivation — Exact Math

At init counter `0x25e070 == 6`, VM code calls plain `.text` function **`0x4c960`**, which writes two 32-byte constants to stack as immediates and calls `0x1364` → `0x138960` (OFB byte loop at `0x138a44/48/4f`, AES-NI block encryption at `0x1352c0`):

| Value | Hex |
|---|---|
| Embedded AES-256 key (`0x4c979..0x4c9d0`) | `59f2f2c063c511e7bb8b713f81efd90fec94a473304eef8570868d2fa8340d95` |
| Embedded ciphertext (`0x4c9d7..0x4ca08`) | `b525899c3239d397990ce63f7dbcf44e59dc3bd42de83503ec8a0dbe07690f8b` |
| First keystream block (`AES-256-ECB(key, 0^16)`) | `e0091ef3558ed9a544c91238918c5d1d` |
| **Derived `K0`** (`AES-256-OFB(key, IV=0).decrypt(ct)`) | **`552c976f67b70a32ddc5f407ec30a953054cbbd11a63a71d1a86a9f98144c3cd`** |

You can verify this derivation offline with `python tools/verify_k0_and_c028.py` (output saved in `evidence/crypto_verification/k0_derivation.txt`).

### Callbacks Registered During `DriverEntry`

| API | Target / altitude | Callback VA | Details |
|---|---|---|---|
| `ObRegisterCallbacks` #1 | `PsProcessType`, altitude **`320520`** | PreOperation **`0x1800c72d8`** | `Version=0x100`, `Operations=0x3` (`OB_OPERATION_HANDLE_CREATE` + `OB_OPERATION_HANDLE_DUPLICATE`), `PostOperation=0` |
| `ObRegisterCallbacks` #2 | `PsThreadType`, altitude **`320521`** | PreOperation **`0x1800c777c`** | `Version=0x100`, `Operations=0x3`, Context `0x180267888` |
| `PsSetLoadImageNotifyRoutine` #1 | Module load | **`0x180076e98`** | `STATUS_SUCCESS` |
| `PsSetLoadImageNotifyRoutine` #2 | Module load | **`0x1800c2838`** | `STATUS_SUCCESS` (second independent pipeline) |
| `PsSetCreateProcessNotifyRoutine` | Process create/exit | **`0x1800bfeb0`** | `STATUS_SUCCESS` |
| `PsSetCreateThreadNotifyRoutine` | Thread create/exit | **`0x1800c312c`** | `STATUS_SUCCESS` |
| `SeRegisterLogonSessionTerminatedRoutine` | User logoff | **`0x1800b57c8`** | Triggers session cleanup and logoff telemetry |
| `IoRegisterShutdownNotification` | OS shutdown | on `\Device\GGDev11` | Clean shutdown notification |
| Registry filter (symbol-level) | Registry operations | `reg_filter.cpp` (`CmUnRegisterCallback` reference) | Registry filtering infrastructure present in symbols |

### Anti-Debug Worker Thread (`0x18001ebc4`)

A dedicated system thread tests `int3` (breakpoint), `int 0x2d` (kernel debug service interrupt) and `int1`/ICEBP traps inside SEH handlers, alongside `KdDebuggerEnabled`, `KdDebuggerNotPresent` and `KUSER_SHARED_DATA+0x2D4`. When a debugger is detected (`ctx` flags non-zero or `KdDebuggerNotPresent == 0`), the driver returns **`0x80000007` (`STATUS_WAKE_SYSTEM_DEBUGGER`)**, which maps to **Win32 error 675** (`ERROR_WAKE_SYSTEM_DEBUGGER`).

### Active Two-Pass Handle-Table Integrity Test

Rather than passively reading handle tables, the driver runs an active experiment against handle-table manipulation (`ExEnumHandleTable` hooks, DKOM fake tables, `ZwQueryObject` hooks):

1. Reads `EPROCESS+0x300` (`_HANDLE_TABLE`, `0x80` bytes) via `MmCopyMemory`; validates `HandleTableList.Flink`/`Blink` with `MmIsAddressValid` and checks `UniqueProcessId` consistency.
2. **Pass 1:** Opens a System handle (`0x10d4`) and runs `ExEnumHandleTable(table, cb=0x180021c28, ctx, NULL)`. Callback stores `GrantedAccess` (`ctx+0x18` = `0x101000`).
3. **Query 1:** Calls `ZwQueryObject(0x10d4, ObjectBasicInformation=0, buf=ctx+0x28, len=0x38)` (`OBJECT_BASIC_INFORMATION` is `0x38` bytes, `GrantedAccess` at `+0x04`). Compares `ctx+0x2c` with `ctx+0x18`.
4. **Pass 2 (mutation):** Sets modify flag `ctx+0xc = 1` and calls `ExEnumHandleTable` #2. Callback rewrites the entry's `GrantedAccess` using `new_q1 = ((old_q1 ^ ctx8) & 0xFFFFFFFFFE000000) ^ ctx8` (`ctx8 = 0x1000`), changing `0x101000` → `0x1000`.
5. **Query 2:** Calls `ZwQueryObject` #2. If the OS returns the updated `0x1000`, handle-table path is deemed unhooked. Log proof (`emu_vA_utf8.log` lines 2614–2615): `ZwQueryObject ... grant=0x1000`. The warning record `0x250c98` is **not** appended and `0x25add0` + `0x25aeb0` are appended in their proper slots (`REC[18]` and `REC[19]`).

---

## 4. Key Bootstrap (`K0` → `ioctlKey`) — Step-by-Step with Byte Math

After `DriverEntry`, driver key cell `base+0x25F3F8` holds **`K0`** and flag `0x25F07C` is `1`.

`gguard.exe`'s first call to `\\.\GGDev11` is **`C028` (137 bytes wire ciphertext)** starting with `d968acec…`. Its decrypted structure is verified byte-for-byte in `evidence/crypto_verification/k0_derivation.txt`:

| Layer | Offset | Size | Content |
|---|---|---:|---|
| Envelope plaintext | `0` (inner) | 32 B | **Inner NBS SHA-256** = `308a162f…476c` = `SHA-256` of the 73-byte TLV body below |
| NBS type-1..4 counts | `32` | 16 B | `c1=c2=c3=c4=0` (four empty list `u32` count fields inline → 16 zero bytes) |
| NBS type-5 count | `48` | 4 B | `c5 = 1` (`01 00 00 00`) |
| Record name | `52` | 9 B | `"ioctlKey\0"` |
| Record type | `61` | 4 B | `type = 5` (binary) |
| Record value length | `65` | 8 B | `u64 len = 0x20` (32 bytes) |
| **New key value** | `73` | 32 B | **`ioctlKey` = `f550cabbdb3165a4e848a5537ee4203dd10df86314bf7bd24ac79610a3b241cb`** |
| Outer envelope tag | `105` | 32 B | `SHA-256` of first 105 bytes = `9156ff03…e2c6` (`105 + 32 = 137` B total) |

**Step-by-step state machine:**
1. Dispatcher `0xb9474` checks `inlen >= 0x20` and `flag[0x25f07c] == 1`. Both are true.
2. Decrypts with `[0x25f3f8]` (`K0`) via AES-256-OFB(IV=0), verifies trailing `SHA-256` with `0x12b4`, copies plaintext over buffer and reduces `inlen` by 32 (`137 → 105`).
3. Runs `0xb8760` (foreign caller telemetry) and `0xb9230` (`C028` gate rule; returns `al=1` always).
4. Calls `C028` handler `0xb9d6b` → parser **`0x445f4`**, which verifies the **inner** 32-byte SHA-256, walks type-5 list, finds `"ioctlKey"` at string RVA `0x1d3968`, checks `len==0x20`, and copies the 32-byte value to `0x25f3f8` (`0x4498e–0x449ad`), keeping `flag[0x25f07c]=1`.
5. **All subsequent IOCTLs** are encrypted with `ioctlKey` (`f550…41cb`). Sending a fresh-boot `ioctlKey` envelope before `C028` fails tag check under `K0` (`err=31`). Replaying the original `C028` ciphertext after rotation fails because dispatcher now uses `ioctlKey` to decrypt it (`err=31` — confirmed live with `rawsend.exe`).

---

## 5. Configuration Loading — Three Distinct Waves

GameGuard does not load one monolithic config file. It loads separate NBS packets from `gguard` and from the GUI:

### Wave A — `gguard.exe` Initial `C078` (2,329 B wire / 2,297 B NBS message)

Now fully decrypted (`evidence/live_payloads/ProtectedProcesses.txt` and `LoggedProcesses.txt`):

| NBS record | Type | Size / value | Meaning |
|---|---|---|---|
| `BlobNamesList` | T3 string | `"ProtectedProcesses;LoggedProcesses"` | Lists the 2 binary blobs contained in this packet |
| `ProtectedProcesses` | T5 binary | 1,780 B encrypted | Decrypts with packet `BlobDecryptKey` → 10 process option blocks (see below) |
| `LoggedProcesses` | T5 binary | 294 B encrypted | Decrypts with same key → 11 `(process_name, u16 flag)` entries |
| `BlobDecryptKey` | T5 binary | 32 B = **`8c93941c238000b0d87919814770faee7d4a72273e005af04f220cf497d9a219`** | Packet-specific key for these two blobs |

`C078` handler (`0xba61e`) runs `0x41030` (18-key config parser; iterates names in `.rdata` table `0x1d5ea0`) and `0x428bc` (builds `GGGP` pool objects / lists for `Protected` and `Logged` processes). Decrypted `ProtectedProcesses` and `LoggedProcesses` feed `GameProtParseProtectedProcessesBlob` / `GameProtAddProtectedProcessesFromBlob` and `GameProtAddLoggedProcessesFromBlob`.

### Wave B — GUI Full Policy `C078` (31,793 B wire / 31,761 B NBS message) + `TrustedCerts` Wave

After Steam session initialization, GUI sends its `C078` packets (live trace saw **31.8 KB** and **51.8 KB** `C078` waves):

- The captured 31,793 B packet contains **17 records**: `BlobNamesList` (15 list names) + **15 encrypted T5 blobs** + `BlobDecryptKey` (`5d9365a38b0aab5b434ffb22e3bc26362158f98b7add9331726792617b05355b`).
- The 15 blobs are: `AllowedSteam` (11), `AllowedCS16` (34), `AllowedCSGO` (60), `AllowedCS2` (100), `AllowedCommon` (105), `BlockedSystem` (13), `AllowedSystemCS2` (1), `VMTWhitelist` (0), `VMTBlacklist` (16), `ImageInfoSendOnce` (53), `SignFiltersSend` (binary filters), `SignFiltersNotSend` (binary filters), `InvasiveSuspend` (empty/zero), `CS16Models` (9), `CS16ModelsHD` (9).
- Decrypting them with packet `BlobDecryptKey` produces lists **identical item-for-item to the lists extracted independently from VM core dumps** (`comparison_with_core.txt`: 13/13 text lists exact match).
- `TrustedCerts` (759 lines) is delivered in the separate `TrustedCerts` wave (`BlobNamesList = "TrustedCerts"` observed in memory cores; size ~51.8 KB matches 51,613 B encrypted list plus framing).

The 18 names in `.rdata` `0x1d5ea0` are therefore the exact union of:
`15 GUI module/model lists` + `TrustedCerts` (second wave) + `ProtectedProcesses` and `LoggedProcesses` (`gguard` wave) = **18 keys**.

### Waves C — `C024` (`paramsList`) and `C02C` (`pciIdBlob` / `devClassesBlob`)

- **`C024`** (6,040 B wire → 6,008 B NBS message): **99 records** = `81 T1 + 9 T3 + 3 T4 + 6 T5` = **98 real parameters + 1 `paramsList` meta record** (whose string value lists all 98 parameter names with type suffixes `_U32`, `_Astr`, `_Wstr`, `_Binary`). Includes server hosts, TLS flags, 16-byte channel keys, protection flags and scan intervals (full list in `evidence/live_payloads/C024_params_parsed.txt`).
- **`C02C`** (425,344 B wire → 425,312 B NBS message): `pciIdBlobInflatedSize` (`0x2A33E7` = 2,765,799), `devClassesBlobInflatedSize` (`0x274F` = 10,063), `pciIdBlob` (422,736 B) + `pciIdBlobKey` (`5d9365a3…`), `devClassesBlob` (2,291 B) + `devClassesBlobKey` (`5d9365a3…`). Decrypted via AES-256-OFB(IV=0) then `zlib` inflate to exact byte sizes. Has a **real one-shot guard**: `0x43b90` checks `[0x25F398]` and `[0x25F380]` pointers; second load returns `0xC0000001` (`err=31`).
- **`C034`** (705 B wire → **673 B inner message**, custom `SendCertsIoctl` format — *not* NBS):
  `u32 cert_count (=1)`, `u32 string_count (=3)`, 3 NUL-terminated ASCII strings (`"C=US, O=Google Trust Services LLC, CN=GTS Root R4"`, `"US, Google Trust Services LLC, GTS Root R4"`, `"US, Google Trust Services LLC, GTS Root R4"`), `u32 der_length (=525)` at offset 144, and **525-byte DER certificate** at offset 148. Total = `673` bytes exact. Certificate is **GTS Root R4**, SHA-256 `349dfa40…b3c7d`, matching `TrustedCerts` row 440 (`YYN349DFA…`).

---

## 6. Steady-State Operation — What Happens Every Second

Once policy and ChannelV2 session are established, five concurrent loops run:

| Loop | Where it runs | Interval / trigger (live `C024` values) | What it does |
|---|---|---|---|
| **IOCP command loop (`C048`)** | GUI thread (`0x2d2e4..0x2d671`) | Event-driven (`GetQueuedCompletionStatus(..., INFINITE)`) | Sends overlapped `DeviceIoControl(0xC048)` with 1 MB buffer. Kernel `CliCmdIoctlGetCommand` either fills it from queued `CliCmd` items (`CliCmdQueueCmdOrCompleteIrp`) or parks the IRP (`CliCmdStoreIrp`). If output buffer is too small, kernel returns `ERROR_INSUFFICIENT_BUFFER (122)` and GUI doubles buffer (`1 MB → 2 MB`). Received commands go to `.jbo0` parser `0x2b7d8` → `0xacd495`. Exit calls `C040` and closes handles. |
| **Signature / SID verification loop (`C05C`)** | GUI worker `0x281f8` (caller `0x28ec8`) | On queued hash jobs (307 calls observed) | Receives a 32-byte hash via `C05C` (64 B wire with envelope tag). Driver resolves the file path for that hash (`SignCheckIoctlOpenFileByHash` model; returns `0xC0000034` when hash not found in driver table). GUI then reads the file under `Wow64DisableWow64FsRedirection`, running `WinVerifyTrust`, `VerQueryValueW` and `LsaOpenPolicy`/`LsaLookupSids`. |
| **Batch report uploader (`C018`)** | GUI `.jbo0` VM sender via wrapper `0x715c8` | Batched (5 uploads observed: ~1 KB to ~191 KB wire sizes) | Sends batch report containing process descriptions (`Windows Session Manager`, `Local Security Authority Process`, `Microsoft Defender Antimalware Service`, `Steam`…), owner/SID names (`TrustedInstaller`, `SYSTEM`, `Administrators`, machine account domain), status strings (`The operation completed successfully.`), signer names and certificate chains (`GlobalSign GCC R45…`, `DigiCert Trusted G4…`) and SHA-256 hashes. |
| **Light status polls (`C038`, `C0AC`, `C030`)** | GUI / `gguard` | `C038` ~1 Hz in lab (36 B output `u32 status + hash`); `C0AC` ~1 Hz by `gguard` (40 B output) | Keeps session liveness and status synchronized (`CliStatus` symbols). |
| **Kernel protection, scan and uplink loops** | Ring 0 (`DataFlow`, `MF*`, scanners) | `memoryCheckIntervalSec=1`, `driversCheckIntervalSec=5`, `protCheckIntervalSec=10`, `winhooksCheckIntervalSec=12`, `memscanMainThreadIntervalSec=30`, `enumHandleThreadIntervalSec=30`, `systemModuleCheckIntervalSec=60`, `hwDllHooksCheckIntervalSec=60`, `bigpoolImportsCheckIntervalSec=120`, `hiddenModulesScanIntervalSec=300`, `signScanIntervalSec=400`, `deviceCheckIntervalSec=600` | Continuously inspect OS and game state, queue telemetry via `DataFlowCmdAdd*` into High/Mid/Low queues, pack/encrypt JSON (`DataFlowPackAndEncryptJsonData`) and transmit via `ACClient::Send*` / `ChannelV2SealJson`. |

### Screenshot Loop (Active in Policy)

Policy enables `ssTimerMinSec=15`, `ssTimerMaxSec=25` (randomized 15–25 s interval), `ssFormat=jpg`, `ssQuality=99`, `encryptScreenshots=1`, `inactiveGameSs=0` (timer-driven screenshots disabled when game is inactive). Screenshots are uploaded to `ssServerHost` (`acweb33deb…gameguard.ac:443`) via `UploadScreenShot` / `UploadScreenShotPacked` with metadata (`SendScreenShotMetaInfo`) and dedicated TLS callback `ScreenshotSslCertVerifyCb`. An instant screenshot can also be requested by the server (`HandleMasterCommandScreenshot` → `CliCmdAddScreenshot`).

---

## 7. Shutdown and Teardown

- **GUI exit:** Sends `C040` (`0xba1cd`, 0 B input). Symbol `CliCmdCompleteStoredIrps` / `CliCmdIoctlCancelIrps` ensures any parked `C048` IRPs are completed/cancelled so GUI is not left blocked on IOCP, followed by `CloseHandle(iocp)` and `CloseHandle(dev)`.
- **Loader cleanup:** `gguard.exe` calls `C068` (`0xba292`) with zero input on teardown path (`0x14001d3c1`), followed by `DeleteFileW` and service/driver cleanup logic. In live scans calling `C068` stopped the command thread.
- **Session/OS events:** `SeRegisterLogonSessionTerminatedRoutine` (`0x1800b57c8`) fires on logoff (`SendLogoffNotification`) and `IoRegisterShutdownNotification` on OS shutdown (`SendShutdownNotification`).
