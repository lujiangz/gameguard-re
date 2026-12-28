# GameGuard Architecture and Components

This document describes the five-layer architecture of **GameGuard Anti-Cheat** (Inpleron Ltd / FASTCUP), how each component is protected and signed, how they communicate, and where trust boundaries sit.

---

## 1. Component Inventory and Trust Posture

| Component | Size (exact bytes) | Execution context | Primary role | Protector / packer | Authenticode signature |
|---|---:|---|---|---|---|
| `acsvc.exe` (service `ggsvc`) | 639,232 | Session 0, `LocalSystem` (`SYSTEM`), Auto-start | Local HTTP bridge (`127.0.0.1:50002/command`), `Global\GGSvc*` IPC, ICMP ping/trace, session process-launch helper, file update helpers. **No direct driver IOCTL calls.** | **Unpacked** standard PE (`.pdata` entropy 5.707) | Inpleron Ltd (GlobalSign EV) — `Valid` |
| `gameguard.exe` | 16,271,104 | Session 1, user | Tray icon (`Shell_NotifyIconW`), HTTPS updates, `.cache` container management, launching `gguard.exe`, Steam path tracking | `.L4L0` / `.L4L1` / `.L4L2` packer (`.pdata` encrypted, entropy 7.940) | Inpleron Ltd — `Valid` |
| `gguard.exe` | 57,562,880 | Session 1, elevated | Secure Boot / environment gates, writes embedded 30.46 MB `acdrv.sys` and starts `acdrv` service via SCM, performs `C028` key bootstrap and initial config IOCTLs, extracts random-named GUI, embeds module into `steam.exe` | `.6SO0` / `.6SO1` / `.6SO2` packer (entry RVA `0x3504807` inside `.6SO2`) | Inpleron Ltd — `Valid` |
| `gg<8 letters>.exe` GUI | 17,707,776 on disk → **31,596,544** in RAM | Session 1, user (protected process) | Receives policy and parameters (`C078`, `C024`, `C02C`, `C034`), performs `C074` handshake, consumes `C048` IOCP command queue, runs `C05C` `WinVerifyTrust`/SID worker and batches `C018` reports | `.jbo0` / `.jbo1` / `.jbo2` virtualizer/packer (`.text`, `.rdata`, `.data`, `.pdata`, `.fptable`, `.jbo0` have `RawSize=0` on disk; entry inside `.jbo2`) | Inpleron Ltd — `Valid` |
| `acdrv.sys` (current embedded) | **30,460,096** | Ring 0 (kernel driver) | Minifilter (`MF*`, altitude `320520`), `Ob`/`Ps` callbacks, `GameProt` process policy engine, memory/hook scanners, HWID collector, `hidden_id` persistence, `DataFlow` telemetry engine and autonomous `ACClient` network client (`ChannelV2`) | `.tkz` (27,935,232 B raw) mutation-obfuscated x86-64 + VM blocks; `.pdata` encrypted (entropy 7.929); IAT limited to minimal imports | Microsoft WHQL / Attestation — `Valid` |
| `acdrv.sys` (earlier build) | 25,595,584 | Ring 0 (reference build) | Previous build used for static comparison (different IOCTL code set, `.F:G` section) | `.F:G` (23.08 MB) | Microsoft WHQL — `Valid` |

Full SHA-256 hashes, exact PE timestamps and signer details are stored in [`../evidence/binary_hashes.json`](../evidence/binary_hashes.json).

**Build timeline correlation:** The GUI sample (`cur_ggggikjc.exe`) has PE timestamp `2026-12-18 10:02:53 UTC`; its embedded driver has `2026-12-18 10:06:27 UTC` (~3.5 minutes later) and `gguard.exe` has `10:39:03 UTC`. During analysis, `gguard.exe` refreshed `C:\Program Files\GameGuard\acdrv.sys` from its embedded image (replacing the 25.59 MB build seen on December 16 with the 30.46 MB build). Accordingly, all IOCTL switch and `DriverEntry` conclusions use the **30,460,096-byte** driver build.

---

## 2. Why Each Component Resists Static Analysis Differently

| Component | PE section structure | Why decompilers struggle (or succeed) |
|---|---|---|
| `acsvc.exe` | Standard `.text` (412,160 B), `.rdata`, `.data`, `.pdata` (normal, entropy 5.707), `.fptable` (CFG), `.rsrc`, `.reloc` | Unpacked and unstripped unwind tables → REA 7.1.0 + Ghidra 12.2 found 1,502 procedures (1,088 strings) and decompiled **1,355 functions** into pseudo-C with 0 failures. |
| `gameguard.exe` | `.text` (entropy 6.594), `.pdata` (entropy 7.940 — encrypted), `.L4L0` (9.58 MB XR, entropy 7.751), `.L4L1`, `.L4L2` (5.40 MB, entropy 7.475) | Corrupted `.pdata` hides function boundaries; main payload in `.L4L*` packer sections. |
| `gguard.exe` | `.text` (~370 KB), `.rdata` (OpenSSL constants present), `.6SO0` (50.92 MB), `.6SO1`, `.6SO2` (5.45 MB) | Large `.6SO0` payload stores embedded driver; IOCTL wrapper functions in `.text` are still readable. |
| GUI (`gg*.exe`) | `.jbo2` carries almost all on-disk bytes (17.69 MB, entropy 7.906). At runtime the unpacker populates `.text`, `.rdata`, `.data`, `.pdata` and `.jbo0` in memory. | Dumping memory at **161 ms** shows sections still packed/zeroed; dumping at **1305 ms** yields a complete 31.6 MB image (`failPages=0`, 4,431 functions, 430 IAT entries). Critical parsers (`C048` parser at `0x2b7d8` → `.jbo0` `0xacd495`, `C018` sender) still execute under `.jbo0` VM protection. |
| `acdrv.sys` (current) | `.text` (1.64 MB **plain** code), `.rdata` (771 KB), `.data` (raw `0xB600` + BSS tail), `.pdata` (3,420 entries, only 5 valid — encrypted), `.tkz` (27.94 MB) | `.pdata` encryption blocks unwind-based function discovery. `.tkz` is **not decrypted into new code at runtime** (disk and RAM match byte-for-byte except relocations): it is statically mutated native x86-64 plus VM blocks and AES-256-GCM-encrypted G-tree string nodes. |

### `.data` BSS Tail Detail

In the current driver, `.data` has RVA `0x250000`, virtual size `0x1DD80` and raw size only `0xB600` — meaning raw disk bytes end at RVA `0x25B600`. Sensitive globals (`0x25f3f8` active key, `0x25f07c` flag, `0x25edf8` owner PID, `0x25ec88` token, `0x25f380..0x25f398` `C02C` pointers, `0x264740` dedup table) all live in the **zero-initialized BSS tail** above `0x25B600`. That is why static searches for `K0` or `flag=1` in the `.sys` file find nothing: they are computed and written at runtime by `.tkz` init code.

---

## 3. Laboratory Test Binaries vs Vendor Binaries

To run the driver inside the isolated VirtualBox VM (`ggtestlab`), analysis used a modified test-signed driver copy:

| Image | SHA-256 | Nature |
|---|---|---|
| Original current `acdrv.sys` | `5f46346382ae84116f419ceb293532b86528ea91f188a18461fbb2fd3d133bbe` | Official Inpleron / Microsoft WHQL driver. All protocol, crypto and callback logic derives from this image. |
| Lab `acdrv_new_p1.sys` (unsigned patch candidate) | `9f73ad14c3b9fc3a4c8ae0eb6a91d8cc4f58d85097c5a0ed405aec6e9bc542a4` | Lab-modified copy (Secure Boot helper and VM port-I/O gate instructions patched). |
| Lab `acdrv_new_p1_signed.sys` (test-signed) | `d5042075de52d79951e3d937fe8717c2b7fd39a81053bc5dbf8fe5d4f0a35403` | Above lab copy signed with a local VM test certificate under `testsigning`. |

**Important:** On a production machine with Secure Boot + HVCI + WHQL enforcement active, modified or test-signed drivers do not load. The lab environment gates were relaxed solely to observe the vendor driver's own protocol, callback and enforcement behavior inside an isolated VM.

---

## 4. Persistent Installation Footprint

### Services and Minifilter Altitude

| Registry service key | Start mode | Image path / account | Details |
|---|---|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Services\ggsvc` | `Auto` (2) | `C:\Program Files\GameGuard\acsvc.exe`, `LocalSystem` | "GameGuard AntiCheat service" |
| `...\Services\acdrv` | `Demand` (3) | `\??\C:\Program Files\GameGuard\acdrv.sys` | Started by `gguard.exe` SCM path |
| `...\Services\acdrv\Instances\acdrv Instance` | — | `Altitude = 320520` | Microsoft **320000–329999 FSFilter Anti-Virus** altitude band. Live Filter Manager showed **5 instances** attached. |

The driver also registers `ObRegisterCallbacks` altitudes in the same numeric family: **`320520`** for process objects (`PsProcessType`) and **`320521`** for thread objects (`PsThreadType`).

### Registry (`HKLM\SOFTWARE\Gameguard`)

| Value | Type | Observed content / decoded structure |
|---|---|---|
| `InstallPath` | `REG_SZ` | `C:\Program Files\GameGuard\` |
| `Autostart` | `REG_DWORD` | `4` |
| `SteamAutostartEnabled` | `REG_DWORD` | `1` |
| `windir` | `REG_SZ` | `C:\WINDOWS` (read by driver `DriverEntry` via `ZwOpenKey` / `ZwQueryValueKey`) |
| `status` | `REG_BINARY` (28 B) | `AES-256-OFB(IV=0)` + `MD5` using `acsvc` embedded 32-byte key (`111c807d…1d46`). Body `ae44761d 6d000000 01000000` → state DWORD `1` (`==3` means online). |
| `steam_id` | `REG_BINARY` (32 B) | Same scheme. Body `1e4e811d 6d000000 0000000000000000` → Steam64 QWORD `0` at snapshot. Converted by `acsvc` to Steam3 via `Steam64 - 0x110000100000000`. |
| `cmd` | `REG_BINARY` (8 B) | 8 bytes (`<=16` so `acsvc` AES/MD5 helper skips it) |
| `1` | `REG_BINARY` (752 B) | High-entropy binary (`ea c1 f8 06…`), **unresolved**. Does not decrypt with service key or `hiddenIdKey` in standard AES modes tested (see `evidence/crypto_verification/registry_crypto.txt`). |

### Cache Containers (`C:\Program Files\GameGuard\cache\`)

| File | Size | Entropy | Role |
|---|---:|---:|---|
| `gqumqk.cache` | 57,562,896 B | High | Exactly **16-byte header + `gguard.exe`** (`57,562,880 B`). Extracted PE SHA-256 matches `e0565255…9047`. |
| `uatdjr.cache` | 53,967,632 B | 8.0000 | Large encrypted blob (no standard zlib/gzip/lz4 header or 16-byte block repeats). |
| `dnylelgh.cache` | 265,072 B | 7.9994 | Encrypted blob |
| `kiygxglg.cache` | 300,400 B | 7.9994 | Encrypted blob |
| `nmgullw.cache` | 16 B | 4.0000 | 16-byte random-looking value (key/IV candidate; did not directly open blobs in common AES-128 modes) |

---

## 5. Inter-Component Communication Channels

GameGuard uses six distinct communication planes — they should not be conflated:

| Plane | Endpoints / objects | Who talks to whom | Purpose |
|---|---|---|---|
| **Shared memory IPC** | `Global\GGSvcSharedMem` (1 KiB / `0x400` mapping), `Global\GGSvcMsgReadyEvent`, `Global\GGSvcMsgReadEvent`, optional `Global\GGSvcMutex` (`InitializeSecurityDescriptor` + NULL DACL). Client side in `gameguard.exe`: `IpcMsgSharedMem`, `IpcMsgReadyEvent`, `IpcMsgReadEvent`. | `acsvc.exe` ↔ `gameguard.exe` | Asynchronous local message queue. Not the driver command channel. |
| **Loopback HTTP** | `http://127.0.0.1:50002/command` (default port `0xc352` = 50002) | FASTCUP web UI (browser) → `acsvc.exe` | `GET` returns `{"online":<bool>, "steam3id":<num\|null>}`; `POST` accepts JSON callback commands (`ping` / `trace`). Mandatory `Origin` header matching `^https://([a-z0-9-]+\.)*fastcup\.(net\|dev)(:[0-9]{1,5})?$`. |
| **Kernel device IOCTL** | `\Device\GGDev11` (`DeviceExtension` = `0x30` bytes) → symlink `\DosDevices\GGDev11` → Win32 `\\.\GGDev11` | `gguard.exe`, GUI ↔ `acdrv.sys` | Main command, configuration, status and report channel (45 IOCTL codes). |
| **Kernel notification events** | `\BaseNamedObjects\ACProtectionEvent1`, `\BaseNamedObjects\ACProtectionEvent2` | User-mode ↔ driver | Driver opens/creates them in `DriverEntry` and calls `KeResetEvent`. |
| **Steam named IPC** | `\??\pipe\steam_pipe_1_*`, `\??\pipe\steam_pipe_2_*`, `Steam3Master_SharedMemFile`, `Steam3Master_SharedMemLock` | Driver ↔ Steam client context | Validates real Steam process/session state. |
| **Direct kernel network** | WSK/TDI TCP + `\Device\RawIp\1` + mbedTLS + WebSocket + `ChannelV2` | `acdrv.sys` ↔ `gameguard.ac` servers | Autonomous telemetry upload and `MasterCommand` download — does not pass through GUI. |

### Who Actually Talks to `\\.\GGDev11`? (Live Hook Evidence)

Inline hooking of `ntdll!NtDeviceIoControlFile` across chain runs established clear attribution:

| Process | Observed driver IOCTL traffic |
|---|---|
| `acsvc.exe` | **0 calls** (even with the hook DLL loaded directly inside `acsvc.exe`) |
| `gameguard.exe` | ~69–70 calls of generic Windows IOCTLs across 17 codes — **none targeting GameGuard device** |
| `gguard.exe` | Sends `C028` (137 B) → `C008` (612,058 B) → `C078` (2,329 B) → `C0AC` polling (~1 Hz until GUI ready) → `C0A0` (152 B, GUI info + 20-byte token) → command thread start `0x0044` (~12.8 KB) |
| GUI (`gg*.exe`) | `C074` handshake → `C078` (31.8 KB / 51.8 KB) → `C02C` (425,344 B) → `C024` (6,040 B) → `C034` (705 B) → `C048` loop → periodic `C05C`, `C038`, `C030`, `C018`, closing `C040` |
| `steam.exe` | Only `C0B4` (16 B) and `C0C4` (48 B → 12 B), **envelope-less**, sent by the injected module starting after `gguard`'s `C028` |

---

## 6. Trust Boundaries

| ID | Boundary | Protection on the boundary | Assessment |
|---|---|---|---|
| **TB-1** | Internet ↔ Kernel (`ChannelV2`) | TLS (`mbedTLS`), WebSocket, X25519 ephemeral exchange (`c_nonce`/`s_nonce`, `c_eph_pub`/`s_eph_pub`), **`ChannelV2PinnedServerKey` pinning**, AES-256-GCM record encryption with counters (`CryptoAesGcm256*`, `GetCounter`/`PutCounter`), `CommandChannelV2Violation` on failure, `ConfirmRequired` command barrier | **Strong** against external MITM and command spoofing |
| **TB-2** | User mode ↔ Kernel (`\\.\GGDev11` IOCTL) | Outer envelope `AES-256-OFB(IV=0)` + `SHA-256` tag, `IoctlGate` / `0xb8760` / `0xb9368`, `C02C` one-shot guard | **Weak for local policy enforcement:** static keys, unkeyed SHA-256, gates are report-only (`al=1`); only `C02C` enforces a real write-once lock |
| **TB-3** | Local user / browser ↔ SYSTEM service (`acsvc.exe`) | HTTP `Origin` regex + CORS reflection (`Access-Control-Allow-Private-Network: true`), restricted `ping`/`trace`/status command set, NULL DACL on shared-memory objects | **Moderate local exposure:** `Origin` stops browser CSRF from foreign origins but not local processes (which can set any `Origin` header); NULL DACL IPC allows any local user to write |
| **TB-4** | External processes ↔ Protected GUI / Game | `ObRegisterCallbacks` (Process & Thread Create/Duplicate operations) stripping access rights; `GameProt` rules; image/signature checks | **Strong against external handle injection** (`VirtualAllocEx` from SYSTEM with `SeDebugPrivilege` returned `ACCESS_DENIED`); **weaker against OS-mediated self-loaded DLLs** (e.g. `AppInit_DLLs` loaded the DLL inside GUI context in lab) |
| **TB-5** | `steam.exe` module ↔ Kernel | Dedicated non-envelope handlers `C0B4` (`0xbac2c`) and `C0C4` (`0xbad44`) | Closed, fixed-size side channel (16 B record; 48 B → 12 B query); bypasses outer envelope by explicit dispatcher exception |
