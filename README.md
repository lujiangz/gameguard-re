# GameGuard Anti-Cheat — Architecture, Working Logic, HWID System and Reverse Engineering Research

In-depth technical analysis of GameGuard Anti-Cheat developed by Inpleron Ltd (gameguard.ac) and deployed on the FASTCUP platform (Counter-Strike 1.6, CS:GO and CS2).

Scope & verification: Architecture and protocol coverage is approximately 90–95% verified through static disassembly/decompilation, VM core memory inspection, live IOCTL capture and decryption, Unicorn x64 DriverEntry emulation (22/22 boot records matching the real boot core) and live replay tests. The remaining portion consists of instruction-level internals inside protected VM blocks (.tkz and .jbo0) and server-side policy logic.

---

## 1. What GameGuard Is, in One Diagram

```mermaid
flowchart LR
    subgraph CLOUD["GameGuard / FASTCUP Servers"]
        C1["Coordinator<br/>acwcoordinator.gameguard.ac:443<br/>ChannelV2 (TLS + WebSocket<br/>+ X25519 + AES-256-GCM)"]
        C2["Support Channels<br/>Screenshots :443 · Error reports :80<br/>Updates: acpupdate / client"]
    end

    subgraph USR["User Mode (Windows Sessions)"]
        SVC["acsvc.exe (ggsvc)<br/>LocalSystem service<br/>127.0.0.1:50002 HTTP + GGSvc IPC<br/>No direct driver IOCTLs"]
        GG["gameguard.exe<br/>Tray / Updater / Cache"]
        LD["gguard.exe (57.56 MB)<br/>Gates, driver installer,<br/>C028 bootstrap, GUI launcher"]
        GUI["ggRANDOM.exe GUI<br/>Random 8-letter name<br/>C048 / C05C / C018"]
        STM["steam.exe module"]
    end

    subgraph KRN["Ring 0 Kernel (acdrv.sys, 30.46 MB WHQL)"]
        DRV["Kernel Core<br/>Minifilter MF* (320520) · Ob/Ps callbacks<br/>GameProt · DataFlow · CliCmd · MF*/VPK<br/>ACClient (WSK/TDI + mbedTLS + ChannelV2)"]
        OS["Protected & Observed Surface<br/>hl.exe / csgo.exe / cs2.exe<br/>OS kernel, files, registry, hardware"]
        DRV <-->|"Callbacks, minifilter, scans"| OS
    end

    GG --> LD
    GG <-->|"HTTPS"| C2
    LD -->|"Writes driver, starts service,<br/>C028 (K0→ioctlKey), C008, C078"| DRV
    LD -->|"Extracts random-named GUI"| GUI
    GUI <-->|"IOCTL via \\.\GGDev11"| DRV
    STM <-->|"Raw C0B4 / C0C4"| DRV
    DRV <-->|"Direct kernel network"| C1
    DRV -->|"Screenshot / error channels"| C2
```

---

## 2. Key Highlights

| Topic | Core Finding |
|---|---|
| **Product & publisher** | GameGuard Anti-Cheat (`gameguard.ac`), Inpleron Ltd (Cyprus, reg. `HE360837`), used by FASTCUP (`fastcup.net` / `fastcup.dev`). Protocol `drvVersion` / `gui_build` = `15.8.2`. |
| **Signed vendor binaries** | All user-mode executables (including the randomly named GUI) are signed by `INPLERON LTD` (GlobalSign EV, status `Valid`). Drivers are signed by `Microsoft Windows Hardware Compatibility Publisher` (WHQL/Attestation, `Valid`). |
| **Five layers** | `acsvc.exe` (service), `gameguard.exe` (tray/updater), `gguard.exe` (installer/gates/bootstrap), `gg<8 letters>.exe` (protected GUI), `acdrv.sys` (kernel driver, 30,460,096 B, `.tkz` protected body). |
| **`acsvc.exe` role (verified by full decompile)** | Decompiling all 1,355 functions and inspecting its IAT proved `acsvc.exe` **does not import `DeviceIoControl`** and contains no `GGDev11` or `acdrv` strings. It serves loopback HTTP `127.0.0.1:50002/command`, `Global\GGSvc*` shared-memory IPC, ICMP `ping`/`trace` tasks and session launch helpers. |
| **`DriverEntry` 22/22 match** | Unicorn x64 emulation on real `ntoskrnl`/`hal`/`netio`/`tdi`/`cng`/`fltmgr` images finished with `rax=0` (`STATUS_SUCCESS`) and reproduced all **22** boot-phase records identically to a real boot core. |
| **IOCTL protocol** | Device `\Device\GGDev11` (`\\.\GGDev11`). **45 valid IOCTL codes**. Most non-empty inputs use `AES-256-OFB(IV=0)(msg \|\| SHA-256(msg))`. Boot key `K0` is computed in `0x4c960`; first `C028` (137 B) switches key cell `0x25f3f8` to static `ioctlKey` (`f550…41cb`). |
| **`IoctlGate` reality** | `IoctlGate` (`0xb9230`), foreign-caller check (`0xb8760`) and category ownership (`0xb9368`) **only emit telemetry** — every branch returns `al=1`. Live tests confirmed foreign SYSTEM processes can issue `C078`, `C024` and `C0A0` (`status=0`). Only `C02C` has a real one-shot rejection guard. |
| **Process policies (decrypted from live `C078`)** | `gguard`'s first `C078` carries `ProtectedProcesses` (10 process rules with flags like `check_path`, `check_parent`, `strip_vm_access`, `vm_access_hook`, `handle_dup_source/target`, `set_info_only`, `read_only`) and `LoggedProcesses` (11 processes including `chrome.exe`, `msmpeng.exe` Defender, `beservice.exe` BattlEye, `lsass.exe`). |
| **Kernel-to-server engines** | `DataFlow*` (74 symbols: High/Mid/Low priority queues + worker threads) uplinks telemetry through 56 `ACClient::Send*` functions. `CliCmdAdd*` (26 commands) downlinks jobs to GUI over the `C048` IOCP queue. Server sends 17 concrete `MasterCommand` handlers plus root dispatcher (terminate process, block driver, dump memory/files, screenshot, BSOD, etc.). |
| **`hiddenIdKey` & hidden ID** | `hiddenIdKey` is a 16-byte key from `C024` (`DPWHiddenIdKey` wrapper) consumed by the driver's `hidden_id.cpp` module (`HiddenIdGetDiskHash`, `HiddenIdCreateEncryptedHash`, `HiddenIdDecryptHash`, `HiddenIdStoreHash`/`StoreHashToReg`, `HiddenIdGetFromSystemDisk`/`FromRegistry`). It encrypts a persistent, locally cached machine identifier stored on **both system disk and registry**, reported/correlated via JSON fields `stored_disk_id` and `stored_reg_id` to resist HWID spoofing. |
| **HWID bans** | Client collects a wide hardware/OS/network/Steam signal set, sends it over pinned `ChannelV2` (`ACClient::ReportHwInfo`, `report_hw_info`, `hw_profile_guid` fields), and executes immediate client-side actions (`TerminateProcess`, `BlockDriver`, game drop) or server `MasterCommand`s. Ban decisions (account ban, temporary restriction, **HWID ban**) are made server-side. |

---

## 3. Repository Layout

| Path | What you will find |
|---|---|
| `README.md` | This overview |
| **[`docs/architecture.md`](docs/architecture.md)** | Components, packing/protector layers, trust boundaries, services, registry, IPC objects and network endpoints |
| **[`docs/execution-flow.md`](docs/execution-flow.md)** | Step-by-step working logic from boot and `DriverEntry` through `K0`/`ioctlKey` bootstrap, GUI startup, config waves, main loops and shutdown — with Mermaid sequence and flow diagrams |
| **[`docs/kernel-internals.md`](docs/kernel-internals.md)** | `acdrv.sys` layout (`.text` vs `.tkz`, encrypted `.pdata`), G-tree string encryption, dynamic API hashing, 22 callbacks/registrations, active handle-table self-test, `DataFlow`, `CliCmd`, `MF*` minifilter, VPK parser and signature/hash engines |
| **[`docs/process-policies.md`](docs/process-policies.md)** | **Decrypted live `ProtectedProcesses` (10 blocks) and `LoggedProcesses` (11 processes)** — full tables, exact binary grammar and option flags explained |
| **[`docs/detection-surface.md`](docs/detection-surface.md)** | **What GameGuard checks and what it does NOT check** — monitored subsystems, live enabled/disabled flags, symbol-only capabilities, and absent features |
| **[`docs/hwid-and-bans.md`](docs/hwid-and-bans.md)** | **How HWID fingerprinting and HWID bans work** — exact hardware signals and JSON field names, `HwInfo` scan pipeline, anti-spoofing defenses, `hidden_id` persistent ID, client enforcement vs server ban decision — with Mermaid diagrams |
| **[`docs/keys-and-cryptography.md`](docs/keys-and-cryptography.md)** | **All keys explained, especially `hiddenIdKey`** — purpose, size, origin, storage, consumer module, evidence level, plus Mermaid key-hierarchy diagram |
| **[`docs/ioctls-and-config.md`](docs/ioctls-and-config.md)** | `\\.\GGDev11` IOCTL model, envelope cryptography, complete 45-code IOCTL table with ground-truth RVAs, `IoctlGate` rules, NBS/TLV grammar, `C024`/`C078`/`C02C`/`C028`/`C034` payloads |
| **[`docs/telemetry-and-commands.md`](docs/telemetry-and-commands.md)** | Telemetry path, all 56 `ACClient::Send*` functions, 17+1 `MasterCommand` handlers, 26 `CliCmdAdd*` commands, `ConfirmRequired` barrier, screenshot/dump channels |
| **[`docs/threats.md`](docs/threats.md)** | **Threats in both directions**: threats GameGuard is built to detect/stop (and how it reacts), plus potential security/privacy threats posed by GameGuard's own architecture (`GG-SEC-01`..`GG-SEC-08` and abuse scenarios) |
| **[`docs/methodology.md`](docs/methodology.md)** | Lab environment (`ggtestlab`), analysis methodology, REA/Ghidra, Capstone, VM core dumps, `guiiohook` IOCTL hooking, Unicorn emulation |
| **[`evidence/README.md`](evidence/README.md)** | **Evidence index: which script/tool produced which `.txt` / `.json` / `.bin` file and how** — e.g. `xx.py` → `xx.txt` — with clickable links to both scripts and outputs |
| `evidence/` | Decrypted parameters, live `C078` blob lists, decrypted `ProtectedProcesses`/`LoggedProcesses`, `C028` bootstrap plaintext, `GTS Root R4` cert, symbol dumps, IOCTL switch maps, disassembly listings, Ghidra pseudo-C files, emulation log and verification report |
| `tools/` | Original analysis scripts (copied) and self-contained verification/extraction scripts that run directly against the `evidence/` files in this repo |

---

## 4. Reproduce the Evidence Yourself

Every derived text evidence file generated by our self-contained scripts can be rebuilt from the raw captured payloads, exported registry file and decoded G-tree JSON included in this repository — **no proprietary vendor binaries or 108 MB memory cores required**.

Requirements: Python 3.10+ and `pycryptodome`.

```bash
pip install pycryptodome
python tools/run_all_checks.py
```

This runs 9 scripts and checks 11 invariant groups, writing the final report to [`evidence/verification_report.txt`](evidence/verification_report.txt). Example chain:

```text
evidence/live_payloads/raw/ggdump_10092_C024_in.bin   (raw 6040-byte wire ciphertext)
        │
        ▼  python tools/decrypt_ioctl_payloads.py
evidence/live_payloads/C024_params_parsed.txt         (99 records: 98 parameters + paramsList meta)
```

To generate driver disassembly listings from your own copy of the current `acdrv.sys` build (`SHA-256: 5f46346382ae84116f419ceb293532b86528ea91f188a18461fbb2fd3d133bbe`):

```bash
pip install capstone pefile
python tools/disassemble_key_functions.py --driver path/to/acdrv_new_embedded.sys
```

Disassembly listings produced by that exact script are already committed under `evidence/disassembly/driver_text/`.

---