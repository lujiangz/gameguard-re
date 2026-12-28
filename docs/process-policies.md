# Live Process Policies — ProtectedProcesses and LoggedProcesses (Decrypted)

Earlier static passes only knew the 18 config key names and 13 built-in default logged names. By decrypting the live 2,329-byte `C078` packet sent by `gguard.exe` (from raw capture `evidence/live_payloads/raw/ggdump_3948_C078_in.bin`), both runtime policy lists are now recovered in full.

**Reproduce with:**
```bash
python tools/decrypt_process_policies.py
```
Outputs:
- [`../evidence/live_payloads/ProtectedProcesses.txt`](../evidence/live_payloads/ProtectedProcesses.txt)
- [`../evidence/live_payloads/LoggedProcesses.txt`](../evidence/live_payloads/LoggedProcesses.txt)

---

## 1. How They Travel Inside `C078`

The decrypted `C078` NBS message (`2,297 B`) contains **4 records** (consumed byte-for-byte):

| Type | Name | Value |
|---|---|---|
| `T3` (string) | `BlobNamesList` | `"ProtectedProcesses;LoggedProcesses"` |
| `T5` (binary) | `ProtectedProcesses` | `1,780 B` AES-256-OFB(IV=0) encrypted blob |
| `T5` (binary) | `LoggedProcesses` | `294 B` AES-256-OFB(IV=0) encrypted blob |
| `T5` (binary) | `BlobDecryptKey` | 32-byte key: **`8c93941c238000b0d87919814770faee7d4a72273e005af04f220cf497d9a219`** |

Notice that this packet's `BlobDecryptKey` is **different** from the module-list `BlobDecryptKey` (`5d9365a3…`) carried in GUI's `C078` and `C02C`. `BlobNamesList` names the binary records carried in that packet, and each packet carries its own `BlobDecryptKey` for its own binary blobs. This also explains the 18-key `.rdata` table: `15 module lists` + `TrustedCerts` + `ProtectedProcesses` + `LoggedProcesses` = **18**.

---

## 2. `ProtectedProcesses` — All 10 Decrypted Rules

### Binary Grammar (Verified — Consumes 1,780 B)

The decrypted plaintext is a sequence of UTF-16LE NUL-separated tokens:
`exe\0` followed by repeating `(option_key\0, value\0)` pairs until an empty option key `\0` is reached, which terminates the block. Boolean options have an empty value string (`key\0\0`). Each block therefore ends with an empty value `\0` followed by the empty-key terminator `\0`, and the next token is the next executable name.

### Complete Decrypted Table

| # | Process | `check_path` / `check_parent` | Access & handle options |
|---:|---|---|---|
| 1 | `lsass.exe` | `check_path = %SYSROOT_SYS32%` | `game_access`, `strip_vm_access`, `vm_access_hook` |
| 2 | `taskmgr.exe` | `check_path = %SYSROOT_SYS32%` | `game_access`, `anticheat_access`, `set_info_only` |
| 3 | `csrss.exe` | `check_path = %SYSROOT_SYS32%` | `game_access`, `anticheat_access`, `handle_dup_target`, `strip_vm_access`, `vm_access_hook` |
| 4 | `svchost.exe` | `check_path = %SYSROOT_SYS32%` · `check_parent = %SYSROOT_SYS32%\services.exe` | `game_access`, `anticheat_access`, `check_for_appinfo_dll`, `strip_vm_access`, `vm_access_hook` |
| 5 | `audiodbg.exe` | `check_path = %SYSROOT_SYS32%` · `check_parent = %SYSROOT_SYS32%\services.exe` | `game_access`, `strip_vm_access`, `vm_access_hook` |
| 6 | `explorer.exe` | `check_path = %SYSROOT%` | `read_only`, `game_access`, `anticheat_access` |
| 7 | `procexp.exe` | — | `game_access`, `anticheat_access`, `set_info_only` |
| 8 | `procexp64.exe` | — | `game_access`, `anticheat_access`, `set_info_only` |
| 9 | `steam.exe` | — | `game_access`, `strip_vm_access`, `vm_access_hook`, `handle_dup_source` |
| 10 | `wmiprvse.exe` | — | `anticheat_access`, `read_only` |

### What These Options Mean

These rules bind into the **`GameProt*` policy registry** (`GameProtParseProtectedProcessesBlob`, `GameProtParseProtectedProcessOptions`, `GameProtAddFlagsFromParsedOption`, `GameProtExpandPathString`) and are consulted by handle and process inspection paths (`ObRegisterCallbacks` pre-operation and process protection checks).

| Option key | Meaning | Why GameGuard applies it here |
|---|---|---|
| `check_path` (`%SYSROOT_SYS32%` / `%SYSROOT%`) | Requires listed executable name to reside under the expected system directory (`GameProtExpandPathString` expands `%SYSROOT%` and `%SYSROOT_SYS32%` macros). | Prevents **process masquerading** (a fake `svchost.exe`, `lsass.exe` or `csrss.exe` launched from `%TEMP%` or a user folder posing as the system process). |
| `check_parent` (`%SYSROOT_SYS32%\services.exe`) | Requires parent process to be `services.exe` (Service Control Manager). | Genuine `svchost.exe` and `audiodbg.exe` services are spawned by SCM (`services.exe`); an attacker spawning a fake `svchost.exe` from `cmd.exe` or PowerShell fails parent validation. |
| `game_access` / `anticheat_access` | Policy flags governing access relationships involving **game processes** and **anti-cheat processes** with respect to these system processes. | Controls which access paths between game, anti-cheat and sensitive Windows processes are permitted, monitored or restricted. (Exact bitmask direction/privilege bits are computed by `.tkz` VM flag builders.) |
| `strip_vm_access` | Strip virtual-memory access rights (`PROCESS_VM_READ` / `PROCESS_VM_WRITE` / `PROCESS_VM_OPERATION` family). | Prevents processes involved in protected interactions from reading/writing each other's or sensitive system processes' memory through handles. |
| `vm_access_hook` | Enable virtual-memory access hook monitoring (`NtReadVirtualMemory` / `NtWriteVirtualMemory` hook surface). | Monitors VM reads/writes associated with these processes (`Hooks*` symbol family). |
| `handle_dup_source` (`steam.exe`) | Handle-duplication restriction where this process is the **source** of `DuplicateHandle`. | Blocks **handle stealing from `steam.exe`**: an injector cannot ask Steam to duplicate its privileged game handles into the attacker's process to bypass `ObRegisterCallbacks`. |
| `handle_dup_target` (`csrss.exe`) | Handle-duplication restriction where this process is the **target** of `DuplicateHandle`. | Blocks **proxy handle injection through `csrss.exe`** (duplicating a handle into CSRSS so another process can retrieve a copy with wider rights). |
| `set_info_only` (`taskmgr.exe`, `procexp.exe`, `procexp64.exe`) | Restrict handle access to information/query-set operations rather than full VM access. | Allows Task Manager / Process Explorer to list or query basic process info without granting memory read/write handle rights that could inspect or tamper with protected state. |
| `read_only` (`explorer.exe`, `wmiprvse.exe`) | Restrict access to read-only operations. | Shell (`explorer.exe`) and WMI provider host (`wmiprvse.exe`) routinely open process handles; GameGuard constrains them to read-only access instead of full control. |
| `check_for_appinfo_dll` (`svchost.exe`) | Check for `appinfo.dll` (ties to symbol `check_for_appinfo.dll` and `\System32\appinfo.dll` string). | Watches for module injection/manipulation involving `appinfo.dll` (UAC application info infrastructure). |

### Architectural Purpose — Why GameGuard Protects Processes *Against* Handle-Proxy Abuse

A major way cheats bypass `ObRegisterCallbacks` is **not** opening the game directly. They try indirect paths:
1. Stealing a handle from `steam.exe` (which legitimately opens game processes for overlays) via `DuplicateHandle`.
2. Proxying handle duplication through `csrss.exe` (target of a duplicated handle).
3. Spawning a fake `svchost.exe` or `lsass.exe` with a different binary name/path to impersonate a trusted caller.
4. Using `taskmgr.exe` or Process Explorer (`procexp.exe` / `procexp64.exe`) or shell/WMI hosts (`explorer.exe`, `wmiprvse.exe`) to inspect or manipulate process memory.

The decrypted `ProtectedProcesses` table directly maps to each of these attack vectors:

```mermaid
flowchart LR
    subgraph ATK["Indirect Process-Handle Abuse Vectors"]
        A1["Steal handle from steam.exe<br/>DuplicateHandle(source=steam)"]
        A2["Proxy through csrss.exe<br/>DuplicateHandle(target=csrss)"]
        A3["Fake system process<br/>Fake svchost.exe in Temp folder"]
        A4["Inspect via Task Manager<br/>procexp / explorer / wmiprvse"]
    end

    subgraph POL["GameProt Policy (ProtectedProcesses)"]
        P1["steam.exe:<br/>handle_dup_source + strip_vm_access<br/>+ vm_access_hook"]
        P2["csrss.exe:<br/>handle_dup_target + strip_vm_access<br/>+ vm_access_hook"]
        P3["svchost.exe:<br/>check_path=%SYSROOT_SYS32%<br/>check_parent=services.exe"]
        P4["taskmgr / procexp:<br/>set_info_only<br/>explorer / wmiprvse:<br/>read_only"]
    end

    A1 --> P1
    A2 --> P2
    A3 --> P3
    A4 --> P4
```

---

## 3. `LoggedProcesses` — All 11 Decrypted Entries

`LoggedProcesses` differs from `ProtectedProcesses`: it specifies **processes whose handle/access interactions are logged/monitored** rather than given a multi-flag protection profile. Its decrypted `294`-byte plaintext consists of `[UTF-16LE name\0][u16 flag]` records plus a trailing empty string terminator (consumed exactly to byte 294).

| # | Process name | `u16` flag value | Process identity |
|---:|---|---:|---|
| 1 | `chrome.exe` | `1` | Google Chrome browser |
| 2 | `amigo.exe` | `1` | Amigo browser |
| 3 | `browser.exe` | `1` | Browser executable name (e.g. Yandex Browser) |
| 4 | `lsass.exe` | `0` | Local Security Authority Subsystem Service |
| 5 | `svchost.exe` | `0` | Windows Service Host |
| 6 | `wmiprvse.exe` | `1` | WMI Provider Host |
| 7 | `werfault.exe` | `0` | Windows Error Reporting (crash reporting process) |
| 8 | `esrv_svc.exe` | `1` | Intel Energy Server Service |
| 9 | `auepmaster.exe` | `1` | ASUS AI Suite / Armoury Crate update service |
| 10 | `msmpeng.exe` | `1` | **Microsoft Defender Antimalware Service** |
| 11 | `beservice.exe` | `1` | **BattlEye Anti-Cheat service (`BEService`)** |

**What this tells us architecturally:**
- GameGuard watches for **external processes interacting with its protected environment**: browsers (overlay/extension/tooling context), security software (**Windows Defender `msmpeng.exe`**, OEM security/utility services like Intel `esrv_svc.exe` and ASUS `auepmaster.exe`), and even **another anti-cheat service (`beservice.exe`, BattlEye)**.
- Watching `beservice.exe` and security processes through `GameProtFindLoggedProcessByName` is consistent with checking for **external handle access, module injection attempts or interference** around the game/anti-cheat rather than blindly blocking all third-party software (they are in `LoggedProcesses`, not `BlockedSystem`).
- The exact meaning of the `u16` flag value `0` vs `1` per entry (7 entries with `1`, 4 entries with `0`) is computed inside `GameProtAddLoggedProcessesFromBlob` in `.tkz` and was not devirtualized at instruction level.

---

## 4. Relationship to `Allowed*` Path Lists (Three Separate Layers)

Do not confuse the three independent policy layers:

| Layer | Data source | What it controls | Decrypted example |
|---|---|---|---|
| **Process policy layer (`GameProt`)** | `ProtectedProcesses` & `LoggedProcesses` (`gguard` `C078`) | Which system/external processes are protected against handle duplication/VM access or monitored for access, with path/parent verification | `csrss.exe` (`handle_dup_target`), `msmpeng.exe` (`Logged`) |
| **Module path allow/block layer (`MF*`)** | `AllowedSteam`, `AllowedCS16/CSGO/CS2`, `AllowedCommon`, `AllowedSystemCS2`, `BlockedSystem` (GUI `C078`) | Which **DLL/module file paths** are permitted or blocked for loading into game processes (`MFIsModuleAllowedByPath`) | `\steamclient64.dll` allowed; `*pcapwsp.dll` blocked |
| **Signature & hash layer (`SignCheck` / `TrustedCerts`)** | `TrustedCerts` (second GUI `C078`), `SignFilters*`, `C05C` worker | Whether a module's **Authenticode certificate / PE digest** is trusted | 759 trusted certificate SHA-256 digests + publisher filter records |
