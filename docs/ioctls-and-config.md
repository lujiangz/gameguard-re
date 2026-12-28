# IOCTL Protocol, Envelope Cryptography, `IoctlGate` and NBS Configuration

This document specifies the exact wire protocol between user-mode processes (`gguard.exe` and the GUI, plus the injected `steam.exe` module) and the kernel driver through `\\.\GGDev11`.

---

## 1. Device Interface and Access Rules

- **Kernel device:** `\Device\GGDev11` (`DeviceExtension` size `0x30` bytes), symbolic link `\DosDevices\GGDev11` → Win32 path **`\\.\GGDev11`**.
- **Opened by `gguard.exe`** at `0x14001d5e5`:
  `CreateFileA("\\.\GGDev11", 0xC0000000, FILE_SHARE_READ|FILE_SHARE_WRITE (3), OPEN_EXISTING, ...)`.
- **Opened by GUI** in `C048` loop (`0x2d2e4`) with **`FILE_FLAG_OVERLAPPED`** for IOCP operation.

### Dispatch Flow (`0xb9474`)

```mermaid
flowchart TB
    IN["DeviceIoControl(\\.\GGDev11, IoControlCode, inbuf, inlen, outbuf, outlen)<br/>IRP_MJ_DEVICE_CONTROL dispatcher RVA 0xb9474"] -->
    S0{"Code is 0xC0B4 or 0xC0C4?"}
    S0 -->|"Yes — envelope-less exceptions"| GATES
    S0 -->|"No"| S1{"inlen == 0?"}
    S1 -->|"Yes — inputless getters/polls skip unwrap<br/>(C038, C040, C048, C0AC...)"| GATES
    S1 -->|"No"| S2{"inlen >= 0x20 AND<br/>flag[0x25f07c] == 1?"}
    S2 -->|"No"| ERR["Return 0xC0000001 (STATUS_UNSUCCESSFUL)<br/>Win32 error 31"]
    S2 -->|"Yes"| DEC["Decrypt: 0x1364 → 0x138960<br/>AES-256-OFB (IV = 16 zero bytes)<br/>key = [base+0x25F3F8]<br/>Boot: K0 (552c…) · After C028: ioctlKey (f550…)"]
    DEC --> TAG["Verify trailing 32-byte tag: 0x12b4 (SHA-256)<br/>pt[-32:] == SHA-256(pt[:-32])?<br/>compare 0x1924c0"]
    TAG -->|"Mismatch"| ERR
    TAG -->|"Match"| COPY["Copy unwrapped message in place (0x192000)<br/>inlen -= 0x20"]
    COPY --> GATES["Caller telemetry gates<br/>0xb8760 foreign-caller (return unused)<br/>0xb9230 IoctlGate (returns al=1 always)"]
    GATES --> SW["Switch tree at RVA 0xb9611<br/>45 valid codes → handlers<br/>Outside switch range → ERROR_INVALID_FUNCTION (1)<br/>Default slot handler 0xba8a0 → 0xC0000001"]
    SW -->|"0xC028"| H28["0x445f4 NBS parser → writes new ioctlKey to 0x25f3f8"]
    SW -->|"Other 44 codes"| H["Specific handler body"]
```

### Cryptographic Formula and Properties

- **Formula:** `ciphertext = AES-256-OFB(key = [0x25F3F8], IV = 00*16)( message || SHA-256(message) )`.
- Both the message **and** its SHA-256 tag are inside the encrypted stream.
- **Exceptions in current build:**
  - **`0xC0B4`** and **`0xC0C4`** are **explicitly envelope-less** in `0xb9474` (`steam.exe` module channel). *(Older driver build had different exceptions `C0B8`/`C02C` — builds differ.)*
  - **`inlen == 0`** skips envelope decryption entirely, which is why getters and polls (`C038`, `C040`, `C048`, `C0AC`) can be called with zero-length input.
- **Cryptographic weaknesses:**
  - `SHA-256` is **unkeyed** (no HMAC/AEAD), so integrity is only obfuscation.
  - `IV=0` is constant across every message with the same key — the **OFB keystream is reused from byte 0 on every call**, meaning two ciphertexts XOR directly to plaintext XORs.
  - `K0` is computed from fixed immediates in `.text`; `ioctlKey` is static across boots (`f550…41cb`).
- **User-mode envelope helpers:**
  - `gguard.exe` wraps via `0x14001d400` (`size + 0x20` allocation, tag helper `0x140001000`, encryption `0x1400010b0`) and unwraps via `0x14001d4ec` (tag `memcmp` at `0x140058c10`).
  - GUI uses helpers `0x70d08` / `0x70ee8` / `0x70df4` with the 32-byte `ioctlKey` constant.

---

## 2. `K0` → `ioctlKey` Bootstrap and `C028` 137-Byte Packet

The exact layout of `C028` plaintext and tag values is verified by `tools/verify_k0_and_c028.py` and saved in `evidence/crypto_verification/k0_derivation.txt`.

| Offset in 137-byte envelope plaintext | Bytes | Meaning |
|---|---:|---|
| `0..31` | 32 B | **Inner NBS SHA-256** `308a162f2eab4eced742b4d2dc36d17262424cc979bc9ff6ebd173342fa6476c` = `SHA-256` of bytes `32..104` (73 bytes) |
| `32..47` | 16 B | Inline `u32` counts of empty lists 1–4: `c1=0, c2=0, c3=0, c4=0` |
| `48..51` | 4 B | Inline `u32` count of list 5: `c5 = 1` |
| `52..60` | 9 B | `"ioctlKey\0"` (record name) |
| `61..64` | 4 B | `u32 type = 5` |
| `65..72` | 8 B | `u64 length = 0x20` (32 bytes) |
| `73..104` | 32 B | **`ioctlKey` value = `f550cabbdb3165a4e848a5537ee4203dd10df86314bf7bd24ac79610a3b241cb`** |
| `105..136` | 32 B | **Outer envelope tag** `9156ff0328ef814ce55e8cd04aa0739a865db46910704ef8bf2ad7e09715e2c6` = `SHA-256(bytes[0..104])` |

Dispatcher strips 32 outer bytes (`inlen` becomes `105`), then handler `0x445f4` verifies inner 32-byte hash and copies `ioctlKey` into `0x25F3F8`. Because `C028` raw ciphertext is constant, any local process sending it on a fresh boot switches the driver to the known static `ioctlKey` (replay of `C028` after that fails because key is no longer `K0`).

---

## 3. `IoctlGate` (`0xb9230`), Foreign-Caller Gate (`0xb8760`) and Category Ownership (`0xb9368`)

### Dispatcher Call Site and Dead Deny Branch

```text
0xb95cc  mov cl, [r13+0x40]       ; RequestorMode (UserMode == 1)
0xb95d0  mov edx, r12d            ; IoControlCode
0xb95d3  call 0xb8760             ; foreign-caller report (return value NOT used)
...
0xb95e5  call 0xb9230             ; config IoctlGate
0xb95ed  test al, al
0xb95ef  jne  0xb960d             ; al == 1 -> continue to switch
0xb95f1  mov edi, 0xC0000022      ; DEAD CODE — IoctlGate never returns al = 0
```

All exit paths inside `0xb9230` converge on **`0xb935a: mov al, 1`**. Category ownership `0xb9368` also returns `al=1` on all paths. Disassembly listings for these functions are in `evidence/disassembly/driver_text/ioctl_gate_0xb9230.txt` and `ioctl_category_ownership_0xb9368.txt`.

### `0xb9230` Rule Table (Telemetry Only)

Runs only when `RequestorMode == UserMode` (`1`). `owner` = qword `[base+0x25EDF8]`, `caller` = current PID.

| Code | `owner == 0` | `owner != 0` and `caller != owner` | `owner != 0` and `caller == owner` |
|---|---|---|---|
| `C008`, `C028` | Silent (no report) | `rule=4`, `idx=0xFF` | Silent |
| `C024` (category slot 0 = `0x2646B0`) | `rule=1`, `idx=0` | `rule=2`, `idx=0` | `cmpxchg` claims slot if empty (silent); if occupied `rule=3` |
| `C02C` (category slot 1 = `0x2646B8`) | `rule=1`, `idx=1` | `rule=2`, `idx=1` | Same slot logic (`rule=3` / claim / silent) |
| `C030`, `C034` | `rule=1`, `idx=0xFF` | `rule=2`, `idx=0xFF` | Silent |
| `C0A0` | If `buf != NULL && len >= 0x14 && *(u32*)buf != 0` → `rule=5, idx=0xFF`, else silent | `rule=4`, `idx=0xFF` | `rule=4`, `idx=0xFF` |
| All other codes (`C078`, `C0B0`, `C018`...) | Silent | Silent | Silent |

### Telemetry JSON and Deduplication

- `0xb8c78` emits `config_ioctl_gate_notification` with fields:
  `cmd`, `ioctl`, `rule`, `name`, `pid`, `gui_pid`, `enforced`, `image`.
  Note the field **`enforced`** exists in the schema — the design anticipated an enforcement mode, but the compiled gate runs in report-only mode.
- **64-slot dedup table (`0x264740`):**
  `key = (((pid << 8 | rule) << 8 | idx) << 16) | ((code >> 2) & 0xFFF)` (if `0` then `1`). Identical keys are reported once.
- `0xb8760` emits `ioctl_foreign_caller_notification` using a **32-slot first-seen table (`0x2645B0`)** (`IoctlCallerFirstSeen` / `IoctlReportForeignCaller` symbols). Its return value is never checked by the dispatcher.

### Why `owner` PID Stays `0` in Live Sessions

Owner assignment requires two steps:
1. `C0A0` (`0xba8f0`, `IoctlSetGuiInfo`) writes a **20-byte token** from GUI info to `0x25EC88` / `0x25EC90` / `0x25EC98` and stores GUI path.
2. **`C0B0`** (handler `0xba695` → `0xbc618`) compares the caller-supplied 20-byte token with `[0x25EC88..]` and writes `owner` PID into **`0x25EDF8`**.

In **none** of the live capture chains did any process call `C0B0` — therefore `owner` remained `0` throughout the observed sessions.

### Live Foreign-Caller Test (`ggsend.exe` from a foreign SYSTEM PID while GUI PID 1564 was active)

| Sent code | Size | Result | Explanation |
|---|---|---|---|
| `C078` | 2,297 B | `TRUE` | Not in `0xb9230` table (processed by `0x41030`/`0xb9368` reporting only) |
| `C024` | 6,008 B | `TRUE`, `status=0` | In gate table, **accepted anyway** |
| `C0A0` | 122 B | `TRUE`, `status=0` | In gate table, **accepted anyway** |
| `C02C` | 425,312 B | `FALSE`, `err=31` | Rejected **not by gate**, but by **`0x43b90` one-shot guard** because GUI had already loaded `C02C` in that boot |

### `C02C` One-Shot Guard (Real Enforcement)

`0x43b90` checks on entry:
- `cmp qword ptr [0x25F398], 0` (`pciIdBlob` pointer) → fail if non-zero
- `cmp qword ptr [0x25F380], 0` (`devClassesBlob` pointer) → fail if non-zero

On success sizes/pointers are stored at `0x25F388`/`0x25F398` (`pciIdBlob`) and `0x25F390`/`0x25F380` (`devClassesBlob`). A second load returns `al=0` → dispatcher returns `0xC0000001` (`err=31`). In contrast, `C024` and `C078` lack this one-shot write lock.

---

## 4. Complete 45-Code IOCTL Table (Ground-Truth Switch Map)

Generated from `evidence/newdrv_ioctl_handlers.pkl` (`tools/newdrv_switch_map.py`, exported via `tools/export_ioctl_switch_json.py` to [`../evidence/ioctl_switch_45.json`](../evidence/ioctl_switch_45.json)). The 128 simulated switch slots contain 45 non-default handlers (`0xba8a0` is the default reject handler).

| IOCTL | Handler RVA | Function / Live Observation | Envelope / Gate status |
|---|---|---|---|
| `0x0044` | `0xb995f` | Starts kernel command/network thread (`gguard` log `"Failed to start command thread, error %d"`). Live ~12.8 KB payload (`12,862 B`). | Envelope; `0xb9230` outside |
| `0x0050` | `0xb98a7` | Low range code; succeeds with 0 B input (0 B output) | Inputless OK; gate outside |
| `0x0054` | `0xb987d` | Low range code; `err=122` (`ERROR_INSUFFICIENT_BUFFER`) with probe buffers | Probe returned 122; gate outside |
| `0x0058` | `0xb986c` | Low range code; `err=122` | Probe returned 122; gate outside |
| `0x0060` | `0xb9688` | Low range code; succeeds with 0 B input | Inputless OK; gate outside |
| `0x0080` | `0xb9a2d` | Low range code; `err=122` | Probe returned 122; gate outside |
| `0x0084` | `0xb9c7d` | Low range code; returned 122 with 4096 B outbuf and 0 B output with 0 B in | Inputless OK; gate outside |
| `0x00A8` | `0xb9b3b` | Low range code; `err=122` | Probe returned 122; gate outside |
| `0xC008` | `0xb9b22` | `gguard` large initial block (live **612,058 B** wire) | Envelope; **gate report-only** (`rule=4`) |
| `0xC00C` | `0xb9a8c` | Auxiliary handler body | Envelope; gate outside |
| `0xC010` | `0xb9a74` | Auxiliary handler body | Envelope; gate outside |
| `0xC014` | `0xb9c87` | Auxiliary handler body | Envelope; gate outside |
| `0xC018` | `0xb9dc0` | **Batched process/signature/owner metadata report** (see §6) | Envelope; gate outside |
| `0xC01C` | `0xb9da0` | Delegates to internal `0x76cec` | Envelope; gate outside |
| `0xC020` | `0xb9d89` | Delegates to internal `0xe230c` | Envelope; gate outside |
| `0xC024` | `0xb9d7a` | **`paramsList` NBS loader** → `0x430fc` (99 records = 98 params + meta) | Envelope; **gate report-only** (slot 0) |
| `0xC028` | `0xb9d6b` | **`ioctlKey` bootstrap** → `0x445f4` (137 B wire under `K0`) | Envelope (`K0` on first call); **gate report-only** (`rule=4`) |
| `0xC02C` | `0xb9dcf` | **`pciIdBlob` + `devClassesBlob` loader** → `0x43b90` (425,344 B wire) | Envelope; gate report-only (slot 1) + **one-shot guard** |
| `0xC030` | `0xba139` | Small notification/submit — live 36 B wire, `status=0` | Envelope; **gate report-only** (`idx=0xFF`) |
| `0xC034` | `0xb9ec4` | **`SendCertsIoctl`** — X.509 root CA loader (`GTS Root R4`, 705 B wire) → `CertStore` | Envelope (custom inner format); **gate report-only** (`idx=0xFF`) |
| `0xC038` | `0xb9e83` | Status getter — 0 B input → 36 B encrypted output (`u32 status + hash` structure), polled ~1 Hz in lab | Inputless OK; gate outside |
| `0xC03C` | `0xb9e02` | Auxiliary handler body | Envelope; gate outside |
| `0xC040` | `0xba1cd` | Session close / ack — called on GUI loop exit (`CliCmdCompleteStoredIrps`) | Inputless OK; gate outside |
| `0xC048` | `0xba327` | **`CliCmd` IOCP command queue** — 0 B input, 1 MB initial output buffer (GUI doubles on error 122), pends when empty (`STATUS_PENDING`) | Inputless poll; gate outside |
| `0xC04C` | `0xba2d1` | Getter returning 40 B | Inputless OK; gate outside |
| `0xC05C` | `0xba2bd` | Hash → file path & metadata query (inner request **32 B SHA-256**, inner response **130 B**, 162 B with outer tag) | Envelope; gate outside |
| `0xC068` | `0xba292` | Cleanup / teardown / stop command thread — `gguard` cleanup path (`0x14001d3c1`), `DeleteFileW` nearby. Calling with 0 B in live probe succeeded (8 B stack buffer in `gguard`). | Inputless OK; gate outside |
| `0xC070` | `0xba288` | Auxiliary handler body | Envelope; gate outside |
| `0xC074` | `0xba458` | CLI JSON & GUI initial handshake (struct with PID + 32-byte `ioctlKey`, and JSON `{"cmd":"client_version","gui_build":"15.8.2",...}`) | Envelope; gate outside |
| `0xC078` | `0xba61e` | **Main configuration TLV loader** → `0x41030` + `0x428bc`. `gguard` wave 2,329 B (process policies), GUI wave 31,793 B (15 lists) and second ~51.8 KB (`TrustedCerts`) | Envelope; **`0xb9230` outside**, but `0xb9368` category telemetry runs inside `0x41030` |
| `0xC07C` | `0xba60f` | CLI JSON handler | Envelope; gate outside |
| `0xC088` | `0xba595` | Auxiliary handler body | Envelope; gate outside |
| `0xC08C` | `0xba49f` | Getter returning 328 B | Inputless probe OK; gate outside |
| `0xC094` | `0xba495` | `jsonData` / `jsonDataPriority` handler → `0x44aa4` | Envelope; gate outside |
| `0xC098` | `0xba628` | Auxiliary handler body | Envelope; gate outside |
| `0xC09C` | `0xbac22` | Auxiliary handler body | Envelope; gate outside |
| `0xC0A0` | `0xba8f0` | **`IoctlSetGuiInfo`** — UTF-16 GUI path + 20-byte token (`0x25EC88`); strings `"start_gui"` and `"Failed to set gui info, error %d"`. Live `gguard` 152 B, probe 122 B. | Envelope; **gate report-only** (`rule=5`/`4`) |
| `0xC0A4` | `0xba8c1` | Auxiliary handler body | Envelope; gate outside |
| `0xC0AC` | `0xba84c` | Getter returning 40 B — `gguard` polls it ~1 Hz until GUI is ready | Inputless OK; gate outside |
| `0xC0B0` | `0xba695` | **Owner PID setter** (`0xbc618` writes `0x25EDF8` after verifying 20-byte token from `C0A0`). Never called in live sessions. | Envelope; gate outside |
| `0xC0B4` | `0xbac2c` | **Envelope-less channel #1** — `steam.exe` module sends 16 B plain record `{u64 0xC40, u64 1}` | **Envelope-less** by `0xb9474` exception; gate outside |
| `0xC0B8` | `0xbae9d` | Getter returning 36 B (was envelope-less in older build; not an exception in current build) | Inputless probe OK; gate outside |
| `0xC0BC` | `0xbae24` | Auxiliary handler body | Envelope; gate outside |
| `0xC0C0` | `0xbad4e` | Auxiliary handler body | Envelope; gate outside |
| `0xC0C4` | `0xbad44` | **Envelope-less channel #2** — `steam.exe` module sends 48 B → 12 B response (`000C00000000000000000000` observed; inner `0x5b29c`), called 30–34 times per session | **Envelope-less** by `0xb9474` exception; gate outside |

Codes outside this 45-code set returned **`ERROR_INVALID_FUNCTION` (Win32 `1`)** in live range sweeps (`0..0xFF` and `0xC000..0xC0FF`).

---

## 5. NBS / TLV Binary Format — Exact Grammar (Verified on Live Packets)

Earlier intermediate notes sometimes described five `u32` counts as grouped contiguously. Parsing real packets byte-by-byte proved the true grammar is **each list preceded by its own inline `u32 count`**:

```text
[32 B SHA-256(message[32:])]             ← Inner NBS hash (separate from outer envelope tag)

List 1 (T1, u32 values):
    u32 count_1
    count_1 × { name\0, u32 type = 1, u32 value }

List 2 (T2, u64 values):
    u32 count_2
    count_2 × { name\0, u32 type = 2, u64 value }

List 3 (T3, ASCII strings):
    u32 count_3
    count_3 × { name\0, u32 type = 3, string\0 }

List 4 (T4, UTF-16LE strings):
    u32 count_4
    count_4 × { name\0, u32 type = 4, utf16le_string\0\0 (2-byte NUL aligned to string start) }

List 5 (T5, binary blobs):
    u32 count_5
    count_5 × { name\0, u32 type = 5, u64 byte_length, byte_length raw bytes }
```

Our parser (`tools/nbs.py`, function `parse_nbs`) asserts that **every byte is consumed exactly (`offset == len(message)`)** and that every record's embedded `type` matches its list index (`1..5`). It consumes `C024` (`6,008 B`), `gguard` `C078` (`2,297 B`) and GUI `C078` (`31,761 B`) with **zero trailing bytes**.

Why `C028` looked like 5 grouped counts: in `C028`, lists 1–4 are empty (`count = 0` inline), producing `4 × u32(0) = 16 zero bytes` immediately followed by list 5's `count_5 = 1` — which coincidentally looks identical to a 5-count header.

Helper RVAs in driver: T1 `0x1878`, T2 `0x18fc`, T3 `0x1980`, T4 `0x1a4c`, T5 `0x1b24`, string length helper `0xe72d4`, wide length `0xe7308`, SHA-256 `0x12b4`, inner compare `0x6b85c`.

---

## 6. Other Live Message Payloads — Exact Structure

### `C05C` — Hash-to-File Lookup and Verification Response

- **Inner request (32 bytes):** raw **32-byte SHA-256 hash** of target file (wire IOCTL input buffer = `32 B hash + 32 B outer tag = 64 B`). In the saved raw sample `ggdump_10092_C05C_in.bin` the 32-byte hash is zero (`0x00` × 32).
- **Inner response (130 bytes)** (162 bytes including outer SHA-256 tag — saved in `evidence/live_payloads/C05C_exchange.txt`):
  - `+0x00 u32` = `0x468` (structure marker)
  - `+0x08 u32` = `40` (`0x28`, byte offset of path string from start of inner message)
  - `+0x0C u32` = `56` (`0x38`, byte length of path = 28 UTF-16 characters)
  - Path at `+0x28` (40): **`C:\Windows\System32\smss.exe`** (`smss.exe` decoded cleanly)
  - Followed by metadata/hash trailer bytes after path.
- GUI wraps this response into `0xC0` (192-byte) vector records in worker `0x281f8` and runs `WinVerifyTrust` / `VerQueryValueW` / `LsaLookupSids` under `Wow64DisableWow64FsRedirection`.
- Live `C05C` call outcomes (307 calls): 1× `0xC0000001`, 6× `0xC0000034` (`STATUS_OBJECT_NAME_NOT_FOUND` — hash not present in driver file/hash lookup table), 277× `status=0`.

### `C018` — Batched Process/Signature Metadata Report

Verified directly from decrypted inner message (`evidence/live_payloads/C018_extracted_strings.txt`):

- Wire IOCTL `inlen` observed in live runs: `152,252 B`, `191,105 B`, `1,021 B`, `1,189 B`, `1,143 B` (variable — batch size varies).
- Sample `ggdump_10092_C018_in` inner message after envelope strip is **`139,775 B`** (`139,807 B` before stripping 32-byte outer tag).
- Header at `+0x00`: `u32` value **`125`** (`0x7D`), followed by **32 zero bytes** at `+0x04..+0x23`. Payload items begin at `+0x24`.
- Records use item framing `u32 (=1)` + `u32 type`: fixed 60-byte `type=5` entries contain `20` zero bytes then a 32-byte SHA-256 (`+28..+59`); variable `type=2` blocks contain nested length-prefixed fields. Full nested sub-block framing inside type-2 blocks is only partially mapped — strings and hashes are extracted directly from verified plaintext in our script.
- What the extracted strings reveal this report contains: **running process executable descriptions** (`"Windows Session Manager"` for `smss.exe`, `"Client Server Runtime Process"` for `csrss.exe`, `"Windows Start-Up Application"`, `"Windows Logon Application"`, `"Local Security Authority Process"`, `"Microsoft Defender Antimalware Service"`, `"Microsoft Defender Core Service"`, `"Desktop Window Manager"`, `"Steam"`, `"Microsoft OneDrive"`, etc.), **owner/account names** (`TrustedInstaller`, `SYSTEM`, `Administrators`, machine name `ggtestlab` from local SIDs), **signer/certificate strings** (`GlobalSign GCC R45 EV CodeSigning`, `DigiCert Trusted G4...`, `Microsoft Root Certificate...`), and status strings (`The operation completed successfully.`).

### `C034` vs NBS — Important Distinction

`C034` (`SendCertsIoctl`) does **not** use the NBS inner-SHA prefix. Its inner message (`673 B` after stripping 32-byte envelope tag) is:
`u32 cert_count (=1)` + `u32 string_count (=3)` + 3 NUL-terminated ASCII strings (`C=US, O=Google Trust Services LLC, CN=GTS Root R4`, `US, Google Trust Services LLC, GTS Root R4`, `US, Google Trust Services LLC, GTS Root R4`) + `u32 der_length (=525)` + `525 B DER X.509`. Verified exact byte consumption (`673 == 673`) and SHA-256 match in `evidence/live_payloads/C034_summary.txt`.
