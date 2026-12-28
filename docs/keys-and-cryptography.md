# Keys and Cryptography — `hiddenIdKey`, Session Keys, Channel Keys and Local Stores

GameGuard uses multiple cryptographic domains that are **independent of one another**. Confusing them (for example, treating `hiddenIdKey` as a network channel key or assuming `ioctlKey` protects config blobs) leads to wrong conclusions. This document maps every key observed in the binaries, `C024` parameters or decrypted payloads: where it comes from, its size and value, which module consumes it, and what it is used for.

---

## 1. Key Hierarchy and Separation of Domains (Diagram)

```mermaid
flowchart TB
    subgraph BOOT["Domain 1 — Boot & Local IOCTL Envelope"]
        EK["Embedded immediates in .text 0x4c960<br/>AES key (32 B) + ciphertext (32 B)"]
        K0["K0 (32 B)<br/>552c97…44c3cd<br/>AES-256-OFB(IV=0)"]
        C028["C028 packet (137 B, encrypted with K0)<br/>Contains T5 field 'ioctlKey'"]
        IK["ioctlKey (32 B)<br/>f550ca…41cb (static across sessions)<br/>Stored at .data base+0x25F3F8"]
        EK -->|"AES-256-OFB(key, IV=0) decrypt(ct)"| K0
        K0 -->|"Decrypts first C028 envelope"| C028 -->|"Parser 0x445f4 writes 32 B value"| IK
        IK -->|"Encrypts/decrypts IOCTL envelopes"| IOCTL["IOCTL traffic (45 codes, except C0B4/C0C4 and inlen==0)<br/>AES-256-OFB(IV=0)(msg || SHA-256(msg))"]
    end

    subgraph CFG["Domain 2 — NBS Config Blob Storage"]
        BK1["BlobDecryptKey #1 (32 B)<br/>8c93941c…9a219<br/>Inside gguard C078 (Protected/Logged packet)"]
        BK2["BlobDecryptKey / pciIdBlobKey / devClassesBlobKey (32 B)<br/>5d9365a3…05355b<br/>Inside GUI C078 (15 lists) & C02C (PCI/DevClasses)"]
        BK1 --> BP["ProtectedProcesses & LoggedProcesses blobs<br/>AES-256-OFB(IV=0)"]
        BK2 --> BL["Allowed* / BlockedSystem / VMT* / CS16Models* /<br/>SignFilters* / ImageInfoSendOnce blobs<br/>AES-256-OFB(IV=0)"]
        BK2 --> PCI["pciIdBlob & devClassesBlob<br/>AES-256-OFB(IV=0) then zlib"]
    end

    subgraph HID["Domain 3 — Persistent Hidden Machine ID (hidden_id.cpp)"]
        HK["hiddenIdKey (16 B / 128-bit)<br/>5b7b6c5a…217ca2<br/>C024 paramsList T5 → DPWHiddenIdKey"]
        HIDM["HiddenIdCreateEncryptedHash / HiddenIdDecryptHash<br/>Encrypts & decrypts disk-derived machine hash (dhash)<br/>for local persistent storage"]
        HK --> HIDM
        HIDM --> S1["System disk store<br/>HiddenIdStoreHash / GetFromSystemDisk<br/>JSON: stored_disk_id"]
        HIDM --> S2["Registry store<br/>HiddenIdStoreHashToReg / RetrieveHashFromReg<br/>JSON: stored_reg_id"]
    end

    subgraph NET["Domain 4 — Server Channel Security (ChannelV2 & Channels)"]
        X["X25519 ephemeral exchange<br/>c_nonce + c_eph_pub ↔ s_nonce + s_eph_pub<br/>+ ChannelV2PinnedServerKey pinning"]
        AK["ChannelV2 session key<br/>Derived via ChannelV2HelloBegin/Finish<br/>(KDF in channel_v2_key_ms)"]
        CG["Record cipher: AES-256-GCM<br/>CryptoAesGcm256Encrypt / DecryptRecord<br/>+ counters (GetCounter / PutCounter)"]
        SC["serverChannelKey (16 B, DPWServerChannelKey)<br/>86ed0389…1ffbe0 (C024 T5) — channel parameter"]
        SK["signKey (16 B) 2fd4a410…2f76 (C024 T5)"]
        EK2["errServerKey (16 B) a9265564…9b49d8 (C024 T5)<br/>Error report channel (errServerHost:80)"]
        X --> AK --> CG
        SC --> X
        EK2 --> ERR["errServerHost packets"]
        SK --> SIGNP["Signature/report signing parameter (label-based role)"]
    end

    subgraph LOCAL["Domain 5 — Local Registry & String Store Crypto"]
        RK["Registry service key (32 B, static in acsvc.exe)<br/>111c807d…1d46 (8 DWORD immediates)"]
        RB["HKLM\\SOFTWARE\\Gameguard<br/>status & steam_id blobs<br/>AES-256-OFB(IV=0) + MD5 tag"]
        RK --> RB
        GK["G-tree master key (32 B)<br/>In driver memory at base+0x1ec5c8"]
        GN["G-tree string nodes in .tkz<br/>AES-256-GCM: nonce[12]||ct||tag[16], AAD=node+0x28"]
        GK --> GN
    end
```

---

## 2. `hiddenIdKey` — Deep Dive (What It Is and What It Is Used For)

### Quick Answer

`hiddenIdKey` is the **16-byte (128-bit) symmetric key of GameGuard's local persistent machine-identifier subsystem (`hidden_id.cpp`)**. It is used by `HiddenIdCreateEncryptedHash` and `HiddenIdDecryptHash` to **encrypt and decrypt a locally stored, disk-derived machine identifier ("hidden ID")**, which GameGuard saves in two places — on the **system disk** (`stored_disk_id`) and in the **registry** (`stored_reg_id`) — so that a banned machine can still be recognized even after visible hardware serials are spoofed.

### Hard Evidence for Every Claim Above

| Fact | Evidence in repo | Status |
|---|---|---|
| `hiddenIdKey` is a **16-byte** (`T5`, `bin[16]`) field in `C024 paramsList` | `evidence/live_payloads/C024_params_parsed.txt` line `T5 hiddenIdKey bin[16] 5b7b6c5a…`; referenced in `paramsList` meta as `hiddenIdKey_Binary` | **Confirmed live** |
| Exact value | **`5b7b6c5a0a9257b5453ac062c7217ca2`** (hex, 16 bytes = 128 bits) | **Confirmed live** |
| Driver accesses it via `DrvParams` wrapper **`DPWHiddenIdKey`** | `evidence/hidden_id_symbols.txt` (symbol `DPWHiddenIdKey` in `g_maps_strings.txt`) — `DPW*` is the driver's `DrvParams` getter naming convention (`DPWMinifilterVpkMode`, `DPWServerChannelKey` etc.) | **Confirmed symbol** |
| Belongs to **`hidden_id.cpp` / `hidden_id.h`** | Source filenames `hidden_id.cpp`, `hidden_id.h` and metric `hidden_id_ms` in symbol map | **Confirmed symbol** |
| Computes a **hash** (disk-based) | Functions `HiddenIdGetDiskHash`, `HiddenIdCreateHash`, and JSON field names **`dhash`**, `dhash0`, `dlen`, `dlen0` | **Confirmed symbols/fields** |
| **Encrypts AND decrypts** the stored hash locally | Functions **`HiddenIdCreateEncryptedHash`** and **`HiddenIdDecryptHash`** | **Confirmed symbols** — a symmetric local key with both encrypt and decrypt paths, not a one-way-only hash |
| Stored on **system disk** and **registry** | Functions `HiddenIdStoreHash` ↔ `HiddenIdGetFromSystemDisk` and `HiddenIdStoreHashToReg` ↔ `HiddenIdRetrieveHashFromReg` / `HiddenIdGetFromRegistry`; JSON fields **`stored_disk_id`** and **`stored_reg_id`**; retrieval orchestrator `HiddenIdRetrieveHash` | **Confirmed symbols + exact matching JSON field names** |
| Key size (16 B) + driver AES primitives | Driver symbol map contains `CryptoAesOfb128Encrypt`/`CryptoAesOfb128Decrypt` and `CryptoAesGcm128Encrypt`/`CryptoAesGcm128Decrypt` alongside 256-bit variants — a 16-byte key matches AES-128 | **AES-128 size class confirmed; exact mode (OFB vs GCM) inside `.tkz` VM not devirtualized** |

### How `hiddenIdKey` Differs From Other Keys

- **It is not an IOCTL envelope key:** IOCTL envelopes are AES-256-OFB with 32-byte keys (`K0` then `ioctlKey`).
- **It is not the main server network session key:** Network sessions run `ChannelV2` over TLS with X25519 (`c_eph_pub`/`s_eph_pub`), a pinned server key and AES-256-GCM records. `hiddenIdKey` is 16 bytes and consumed by local disk/registry storage functions (`HiddenIdStoreHashToReg`, `HiddenIdGetFromSystemDisk`).
- **Its purpose is persistent identification + local storage obfuscation:**
  - Encrypting with `hiddenIdKey` hides the stored ID bytes from plain registry/disk inspection (they do not sit in registry as readable GUIDs).
  - Because `HiddenIdDecryptHash` exists, the client itself decrypts the stored record and reports both stored IDs (`stored_disk_id`, `stored_reg_id`) alongside fresh disk/hardware hashes — letting the **server** compare stored historical ID vs current claimed hardware.
  - Therefore a simple spoofer changing serial strings at runtime without altering the previously persisted encrypted `hidden_id` records leaves a link back to the original machine.

### What Is NOT Confirmed About `hiddenIdKey`

1. **Exact cipher mode and record header layout** inside `HiddenIdCreateEncryptedHash` / `HiddenIdDecryptHash` (whether AES-128-OFB, AES-128-GCM or keyed hash envelope): those functions live in `.tkz` obfuscated bodies.
2. **Exact registry value name / disk file or sector offset** used by `HiddenIdStoreHashToReg` / `HiddenIdStoreHash` (strings resolved dynamically or inside `.tkz` not present as plain registry value strings).
3. **Registry value `"1"` (752 B) hypothesis tested and NOT confirmed:** We tested `hiddenIdKey` against `HKLM\SOFTWARE\Gameguard` value `"1"` (`evidence/registry_export.reg`) in AES-ECB, CBC(IV=0), OFB(IV=0), CTR(nonce=0) with MD5 tag check, and GCM tag verification with zero/prefix nonces. **0 combinations verified** (reproducible via `python tools/verify_registry_crypto.py` → `evidence/crypto_verification/registry_crypto.txt`). So we do **not** assert value `"1"` is `hiddenId`.

---

## 3. All Keys and Key-Like Parameters — Complete Reference Table

| Key name | Size | Exact hex value | Where it lives / delivered by | Consumer & algorithm | Purpose |
|---|---|---|---|---|---|
| **`K0`** (boot bootstrap key) | 32 B (256-bit) | `552c976f67b70a32ddc5f407ec30a953054cbbd11a63a71d1a86a9f98144c3cd` | Computed at runtime by `.text` `0x4c960` during `DriverEntry` step 6 from embedded `key` + `ct` immediates; stored in `base+0x25F3F8` | AES-256-OFB(`K0`, IV=0) envelope crypto in dispatcher `0xb9474` | Opens IOCTL envelopes **before** first `C028` (specifically `gguard`'s 137 B `C028`) |
| **`K0` embedded `key`** | 32 B | `59f2f2c063c511e7bb8b713f81efd90fec94a473304eef8570868d2fa8340d95` | Immediate writes at `.text` `0x4c979..0x4c9d0` in `0x4c960` | Key for AES-256-OFB decryption of `ct` | Static build secret used to derive `K0` (not directly the envelope key) |
| **`K0` embedded `ct`** | 32 B | `b525899c3239d397990ce63f7dbcf44e59dc3bd42de83503ec8a0dbe07690f8b` | Immediate writes at `.text` `0x4c9d7..0x4ca08` in `0x4c960` | Ciphertext decrypted by OFB above | Encrypted form of `K0` (verified offline in `evidence/crypto_verification/k0_derivation.txt`) |
| **`ioctlKey`** (session envelope key) | 32 B (256-bit) | `f550cabbdb3165a4e848a5537ee4203dd10df86314bf7bd24ac79610a3b241cb` | Delivered inside `C028` `ioctlKey` field by `gguard`; written to `base+0x25F3F8`. Also present as 32-byte constant in GUI memory (`C074`/`C05C` helpers). **Static across sessions.** | AES-256-OFB(`ioctlKey`, IV=0) + SHA-256(message) tag | Encrypts/decrypts normal IOCTL envelopes between `gguard`/GUI and `acdrv.sys` |
| **`BlobDecryptKey` — process policy packet** | 32 B | `8c93941c238000b0d87919814770faee7d4a72273e005af04f220cf497d9a219` | Inside `gguard` `C078` packet (`evidence/live_payloads/ProtectedProcesses.txt`) | AES-256-OFB(IV=0), helper `0x72f68` | Decrypts `ProtectedProcesses` (1,780 B) and `LoggedProcesses` (294 B) binary blobs in that packet |
| **`BlobDecryptKey` / `pciIdBlobKey` / `devClassesBlobKey` — module/PCI packets** | 32 B | `5d9365a38b0aab5b434ffb22e3bc26362158f98b7add9331726792617b05355b` | Inside GUI `C078` (15 module/VMT/model blobs) and `C02C` (`pciIdBlobKey` & `devClassesBlobKey` equal to it); also in `HKLM` registry keys and `.rdata` strings | AES-256-OFB(IV=0) (then `zlib` for PCI/DevClasses) | Decrypts the 15 module/VMT/model/filter blobs and the PCI device / device-class databases |
| **`hiddenIdKey`** | **16 B (128-bit)** | **`5b7b6c5a0a9257b5453ac062c7217ca2`** | `C024` `paramsList` T5 (`hiddenIdKey_Binary`) → `DrvParams` → `DPWHiddenIdKey` | `hidden_id.cpp`: `HiddenIdCreateEncryptedHash` / `HiddenIdDecryptHash` (symmetric) | **Encrypts/decrypts persistent local machine identifier** stored on system disk (`stored_disk_id`) and registry (`stored_reg_id`) |
| **`serverChannelKey`** | 16 B | `86ed038955630c68b3da0ecc391ffbe0` | `C024` T5 (`serverChannelKey_Binary`) → `DPWServerChannelKey` | Server channel parameter (`channel_v2` domain) | 128-bit channel key parameter delivered with `paramsList`. Used alongside `ChannelV2` session handshake (exact mixing into KDF is in `.tkz`) |
| **`signKey`** | 16 B | `2fd4a410d78ec8b5b205336d7fdd2f76` | `C024` T5 (`signKey_Binary`) | Signature/report parameter (`signKey` — role indicated by name and placement with channel keys) | 16-byte signing/tagging parameter in `paramsList`; exact consumer function is inside `.tkz` (not devirtualized) |
| **`errServerKey`** | 16 B | `a92655641645cca19271e473b39b49d8` | `C024` T5 (`errServerKey_Binary`) | Error report channel (`errServerHost = acperror-report.gameguard.ac`, port `80`, `errServerKey` pair documented in payload notes) | Key for protecting/error-report packets sent to error reporting endpoint (payload encryption verification inside `.tkz` remains open) |
| **Registry service key** (user-mode service) | 32 B | `111c807dbb0cc0311f20e139f16d08d757c9d30feebe7c83b2436209246e1d46` | Built inside `acsvc.exe` `FUN_140022fbc` from 8 DWORD immediates (`0x7d801c11`, `0x31c00cbb`, `0x39e1201f`, `0xd7086df1`, `0x0fd3c957`, `0x837cbeee`, `0x096243b2`, `0x461d6e24`) | Provider ID `0x49` AES-256-OFB, `IV=0` + **MD5** of body (16-byte tag at end) in `FUN_140001150` | Protects local `HKLM\SOFTWARE\Gameguard` `status` and `steam_id` values read by `acsvc.exe` for its local HTTP `GET` response (`online` and `steam3id`) |
| **G-tree string master key** | 32 B (AES-256) | Read dynamically from driver memory at `base + 0x1ec5c8` (lab core specific VA `BASE+0x1ec5c8` — computed from image base; see `tools/decrypt_g_maps.py`) | Kernel `.data` cell populated at driver init | **AES-256-GCM**: node buffer `C = nonce[12] \|\| ct \|\| tag[16]`, **AAD = 8-byte qword at `node+0x28`** | Encrypts the 4,717 internal symbol/log/JSON strings in the two G-trees (`map1`/`map2`) inside `.tkz` so static `strings` scans find almost nothing |

---

## 4. `ChannelV2` — Asymmetric Handshake & Symmetric Records (Not Static Symmetric Keys)

Unlike IOCTL crypto, GameGuard's main network channel is protected by real session cryptography. Confirmed from symbol names and JSON field names (`evidence/hwid_json_fields.txt` → ChannelV2 handshake fields):

- **Handshake messages & exact JSON field names:**
  - Message name/field **`channel_hello`**, client nonce **`c_nonce`**, server nonce **`s_nonce`**
  - **Client ephemeral public key field `c_eph_pub`** and **server ephemeral public key field `s_eph_pub`** — directly confirming ephemeral X25519 key exchange (`channel_v2_x25519.h`, `ChannelV2MakeNonce`/`ChannelV2Random`, `ACClient::SendChannelHello`, `ACClient::ReadChannelHelloReply`).
  - `session_id` and `key_id` fields also present in map.
- **Server authentication:**
  - TLS via `mbedTLS` (`sslVerifyCertChain=1`) and WebSocket (`NetChannelImpl`).
  - **`ChannelV2PinnedServerKey`** — pinned server key check during `ChannelV2HelloBegin` / `ChannelV2HelloFinish`. Even if local root CA store (`C034`) is manipulated, a fake server that cannot prove possession of the pinned key fails `ChannelV2` authentication (`CommandChannelV2Violation`).
- **Session record encryption:**
  - Symmetric session key derived via `ChannelV2HelloBegin/Finish` (timing metric field `channel_v2_key_ms` records key derivation time — that's what `_ms` suffix means in strings like `hidden_id_ms` and `hw_fingerprint_ms`: **profiling/millisecond duration metric keys**!).
  - Records sealed/opened with `ChannelV2SealJson` / `ChannelV2OpenRecord` using **AES-256-GCM** (`CryptoAesGcm256Encrypt`, `CryptoAesGcm256Decrypt`, `CryptoAesGcm256DecryptRecord`) and monotonic counters (`ChannelV2GetCounter` / `ChannelV2PutCounter`).

> **Insight on the `_ms` suffix in G-tree strings:** Fields such as `channel_v2_key_ms`, `hidden_id_ms`, `hw_fingerprint_ms`, `hw_pci_ms`, `gui_spawn_ms` are **millisecond timing/profiling metrics** reported in profiling logs, not cryptographic keys. This helps interpret strings like `hidden_id_ms` correctly: it is the execution time metric of `hidden_id` retrieval/creation.

---

## 5. Certificates and Hash-Based Trust (Not Encryption Keys, But Trust Anchors)

| Trust object | Details | Role |
|---|---|---|
| **Authenticode vendor certificates** | `CN=INPLERON LTD` (GlobalSign EV) on all user-mode EXEs; `CN=Microsoft Windows Hardware Compatibility Publisher` on `.sys` | Sign the binaries themselves; enforced by Windows loader in production (WHQL) |
| **`C034` root CA: Google Trust Services `GTS Root R4`** | 525-byte DER X.509, 2016–2036, SHA-256 `349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d` (`evidence/live_payloads/C034_root_cert.der`) | Loaded via `SendCertsIoctl` (`C034`) into driver `CertStore` (`CertStoreAddCerts`) for TLS root CA chain verification (`sslVerifyCertChain=1`). Has `C034` custom format: `u32 count=1, u32 str_count=3`, 3 subject/issuer strings, `u32 len=525`, DER. |
| **`TrustedCerts` list (759 rows)** | `evidence/config_blobs/core_extracted/TrustedCerts.txt` — each row = **3 `Y/N` flags + 64 hex chars (SHA-256)** | SHA-256 certificate thumbprint allowlist with 3 boolean context flags (flag distribution: `NNN` 485, `YYN` 119, `YNN` 83, `YYY` 40, `YNY` 20, `NYN` 12). Row 440 `YYN349DFA…` matches `GTS Root R4`. Exact meaning of flag positions 1/2/3 inside `.tkz` trust functions not devirtualized. |
| **`CS16Models` / `CS16ModelsHD`** | `mdl:path:sha256` lines (9 + 9) | SHA-256 integrity hashes of CS 1.6 player models (`CS16Models` standard, `CS16ModelsHD` under `cstrike_hd\`) |

---

## 6. Cryptographic Strength Summary (Why Some Layers Are Strong and Others Weak)

| Layer | Primitives used | Cryptographic quality |
|---|---|---|
| **Outer server channel (`ChannelV2`)** | X25519 ephemeral DH + pinned server public key + AES-256-GCM + monotonic counters + confirm barrier | **Strong** — provides real confidentiality, authenticity and replay resistance on the network boundary. |
| **G-tree internal string store** | AES-256-GCM with per-node nonce and AAD | **Strong algorithmically**, but master key is loaded into driver memory (`base+0x1ec5c8`), so it is obfuscation against static analysis (as expected — reversible on a running machine, which is how `decrypt_g_maps.py` recovered 4,717 strings). |
| **IOCTL envelope (`K0` → `ioctlKey`)** | AES-256-OFB with `IV=0`, **unkeyed `SHA-256`**, static `K0` derived from embedded immediates and static `ioctlKey` | **Weak as a security boundary:** unkeyed hash is not a MAC; fixed `IV=0` repeats the exact same OFB keystream on every message (known-plaintext / two-time-pad structure); key is constant across sessions. |
| **NBS config blobs (`C078`, `C02C`)** | AES-256-OFB with `IV=0`, key (`BlobDecryptKey`) **inside the same packet**, no MAC and no asymmetric signature | **Weak:** key travels with data, keystream reused across blobs sharing a key, and integrity relies on unkeyed SHA-256 and user-mode transport trust (`IoctlGate` is report-only). |
| **`hidden_id` local persistence (`hiddenIdKey`)** | 16-byte symmetric key from server-supplied `C024` (`paramsList`), local encrypt + decrypt to disk/registry | **Stronger against casual local editing than plaintext** because the key comes from server policy rather than being trivially hardcoded like the registry service key — but since `hiddenIdKey` is delivered via `C024` over a user-mode-fed IOCTL channel, it protects against offline tampering, not against a local SYSTEM process able to observe/replay runtime `paramsList`. |
| **Registry `status` / `steam_id`** | Static key inside `acsvc.exe` + AES-256-OFB `IV=0` + **MD5** tag | **Weak:** key extractable from service binary, MD5 unkeyed — local admin can recompute valid records. |
