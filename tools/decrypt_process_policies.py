"""Decrypt and parse ProtectedProcesses and LoggedProcesses from the gguard C078 packet.

Run:
    python tools/decrypt_process_policies.py

Input:
    evidence/live_payloads/raw/ggdump_3948_C078_in.bin  (gguard initial C078, 2329 B wire ciphertext)

Outputs:
    evidence/live_payloads/ProtectedProcesses.txt
    evidence/live_payloads/LoggedProcesses.txt
    evidence/live_payloads/ProtectedProcesses_decrypted_utf16.txt
"""
import struct
from pathlib import Path

from nbs import IOCTL_KEY, decrypt_envelope, parse_nbs, aes_ofb

ROOT = Path(__file__).resolve().parents[1]
RAW_C078 = ROOT / "evidence" / "live_payloads" / "raw" / "ggdump_3948_C078_in.bin"
OUT_DIR = ROOT / "evidence" / "live_payloads"

OPTION_NOTES = {
    "check_path": "Expected directory/path macro (GameProtExpandPathString expands %SYSROOT% and %SYSROOT_SYS32%); verified against executable path",
    "check_parent": "Expected parent process path (e.g. services.exe for service processes)",
    "game_access": "Access policy flag associated with game process handle access",
    "anticheat_access": "Access policy flag associated with anti-cheat process handle access",
    "strip_vm_access": "Strip virtual-memory access rights from restricted handles",
    "vm_access_hook": "Enable virtual-memory read/write access hook monitoring",
    "handle_dup_source": "Handle-duplication rule when this process is the handle source",
    "handle_dup_target": "Handle-duplication rule when this process is the handle target",
    "set_info_only": "Restrict handle rights to limited information-setting level (e.g. taskmgr/procexp)",
    "read_only": "Restrict handle access to read-only operations",
    "check_for_appinfo_dll": "Check for appinfo.dll module presence/anomaly",
}


def parse_protected_blocks(buf: bytes):
    toks = buf.decode("utf-16le").split("\x00")
    blocks = []
    i = 0
    while i < len(toks):
        exe = toks[i]
        i += 1
        if not exe:
            break
        pairs = []
        while i + 1 < len(toks) and toks[i] != "":
            pairs.append((toks[i], toks[i + 1]))
            i += 2
        i += 1  # skip empty-key block terminator
        blocks.append((exe, pairs))
    assert len(blocks) == 10, f"Expected 10 ProtectedProcesses blocks, got {len(blocks)}"
    return blocks


def parse_logged_items(buf: bytes):
    p = 0
    items = []
    while p + 2 <= len(buf):
        e2 = p
        while e2 + 1 < len(buf) and not (buf[e2] == 0 and buf[e2 + 1] == 0):
            e2 += 2
        name = buf[p:e2].decode("utf-16le")
        if name == "":
            p = e2 + 2
            break
        flag = struct.unpack_from("<H", buf, e2 + 2)[0]
        p = e2 + 4
        items.append((name, flag))
    assert len(items) == 11, f"Expected 11 LoggedProcesses items, got {len(items)}"
    return items, p


def main():
    msg = decrypt_envelope(RAW_C078.read_bytes(), IOCTL_KEY)
    recs = parse_nbs(msg)
    kv = {name: val for _, name, val in recs}

    names_list = kv["BlobNamesList"]
    blob_key = kv["BlobDecryptKey"]
    assert isinstance(blob_key, bytes) and len(blob_key) == 32
    assert names_list == "ProtectedProcesses;LoggedProcesses"

    pp_enc = kv["ProtectedProcesses"]
    lp_enc = kv["LoggedProcesses"]
    pp_pt = aes_ofb(pp_enc, blob_key)
    lp_pt = aes_ofb(lp_enc, blob_key)

    blocks = parse_protected_blocks(pp_pt)
    items, consumed = parse_logged_items(lp_pt)
    assert consumed == len(lp_pt), (consumed, len(lp_pt))

    (OUT_DIR / "ProtectedProcesses_decrypted_utf16.txt").write_text(
        pp_pt.decode("utf-16le").replace("\x00", "|"),
        encoding="utf-8",
    )

    pp_lines = [
        "ProtectedProcesses — decrypted live gguard C078 policy",
        f"Source raw capture: evidence/live_payloads/raw/{RAW_C078.name} ({RAW_C078.stat().st_size} B ciphertext)",
        f"Inner NBS packet BlobNamesList: {names_list}",
        f"Packet BlobDecryptKey (AES-256-OFB, IV=0): {blob_key.hex()}",
        f"ProtectedProcesses ciphertext size: {len(pp_enc)} B -> decrypted UTF-16LE size: {len(pp_pt)} B",
        f"Decoded process rule blocks: {len(blocks)}",
        "",
        "Record grammar: UTF-16LE tokens [exe\0 (option\0 value\0)* \0] per process.",
        "An empty option key terminates a block; a boolean option has an empty value string.",
        "",
        "Decoded blocks:",
    ]
    for idx, (exe, pairs) in enumerate(blocks, 1):
        opts = ", ".join(f"{k}={v}" if v else k for k, v in pairs)
        pp_lines.append(f"  {idx:2d}. {exe}: {opts}")
    pp_lines += ["", "Option key reference (cross-referenced with GameProt* symbols and field strings):"]
    for k, v in OPTION_NOTES.items():
        pp_lines.append(f"  - {k}: {v}")
    (OUT_DIR / "ProtectedProcesses.txt").write_text("\n".join(pp_lines) + "\n", encoding="utf-8")

    lp_lines = [
        "LoggedProcesses — decrypted live gguard C078 list",
        f"Source: packet 'LoggedProcesses' T5 blob ({len(lp_enc)} B) decrypted with packet BlobDecryptKey ({blob_key.hex()})",
        f"Decrypted UTF-16LE size: {len(lp_pt)} B; consumed exactly: {consumed} B",
        f"Record count: {len(items)}",
        "",
        "Format: [NUL-terminated UTF-16LE process name][u16 flag] repeated.",
        "",
        "Process Name       | Flag (u16)",
        "-------------------|-----------",
    ]
    for name, flag in items:
        lp_lines.append(f"{name:<19s}| {flag}")
    (OUT_DIR / "LoggedProcesses.txt").write_text("\n".join(lp_lines) + "\n", encoding="utf-8")

    print(f"ProtectedProcesses blocks: {len(blocks)} (written to ProtectedProcesses.txt)")
    print(f"LoggedProcesses entries: {len(items)} (written to LoggedProcesses.txt)")


if __name__ == "__main__":
    main()
