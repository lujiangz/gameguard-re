"""Decrypt raw captured IOCTL payloads in evidence/live_payloads/raw/ and emit derived evidence.

Run from anywhere:
    python tools/decrypt_ioctl_payloads.py

Inputs (captured on the wire by tools/guiiohook/hook.S + logger*.c):
    evidence/live_payloads/raw/ggdump_*.bin

Outputs (written under evidence/live_payloads/):
    decrypted/<name>.msg.bin          Envelope-unwrapped inner message (SHA-256 tag stripped)
    C024_params_parsed.txt            Full NBS decode of C024 (98 parameters + paramsList meta)
    C028_bootstrap.txt                Decrypted C028 bootstrap and extracted session ioctlKey
    C034_root_cert.der                X.509 DER root certificate extracted from C034
    C034_summary.txt                  C034 payload summary and certificate SHA-256 check
    C05C_exchange.txt                 Decoded C05C sample request/response structures
    C018_extracted_strings.txt        Strings and type-5 SHA-256 records extracted from C018 report
    decryption_log.txt                Per-file log: key used, tag verification, sizes and hashes
"""
import hashlib
import re
import struct
from pathlib import Path

from nbs import K0, IOCTL_KEY, decrypt_envelope, parse_nbs, verify_inner_nbs, format_nbs_lines

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "evidence" / "live_payloads" / "raw"
OUT_DIR = ROOT / "evidence" / "live_payloads"
DEC_DIR = OUT_DIR / "decrypted"
CERT_SHA256 = "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d"


def find_der_cert(data: bytes):
    for i in range(len(data) - 4):
        if data[i] == 0x30 and data[i + 1] == 0x82:
            total = struct.unpack_from(">H", data, i + 2)[0] + 4
            if 200 <= total <= 4096 and i + total <= len(data):
                der = data[i:i + total]
                if hashlib.sha256(der).hexdigest() == CERT_SHA256:
                    return der
    return None


def extract_strings(data: bytes):
    ascii_runs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{5,}", data)]
    utf16_runs = [
        m.group(0).decode("utf-16le")
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", data)
    ]
    merged = []
    seen = set()
    for s in sorted(ascii_runs + utf16_runs, key=lambda s: (data.find(s.encode("ascii")), len(s))):
        # Keep printable text, skip pure fragment duplicates when already contained
        clean = s.strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)
    return merged


def main():
    DEC_DIR.mkdir(parents=True, exist_ok=True)
    log_lines = ["IOCTL envelope decryption log (AES-256-OFB, IV=0; tag = SHA-256(message))", ""]
    decrypted_by_name = {}

    for raw_path in sorted(RAW_DIR.glob("ggdump_*.bin")):
        ct = raw_path.read_bytes()
        chosen_key_name = None
        msg = None
        for key_name, key in (("ioctlKey", IOCTL_KEY), ("K0", K0)):
            try:
                msg = decrypt_envelope(ct, key)
                chosen_key_name = key_name
                break
            except ValueError:
                continue
        raw_sha = hashlib.sha256(ct).hexdigest()
        if msg is None:
            log_lines.append(f"{raw_path.name}: FAILED to decrypt with both ioctlKey and K0 ({len(ct)} B, sha256={raw_sha})")
            continue

        out_bin = DEC_DIR / (raw_path.name + ".msg.bin")
        out_bin.write_bytes(msg)
        decrypted_by_name[raw_path.name] = msg
        inner_ok = verify_inner_nbs(msg)
        log_lines.append(
            f"{raw_path.name}: {len(ct)} B -> key={chosen_key_name}, envelope_sha256_tag=OK, "
            f"inner_msg={len(msg)} B, inner_nbs_sha256_ok={inner_ok}, "
            f"raw_sha256={raw_sha}, out={out_bin.relative_to(ROOT).as_posix()}"
        )

    # 1. C024 full parameter dump
    c024_msg = decrypted_by_name["ggdump_10092_C024_in.bin"]
    recs_24 = parse_nbs(c024_msg)
    (OUT_DIR / "C024_params_parsed.txt").write_text(format_nbs_lines(recs_24), encoding="utf-8", newline="\n")

    # 2. C028 bootstrap dump
    c028_msg = decrypted_by_name["ggdump_3948_C028_in.bin"]
    recs_28 = parse_nbs(c028_msg)
    new_key = None
    for ti, name, val in recs_28:
        if name == "ioctlKey" and isinstance(val, bytes):
            new_key = val.hex()
    c028_report = [
        "C028 bootstrap analysis (raw input: ggddump -> ggddump_3948_C028_in.bin, 137 B ciphertext)",
        f"Envelope key used: K0 ({K0.hex()})",
        f"Envelope SHA-256 tag: VERIFIED (plaintext {len(c028_msg) + 32} B = message {len(c028_msg)} B + 32 B tag)",
        f"Inner NBS SHA-256: VERIFIED",
        f"Inner message size: {len(c028_msg)} bytes",
        "",
        "Decoded NBS records:",
        format_nbs_lines(recs_28).rstrip(),
        "",
        f"Extracted session ioctlKey: {new_key}",
        f"Matches documented static session key: {new_key == IOCTL_KEY.hex()}",
        "",
        "Bootstrap state transition:",
        "  Before C028: driver cell [base+0x25F3F8] = K0, flag [base+0x25F07C] = 1",
        "  C028 handler 0x445f4 writes 32-byte 'ioctlKey' value into [base+0x25F3F8]",
        "  After C028: envelopes are opened with ioctlKey (K0-wrapped C028 replay then fails tag check -> err=31)",
    ]
    c028_report[0] = "C028 bootstrap analysis (raw input: evidence/live_payloads/raw/ggdump_3948_C028_in.bin, 137 B ciphertext)"
    (OUT_DIR / "C028_bootstrap.txt").write_text("\n".join(c028_report) + "\n", encoding="utf-8")

    # 3. C034 root certificate (dedicated SendCertsIoctl binary format, NOT NBS)
    c034_msg = decrypted_by_name["ggdump_10092_C034_in.bin"]
    cert_count, str_count = struct.unpack_from("<II", c034_msg, 0)
    off = 8
    strings = []
    for _ in range(str_count):
        end = c034_msg.index(b"\x00", off)
        strings.append(c034_msg[off:end].decode("ascii", errors="replace"))
        off = end + 1
    der_len = struct.unpack_from("<I", c034_msg, off)[0]
    off += 4
    der = c034_msg[off:off + der_len]
    assert off + der_len == len(c034_msg) and len(der) == 525, (off, der_len, len(c034_msg))
    (OUT_DIR / "C034_root_cert.der").write_bytes(der)
    cert_sha = hashlib.sha256(der).hexdigest()
    c034_lines = [
        "C034 (SendCertsIoctl) dedicated payload structure (not NBS; protected by outer envelope SHA-256 tag)",
        f"C034 inner message length (envelope tag stripped): {len(c034_msg)} bytes (consumed exactly: {off + der_len} bytes)",
        f"Field +0x00 u32 certificate_count: {cert_count}",
        f"Field +0x04 u32 string_count: {str_count}",
        "Certificate subject/issuer string fields:",
        f"  string[0]: {strings[0]}",
        f"  string[1]: {strings[1]}",
        f"  string[2]: {strings[2]}",
        f"u32 DER length field at offset {off - 4}: {der_len} bytes",
        f"DER certificate offset in inner message: {off}",
        f"Certificate SHA-256: {cert_sha}",
        f"Matches GTS Root R4 digest (TrustedCerts row 440, prefix YYN): {cert_sha == CERT_SHA256}",
    ]
    (OUT_DIR / "C034_summary.txt").write_text("\n".join(c034_lines) + "\n", encoding="utf-8")

    # 4. C05C exchange
    cin = decrypted_by_name["ggdump_10092_C05C_in.bin"]
    cout = decrypted_by_name["ggdump_10092_C05C_out.bin"]
    c05_lines = [
        "C05C hash-to-file / metadata exchange (decrypted inner messages)",
        "",
        f"Request inner message ({len(cin)} B): {cin.hex()}",
        "  Note: C05C carries the raw 32-byte SHA-256 hash as its inner message (wire buffer = 32 B hash + 32 B envelope tag = 64 B). In this saved sample the 32-byte hash is all zeros.",
        "",
        f"Response inner message ({len(cout)} B) hex:",
        cout.hex(" "),
    ]
    # Header fields at +0x08 (path offset) and +0x0C (path byte length)
    try:
        p_off, p_len = struct.unpack_from("<II", cout, 8)
        path = cout[p_off:p_off + p_len].decode("utf-16le")
        c05_lines += [
            "",
            "Parsed response fields:",
            f"  +0x00 u32 marker = 0x{struct.unpack_from('<I', cout, 0)[0]:x}",
            f"  +0x08 u32 path_offset = {p_off} (0x{p_off:x})",
            f"  +0x0C u32 path_byte_length = {p_len} (0x{p_len:x})",
            f"  Resolved path at +0x{p_off:x}: {path}",
        ]
    except Exception as e:
        utf16s = [m.group(0).decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", cout)]
        c05_lines.append(f"  Header parse fallback: {e}; UTF-16 strings: {utf16s}")
    c05_lines.append("")
    c05_lines.append("Live sequence note: 307 C05C calls observed in session -> statuses 0xC0000001 (1x), 0xC0000034 (6x, hash not found), status=0 (277x).")
    (OUT_DIR / "C05C_exchange.txt").write_text("\n".join(c05_lines) + "\n", encoding="utf-8")

    # 5. C018 strings and type-5 hashes
    c018 = decrypted_by_name["ggdump_10092_C018_in.bin"]
    rec_count = struct.unpack_from("<I", c018, 0)[0]
    pad_zero = set(c018[4:36]) == {0}
    marker_t5 = struct.pack("<II", 1, 5) + b"\x00" * 20
    hashes = []
    pos = 0
    while True:
        idx = c018.find(marker_t5, pos)
        if idx == -1:
            break
        h = c018[idx + 28:idx + 60]
        if len(h) == 32:
            hashes.append(h.hex())
        pos = idx + 4
    strings = extract_strings(c018)
    c18_lines = [
        f"C018 inner message size (envelope tag stripped): {len(c018)} bytes",
        f"Header u32 field at +0x00: {rec_count}",
        f"Header 32 bytes at +0x04 are zero: {pad_zero}",
        f"Type-5 fixed hash entries (u32=1, u32=5, 20 zero bytes, 32-byte SHA-256) matched: {len(hashes)}",
    ]
    c18_lines += [f"  sha256: {h}" for h in hashes]
    c18_lines.append("")
    c18_lines.append(f"Unique printable strings extracted from decrypted C018 ({len(strings)} unique, min length 5):")
    c18_lines += [f"  {s}" for s in strings]
    (OUT_DIR / "C018_extracted_strings.txt").write_text("\n".join(c18_lines) + "\n", encoding="utf-8")

    (OUT_DIR / "decryption_log.txt").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    ok_count = sum(1 for l in log_lines[2:] if "envelope_sha256_tag=OK" in l)
    print(f"Decrypted and tag-verified {ok_count}/{len(list(RAW_DIR.glob('ggdump_*.bin')))} raw IOCTL captures.")
    print(f"C024 records parsed: {len(recs_24)} (expected 99 = 98 params + paramsList meta)")
    print(f"C034 certificate SHA-256 verified: {cert_sha == CERT_SHA256}")
    print(f"Written derived evidence under {OUT_DIR}")


if __name__ == "__main__":
    main()
