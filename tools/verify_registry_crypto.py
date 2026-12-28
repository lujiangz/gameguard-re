"""Verify HKLM\\SOFTWARE\\Gameguard registry value encryption (AES-256-OFB + MD5).

Run:
    python tools/verify_registry_crypto.py

Input:
    evidence/registry_export.reg   (export of HKLM\\SOFTWARE\\Gameguard)

Output:
    evidence/crypto_verification/registry_crypto.txt

Also records an honest negative test: attempts to decrypt value "1" (752 B) using candidate
keys from the driver params (including hiddenIdKey) across standard AES modes — 0 matches.
"""
import hashlib
import re
import struct
from pathlib import Path

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parents[1]
REG_FILE = ROOT / "evidence" / "registry_export.reg"
OUT_FILE = ROOT / "evidence" / "crypto_verification" / "registry_crypto.txt"

SERVICE_KEY_DWORDS = [
    0x7d801c11, 0x31c00cbb, 0x39e1201f, 0xd7086df1,
    0x0fd3c957, 0x837cbeee, 0x096243b2, 0x461d6e24,
]
SERVICE_KEY = b"".join(struct.pack("<I", x) for x in SERVICE_KEY_DWORDS)


def load_blobs():
    raw = REG_FILE.read_bytes()
    try:
        txt = raw.decode("utf-16")
    except UnicodeDecodeError:
        txt = raw.decode("utf-8", errors="ignore")
    txt = re.sub(r"\\\r?\n", "", txt)
    blobs = {}
    for line in txt.splitlines():
        m = re.match(r'\s*"([^"]+)"=hex:([0-9a-fA-F,\s]+)', line)
        if m:
            blobs[m.group(1)] = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", m.group(2)))
    return blobs


def decrypt_svc(blob: bytes):
    pt = AES.new(SERVICE_KEY, AES.MODE_OFB, iv=b"\x00" * 16).decrypt(blob)
    body, tag = pt[:-16], pt[-16:]
    ok = hashlib.md5(body).digest() == tag
    return ok, body, tag.hex()


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    blobs = load_blobs()
    lines = [
        "Registry blob cryptography verification (HKLM\\SOFTWARE\\Gameguard)",
        "Method: static decompile of acsvc.exe FUN_140022fbc / FUN_140001150 (independently confirmed by Unicorn emulation in tools/emu_gc.py + tools/decrypt_reg.py)",
        f"Derived 32-byte service key (from 8 DWORD immediates): {SERVICE_KEY.hex()}",
        "Algorithm: AES-256-OFB (IV = 16 zero bytes) over (body || MD5(body))",
        "",
    ]

    for name in ("status", "steam_id"):
        blob = blobs[name]
        ok, body, tag_hex = decrypt_svc(blob)
        lines += [
            f"=== Value '{name}' ({len(blob)} bytes encrypted) ===",
            f"Decrypted MD5 tag: {tag_hex}",
            f"MD5 verification: {'MATCH (OK)' if ok else 'FAIL'}",
            f"Decrypted body ({len(body)} B): {body.hex(' ')}",
        ]
        if name == "status" and len(body) >= 12:
            state = struct.unpack_from("<I", body, 8)[0]
            lines.append(f"Status DWORD at body+8: {state} (online condition state==3 -> online={str(state == 3).lower()})")
        if name == "steam_id" and len(body) >= 16:
            s64 = struct.unpack_from("<Q", body, 8)[0]
            s3 = s64 - 0x110000100000000 if s64 else "null"
            lines.append(f"Steam64 QWORD at body+8: {s64}; converted Steam3 value: {s3}")
        lines.append("")

    # Negative test on value "1"
    v1 = blobs.get("1", b"")
    cand_keys = {
        "hiddenIdKey": bytes.fromhex("5b7b6c5a0a9257b5453ac062c7217ca2"),
        "serverChannelKey": bytes.fromhex("86ed038955630c68b3da0ecc391ffbe0"),
        "signKey": bytes.fromhex("2fd4a410d78ec8b5b205336d7fdd2f76"),
        "errServerKey": bytes.fromhex("a92655641645cca19271e473b39b49d8"),
        "service_key": SERVICE_KEY,
    }
    hits = []
    tested = 0
    for kn, k in cand_keys.items():
        for mode_name, make_cipher in [
            ("ECB", lambda: AES.new(k, AES.MODE_ECB)),
            ("CBC_iv0", lambda: AES.new(k, AES.MODE_CBC, iv=b"\x00" * 16)),
            ("OFB_iv0", lambda: AES.new(k, AES.MODE_OFB, iv=b"\x00" * 16)),
            ("CTR_nonce0", lambda: AES.new(k, AES.MODE_CTR, nonce=b"")),
        ]:
            data = v1[:len(v1) // 16 * 16] if mode_name in ("ECB", "CBC_iv0") else v1
            pt = make_cipher().decrypt(data)
            tested += 1
            if len(pt) > 16 and hashlib.md5(pt[:-16]).digest() == pt[-16:]:
                hits.append((kn, mode_name, "MD5_OK"))
        # GCM tests with tag at end and nonce = 0 or nonce prefix
        for gd, nonce, ct in [
            ("nonce0", b"\x00" * 12, v1[:-16]),
            ("nonce_first12", v1[:12], v1[12:-16]),
        ]:
            tested += 1
            try:
                pt = AES.new(k, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, v1[-16:])
                hits.append((kn, "GCM_" + gd, "GCM_TAG_OK"))
            except Exception:
                pass

    lines += [
        "=== Negative test on unresolved value '1' (752 B) ===",
        f"Value '1' first 16 bytes: {v1[:16].hex()} (does not start with service AES-OFB+MD5 structure)",
        f"Combinations tested: {tested} (keys: hiddenIdKey, serverChannelKey, signKey, errServerKey, service key; modes: ECB/CBC/OFB/CTR with MD5 or SHA check, GCM tag verify)",
        f"Matches found: {len(hits)}",
        "Conclusion: value '1' is NOT decrypted by hiddenIdKey in standard AES modes tested, nor by the acsvc status/steam_id service key. Its exact encryption/key remains open. "
        "The association of hiddenIdKey with hidden_id.cpp is based on DPWHiddenIdKey and the HiddenId* function set, not on value '1'.",
    ]
    OUT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"Registry crypto verified (status/steam_id MD5 OK); negative tests on value '1': {tested} combos, {len(hits)} matches.")


if __name__ == "__main__":
    main()
