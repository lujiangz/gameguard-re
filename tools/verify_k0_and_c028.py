"""Verify K0 derivation from embedded constants and C028 key rotation from raw ciphertext.

Run:
    python tools/verify_k0_and_c028.py

Inputs:
    Embedded immediates from acdrv.sys .text RVA 0x4c960 (hardcoded constants below)
    evidence/live_payloads/raw/ggdump_3948_C028_in.bin (137 B raw C028 ciphertext from wire capture)

Output:
    evidence/crypto_verification/k0_derivation.txt
"""
import hashlib
from pathlib import Path

from Crypto.Cipher import AES

from nbs import K0, IOCTL_KEY, parse_nbs

ROOT = Path(__file__).resolve().parents[1]
RAW_C028 = ROOT / "evidence" / "live_payloads" / "raw" / "ggdump_3948_C028_in.bin"
OUT_FILE = ROOT / "evidence" / "crypto_verification" / "k0_derivation.txt"

EMBEDDED_AES_KEY = bytes.fromhex("59f2f2c063c511e7bb8b713f81efd90fec94a473304eef8570868d2fa8340d95")
EMBEDDED_CT = bytes.fromhex("b525899c3239d397990ce63f7dbcf44e59dc3bd42de83503ec8a0dbe07690f8b")


def main():
    first_keystream = AES.new(EMBEDDED_AES_KEY, AES.MODE_ECB).encrypt(b"\x00" * 16)
    k0_calc = AES.new(EMBEDDED_AES_KEY, AES.MODE_OFB, iv=b"\x00" * 16).decrypt(EMBEDDED_CT)

    raw_ct = RAW_C028.read_bytes()
    pt = AES.new(k0_calc, AES.MODE_OFB, iv=b"\x00" * 16).decrypt(raw_ct)
    outer_ok = pt[-32:] == hashlib.sha256(pt[:-32]).digest()
    inner_msg = pt[:-32]
    inner_ok = inner_msg[:32] == hashlib.sha256(inner_msg[32:]).digest()
    recs = parse_nbs(inner_msg)
    extracted_ik = next((v.hex() for t, n, v in recs if n == "ioctlKey"), None)

    # Wrong-key check: decrypting raw C028 with ioctlKey fails tag verification
    wrong_dec = AES.new(IOCTL_KEY, AES.MODE_OFB, iv=b"\x00" * 16).decrypt(raw_ct)
    wrong_key_tag_ok = wrong_dec[-32:] == hashlib.sha256(wrong_dec[:-32]).digest()

    # Round-trip re-encryption check
    re_ct = AES.new(k0_calc, AES.MODE_OFB, iv=b"\x00" * 16).encrypt(pt)
    roundtrip_ok = re_ct == raw_ct

    lines = [
        "K0 derivation and C028 bootstrap cryptographic verification",
        "",
        "1. K0 derivation (DriverEntry step 6 -> .text function 0x4c960 -> 0x1364 -> 0x138960 OFB loop, AES-NI 0x1352c0):",
        f"   Embedded key immediate (0x4c979..0x4c9d0): {EMBEDDED_AES_KEY.hex()}",
        f"   Embedded ciphertext (0x4c9d7..0x4ca08):     {EMBEDDED_CT.hex()}",
        f"   AES-256-ECB(key, 0^16) first keystream:      {first_keystream.hex()}",
        f"   Expected first keystream block:              e0091ef3558ed9a544c91238918c5d1d (match={first_keystream.hex() == 'e0091ef3558ed9a544c91238918c5d1d'})",
        f"   Computed K0 = AES-256-OFB(key, IV=0).dec(ct): {k0_calc.hex()}",
        f"   Matches documented K0:                       {k0_calc == K0}",
        "",
        "2. Raw C028 wire packet decryption with K0:",
        f"   Raw input: {RAW_C028.relative_to(ROOT).as_posix()} ({len(raw_ct)} B ciphertext)",
        f"   Raw ciphertext SHA-256: {hashlib.sha256(raw_ct).hexdigest()}",
        f"   Outer envelope tag (last 32 B == SHA-256(pt[:-32])): {outer_ok}",
        f"   Inner NBS SHA-256 (first 32 B == SHA-256(msg[32:])): {inner_ok}",
        f"   Decrypted inner message ({len(inner_msg)} B) hex: {inner_msg.hex()}",
        f"   Parsed NBS 'ioctlKey' value: {extracted_ik}",
        f"   Extracted ioctlKey equals f550...41cb: {extracted_ik == IOCTL_KEY.hex()}",
        f"   Round-trip K0 encryption reproduces exact raw ciphertext: {roundtrip_ok}",
        "",
        "3. Pre-rotation wrong-key check:",
        f"   Decrypting boot C028 with ioctlKey (before rotation) passes tag check: {wrong_key_tag_ok} (expected False -> explains fresh-boot err=31 for ioctlKey-wrapped traffic)",
    ]
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    assert k0_calc == K0 and outer_ok and inner_ok and extracted_ik == IOCTL_KEY.hex() and roundtrip_ok and not wrong_key_tag_ok
    print("K0 and C028 verification: ALL ASSERTIONS PASSED. Output written to", OUT_FILE)


if __name__ == "__main__":
    main()
