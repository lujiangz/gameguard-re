"""Decrypt the 15 named config blobs from the live GUI C078 IOCTL capture.

Run:
    python tools/extract_gui_config_blobs.py

Input:
    evidence/live_payloads/raw/ggdump_10092_C078_in.bin  (GUI C078, 31793 B wire ciphertext)

Outputs:
    evidence/config_blobs/live_c078_extracted/<BlobName>.txt  (decrypted lists)
    evidence/config_blobs/live_c078_extracted/SignFilters_summary.txt
    evidence/config_blobs/live_c078_extracted/comparison_with_core.txt

Cross-checks decrypted lists against evidence/config_blobs/core_extracted/ (which were
independently extracted from VM memory cores via tools/gg_extract_full.py).
"""
import re
from pathlib import Path

from nbs import IOCTL_KEY, decrypt_envelope, parse_nbs, aes_ofb

ROOT = Path(__file__).resolve().parents[1]
RAW_GUI_C078 = ROOT / "evidence" / "live_payloads" / "raw" / "ggdump_10092_C078_in.bin"
OUT_DIR = ROOT / "evidence" / "config_blobs" / "live_c078_extracted"
CORE_DIR = ROOT / "evidence" / "config_blobs" / "core_extracted"


def split_utf16_items(pt: bytes):
    try:
        t = pt.decode("utf-16le")
    except UnicodeDecodeError:
        return None
    ratio = sum(1 for ch in t if ch == "\x00" or ch in "\r\n\t" or 32 <= ord(ch) < 127) / max(1, len(t))
    if ratio < 0.98:
        return None
    parts = []
    for chunk in re.split(r"[\x00\r\n]+", t):
        s = chunk.strip("\x01")
        if s != "":
            parts.append(s)
    return parts


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    msg = decrypt_envelope(RAW_GUI_C078.read_bytes(), IOCTL_KEY)
    recs = parse_nbs(msg)
    kv = {name: val for _, name, val in recs}
    names = kv["BlobNamesList"].split(";")
    key = kv["BlobDecryptKey"]
    assert len(key) == 32 and len(names) == 15

    summary = [
        "Live GUI C078 named-blob extraction summary",
        f"Source: evidence/live_payloads/raw/{RAW_GUI_C078.name} ({RAW_GUI_C078.stat().st_size} B wire ciphertext)",
        f"Decrypted NBS message: {len(msg)} B; records: {len(recs)} (1 BlobNamesList + 15 blobs + 1 BlobDecryptKey)",
        f"BlobDecryptKey: {key.hex()}",
        f"BlobNamesList (15 names): {kv['BlobNamesList']}",
        "",
        f"{'Blob':<20s} {'Enc B':>8s} {'Dec B':>8s} {'Items':>6s}  Core cross-check",
        "-" * 72,
    ]

    for name in names:
        ct = kv[name]
        pt = aes_ofb(ct, key)
        items = split_utf16_items(pt)
        if name in ("SignFiltersSend", "SignFiltersNotSend"):
            # Binary filter records; extract embedded strings cleanly
            wstrs = [m.group(0).decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", pt)]
            astrs = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{5,}", pt)]
            sf_lines = [
                f"{name} ({len(ct)} B ciphertext -> {len(pt)} B plaintext)",
                f"Packet BlobDecryptKey: {key.hex()}",
                "UTF-16LE strings found:",
            ] + [f"  - {s}" for s in wstrs] + [
                "",
                "ASCII strings found (e.g. numeric/status patterns):",
            ] + [f"  - {s}" for s in astrs]
            (OUT_DIR / f"{name}_strings.txt").write_text("\n".join(sf_lines) + "\n", encoding="utf-8")
            summary.append(f"{name:<20s} {len(ct):>8d} {len(pt):>8d} {len(wstrs):>6d}  binary filter records -> {name}_strings.txt")
            continue

        if items is None:
            (OUT_DIR / f"{name}.bin").write_bytes(pt)
            summary.append(f"{name:<20s} {len(ct):>8d} {len(pt):>8d} {'?':>6s}  binary -> {name}.bin")
            continue

        out_txt = OUT_DIR / f"{name}.txt"
        out_txt.write_text("\n".join(items) + ("\n" if items else ""), encoding="utf-8", newline="\n")

        # Cross-check with core-extracted file (if core file non-empty)
        core_file = CORE_DIR / f"{name}.txt"
        check_str = "no core reference"
        if core_file.exists():
            core_items = [l for l in core_file.read_text(encoding="utf-8").splitlines() if l != ""]
            if items == core_items:
                check_str = f"MATCH (exact {len(items)} items)" if items else "MATCH (both empty)"
            elif sorted(items) == sorted(core_items):
                check_str = f"MATCH_SET (same {len(items)} items, different order)"
            else:
                check_str = f"DIFF (core={len(core_items)}, live={len(items)})"
        summary.append(f"{name:<20s} {len(ct):>8d} {len(pt):>8d} {len(items):>6d}  {check_str}")

    summary += [
        "",
        "Note on TrustedCerts:",
        "  The live C078 captured here carries 15 non-TrustedCerts lists. A second C078 wave (~51.8 KB in live logs)",
        "  delivers TrustedCerts (BlobNamesList=TrustedCerts observed in cores). TrustedCerts.txt in core_extracted/",
        "  was extracted independently from VM core dumps by tools/gg_extract_full.py.",
    ]
    (OUT_DIR / "comparison_with_core.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary[:9]))
    print(f"Written {len(list(OUT_DIR.glob('*.txt')))} files to {OUT_DIR}")


if __name__ == "__main__":
    main()
