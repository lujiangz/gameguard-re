"""Generate SHA-256 / PE metadata inventory JSON for local binary samples.

Usage:
    python tools/collect_binary_hashes.py --file label=path/to/file [--file label2=path2 ...] --out evidence/binary_hashes.json

Vendor binaries are NOT copied into this repository. This tool only records their hashes and PE timestamps.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path


def pe_timestamp(path: Path):
    try:
        d = path.read_bytes()
        if d[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", d, 0x3C)[0]
        ts = struct.unpack_from("<I", d, pe_off + 8)[0]
        return f"0x{ts:08x}"
    except Exception:
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", action="append", default=[], help="label=path_to_binary (repeatable)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--meta-json", default=None, help="Optional JSON file mapping label -> extra metadata (role, signer, notes)")
    args = parser.parse_args()

    extra = {}
    if args.meta_json:
        extra = json.loads(Path(args.meta_json).read_text(encoding="utf-8"))

    entries = []
    for item in args.file:
        label, p = item.split("=", 1)
        path = Path(p)
        d = path.read_bytes()
        ent = {
            "label": label,
            "file_name": path.name,
            "size_bytes": len(d),
            "sha256": hashlib.sha256(d).hexdigest(),
            "pe_timestamp_utc_hex": pe_timestamp(path),
            "included_in_repo": False,
            "distribution_note": "Binary file intentionally not redistributed in this repository; hash and metadata provided for verification.",
        }
        ent.update(extra.get(label, {}))
        entries.append(ent)

    out = {
        "generated_by": "tools/collect_binary_hashes.py",
        "note": "Hashes and PE metadata of analyzed binaries. Proprietary vendor executables/drivers and large memory dumps are excluded from git tracking.",
        "entries": entries,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(entries)} binary hash entries to {out_path}")


if __name__ == "__main__":
    main()
