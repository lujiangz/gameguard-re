"""Convert evidence/g_maps_decrypted.json into a flat text view and summary statistics.

Run:
    python tools/export_gmaps_strings.py

Input:
    evidence/g_maps_decrypted.json   (produced from VM core dump by tools/decrypt_g_maps.py)

Outputs:
    evidence/g_maps_strings.txt      One line per decoded entry: "<map>\t<string>" (escaped newlines)
    evidence/g_maps_summary.json     Entry counts and symbol-family counts computed from the data
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / "evidence" / "g_maps_decrypted.json"


def decode_pt(pt: bytes) -> str:
    # Match heuristic used by decrypt_g_maps.py for UTF-16LE strings
    if len(pt) >= 2 and pt[1::2].count(0) > len(pt) // 4:
        try:
            return pt.decode("utf-16le").rstrip("\x00")
        except UnicodeDecodeError:
            pass
    try:
        s = pt.decode("utf-8")
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
            return s.rstrip("\x00")
    except UnicodeDecodeError:
        pass
    return pt.hex()


def main():
    data = json.loads(IN_JSON.read_text(encoding="utf-8"))
    lines = []
    all_strings = []
    per_map = {}
    for map_name in ("map1", "map2"):
        entries = data[map_name]
        per_map[map_name] = len(entries)
        for e in entries:
            s = decode_pt(bytes.fromhex(e["pt_hex"]))
            all_strings.append(s)
            escaped = s.replace("\r", "\\r").replace("\n", "\\n").replace("\x00", "")
            lines.append(f"{map_name}\t{escaped}")

    out_txt = ROOT / "evidence" / "g_maps_strings.txt"
    out_txt.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    uniq = set(all_strings)
    families = {
        "MF* (module filter / minifilter)": sorted(x for x in uniq if x.startswith("MF")),
        "DataFlow* (telemetry queues)": sorted(x for x in uniq if x.startswith("DataFlow")),
        "GameProt* (process protection)": sorted(x for x in uniq if x.startswith("GameProt")),
        "ACClient::Send* (telemetry messages)": sorted(x for x in uniq if x.startswith("ACClient::Send")),
        "HandleMasterCommand* (server commands)": sorted(x for x in uniq if x.startswith("HandleMasterCommand")),
        "CliCmdAdd* (kernel-to-GUI commands)": sorted(x for x in uniq if x.startswith("CliCmdAdd")),
        "HiddenId* / hidden_id (persistent hidden ID)": sorted(x for x in uniq if "hiddenid" in x.lower() or "hidden_id" in x.lower()),
        "ChannelV2*": sorted(x for x in uniq if x.startswith("ChannelV2")),
    }
    summary = {
        "source": "evidence/g_maps_decrypted.json",
        "generated_by": "tools/export_gmaps_strings.py",
        "map_entry_counts": per_map,
        "total_entries": len(all_strings),
        "unique_strings": len(uniq),
        "families": {k: {"count": len(v), "items": v} for k, v in families.items()},
    }
    (ROOT / "evidence" / "g_maps_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(lines)} lines to {out_txt.name} (map1={per_map['map1']}, map2={per_map['map2']})")
    for k, v in families.items():
        print(f"  {k}: {len(v)}")


if __name__ == "__main__":
    main()
