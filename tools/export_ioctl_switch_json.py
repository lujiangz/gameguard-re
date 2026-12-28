"""Export simulated IOCTL switch tables from .pkl ground-truth data to readable JSON.

Run:
    python tools/export_ioctl_switch_json.py

Inputs:
    evidence/newdrv_ioctl_handlers.pkl   (produced by tools/newdrv_switch_map.py)
    evidence/olddrv_ioctl_handlers.pkl   (produced by tools/olddrv_ioctl_map.py)

Outputs:
    evidence/ioctl_switch_45.json        Current driver 45 valid IOCTL codes and handler RVAs
    evidence/olddrv_ioctl_switch.json    Previous build IOCTL switch entries
"""
import hashlib
import json
import pickle
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    new_pkl = EV / "newdrv_ioctl_handlers.pkl"
    d = pickle.loads(new_pkl.read_bytes())
    default_handler = 0xBA8A0
    valid = {k: v for k, v in d.items() if v != default_handler}
    assert len(valid) == 45, f"Expected 45 valid IOCTL codes, got {len(valid)}"

    new_json = {
        "driver_sha256": "5f46346382ae84116f419ceb293532b86528ea91f188a18461fbb2fd3d133bbe",
        "generated_by": "tools/newdrv_switch_map.py (simulated switch tree at RVA 0x0b9611)",
        "exported_by": "tools/export_ioctl_switch_json.py",
        "source_pickle_sha256": sha256_file(new_pkl),
        "dispatcher_rva": "0xb9474",
        "default_reject_handler_rva": hex(default_handler),
        "total_switch_slots_in_map": len(d),
        "valid_ioctl_count": len(valid),
        "handlers": {
            f"0x{code:04X}": {"handler_rva": f"0x{rva:x}"}
            for code, rva in sorted(valid.items())
        },
    }
    (EV / "ioctl_switch_45.json").write_text(json.dumps(new_json, indent=2) + "\n", encoding="utf-8")

    old_pkl = EV / "olddrv_ioctl_handlers.pkl"
    od = pickle.loads(old_pkl.read_bytes())
    old_json = {
        "driver_sha256": "798ae4972e0b65a09db6b3c2b3f5fcfa3f55213fad077fe70f67d60a35cf72f1",
        "generated_by": "tools/olddrv_ioctl_map.py",
        "exported_by": "tools/export_ioctl_switch_json.py",
        "source_pickle_sha256": sha256_file(old_pkl),
        "entry_count": len(od),
        "raw_switch_map_keys_to_handler_hex": {
            f"{k:#x}": f"{v:#x}" for k, v in sorted(od.items())
        },
    }
    (EV / "olddrv_ioctl_switch.json").write_text(json.dumps(old_json, indent=2) + "\n", encoding="utf-8")
    print(f"Exported ioctl_switch_45.json ({len(valid)} valid codes) and olddrv_ioctl_switch.json ({len(od)} entries).")


if __name__ == "__main__":
    main()
