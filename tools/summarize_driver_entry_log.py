"""Extract key DriverEntry run20 evidence lines from emu_vA_utf8.log and verify 22/22 records.

Run:
    python tools/summarize_driver_entry_log.py

Input:
    evidence/driver_entry_emulation/emu_vA_utf8.log  (UTF-8 conversion of tools/emu_vA.py run20 log)

Output:
    evidence/driver_entry_emulation/run20_summary.txt
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG_FILE = ROOT / "evidence" / "driver_entry_emulation" / "emu_vA_utf8.log"
OUT_FILE = ROOT / "evidence" / "driver_entry_emulation" / "run20_summary.txt"

# Reference 22 record RVAs recorded from real boot core ggcore_boot_k0.elf during analysis
REFERENCE_BOOT_CORE_RVAS = [
    0x25b1f0, 0x25b1d0, 0x25b190, 0x25b1b0,
    0x25af30, 0x25b210, 0x250c38, 0x250c78,
    0x250c18, 0x25b450, 0x250c58, 0x250ad0,
    0x25b250, 0x25b010, 0x25aff0, 0x25adb0,
    0x25adf0, 0x25ae90, 0x25add0, 0x25aeb0,
    0x25ae30, 0x25b3d0,
]


def clean_line(s: str) -> str:
    for cut in ("brief=",):
        if cut in s:
            s = s.split(cut)[0].strip()
    return s[:240]


def main():
    lines = LOG_FILE.read_text(encoding="utf-8").splitlines()

    picked = {
        "k0_writes": [],
        "anti_debug_or_ob": [],
        "callbacks": [],
        "handle_test": [],
        "final": [],
    }
    emu_recs = {}
    rec_count = None
    flag_val = None
    k0_cell = None
    rax_at_end = None

    for s in lines:
        if "MODBASE" in s:
            continue
        if "*** WRITE TARGET" in s and ("0x25f3f8" in s or "0x25f400" in s or "0x25f408" in s or "0x25f410" in s):
            picked["k0_writes"].append(clean_line(s))
        if "ObGetFilterVersion" in s and "0x100" in s:
            picked["anti_debug_or_ob"].append(clean_line(s))
        if s.strip().startswith("ObRegisterCallbacks reg=") or (
            s.strip().startswith("PsSet") and " -> 0" in s
        ):
            picked["callbacks"].append(clean_line(s))
        if (
            "ExEnumHandleTable" in s
            or "ZwQueryObject" in s
        ) and ("ctxdata" in s or "grant=" in s):
            picked["handle_test"].append(clean_line(s))
        if s.startswith("=== RECORDS at end"):
            rec_count = int(s.split("count=")[1].split()[0])
            flag_val = int(s.split("flag[0x25f07c]=")[1].rstrip(" ]="))
        elif s.startswith("REC[") and "rva=" in s:
            idx = int(s.split("]")[0].split("[")[1])
            rva = int(s.split("rva=")[1].strip(), 16)
            emu_recs[idx] = rva
        elif s.startswith("K0 cell:"):
            k0_cell = s.split("K0 cell:")[1].strip()
        elif s.startswith("done elapsed="):
            picked["final"].append(clean_line(s))
            rax_at_end = int(s.split("rax=")[1].split()[0], 16)

    emu_list = [emu_recs[i] for i in sorted(emu_recs)]
    matches = sum(1 for a, b in zip(emu_list, REFERENCE_BOOT_CORE_RVAS) if a == b)
    all_match = (len(emu_list) == 22 and emu_list == REFERENCE_BOOT_CORE_RVAS)

    out = [
        "DriverEntry Unicorn x64 emulation summary (emu_vA.py, run recorded in emu_vA_utf8.log)",
        "Script location in repo: tools/emu_vA.py",
        "Log source: evidence/driver_entry_emulation/emu_vA_utf8.log (UTF-8 conversion of UTF-16LE emu_vA.log)",
        "Note: requires original lab binary/core inputs to re-run full emulation; this summary parses the recorded run log.",
        "",
        "=== Return status and final cell values (parsed from log) ===",
        f"Exit sentinel and rax at end (from 'done elapsed' line): rax={rax_at_end:#x} (STATUS_SUCCESS={rax_at_end == 0})",
        f"Record counter (base+0x25e070): {rec_count}",
        f"Key flag byte flag[0x25f07c]: {flag_val}",
        f"K0 cell (base+0x25f3f8): {k0_cell}",
        "",
        "=== 22/22 boot record comparison ===",
        f"Emulated record count: {len(emu_list)}; reference real boot-core records: {len(REFERENCE_BOOT_CORE_RVAS)}",
        f"Matched indices: {matches}/22",
        f"Exact sequence match: {all_match}",
        "",
    ]

    sections = [
        ("K0 writes to [base+0x25f3f8] during DriverEntry (write-watch hook lines)", "k0_writes"),
        ("ObGetFilterVersion gate", "anti_debug_or_ob"),
        ("Registered Ob/Ps callbacks (logged API lines)", "callbacks"),
        ("Active two-pass handle-table integrity test (ExEnumHandleTable + ZwQueryObject)", "handle_test"),
        ("Final emulated REC[0..21] records", None),
    ]
    for title, key in sections:
        out.append(f"=== {title} ===")
        if key is None:
            for i, rva in enumerate(emu_list):
                ref = REFERENCE_BOOT_CORE_RVAS[i] if i < len(REFERENCE_BOOT_CORE_RVAS) else None
                ok = (rva == ref)
                out.append(f"  REC[{i:2d}] emulated=0x{rva:x}  boot_core_ref=0x{ref:x}  match={ok}")
        else:
            out += [f"  {l}" for l in picked[key]]
        out.append("")

    OUT_FILE.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"run20_summary.txt written: records={len(emu_list)}, 22/22 match={all_match}, rax=0x{rax_at_end:x}, K0={k0_cell}")
    assert all_match and rax_at_end == 0 and flag_val == 1


if __name__ == "__main__":
    main()
