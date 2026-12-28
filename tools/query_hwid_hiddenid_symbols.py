"""Extract HiddenId and HWID related symbols and JSON field names from decrypted G-tree data.

Run:
    python tools/query_hwid_hiddenid_symbols.py

Input:
    evidence/g_maps_decrypted.json

Outputs:
    evidence/hidden_id_symbols.txt   Verified symbol lists for hidden_id, HwInfo, disk/serial helpers
    evidence/hwid_json_fields.txt    Verified JSON field names used in HWID reports and ChannelV2
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def decode_pt(pt: bytes) -> str:
    try:
        s = pt.decode("utf-8")
        if all(32 <= ord(c) < 127 for c in s):
            return s.rstrip("\x00")
    except UnicodeDecodeError:
        pass
    return ""


def main():
    data = json.loads((ROOT / "evidence" / "g_maps_decrypted.json").read_text(encoding="utf-8"))
    strings = set()
    for k in ("map1", "map2"):
        for e in data[k]:
            s = decode_pt(bytes.fromhex(e["pt_hex"]))
            if s:
                strings.add(s)

    hidden_groups = {
        "hidden_id module and parameter key": sorted(
            s for s in strings if s.startswith("HiddenId") or s.startswith("hiddenId") or s.lower().startswith("dpwhiddenid")
        ),
        "hidden_id source/header/profiling names": sorted(
            s for s in strings if s in ("hidden_id.cpp", "hidden_id.h", "hidden_id_ms")
        ),
        "HwInfo / hardware report pipeline": sorted(
            s for s in strings if "HwInfo" in s or "ReportHwInfo" in s or s == "report_hw_info"
        ),
        "Hardware scan thread orchestration": sorted(
            s for s in strings if s.startswith("CommandHwScan") or s == "ACClient::writeHwScanProfiling"
        ),
        "Disk ID sector and unmarked-space helpers": sorted(
            s for s in strings
            if s in (
                "AddIdSectorToList", "AhciReadIdSectorFromPort", "AhciReadIdSectors",
                "CreateDeviceInfoFromIdSector", "CreateDeviceInfoFromNVMeIdInfo",
                "DiskGetIdSector", "DiskGetIdSectorFromPort", "DiskGetUnmarkedSpace",
                "DiskGetNumberForSystemVolume", "DiskGetWindowsDiskLayout",
                "IdeReadIdSectorFromBus", "IdeReadIdSectors", "ParseIdSector",
                "CreateDeviceInfo", "GetStorageDeviceInfo", "CreateSerialsHashString",
                "CreatePCIFingerprint", "IsAHCIDiskSerialValid",
            )
        ),
    }

    out = ["HiddenId and HWID symbol evidence (extracted from decrypted G-tree string map)", ""]
    for title, items in hidden_groups.items():
        out.append(f"=== {title} (count={len(items)}) ===")
        out += [f"  {x}" for x in items]
        out.append("")
    (ROOT / "evidence" / "hidden_id_symbols.txt").write_text("\n".join(out) + "\n", encoding="utf-8")

    field_groups = {
        "Persistent hidden machine identifier fields": [
            "stored_disk_id", "stored_reg_id", "dhash", "dhash0", "dlen", "dlen0",
            "hw_profile_guid", "hid", "hid_string", "hidden_id_ms",
        ],
        "Hardware report container and timing fields": [
            "report_hw_info", "hw_fingerprint_ms", "hw_fill_ms", "hw_total_ms", "hw_scan_ms",
            "hw_disks_ms", "hw_pci_ms", "hw_wmi_ms", "hw_edid_ms", "hw_smbus_ms", "hw_spd_ms",
            "hw_scan_wait_ms", "hw_scan_wait",
        ],
        "CPU, BIOS, SMBIOS, UUID and asset fields": [
            "bios_uuids", "asset_tag", "cpu_caption", "cpu_count", "cpu_family", "cpu_processor_id",
            "cpu_number_of_cores", "cpu_number_of_logical_cpus", "smbios_memory_devices",
            "wmi_bios_name", "wmi_bios_sn", "wmi_board_sn", "wmi_cpu_name", "wmi_cpu_sn", "wmi_mem_sn",
            "manuf_id_code", "mem_sn", "os_serial_num", "os_install_date", "os_caption", "os_build_num",
        ],
        "Disk and storage identity fields": [
            "serials", "serial_num", "serial_number", "drives", "drives_dev", "drive_size",
            "drive_dev_id", "disk_instance", "partition_size", "root_partition", "hard_drive",
        ],
        "GPU, PCI and device identity fields": [
            "gpu_caption", "gpu_count", "gpu_drv_version", "gpu_pnp_dev_id", "gpu_video_processor",
            "pci_dev_device_id", "pci_dev_hw_id", "pci_dev_pnp_device_id", "pci_dev_vendor_id",
            "pci_dev_subsystem_id", "hardware_id", "pnp_device_id",
        ],
        "Network, gateway, Wi-Fi and LAN neighbor fields": [
            "mac", "mac_address", "gateway", "gateway_address", "gateway_ip", "adapter_gateway",
            "adapter_mac", "adapter_ip", "adapter_dns", "net_adapters", "ssid", "wifi",
            "neighbor_ip_devs", "neighbor_ip_device_count", "neighbor_ip_device_ip_addr",
            "neighbor_ip_device_mac_addr", "neighbor_ip_device_hostname", "neighbor_ip_device_vendor",
            "upnp_devices", "upnp_device_count", "upnp_device_serial_num", "upnp_device_model_name",
            "upnp_device_manuf", "bluetooth", "bluetooth_le",
        ],
        "TPM, UEFI, Secure Boot and DMA fields": [
            "tpm_present", "tpm_enabled", "tpm_activated", "tpm_status", "tpm_heuristics", "tpm_logs",
            "pcr_count", "pcr_value", "uefi", "secure_boot", "kernel_dma_protection",
            "kernel_dma_protection_error", "iommu",
        ],
        "ChannelV2 handshake JSON fields": [
            "channel_hello", "c_nonce", "s_nonce", "c_eph_pub", "s_eph_pub", "session_id", "key_id",
        ],
    }

    field_out = ["Verified JSON / parameter field names present in G-tree string map", ""]
    missing_any = []
    for title, fields in field_groups.items():
        present = [f for f in fields if f in strings]
        missing = [f for f in fields if f not in strings]
        missing_any += missing
        field_out.append(f"=== {title} (verified present: {len(present)}) ===")
        field_out.append("  " + ", ".join(present))
        if missing:
            field_out.append("  [NOT in G-tree map]: " + ", ".join(missing))
        field_out.append("")
    (ROOT / "evidence" / "hwid_json_fields.txt").write_text("\n".join(field_out) + "\n", encoding="utf-8")
    print(f"Wrote hidden_id_symbols.txt and hwid_json_fields.txt. Fields not found in map: {missing_any}")


if __name__ == "__main__":
    main()
