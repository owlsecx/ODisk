from __future__ import annotations

import json
import struct
import subprocess

from .colour_design_system import C, clr, print_err, print_section
from .runtime import audit

# ═══════════════════════════════════════════════════════════════
# MODULE 1 — Disk Enumeration
# ═══════════════════════════════════════════════════════════════

PART_TYPE_MAP = {
    0x00: "Empty",
    0x05: "Extended",
    0x07: "NTFS/exFAT",
    0x0B: "FAT32 CHS",
    0x0C: "FAT32 LBA",
    0x0E: "FAT16 LBA",
    0x82: "Linux Swap",
    0x83: "Linux",
    0x85: "Linux Extended",
    0x8E: "Linux LVM",
    0xAF: "HFS+",
    0xBE: "Solaris Boot",
    0xBF: "Solaris",
    0xEE: "GPT Protective",
    0xEF: "EFI System",
    0xFB: "VMware VMFS",
    0xFD: "Linux RAID",
}

GPT_GUID_MAP = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System Partition",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux Filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux Swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux /home",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709": "Linux x86-64 root",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "55465300-0000-11aa-aa11-00306543ecac": "Apple UFS",
    "426f6f74-0000-11aa-aa11-00306543ecac": "Apple Boot",
    "6a85cf4d-1dd2-11b2-99a6-080020736631": "Solaris Root",
}


def bytes_to_guid(raw: bytes) -> str:
    if len(raw) < 16:
        return "?"
    p1 = struct.unpack_from("<IHH", raw, 0)
    p2 = raw[8:10].hex()
    p3 = raw[10:16].hex()
    return f"{p1[0]:08x}-{p1[1]:04x}-{p1[2]:04x}-{p2}-{p3}"


def parse_utf16le(raw: bytes) -> str:
    try:
        return raw.decode("utf-16-le").rstrip("\x00")
    except:
        return "?"


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} EB"


def list_disks(show_partitions: bool = True):
    print_section("Physical Disk Enumeration")
    try:
        result = subprocess.check_output(
            ["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,MODEL,TRAN,RO,VENDOR,SERIAL,FSTYPE,MOUNTPOINT"],
            text=True, stderr=subprocess.DEVNULL,
        )
        data = json.loads(result)
    except Exception as e:
        print_err(f"lsblk failed: {e}")
        return []

    disks = []
    fmt_disk  = " {:<14} {:<12} {:<10} {:<22} {:<8} {:<6}"
    fmt_part  = "   {:<14} {:<12} {:<10} {:<22} {:<8} {:<6}"
    hdr_line  = fmt_disk.format("DEVICE", "SIZE", "IF/BUS", "MODEL", "RO", "FSTYPE")
    print(clr(hdr_line, C.BOLD + C.WHITE))
    print(clr(" " + "─" * (len(hdr_line) - 1), C.DIM))

    for dev in data.get("blockdevices", []):
        if dev.get("type") != "disk":
            continue
        name = dev.get("name", "")
        if any(name.startswith(x) for x in ("loop", "ram", "zram", "sr")):
            continue

        ro      = clr("YES", C.RED) if dev.get("ro") else clr("no", C.GREEN)
        iface   = (dev.get("tran") or "?").upper()
        model   = (dev.get("model") or dev.get("vendor") or "Unknown").strip()[:21]
        size_b  = int(dev.get("size") or 0)
        size_hr = _human_size(size_b)
        fstype  = (dev.get("fstype") or "—")[:10]
        path    = f"/dev/{name}"

        disk_info = {
            "path": path, "size": size_b, "model": model,
            "iface": iface, "ro": bool(dev.get("ro")),
            "partitions": [],
        }
        disks.append(disk_info)

        print(fmt_disk.format(
            clr(path, C.CYAN + C.BOLD),
            clr(size_hr, C.YELLOW),
            clr(iface, C.MAGENTA),
            clr(model, C.WHITE),
            ro,
            clr(fstype, C.GRAY),
        ))

        if show_partitions:
            for child in dev.get("children", []):
                pname   = child.get("name", "")
                ptype   = child.get("type", "")
                psize_b = int(child.get("size") or 0)
                pfs     = (child.get("fstype") or "—")[:10]
                pmount  = (child.get("mountpoint") or "")[:15]
                ppath   = f"/dev/{pname}"
                disk_info["partitions"].append(ppath)
                pfmt    = fmt_part.format(
                    clr(f"└─ {ppath}", C.BLUE),
                    clr(_human_size(psize_b), C.DIM + C.YELLOW),
                    clr(ptype, C.DIM),
                    clr(pmount or "—", C.DIM + C.WHITE),
                    clr("", C.RESET),
                    clr(pfs, C.GRAY),
                )
                print(pfmt)

    print()
    audit(f"Disk enumeration completed — {len(disks)} disk(s) found")
    return disks
