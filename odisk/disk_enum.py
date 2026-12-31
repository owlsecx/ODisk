from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
from typing import Any, Dict, List, Tuple

from .colour_design_system import C, clr, plain, print_err, print_section
from .runtime import audit

# ═══════════════════════════════════════════════════════════════
# MODULE 1 — Disk Enumeration
# ═══════════════════════════════════════════════════════════════

PART_TYPE_MAP = {
    0x00: "Empty",
    0x05: "Extended",
    0x01: "FAT12",
    0x04: "FAT16 (small)",
    0x06: "FAT16",
    0x07: "NTFS/exFAT",
    0x0B: "FAT32 CHS",
    0x0C: "FAT32 LBA",
    0x0E: "FAT16 LBA",
    0x0F: "Extended LBA",
    0x27: "Windows Recovery",
    0x82: "Linux Swap",
    0x83: "Linux",
    0x85: "Linux Extended",
    0x8E: "Linux LVM",
    0xAF: "HFS+",
    0xA5: "FreeBSD",
    0xA6: "OpenBSD",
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
    "21686148-6449-6e6f-744e-656564454649": "BIOS Boot",
    "ca7d7ccb-63ed-4c53-861c-1742536059cc": "Linux LUKS",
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
    return raw.decode("utf-16-le", "replace").split("\x00")[0]


def _human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} EB"


def _environment() -> Dict[str, str]:
    """A packaged program changes the library path; lsblk must not get it."""
    env = {**os.environ, "LC_ALL": "C"}
    if hasattr(sys, "_MEIPASS"):
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    return env

def list_disks(show_partitions: bool = True) -> List[Dict[str, Any]]:
    print_section("Physical Disk Enumeration")
    try:
        done = subprocess.run(["lsblk", "-J", "-b", "-o", "PATH,TYPE,SIZE,MODEL,TRAN,RO,VENDOR,SERIAL,FSTYPE,MOUNTPOINT"],
                              capture_output=True, text=True, errors="replace", env=_environment(), timeout=30)
        data = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        print_err(f"lsblk failed: {e}")
        return []

    def line(cells: List[Tuple[Any, int, str]], indent: str = " ") -> None:
        # padded first, then coloured: colour codes have a length too
        print(indent + " ".join(clr(plain(text).ljust(width), tone) for text, width, tone in cells))

    def children(dev: Dict[str, Any], info: Dict[str, Any], depth: int) -> None:
        for child in dev.get("children") or []:
            path = child.get("path") or "?"
            info["partitions"].append(path)
            line([("  " * depth + f"└─ {path}", 26, C.BLUE), (_human_size(int(child.get("size") or 0)), 11, C.DIM + C.YELLOW), (child.get("type") or "", 8, C.DIM),
                  (child.get("fstype") or "—", 14, C.GRAY), (child.get("mountpoint") or "—", 1, C.DIM + C.WHITE)])
            children(child, info, depth + 1)    # LVM and encrypted volumes lie deeper

    disks: List[Dict[str, Any]] = []
    line([("DEVICE", 26, C.BOLD), ("SIZE", 11, C.BOLD), ("BUS", 8, C.BOLD), ("READ-ONLY", 10, C.BOLD), ("MODEL / FILESYSTEM", 1, C.BOLD)])
    for dev in data.get("blockdevices", []):
        path = dev.get("path") or ""
        if dev.get("type") != "disk" or re.match(r"/dev/(loop|ram|zram|sr)", path):
            continue
        read_only = str(dev.get("ro")).lower() in ("true", "1")
        size  = int(dev.get("size") or 0)
        model = (dev.get("model") or dev.get("vendor") or "Unknown").strip()
        info  = {"path": path, "size": size, "model": model, "iface": (dev.get("tran") or "?").upper(), "ro": read_only, "partitions": []}
        disks.append(info)
        line([(path, 26, C.CYAN + C.BOLD), (_human_size(size), 11, C.YELLOW), (info["iface"], 8, C.MAGENTA), ("yes" if read_only else "no", 10, C.GREEN if read_only else C.WHITE),
              (model + (f"  [{dev['fstype']}]" if dev.get("fstype") else ""), 1, C.WHITE)])
        if show_partitions:
            children(dev, info, 0)
    print()
    audit(f"Disk enumeration completed — {len(disks)} disk(s) found")
    return disks
