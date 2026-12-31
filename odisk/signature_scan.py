from __future__ import annotations

import mmap
import os
from typing import Any, Dict, List

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_section, print_warn
from .extent import LEAD, file_extent
from .progress import Progress
from .reports import save_reports
from .runtime import audit, ensure_runtime, open_evidence, scan_limit
# MODULE 8 — File Signature Scanner

# first bytes, name, how its structure is followed. Two or three known bytes
# occur everywhere by chance; only what continues like such a file counts.
SIGNATURES = (
    (b"\x7fELF", "ELF Executable", "elf"), (b"PK\x03\x04", "ZIP Archive (also DOCX, JAR, APK)", "zip"), (b"\x1f\x8b\x08", "GZIP", "gzip"), (b"BZh", "BZIP2", "bzip2"),
    (b"\xfd7zXZ\x00", "XZ", "xz"), (b"\x89PNG\r\n\x1a\n", "PNG Image", "png"), (b"\xff\xd8\xff", "JPEG Image", "jpeg"), (b"GIF87a", "GIF Image", "gif"), (b"GIF89a", "GIF Image", "gif"),
    (b"%PDF-", "PDF Document", "pdf"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MS OLE2 (doc/xls/ppt)", "ole"), (b"RIFF", "RIFF (WAV/AVI/WebP)", "riff"), (b"fLaC", "FLAC Audio", "flac"),
    (b"ID3", "MP3 (ID3 tag)", "mp3"), (b"OggS", "OGG Audio", "ogg"), (b"SQLite format 3\x00", "SQLite Database", "sqlite"), (b"Rar!\x1a\x07", "RAR Archive", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", "7z"), (b"\xce\xfa\xed\xfe", "Mach-O (macOS Binary)", "macho"), (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit", "macho"),
    (b"MZ", "PE/DOS Executable (Windows)", "pe"), (b"ustar", "TAR Archive", "tar"), (b"regf", "Windows Registry Hive", "hive"), (b"#!/", "Script (shebang)", "text"),
    (b"<html", "HTML Document", "html"), (b"<HTML", "HTML Document", "html"), (b"-----BEGIN ", "PEM Key or Certificate", "pem"),
)

# structures of a disk: they lie at the start of a sector
SECTOR_SIGNATURES = (
    (0, b"EFI PART", "GPT Header"), (0, b"LUKS\xba\xbe", "LUKS Encrypted"), (3, b"NTFS    ", "NTFS Boot Sector"), (3, b"EXFAT   ", "exFAT Boot Sector"), (0x52, b"FAT32   ", "FAT32 Boot Sector"),
    (0x36, b"FAT16   ", "FAT16 Boot Sector"), (0, b"XFSB", "XFS Superblock"), (0x200, b"LABELONE", "LVM Physical Volume"),
)

def find_signatures(data: Any, limit: int) -> List[Dict[str, Any]]:
    """Files and disk structures that start before limit."""
    found: List[Dict[str, Any]] = []
    with Progress("Signatures", limit * (len(SIGNATURES) + len(SECTOR_SIGNATURES))) as bar:
        for magic, name, kind in SIGNATURES:
            pos = 0
            while True:
                at = data.find(magic, pos, limit)
                if at < 0:
                    break
                start = at - LEAD.get(kind, 0)
                pos   = at + 1
                size  = file_extent(data, start, kind)
                if size:
                    found.append({"offset": start, "type": name, "size": size[0], "complete": size[1]})
            bar.add(limit)
        for shift, magic, name in SECTOR_SIGNATURES:
            pos = 0
            while True:
                at = data.find(magic, pos, limit)
                if at < 0:
                    break
                pos = at + 1
                if at >= shift and (at - shift) % 512 == 0:
                    found.append({"offset": at - shift, "type": name, "size": None, "complete": True})
            bar.add(limit)
    return sorted(found, key=lambda x: (x["offset"], x["type"]))

def scan_signatures(device_path: str):
    ensure_runtime()
    print_section(f"File Signature Scanner — {os.path.basename(device_path)}")
    try:
        limit, size = scan_limit(device_path)
        if not size:
            print_warn("The file is empty.")
            return
        print_info(f"Looking for {len(SIGNATURES) + len(SECTOR_SIGNATURES)} kinds of files and disk structures")
        with open_evidence(device_path) as f, mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ) as data:
            findings = find_signatures(data, limit)
    except KeyboardInterrupt:
        print_warn("\nScan cancelled by operator.")
        return
    except (OSError, ValueError) as e:
        print_err(f"Scan error: {e}")
        return

    print()
    print_kv("Found", str(len(findings)))
    if not findings:
        print_warn("No known file in the scanned part.")
        return
    print(hr("─", C.DIM))
    for x in findings[:200]:
        size_text = "" if x["size"] is None else f"{x['size']:,} bytes" + ("" if x["complete"] else ", cut or damaged")
        print(f"  {clr('0x%012x' % x['offset'], C.MAGENTA)}  {clr(x['type'].ljust(36), C.CYAN)}  {clr(size_text, C.DIM)}")
    if len(findings) > 200:
        print_info(f"... and {len(findings) - 200} more (the report has all)")
    print(hr("─", C.DIM))
    audit(f"Signature scan on {device_path}: {len(findings)} found")
    if input(clr("\n[?] Save results to file? (y/N): ", C.YELLOW)).strip().lower() in ("y", "yes"):
        save_reports("sigscan", device_path, {"scanned_bytes": limit, "size_bytes": size, "findings": findings},
                     f"Scanned: {limit} of {size} bytes\n" + "".join(f"0x{x['offset']:012x}  {x['type']:<36}  {'' if x['size'] is None else x['size']}{'' if x['complete'] else '  cut or damaged'}\n" for x in findings))
