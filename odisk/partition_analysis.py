from __future__ import annotations

import os
import struct
import zlib
from typing import Any, Dict, List, Optional, Tuple

from .colour_design_system import (
    C, clr, plain, print_err, print_info, print_kv, print_ok, print_section, print_warn,
)
from .disk_enum import (
    GPT_GUID_MAP, PART_TYPE_MAP, _human_size, bytes_to_guid, parse_utf16le,
)
from .reports import save_reports
from .runtime import audit, ensure_runtime, evidence_size, open_evidence
# MODULE 3 — MBR / GPT Deep Analysis
# ═══════════════════════════════════════════════════════════════


_STARTS = (
    (0, b"EFI PART", "GPT header"), (0, b"\x7fELF", "ELF executable header"), (0, b"PK\x03\x04", "ZIP / JAR / APK / DOCX archive"), (0, b"PK\x05\x06", "empty ZIP archive"),
    (0, b"\x1f\x8b\x08", "GZIP compressed data"), (0, b"%PDF", "PDF document"), (0, b"\x89PNG\r\n\x1a\n", "PNG image"), (0, b"\xff\xd8\xff", "JPEG image"),
    (0, b"LUKS\xba\xbe", "LUKS encrypted volume"), (0, b"XFSB", "XFS volume"), (3, b"NTFS    ", "NTFS boot sector"), (3, b"EXFAT   ", "exFAT boot sector"),
    (0x52, b"FAT32   ", "FAT32 boot sector"), (0x36, b"FAT16   ", "FAT16 boot sector"), (0x36, b"FAT12   ", "FAT12 boot sector"),
)

def basic_partition_analysis(data: bytes, offset: int = 0):
    """Quick inline analysis (called after hex dumps)."""
    print(clr("\n  [ Quick Signature Check ]", C.MAGENTA + C.BOLD))
    found = [name for at, magic, name in _STARTS if data[at:at + len(magic)] == magic]
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        found.append("boot signature 55 AA at the end of the sector")
    for name in found:
        print_ok(name)
    if not found:
        print_info("nothing known at the start of these bytes")

def boot_sector_of(sector0: bytes) -> str:
    """Name of the file system whose boot sector this is; it has no partition table."""
    return next((name.split()[0] for at, magic, name in _STARTS if "boot sector" in name and sector0[at:at + len(magic)] == magic), "")

def deep_partition_analysis(device_path: str):
    ensure_runtime()
    print_section(f"Deep MBR/GPT Analysis — {os.path.basename(device_path)}")
    try:
        rec = partition_record(device_path)
    except (OSError, ValueError) as e:
        print_err(f"Read error: {e}")
        return
    if rec.get("error"):
        print_err(rec["error"])
        return
    print(clr("\n  ══ MBR SECTOR ══", C.MAGENTA + C.BOLD))
    if rec["boot_sector_of"]:
        print_warn(f"This is the boot sector of a {rec['boot_sector_of']} volume: it has no partition table")
    elif rec["mbr_signature"]:
        print_ok("Boot signature 55 AA found")
    else:
        print_warn("No 55 AA signature → no MBR, or damaged")
    print_kv("Non-zero bytes in bootstrap", f"{rec['bootstrap_nonzero']} of 446")
    print_kv("Sector size", f"{rec['sector_size']} bytes")
    if rec["mbr_partitions"]:
        print(clr("\n  ══ MBR Partition Table ══", C.MAGENTA + C.BOLD))
    for p in rec["mbr_partitions"]:
        print(clr(f"\n  ┌── Partition {p['index']}" + ("  (logical)" if p["logical"] else ""), C.CYAN))
        print_kv("  Status",      "Bootable" if p["bootable"] else "Not bootable")
        print_kv("  Type",        f"0x{p['type']:02X}  ({p['type_name']})")
        print_kv("  LBA Start",   f"{p['lba_start']:,}  (0x{p['lba_start']:08X})")
        print_kv("  LBA Size",    f"{p['lba_size']:,}  ({_human_size(p['lba_size'] * rec['sector_size'])})")
        print_kv("  Byte Offset", f"{p['byte_offset']:,}")
    if not rec["mbr_partitions"] and not rec["boot_sector_of"]:
        print_warn("No MBR partitions defined in table")
    gpt = rec["gpt"]
    if gpt:
        print(clr("\n  ══ GPT HEADER ══", C.MAGENTA + C.BOLD))
        for key in ("revision", "header_size", "my_lba", "backup_lba", "first_usable_lba", "last_usable_lba", "disk_guid", "partition_lba", "entries", "entry_size"):
            print_kv(key.replace("_", " ").capitalize(), str(gpt[key]))
        for key, name in (("header_crc_ok", "Header"), ("entries_crc_ok", "Partition array")):
            (print_ok if gpt[key] else print_warn)(f"{name} CRC32 {'matches' if gpt[key] else 'does NOT match' if gpt[key] is False else 'could not be checked'}")
        print(clr("\n  ══ GPT Partition Entries ══", C.MAGENTA + C.BOLD))
        for p in gpt["partitions"]:
            print(clr(f"\n  ┌── Partition {p['index']}: {plain(p['name'])}", C.CYAN))
            print_kv("  Type",        f"{p['type_name']}  ({p['type_guid']})")
            print_kv("  Unique GUID", p["part_guid"])
            print_kv("  Start / End LBA", f"{p['start']:,} / {p['end']:,}")
            print_kv("  Size",        _human_size((p["end"] - p["start"] + 1) * rec["sector_size"]))
            print_kv("  Attributes",  f"0x{p['attrs']:016X}")
        if not gpt["partitions"]:
            print_warn("the partition array is empty")
    else:
        print_info("No GPT on this disk")
    for note in rec["notes"]:
        print_warn(note)
    audit(f"Deep partition analysis on {device_path}")
    if input(clr("\n[?] Export analysis to report file? (y/N): ", C.YELLOW)).strip().lower() in ("y", "yes"):
        save_reports("partition_report", device_path, rec, record_text(rec))

def _read_gpt_partitions(f: Any, at: int, num_parts: int, entry_size: int) -> List[Dict]:
    results = []
    f.seek(at)
    for i in range(num_parts):
        raw = f.read(entry_size)
        if len(raw) < 128:
            break
        if not any(raw[0:16]):
            continue
        type_guid = bytes_to_guid(raw[0:16])
        start, end, attrs = struct.unpack_from("<QQQ", raw, 32)
        results.append({
            "index": i + 1, "type_guid": type_guid, "part_guid": bytes_to_guid(raw[16:32]),
            "start": start, "end": end, "attrs": attrs,
            "name": parse_utf16le(raw[56:128]) or f"Part{i+1}", "type_name": GPT_GUID_MAP.get(type_guid.lower(), "Unknown"),
        })
    return results

def _gpt_header_crc_ok(header: bytes) -> Optional[bool]:
    if len(header) < 92:
        return None
    hdr_size = struct.unpack_from("<I", header, 12)[0]
    if hdr_size < 92 or hdr_size > len(header):
        return False
    expected = struct.unpack_from("<I", header, 16)[0]
    buf = bytearray(header[:hdr_size])
    buf[16:20] = b"\x00\x00\x00\x00"
    return (zlib.crc32(buf) & 0xFFFFFFFF) == expected


def _gpt_record(f: Any, header: bytes, sector: int) -> Dict[str, Any]:
    my, backup, first, last = struct.unpack_from("<QQQQ", header, 24)
    part_lba, count, entry, crc = struct.unpack_from("<QIII", header, 72)
    rec: Dict[str, Any] = {
        "revision": f"{struct.unpack_from('<H', header, 10)[0]}.{struct.unpack_from('<H', header, 8)[0]}",
        "header_size": struct.unpack_from("<I", header, 12)[0], "header_crc_ok": _gpt_header_crc_ok(header),
        "my_lba": my, "backup_lba": backup, "first_usable_lba": first, "last_usable_lba": last,
        "disk_guid": bytes_to_guid(header[56:72]), "partition_lba": part_lba, "entries": count, "entry_size": entry,
        "entries_crc_ok": None, "partitions": [],
    }
    if 128 <= entry <= 4096 and 0 < count <= 16384:
        f.seek(part_lba * sector)
        raw = f.read(count * entry)
        rec["entries_crc_ok"] = len(raw) == count * entry and zlib.crc32(raw) == crc
        rec["partitions"] = _read_gpt_partitions(f, part_lba * sector, count, entry)
    return rec

def _mbr_entries(sector0: bytes) -> List[Tuple[int, int, int, int, int]]:
    """(number, status, type, start, size) of the entries in use"""
    out = []
    for i in range(4):
        status, kind, start, size = struct.unpack("<B3xB3xII", sector0[0x1BE + i * 16:0x1CE + i * 16])
        if kind and size:
            out.append((i + 1, status, kind, start, size))
    return out

EXTENDED = {0x05, 0x0F, 0x85}

def partition_record(device_path: str) -> Dict[str, Any]:
    """Structured MBR/GPT view. Reads only."""
    size = evidence_size(device_path)
    rec: Dict[str, Any] = {"device": device_path, "size_bytes": size, "sector_size": 512, "mbr_partitions": [], "gpt": None, "notes": []}
    with open_evidence(device_path) as f:
        head = f.read(8192)
        if len(head) < 512:
            rec["error"] = "Fewer than 512 bytes: no disk or image"
            return rec
        # disks with 4096-byte sectors have the GPT header there
        sector = rec["sector_size"] = 4096 if head[512:520] != b"EFI PART" and head[4096:4104] == b"EFI PART" else 512
        rec["mbr_signature"]     = head[510:512] == b"\x55\xaa"
        rec["bootstrap_nonzero"] = 446 - head[:446].count(0)
        rec["boot_sector_of"]    = boot_sector_of(head[:512])

        def add(index: int, status: int, kind: int, start: int, count: int, logical: bool = False) -> None:
            rec["mbr_partitions"].append({
                "index": index, "status": status, "bootable": status == 0x80, "type": kind, "type_name": PART_TYPE_MAP.get(kind, f"Unknown (0x{kind:02X})"),
                "lba_start": start, "lba_size": count, "byte_offset": start * sector, "logical": logical,
            })

        entries = _mbr_entries(head[:512]) if rec["mbr_signature"] and not rec["boot_sector_of"] else []
        for index, status, kind, start, count in entries:
            add(index, status, kind, start, count)
        number = 5
        for _, _, kind, base, _ in entries:     # logical drives: a chain of tables inside the extended one
            at, seen = base, set()
            while kind in EXTENDED and at not in seen and len(seen) < 128:
                seen.add(at)
                f.seek(at * sector)
                table = f.read(512)
                if len(table) < 512 or table[510:512] != b"\x55\xaa":
                    rec["notes"].append(f"the table of the extended partition at LBA {at} cannot be read")
                    break
                following = None
                for _, status, sub, start, count in _mbr_entries(table):
                    if sub in EXTENDED:
                        following = base + start
                    else:
                        add(number, status, sub, at + start, count, True)
                        number += 1
                if following is None:
                    break
                at = following

        header = head[sector:sector + 512]
        if header[:8] == b"EFI PART":
            rec["gpt"] = _gpt_record(f, header, sector)
        elif any(p["type"] == 0xEE for p in rec["mbr_partitions"]):
            note = "The MBR announces a GPT, but there is no header at its start"
            for sector in (512, 4096):
                f.seek(max(size - sector, 0))
                spare = f.read(512)
                if spare[:8] == b"EFI PART":
                    rec["gpt"] = _gpt_record(f, spare, sector)
                    note += "; what is shown comes from the backup at the end of the disk"
                    break
            rec["notes"].append(note)
        if rec["gpt"]:
            sector = rec["sector_size"]
            last = max([p["end"] for p in rec["gpt"]["partitions"]], default=0)
            if (last + 1) * sector > size:
                rec["notes"].append("a partition ends behind the end of this image: it is cut")
    return rec

def record_text(rec: Dict[str, Any]) -> str:
    lines = [f"Size: {rec['size_bytes']} bytes, sectors of {rec['sector_size']}", f"MBR signature: {rec.get('mbr_signature')}", f"Bootstrap non-zero bytes: {rec.get('bootstrap_nonzero')}"]
    if rec.get("boot_sector_of"):
        lines.append(f"Boot sector of a {rec['boot_sector_of']} volume, no partition table")
    for p in rec["mbr_partitions"]:
        lines.append(f"MBR {p['index']}: type=0x{p['type']:02X} {p['type_name']} boot={p['bootable']} lba={p['lba_start']} size={p['lba_size']}{' logical' if p['logical'] else ''}")
    gpt = rec["gpt"]
    if gpt:
        lines += [f"GPT disk GUID: {gpt['disk_guid']}  header CRC: {gpt['header_crc_ok']}  entries CRC: {gpt['entries_crc_ok']}"]
        lines += [f"GPT {p['index']}: {p['name']} {p['type_name']} lba={p['start']}-{p['end']} guid={p['part_guid']}" for p in gpt["partitions"]]
    return "\n".join(lines + [f"NOTE: {n}" for n in rec["notes"]]) + "\n"
