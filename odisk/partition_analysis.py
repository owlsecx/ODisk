from __future__ import annotations

import json
import os
import struct
import zlib
from datetime import datetime
from typing import Any, Dict, List, Optional

from .colour_design_system import (
    C, clr, print_err, print_info, print_kv, print_ok, print_section, print_warn,
)
from .disk_enum import (
    GPT_GUID_MAP, PART_TYPE_MAP, _human_size, bytes_to_guid, parse_utf16le,
)
from .runtime import CONFIG, _open_private, audit, ensure_runtime, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 3 — MBR / GPT Deep Analysis
# ═══════════════════════════════════════════════════════════════


def basic_partition_analysis(data: bytes, source: str = ""):
    """Quick inline analysis (called after hex dumps)."""
    print(clr("\n  [ Quick Partition Signature Scan ]", C.MAGENTA + C.BOLD))
    if len(data) < 2:
        return
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        print_ok("MBR boot signature detected (55 AA @ offset 510)")
    if len(data) >= 9 and data[:8] == b"EFI PART":
        print_ok("GPT Header signature detected (EFI PART)")
    if data[:4] == b"\x7fELF":
        print_info("ELF executable header detected")
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        print_info("ZIP / JAR / APK / DOCX archive detected")
    if data[:4] == b"\x1f\x8b\x08\x00":
        print_info("GZIP compressed data detected")
    if data[:4] == b"\x25\x50\x44\x46":
        print_info("PDF document detected (%PDF)")
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        print_info("PNG image detected")
    if data[:3] == b"\xff\xd8\xff":
        print_info("JPEG image detected")
    if data[:4] == b"NTFS":
        print_info("NTFS Volume Boot Record detected")
    if data[:3] == b"\xeb\x52\x90":
        print_info("FAT32 VBR detected")


def deep_partition_analysis(device_path: str):
    ensure_runtime()
    print_section(f"Deep MBR/GPT Analysis — {os.path.basename(device_path)}")
    try:
        with open_evidence(device_path) as f:
            sector0 = f.read(512)
            sector1 = f.read(512)  # possible GPT header
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
        return
    except Exception as e:
        print_err(f"Read error: {e}")
        return

    if len(sector0) < 512:
        print_err("Could not read 512 bytes — too small or truncated")
        return

    # ── MBR Signature
    print(clr("\n  ══ MBR SECTOR ══", C.MAGENTA + C.BOLD))
    if sector0[510:512] == b"\x55\xaa":
        print_ok("Boot signature 55 AA found → valid MBR boot sector")
    else:
        print_warn("No 55 AA signature → not a standard MBR or corrupted")

    # ── Bootstrap code area
    bootstrap = sector0[:446]
    non_zero  = sum(1 for b in bootstrap if b != 0)
    print_kv("Bootstrap code size", "446 bytes")
    print_kv("Non-zero bytes in bootstrap", str(non_zero))
    if non_zero < 10:
        print_warn("Bootstrap appears empty — disk may have no bootloader")
    else:
        print_ok("Bootstrap code present")

    # ── MBR Partition Table (4 entries × 16 bytes @ offset 0x1BE)
    print(clr("\n  ══ MBR Partition Table ══", C.MAGENTA + C.BOLD))
    part_tbl_start = 0x1BE
    any_partition  = False
    for idx in range(4):
        entry = sector0[part_tbl_start + idx * 16 : part_tbl_start + idx * 16 + 16]
        if len(entry) < 16:
            break
        status    = entry[0]
        ptype     = entry[4]
        lba_start = struct.unpack_from("<I", entry, 8)[0]
        lba_size  = struct.unpack_from("<I", entry, 12)[0]

        if ptype == 0 and lba_start == 0 and lba_size == 0:
            continue

        any_partition = True
        type_name     = PART_TYPE_MAP.get(ptype, f"Unknown (0x{ptype:02X})")
        boot_flag     = clr("Bootable", C.GREEN) if status == 0x80 else clr("Not bootable", C.DIM)
        size_bytes    = lba_size * CONFIG.get("sector_size", 512)
        size_hr       = _human_size(size_bytes)

        print(clr(f"\n  ┌── Partition {idx + 1}", C.CYAN))
        print_kv("  Status", str(boot_flag))
        print_kv("  Type",   f"0x{ptype:02X}  ({type_name})")
        print_kv("  LBA Start", f"{lba_start:,}  (0x{lba_start:08X})")
        print_kv("  LBA Size",  f"{lba_size:,}  ({size_hr})")
        print_kv("  Byte Offset", f"{lba_start * 512:,}")

        if ptype == 0xEE:
            print_ok("  Protective MBR → GPT disk detected")

    if not any_partition:
        print_warn("No MBR partitions defined in table")

    # ── GPT Header (sector 1)
    if len(sector1) >= 512 and sector1[:8] == b"EFI PART":
        print(clr("\n  ══ GPT HEADER (LBA 1) ══", C.MAGENTA + C.BOLD))
        try:
            sig        = sector1[0:8].decode("ascii")
            rev        = f"{struct.unpack_from('<H', sector1, 10)[0]}.{struct.unpack_from('<H', sector1, 8)[0]}"
            hdr_size   = struct.unpack_from("<I", sector1, 12)[0]
            hdr_crc    = struct.unpack_from("<I", sector1, 16)[0]
            my_lba     = struct.unpack_from("<Q", sector1, 24)[0]
            alt_lba    = struct.unpack_from("<Q", sector1, 32)[0]
            first_usable = struct.unpack_from("<Q", sector1, 40)[0]
            last_usable  = struct.unpack_from("<Q", sector1, 48)[0]
            disk_guid  = bytes_to_guid(sector1[56:72])
            part_lba   = struct.unpack_from("<Q", sector1, 72)[0]
            num_parts  = struct.unpack_from("<I", sector1, 80)[0]
            part_size  = struct.unpack_from("<I", sector1, 84)[0]
            part_crc   = struct.unpack_from("<I", sector1, 88)[0]

            print_kv("Signature",      sig)
            print_kv("Revision",       rev)
            print_kv("Header Size",    f"{hdr_size} bytes")
            print_kv("Header CRC32",   f"0x{hdr_crc:08X}")
            crc_ok = _gpt_header_crc_ok(sector1)
            if crc_ok is True:
                print_ok("Header CRC32 matches")
            elif crc_ok is False:
                print_warn("Header CRC32 does not match")
            print_kv("Primary LBA",    str(my_lba))
            print_kv("Backup LBA",     str(alt_lba))
            print_kv("First Usable LBA", str(first_usable))
            print_kv("Last Usable LBA",  str(last_usable))
            print_kv("Disk GUID",      disk_guid)
            print_kv("Partition LBA",  str(part_lba))
            print_kv("Num Partitions", str(num_parts))
            print_kv("Entry Size",     f"{part_size} bytes")
            print_kv("Partition CRC32", f"0x{part_crc:08X}")
            entries_ok = _gpt_entries_crc_ok(device_path, part_lba, num_parts, part_size, part_crc)
            if entries_ok is True:
                print_ok("Partition array CRC32 matches")
            elif entries_ok is False:
                print_warn("Partition array CRC32 does not match")

            # Read GPT partition entries
            gpt_parts = _read_gpt_partitions(device_path, part_lba, num_parts, part_size)
            if gpt_parts:
                print(clr("\n  ══ GPT Partition Entries ══", C.MAGENTA + C.BOLD))
                for p in gpt_parts:
                    print(clr(f"\n  ┌── Partition {p['index']}: {p['name']}", C.CYAN))
                    print_kv("  Type GUID",   p["type_guid"])
                    print_kv("  Type",        p["type_name"])
                    print_kv("  Unique GUID", p["part_guid"])
                    print_kv("  Start LBA",   f"{p['start']:,}")
                    print_kv("  End LBA",     f"{p['end']:,}")
                    print_kv("  Size",        _human_size((p["end"] - p["start"] + 1) * 512))
                    print_kv("  Attributes",  f"0x{p['attrs']:016X}")
        except Exception as e:
            print_err(f"GPT parse error: {e}")
    else:
        print_info("No GPT header at LBA 1 (not a GPT disk, or .dd truncated)")

    audit(f"Deep partition analysis on {device_path}")
    _report_prompt_partition(device_path)


def _read_gpt_partitions(device_path: str, part_lba: int, num_parts: int, entry_size: int) -> List[Dict]:
    results = []
    try:
        with open_evidence(device_path) as f:
            f.seek(part_lba * 512)
            for i in range(min(num_parts, 128)):
                raw = f.read(entry_size)
                if len(raw) < 128:
                    break
                type_guid = bytes_to_guid(raw[0:16])
                if type_guid == "00000000-0000-0000-0000-000000000000":
                    continue
                part_guid = bytes_to_guid(raw[16:32])
                start     = struct.unpack_from("<Q", raw, 32)[0]
                end       = struct.unpack_from("<Q", raw, 40)[0]
                attrs     = struct.unpack_from("<Q", raw, 48)[0]
                name      = parse_utf16le(raw[56:128]) or f"Part{i+1}"
                type_name = GPT_GUID_MAP.get(type_guid.lower(), "Unknown")
                results.append({
                    "index": i + 1, "type_guid": type_guid, "part_guid": part_guid,
                    "start": start, "end": end, "attrs": attrs,
                    "name": name, "type_name": type_name,
                })
    except Exception:
        pass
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


def _gpt_entries_crc_ok(device_path: str, part_lba: int, num_parts: int,
                        entry_size: int, expected: int) -> Optional[bool]:
    if num_parts <= 0 or num_parts > 128 or entry_size < 128 or entry_size > 256:
        return None
    try:
        with open_evidence(device_path) as f:
            f.seek(part_lba * 512)
            raw = f.read(num_parts * entry_size)
        if len(raw) < num_parts * entry_size:
            return False
        return (zlib.crc32(raw) & 0xFFFFFFFF) == expected
    except Exception:
        return None


def partition_record(device_path: str) -> Dict[str, Any]:
    """Structured MBR/GPT view. Reads only."""
    rec: Dict[str, Any] = {"device": device_path, "mbr_partitions": [], "gpt": None}
    with open_evidence(device_path) as f:
        sector0 = f.read(512)
        sector1 = f.read(512)
    if len(sector0) < 512:
        rec["error"] = "fewer than 512 bytes"
        return rec
    rec["mbr_signature"] = sector0[510:512] == b"\x55\xaa"
    rec["bootstrap_nonzero"] = sum(1 for b in sector0[:446] if b != 0)
    for idx in range(4):
        entry = sector0[0x1BE + idx * 16: 0x1BE + idx * 16 + 16]
        if len(entry) < 16:
            break
        ptype = entry[4]
        lba_start = struct.unpack_from("<I", entry, 8)[0]
        lba_size = struct.unpack_from("<I", entry, 12)[0]
        if ptype == 0 and lba_start == 0 and lba_size == 0:
            continue
        rec["mbr_partitions"].append({
            "index": idx + 1,
            "status": entry[0],
            "bootable": entry[0] == 0x80,
            "type": ptype,
            "type_name": PART_TYPE_MAP.get(ptype, f"Unknown (0x{ptype:02X})"),
            "lba_start": lba_start,
            "lba_size": lba_size,
            "byte_offset": lba_start * 512,
        })
    if len(sector1) >= 92 and sector1[:8] == b"EFI PART":
        part_lba = struct.unpack_from("<Q", sector1, 72)[0]
        num_parts = struct.unpack_from("<I", sector1, 80)[0]
        part_size = struct.unpack_from("<I", sector1, 84)[0]
        part_crc = struct.unpack_from("<I", sector1, 88)[0]
        rec["gpt"] = {
            "revision": f"{struct.unpack_from('<H', sector1, 10)[0]}.{struct.unpack_from('<H', sector1, 8)[0]}",
            "header_size": struct.unpack_from("<I", sector1, 12)[0],
            "header_crc_ok": _gpt_header_crc_ok(sector1),
            "disk_guid": bytes_to_guid(sector1[56:72]),
            "partition_lba": part_lba,
            "partitions": _read_gpt_partitions(device_path, part_lba, num_parts, part_size),
            "entries_crc_ok": _gpt_entries_crc_ok(device_path, part_lba, num_parts, part_size, part_crc),
        }
    return rec


def _report_prompt_partition(device_path: str):
    ans = input(clr("\n[?] Export analysis to report file? (y/N): ", C.YELLOW)).strip().lower()
    if ans not in ("y", "yes"):
        return
    try:
        rec = partition_record(device_path)
    except Exception as e:
        print_err(f"Could not build the partition report: {e}")
        return
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.basename(device_path).replace("/", "_")
    txt_path = os.path.join(CONFIG["report_dir"], f"partition_report_{base}_{ts}.txt")
    json_path = os.path.join(CONFIG["report_dir"], f"partition_report_{base}_{ts}.json")
    lines = [
        "ODisk partition report",
        f"Device: {device_path}",
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"MBR signature: {rec.get('mbr_signature')}",
        f"Bootstrap non-zero bytes: {rec.get('bootstrap_nonzero')}",
    ]
    for p in rec.get("mbr_partitions", []):
        lines.append(
            f"MBR {p['index']}: type=0x{p['type']:02X} {p['type_name']} "
            f"boot={p['bootable']} lba={p['lba_start']} size={p['lba_size']}"
        )
    gpt = rec.get("gpt")
    if gpt:
        lines.append(f"GPT revision: {gpt['revision']}")
        lines.append(f"GPT disk GUID: {gpt['disk_guid']}")
        lines.append(f"GPT header CRC: {gpt['header_crc_ok']}")
        lines.append(f"GPT entries CRC: {gpt['entries_crc_ok']}")
        for p in gpt["partitions"]:
            lines.append(
                f"GPT {p['index']}: {p['name']} {p['type_name']} "
                f"lba={p['start']}-{p['end']} guid={p['part_guid']}"
            )
    body = "\n".join(lines) + "\n"
    try:
        with _open_private(txt_path) as f:
            f.write(body)
        with _open_private(json_path) as f:
            json.dump(rec, f, indent=2, ensure_ascii=False)
        print_ok(f"Report saved → {txt_path}")
        audit(f"Partition report exported → {txt_path}")
    except Exception as e:
        print_err(f"Save failed: {e}")
