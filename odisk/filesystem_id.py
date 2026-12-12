from __future__ import annotations

import json
import os
import struct
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from .colour_design_system import C, clr, print_err, print_kv, print_ok, print_section, print_warn
from .disk_enum import _human_size
from .partition_analysis import partition_record
from .runtime import CONFIG, _open_private, audit, ensure_runtime, is_raw_device, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 12 — Filesystem identity (read-only, no mount)
# ═══════════════════════════════════════════════════════════════

_FS_WINDOW = 0x11000
_BTRFS_SUPER = 0x10000
# Packed linux btrfs_super_block: dev_item starts at 201 and is 98 bytes.
_BTRFS_LABEL = 299
_FAT_BOOT = {"NTFS", "exFAT", "FAT32", "FAT16", "FAT12", "FAT"}
_EXTENDED = {0x05, 0x0F, 0x85}


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def _be32(buf: bytes, off: int) -> int:
    return struct.unpack_from(">I", buf, off)[0]


def _be64(buf: bytes, off: int) -> int:
    return struct.unpack_from(">Q", buf, off)[0]


def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()


def _identify_volume(blob: bytes, abs_off: int) -> Optional[Dict[str, Any]]:
    """Name a filesystem by its on-disk superblock. No mount and no key material."""
    def pack(kind: str, **fields: Any) -> Dict[str, Any]:
        rec: Dict[str, Any] = {"offset": abs_off, "kind": kind}
        rec.update(fields)
        return rec

    if len(blob) >= 8 and blob[:6] == b"LUKS\xba\xbe":
        ver = struct.unpack_from(">H", blob, 6)[0]
        if ver == 1 and len(blob) >= 208:
            return pack(
                "LUKS1", version=1, cipher=_cstr(blob[8:40]), mode=_cstr(blob[40:72]),
                hash=_cstr(blob[72:104]), payload_sectors=_be32(blob, 104),
                key_bytes=_be32(blob, 108), uuid=_cstr(blob[168:208]),
            )
        if ver == 2 and len(blob) >= 208:
            return pack(
                "LUKS2", version=2, label=_cstr(blob[24:72]),
                checksum=_cstr(blob[72:104]), uuid=_cstr(blob[168:208]),
            )
        return pack("LUKS", version=ver)

    if len(blob) >= 120 and blob[:4] == b"XFSB":
        return pack(
            "XFS", block_size=_be32(blob, 4), blocks=_be64(blob, 8),
            uuid=str(uuid.UUID(bytes=blob[32:48])), label=_cstr(blob[108:120]),
        )

    if len(blob) >= 1024 + 0x88 and _u16(blob, 1024 + 0x38) == 0xEF53:
        sb = 1024
        incompat = _u32(blob, sb + 0x60)
        compat = _u32(blob, sb + 0x5C)
        if incompat & (0x40 | 0x80 | 0x200):
            kind = "ext4"
        elif compat & 0x4:
            kind = "ext3"
        else:
            kind = "ext2"
        log_b = _u32(blob, sb + 0x18)
        state_n = _u16(blob, sb + 0x3A)
        state = {1: "clean", 2: "errors"}.get(state_n, str(state_n))
        return pack(
            kind, label=_cstr(blob[sb + 0x78:sb + 0x88]),
            uuid=str(uuid.UUID(bytes=blob[sb + 0x68:sb + 0x78])),
            block_size=(1024 << log_b) if log_b < 16 else None,
            blocks=_u32(blob, sb + 4), inodes=_u32(blob, sb), state=state,
        )

    if len(blob) >= 0x50 and blob[3:11] == b"NTFS    ":
        return pack(
            "NTFS", bytes_per_sector=_u16(blob, 0x0B),
            sectors_per_cluster=blob[0x0D], total_sectors=_u64(blob, 0x28),
            mft_lcn=_u64(blob, 0x30), volume_serial=f"{_u64(blob, 0x48):016X}",
        )

    if len(blob) >= 0x70 and blob[3:11] == b"EXFAT   ":
        shift = blob[0x6C]
        return pack(
            "exFAT",
            bytes_per_sector=(1 << shift) if shift < 16 else None,
            volume_serial=f"{_u32(blob, 0x64):08X}",
            revision=f"{blob[0x69]}.{blob[0x68]}",
        )

    if len(blob) >= 0x5A and blob[0x52:0x5A] == b"FAT32   ":
        return pack(
            "FAT32", label=_cstr(blob[0x47:0x52]),
            volume_serial=f"{_u32(blob, 0x43):08X}",
            bytes_per_sector=_u16(blob, 0x0B), sectors_per_cluster=blob[0x0D],
            total_sectors=_u32(blob, 0x20),
        )

    if len(blob) >= 0x3E and blob[0x36:0x3E] in (b"FAT16   ", b"FAT12   ", b"FAT     "):
        return pack(
            blob[0x36:0x3E].decode("ascii").strip() or "FAT",
            label=_cstr(blob[0x2B:0x36]),
            volume_serial=f"{_u32(blob, 0x27):08X}",
            bytes_per_sector=_u16(blob, 0x0B),
        )

    magic_at = _BTRFS_SUPER + 64
    if len(blob) >= _BTRFS_SUPER + _BTRFS_LABEL + 32 and blob[magic_at:magic_at + 8] == b"_BHRfS_M":
        base = _BTRFS_SUPER
        return pack(
            "btrfs", uuid=str(uuid.UUID(bytes=blob[base + 32:base + 48])),
            total_bytes=_u64(blob, base + 112), sector_size=_u32(blob, base + 144),
            node_size=_u32(blob, base + 148),
            label=_cstr(blob[base + _BTRFS_LABEL:base + _BTRFS_LABEL + 256]),
        )

    if len(blob) >= 88 and blob[32:36] == b"NXSB":
        return pack(
            "APFS", block_size=_u32(blob, 36), block_count=_u64(blob, 40),
            uuid=str(uuid.UUID(bytes=blob[72:88])),
        )

    if len(blob) >= 4096 and blob[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE"):
        return pack("linux-swap", signature=blob[4086:4096].decode("ascii"))
    return None


def _probe_volume(path: str, byte_off: int, volumes: List[Dict[str, Any]], size: Optional[int]) -> None:
    if byte_off < 0 or (size is not None and byte_off >= size):
        return
    if any(v.get("offset") == byte_off for v in volumes):
        return
    try:
        with open_evidence(path) as f:
            f.seek(byte_off)
            blob = f.read(_FS_WINDOW)
    except Exception:
        return
    found = _identify_volume(blob, byte_off)
    if found:
        volumes.append(found)


def filesystem_card(path: str, offset: int = 0, save: bool = True) -> bool:
    """Read superblocks and partition tables. Does not mount or write the source."""
    ensure_runtime()
    print_section(f"Filesystem Identity — {os.path.basename(path)}")
    if offset < 0:
        print_err("Offset must be zero or positive")
        return False
    try:
        size: Optional[int] = os.path.getsize(path)
    except OSError:
        size = None
    writable = False
    try:
        writable = bool(os.access(path, os.W_OK) and not is_raw_device(path))
    except OSError:
        writable = False
    try:
        with open_evidence(path) as f:
            f.seek(offset)
            window = f.read(_FS_WINDOW)
    except (PermissionError, FileNotFoundError, IsADirectoryError) as e:
        print_err(str(e))
        return False
    except Exception as e:
        print_err(f"Read error: {e}")
        return False
    if not window:
        print_err("No data at that offset")
        return False

    volumes: List[Dict[str, Any]] = []
    vol0 = _identify_volume(window, offset)
    if vol0:
        volumes.append(vol0)
    partitions: List[Dict[str, Any]] = []
    gpt = None
    if offset == 0 and not (vol0 and vol0["kind"] in _FAT_BOOT):
        try:
            rec = partition_record(path)
        except (PermissionError, FileNotFoundError, IsADirectoryError) as e:
            print_err(str(e))
            return False
        except Exception as e:
            print_err(f"Partition read failed: {e}")
            return False
        partitions = list(rec.get("mbr_partitions") or [])
        gpt = rec.get("gpt")
        for part in partitions:
            if part["type"] in _EXTENDED or part["type"] == 0xEE or part["lba_start"] == 0:
                continue
            _probe_volume(path, part["byte_offset"], volumes, size)
        if gpt:
            for part in gpt.get("partitions") or []:
                _probe_volume(path, int(part["start"]) * 512, volumes, size)

    print_kv("Path", path)
    print_kv("Size", _human_size(size) if size is not None else "unknown")
    print_kv("Writable source", "yes — not write-blocked" if writable else "no")
    if writable:
        print_warn("This path can be written by the current user. ODisk does not write it.")
    print_kv("Offset", f"{offset} (0x{offset:x})")
    if partitions:
        print(clr("\n  [ MBR partitions ]", C.MAGENTA + C.BOLD))
        for part in partitions:
            note = ""
            if part["type"] == 0xEE:
                note = " protective"
            elif part["type"] in _EXTENDED:
                note = " extended; logical volumes are not walked"
            print_kv(
                f"  #{part['index']}",
                f"0x{part['type']:02X} {part['type_name']} LBA {part['lba_start']}{note}",
            )
    if gpt:
        print(clr("\n  [ GPT ]", C.MAGENTA + C.BOLD))
        print_kv("  Disk GUID", str(gpt.get("disk_guid")))
        print_kv("  Header CRC", "VALID" if gpt.get("header_crc_ok") else "MISMATCH")
        for part in gpt.get("partitions") or []:
            print_kv(f"  #{part['index']} {part['name']}", f"{part['type_name']} LBA {part['start']}")
    if not volumes:
        print_warn("No filesystem identity at the known superblock offsets.")
    for vol in volumes:
        print(clr(f"\n  [ {vol['kind']} @ {vol['offset']} ]", C.CYAN + C.BOLD))
        for key, val in vol.items():
            if key in ("kind", "offset") or val in ("", None):
                continue
            print_kv(f"  {key}", str(val))

    card = {
        "tool": "ODisk v1.0",
        "path": path,
        "size": size,
        "writable": writable,
        "offset": offset,
        "mbr_partitions": partitions,
        "gpt": gpt,
        "volumes": volumes,
    }
    if save:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = os.path.basename(path).replace("/", "_")
        txt_path = os.path.join(CONFIG["report_dir"], f"fsid_{base}_{ts}.txt")
        json_path = os.path.join(CONFIG["report_dir"], f"fsid_{base}_{ts}.json")
        lines = [
            "ODisk filesystem identity card",
            "Read-only. The source was not mounted and was not written.",
            f"Path: {path}",
            f"Size: {size}",
            f"Writable: {writable}",
            f"Offset: {offset}",
        ]
        for part in partitions:
            lines.append(
                f"MBR {part['index']}: 0x{part['type']:02X} {part['type_name']} "
                f"lba={part['lba_start']} boot={part['bootable']}"
            )
        if gpt:
            lines.append(f"GPT guid: {gpt.get('disk_guid')} header_crc={gpt.get('header_crc_ok')}")
            for part in gpt.get("partitions") or []:
                lines.append(
                    f"GPT {part['index']}: {part['name']} {part['type_name']} lba={part['start']}"
                )
        for vol in volumes:
            fields = ", ".join(f"{k}={v}" for k, v in vol.items())
            lines.append(f"VOLUME {fields}")
        if not volumes:
            lines.append("VOLUME none")
        try:
            with _open_private(txt_path) as f:
                f.write("\n".join(lines) + "\n")
            with _open_private(json_path) as f:
                json.dump(card, f, indent=2, ensure_ascii=False)
            print_ok(f"Identity card → {txt_path}")
            audit(f"Filesystem identity card for {path} → {txt_path}")
        except Exception as e:
            print_err(f"Could not save the identity card: {e}")
            return False
    return True
