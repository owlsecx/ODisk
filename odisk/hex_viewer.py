from __future__ import annotations

import os
from datetime import datetime

from .colour_design_system import C, clr, print_err, print_info, print_ok, print_section, print_warn
from .partition_analysis import basic_partition_analysis
from .runtime import CONFIG, _open_private, audit, audit_err, ensure_runtime, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 2 — Hex Viewer
# ═══════════════════════════════════════════════════════════════


def hex_dump(data: bytes, offset_start: int = 0, width: int = 16):
    print(clr("─" * 72, C.DIM))
    col_hdr = " " + clr("OFFSET   ", C.GRAY) + " " + clr("HEX".center(width * 3 - 1), C.GRAY) + "  " + clr("ASCII", C.GRAY)
    print(col_hdr)
    print(clr("─" * 72, C.DIM))
    for i in range(0, len(data), width):
        chunk     = data[i:i + width]
        hex_val   = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        ascii_val = "".join(chr(b) if 32 <= b <= 126 else "·" for b in chunk)
        abs_off   = offset_start + i
        # Color null bytes differently
        colored_hex = ""
        for j, byte in enumerate(chunk):
            hb = f"{byte:02x}"
            if byte == 0x00:
                colored_hex += clr(hb, C.DIM + C.GRAY)
            elif byte == 0xFF:
                colored_hex += clr(hb, C.YELLOW)
            elif 0x20 <= byte <= 0x7E:
                colored_hex += clr(hb, C.GREEN)
            else:
                colored_hex += clr(hb, C.CYAN)
            if j < len(chunk) - 1:
                colored_hex += " "
        col_pad = (width - len(chunk)) * 3
        colored_hex += " " * col_pad
        print(f" {clr(f'{abs_off:08x}', C.MAGENTA)}  {colored_hex}  {clr(ascii_val, C.GREEN)}")
    print(clr("─" * 72, C.DIM))


def hex_dump_sector(device_path: str):
    ensure_runtime()
    print_section(f"Hex Sector View — {os.path.basename(device_path)}")
    size = CONFIG.get("hex_bytes", 512)
    print_info(f"Reading first {size} bytes from {device_path}")
    try:
        with open_evidence(device_path) as f:
            raw = f.read(size)
        if not raw:
            print_err("No data read (device empty or end of file)")
            return
        print_info(f"Displaying {len(raw)} bytes @ offset 0x00000000")
        hex_dump(raw, 0)
        basic_partition_analysis(raw, device_path)
        _save_hex_dump_prompt(raw, device_path, 0)
        audit(f"Hex dump (standard) on {device_path} — {len(raw)} bytes")
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
    except Exception as e:
        print_err(f"Hex dump error: {e}")
        audit_err(f"Hex dump error on {device_path}: {e}")


def read_custom_sector(device_path: str):
    ensure_runtime()
    print_section(f"Custom Sector Read — {os.path.basename(device_path)}")
    print_info("Supports raw devices, .dd and .img files")
    try:
        offset_raw = input(clr("[?] Offset in bytes (hex 0x.. or decimal): ", C.WHITE)).strip()
        size_raw   = input(clr("[?] Size in bytes   (default 512): ", C.WHITE)).strip() or "512"

        offset = int(offset_raw, 0) if offset_raw.startswith("0x") else int(offset_raw)
        size   = int(size_raw, 0) if size_raw.startswith("0x") else int(size_raw)

        if offset < 0 or size < 0:
            print_err("Offset and size must be zero or positive")
            return
        if size > 1024 * 1024 * 16:
            print_warn("Requested size > 16 MB — capped at 16 MB")
            size = 1024 * 1024 * 16

        with open_evidence(device_path) as f:
            f.seek(offset)
            raw = f.read(size)

        if not raw:
            print_err("No data read (end of file or device?)")
            return

        print_info(f"Read {len(raw)} bytes @ offset 0x{offset:08x} ({offset})")
        hex_dump(raw, offset)
        basic_partition_analysis(raw, device_path)
        _save_hex_dump_prompt(raw, device_path, offset)
        audit(f"Custom read on {device_path} — offset={offset}, size={size}, got={len(raw)}")

    except ValueError:
        print_err("Invalid offset or size — use decimal or 0x-prefixed hex")
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
    except Exception as e:
        print_err(f"Read error: {e}")
        audit_err(f"Custom read error on {device_path}: {e}")


def _save_hex_dump_prompt(data: bytes, device_path: str, offset: int):
    ans = input(clr("\n[?] Save hex dump to file? (y/N): ", C.YELLOW)).strip().lower()
    if ans not in ("y", "yes"):
        return
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    basename = os.path.basename(device_path).replace("/", "_")
    fname    = f"hexdump_{basename}_off{offset}_{ts}.txt"
    fpath    = os.path.join(CONFIG["dump_dir"], fname)
    try:
        with _open_private(fpath) as f:
            f.write(f"# ODisk Hex Dump\n# Device : {device_path}\n# Offset : {offset} (0x{offset:x})\n")
            f.write(f"# Date   : {datetime.now()}\n")
            f.write(f"# Bytes  : {len(data)}\n")
            f.write("─" * 72 + "\n")
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hx    = " ".join(f"{b:02x}" for b in chunk)
                asc   = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
                f.write(f"{offset + i:08x}  {hx:<48}  {asc}\n")
        print_ok(f"Saved → {fpath}")
        audit(f"Hex dump saved → {fpath}")
    except Exception as e:
        print_err(f"Save failed: {e}")
        audit_err(f"Hex dump save failed: {e}")
