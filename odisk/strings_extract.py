from __future__ import annotations

import os
import re
from datetime import datetime

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .runtime import CONFIG, _open_private, audit, ensure_runtime, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 7 — String Extraction
# ═══════════════════════════════════════════════════════════════


def extract_strings(device_path: str):
    ensure_runtime()
    print_section(f"String Extraction — {os.path.basename(device_path)}")
    min_len  = CONFIG.get("string_min_len", 6)
    max_mb   = CONFIG.get("max_scan_mb", 64)
    max_bytes = max_mb * 1024 * 1024

    print_info(f"Min string length: {min_len} | Max scan: {max_mb} MB")

    filter_kw_raw = input(clr("[?] Filter keyword (blank for all): ", C.WHITE)).strip().lower()
    filter_kw = filter_kw_raw or None

    pat_ascii   = re.compile(rb"[ -~]{" + str(min_len).encode() + rb",}")
    pat_unicode = re.compile(rb"(?:[ -~]\x00){" + str(min_len).encode() + rb",}")

    found = []
    try:
        with open_evidence(device_path) as f:
            data = f.read(max_bytes)
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
        return
    except Exception as e:
        print_err(f"Read error: {e}")
        return

    for m in pat_ascii.finditer(data):
        s = m.group().decode("ascii", errors="replace")
        if filter_kw and filter_kw not in s.lower():
            continue
        found.append((m.start(), "ASCII", s))

    for m in pat_unicode.finditer(data):
        try:
            s = m.group().decode("utf-16-le", errors="replace").strip()
        except:
            continue
        if not s.isprintable():
            continue
        if filter_kw and filter_kw not in s.lower():
            continue
        found.append((m.start(), "UTF-16", s))

    found.sort(key=lambda x: x[0])

    print_kv("Total strings found", str(len(found)))
    if not found:
        print_warn("No strings matched.")
        return

    show_n = min(80, len(found))
    print_info(f"Showing first {show_n} results:")
    print(hr("─", C.DIM))
    for offset, enc, s in found[:show_n]:
        display = s[:120].replace("\n", "↵").replace("\r", "")
        print(f"  {clr(f'0x{offset:08x}', C.MAGENTA)}  {clr(enc.ljust(8), C.CYAN)}  {clr(display, C.WHITE)}")
    print(hr("─", C.DIM))

    ans = input(clr("\n[?] Save all strings to file? (y/N): ", C.YELLOW)).strip().lower()
    if ans in ("y", "yes"):
        ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"strings_{os.path.basename(device_path)}_{ts}.txt"
        fpath = os.path.join(CONFIG["report_dir"], fname)
        try:
            with _open_private(fpath) as f:
                f.write(f"# ODisk String Extraction — {device_path}\n")
                f.write(f"# Filter: {filter_kw or 'None'}\n")
                f.write(f"# Date  : {datetime.now()}\n\n")
                for offset, enc, s in found:
                    f.write(f"0x{offset:08x}  {enc:<8}  {s}\n")
            print_ok(f"Saved → {fpath}")
            audit(f"String extraction saved → {fpath} ({len(found)} entries)")
        except Exception as e:
            print_err(f"Save failed: {e}")
