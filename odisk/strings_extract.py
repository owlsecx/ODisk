from __future__ import annotations

import mmap
import os
import re

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_section, print_warn
from .reports import save_reports
from .runtime import CONFIG, audit, ensure_runtime, open_evidence, scan_limit

# ═══════════════════════════════════════════════════════════════
# MODULE 7 — String Extraction
# ═══════════════════════════════════════════════════════════════


def extract_strings(device_path: str):
    ensure_runtime()
    print_section(f"String Extraction — {os.path.basename(device_path)}")
    min_len = CONFIG["string_min_len"]
    print_info(f"Min string length: {min_len}")
    filter_kw = input(clr("[?] Filter keyword (blank for all): ", C.WHITE)).strip().lower()

    ascii_part = rb"[ -~]{%d,}" % min_len
    wide_part  = rb"(?:[ -~]\x00){%d,}" % min_len
    found = []
    try:
        limit, size = scan_limit(device_path)
        if size:
            with open_evidence(device_path) as f, mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ) as data:
                for pattern, kind in ((ascii_part, "ASCII"), (wide_part, "UTF-16")):
                    for m in re.compile(pattern).finditer(data, 0, limit):
                        s = m.group().replace(b"\x00", b"").decode("ascii")
                        if not filter_kw or filter_kw in s.lower():
                            found.append((m.start(), kind, s))
    except KeyboardInterrupt:
        print_warn("\nCancelled by operator.")
        return
    except (OSError, ValueError) as e:
        print_err(f"Read error: {e}")
        return

    found.sort(key=lambda x: x[0])

    print_kv("Total strings found", str(len(found)))
    if not found:
        print_warn("No strings matched.")
        return

    show_n = min(80, len(found))
    print_info(f"Showing first {show_n} results:")
    print(hr("─", C.DIM))
    for offset, enc, s in found[:show_n]:
        display = s[:200] + (" …" if len(s) > 200 else "")
        print(f"  {clr(f'0x{offset:08x}', C.MAGENTA)}  {clr(enc.ljust(8), C.CYAN)}  {clr(display, C.WHITE)}")
    print(hr("─", C.DIM))

    audit(f"String extraction on {device_path}: {len(found)} strings")
    if input(clr("\n[?] Save all strings to file? (y/N): ", C.YELLOW)).strip().lower() in ("y", "yes"):
        save_reports("strings", device_path, {"filter": filter_kw or None, "scanned_bytes": limit, "size_bytes": size, "strings": [{"offset": f"0x{o:x}", "encoding": e, "text": s} for o, e, s in found]},
                     f"Filter: {filter_kw or 'none'}\nScanned: {limit} of {size} bytes\n" + "".join(f"0x{o:08x}  {e:<8}  {s}\n" for o, e, s in found))
