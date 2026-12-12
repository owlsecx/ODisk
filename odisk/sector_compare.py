from __future__ import annotations

from .colour_design_system import C, clr, print_err, print_info, print_kv, print_ok, print_section
from .optional_deps import tqdm
from .runtime import CONFIG, audit, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 9 — Sector Comparison
# ═══════════════════════════════════════════════════════════════


def sector_compare(path1: str, path2: str):
    print_section("Sector-by-Sector Comparison")
    print_info(f"Source : {path1}")
    print_info(f"Target : {path2}")

    raw_mb = input(clr("[?] Max MB to compare (default 64): ", C.WHITE)).strip() or "64"
    try:
        max_mb = int(raw_mb, 0)
    except ValueError:
        print_err("Max MB must be a number")
        return
    if max_mb < 0:
        print_err("Max MB must be zero or positive")
        return
    max_bytes = max_mb * 1024 * 1024
    block_sz  = CONFIG.get("sector_size", 512)

    diffs    = []
    compared = 0
    offset   = 0

    try:
        with open_evidence(path1) as f1, open_evidence(path2) as f2:
            with tqdm(total=max_bytes, unit="B", unit_scale=True,
                      desc=clr("  Comparing", C.CYAN), bar_format="{l_bar}{bar:40}{r_bar}") as pbar:
                while offset < max_bytes:
                    c1 = f1.read(block_sz)
                    c2 = f2.read(block_sz)
                    if not c1 and not c2:
                        break
                    c1 = c1.ljust(block_sz, b"\x00")
                    c2 = c2.ljust(block_sz, b"\x00")
                    if c1 != c2:
                        diffs.append(offset)
                    compared += block_sz
                    offset   += block_sz
                    pbar.update(block_sz)

    except PermissionError:
        print_err("Permission denied on one or both paths")
        return
    except Exception as e:
        print_err(f"Comparison error: {e}")
        return

    print()
    print_kv("Sectors compared", f"{compared // block_sz:,}")
    print_kv("Differing sectors", str(len(diffs)))

    if not diffs:
        print_ok("Disks/images are IDENTICAL in the compared range.")
    else:
        print_err(f"{len(diffs)} sector(s) differ!")
        show = min(20, len(diffs))
        for d in diffs[:show]:
            print_kv(f"  Diff @ offset", f"0x{d:08x}  ({d:,} bytes)")
        if len(diffs) > show:
            print_info(f"  ... and {len(diffs) - show} more differences")

    audit(f"Sector compare {path1} vs {path2}: {len(diffs)} differences in {compared} bytes")
