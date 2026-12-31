from __future__ import annotations

from typing import List

from .colour_design_system import C, clr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .progress import Progress
from .reports import save_reports
from .runtime import CONFIG, audit, ensure_runtime, evidence_size, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 9 — Sector Comparison
# ═══════════════════════════════════════════════════════════════


def sector_compare(path1: str, path2: str):
    ensure_runtime()
    print_section("Sector-by-Sector Comparison")
    print_info(f"Source : {path1}")
    print_info(f"Target : {path2}")

    raw_mb = input(clr("[?] Max MB to compare (Enter = everything): ", C.WHITE)).strip() or "0"
    try:
        max_mb = int(raw_mb, 0)
    except ValueError:
        print_err("Max MB must be a number")
        return
    if max_mb < 0:
        print_err("Max MB must be zero or positive")
        return
    sector = CONFIG["sector_size"]
    diffs: List[int] = []
    count = offset = 0
    try:
        s1, s2 = evidence_size(path1), evidence_size(path2)
        end    = min(s1, s2, max_mb * 1024 * 1024 or min(s1, s2))
        with open_evidence(path1) as f1, open_evidence(path2) as f2, Progress("Comparing", end) as bar:
            while offset < end:
                want   = min(sector * 2048, end - offset)
                c1, c2 = f1.read(want), f2.read(want)
                if not c1 or not c2:
                    break
                if c1 != c2:
                    for i in range(0, max(len(c1), len(c2)), sector):
                        if c1[i:i + sector] != c2[i:i + sector]:
                            count += 1
                            if len(diffs) < 10000:
                                diffs.append(offset + i)
                offset += want
                bar.add(want)
    except KeyboardInterrupt:
        print_warn("\nComparison cancelled by operator.")
        return
    except (OSError, ValueError) as e:
        print_err(f"Comparison error: {e}")
        return

    whole = offset >= max(s1, s2)
    print()
    print_kv("Sizes", f"{s1:,} / {s2:,} bytes")
    print_kv("Compared", f"{offset:,} bytes, {-(-offset // sector):,} sectors")
    print_kv("Differing sectors", f"{count:,}")
    if s1 != s2:
        print_err(f"The sizes differ by {abs(s1 - s2):,} bytes; what one has more is not compared.")
    if not count and whole:
        print_ok("Disks/images are IDENTICAL.")
    elif not count:
        print_info("No difference in the part that was compared.")
    else:
        print_err(f"{count:,} sector(s) differ!")
        for d in diffs[:20]:
            print_kv("  Diff @ offset", f"0x{d:08x}  ({d:,} bytes)")
        if count > 20:
            print_info(f"  ... and {count - 20:,} more differences")
    audit(f"Sector compare {path1} vs {path2}: {count} differences in {offset} bytes, sizes {s1}/{s2}")
    if input(clr("\n[?] Save the result to a report? (y/N): ", C.YELLOW)).strip().lower() in ("y", "yes"):
        data = {"target": path2, "sizes": [s1, s2], "compared_bytes": offset, "differing_sectors": count, "sector_size": sector, "listed": len(diffs), "offsets": [f"0x{d:x}" for d in diffs]}
        save_reports("comparison", path1, data, f"Target: {path2}\nSizes: {s1} / {s2}\nCompared: {offset} bytes\nDiffering sectors: {count} (listed: {len(diffs)})\n" + "".join(f"0x{d:x}\n" for d in diffs))
