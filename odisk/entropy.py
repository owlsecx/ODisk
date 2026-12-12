from __future__ import annotations

import math
import os

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_section, print_warn
from .optional_deps import tqdm
from .runtime import CONFIG, audit, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 6 — Entropy Analysis
# ═══════════════════════════════════════════════════════════════


def _block_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for f in freq:
        if f:
            p = f / n
            ent -= p * math.log2(p)
    return ent


def _entropy_label(e: float) -> str:
    if e < 1.0:
        return clr("NULL/EMPTY", C.DIM)
    if e < 3.5:
        return clr("STRUCTURED", C.BLUE)
    if e < 6.5:
        return clr("TEXT/CODE", C.GREEN)
    if e < 7.5:
        return clr("COMPRESSED/PACKED", C.YELLOW)
    return clr("ENCRYPTED/RANDOM", C.RED)


def entropy_analysis(device_path: str):
    print_section(f"Entropy Analysis — {os.path.basename(device_path)}")
    block_sz = CONFIG.get("entropy_block", 512)
    max_mb   = CONFIG.get("max_scan_mb", 64)
    max_bytes = max_mb * 1024 * 1024
    print_info(f"Block size: {block_sz} B | Max scan: {max_mb} MB")

    try:
        results = []
        offset  = 0
        with open_evidence(device_path) as f:
            with tqdm(total=max_bytes, unit="B", unit_scale=True,
                      desc=clr("  Scanning", C.CYAN), bar_format="{l_bar}{bar:40}{r_bar}") as pbar:
                while offset < max_bytes:
                    chunk = f.read(block_sz)
                    if not chunk:
                        break
                    e = _block_entropy(chunk)
                    results.append((offset, e))
                    offset += len(chunk)
                    pbar.update(len(chunk))
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
        return
    except Exception as ex:
        print_err(f"Read error: {ex}")
        return

    if not results:
        print_warn("No data read.")
        return

    entropies   = [e for _, e in results]
    avg_ent     = sum(entropies) / len(entropies)
    max_ent     = max(entropies)
    min_ent     = min(entropies)
    high_ent    = [o for o, e in results if e > 7.5]
    zero_blocks = [o for o, e in results if e == 0.0]

    print()
    print(hr("─", C.DIM))
    print_kv("Blocks analyzed",    f"{len(results):,}")
    print_kv("Average entropy",    f"{avg_ent:.4f} bits/byte")
    print_kv("Max entropy",        f"{max_ent:.4f}  {_entropy_label(max_ent)}")
    print_kv("Min entropy",        f"{min_ent:.4f}  {_entropy_label(min_ent)}")
    print_kv("High-entropy blocks (>7.5)", f"{len(high_ent):,}")
    print_kv("All-zero blocks",    f"{len(zero_blocks):,}")
    print(hr("─", C.DIM))

    # Visual entropy bar chart (sampled)
    print(clr("\n  [ Entropy Heatmap (sampled) ]", C.MAGENTA + C.BOLD))
    sample_count = min(60, len(results))
    step = max(1, len(results) // sample_count)
    bars = ""
    for i in range(0, len(results), step):
        e = results[i][1]
        if e < 1.0:   bars += clr("░", C.DIM)
        elif e < 4.0: bars += clr("▒", C.BLUE)
        elif e < 6.5: bars += clr("▓", C.GREEN)
        elif e < 7.5: bars += clr("█", C.YELLOW)
        else:         bars += clr("█", C.RED)
    print(f"  {bars}")
    print(clr("  ░=null ▒=structured ▓=text █=compressed █=encrypted", C.DIM))
    print()

    if high_ent:
        print_warn(f"{len(high_ent)} high-entropy block(s) detected — possible encryption or compression.")
        if len(high_ent) <= 5:
            for o in high_ent:
                print_kv("  High-entropy @ offset", f"0x{o:08X} ({o:,} bytes)")

    audit(f"Entropy analysis on {device_path}: avg={avg_ent:.4f}, high_entropy_blocks={len(high_ent)}")
