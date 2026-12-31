from __future__ import annotations

import math
import os
from collections import Counter
from typing import List

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_section, print_warn
from .progress import Progress
from .runtime import CONFIG, audit, ensure_runtime, open_evidence, scan_limit

# ═══════════════════════════════════════════════════════════════
# MODULE 6 — Entropy Analysis
# ═══════════════════════════════════════════════════════════════


def _block_entropy(data: bytes) -> float:
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) + 0.0 if n else 0.0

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
    ensure_runtime()
    block_sz = CONFIG["entropy_block"]
    try:
        limit, _ = scan_limit(device_path)
        print_info(f"Block size: {block_sz} B")
        results, offset = [], 0
        zeros: List[int] = []
        with open_evidence(device_path) as f, Progress("Entropy", limit) as bar:
            while offset < limit:
                part = f.read(min(block_sz * 2048, limit - offset))
                if not part:
                    break
                for i in range(0, len(part), block_sz):
                    block = part[i:i + block_sz]
                    if not any(block):
                        zeros.append(offset + i)
                    results.append((offset + i, _block_entropy(block)))
                offset += len(part)
                bar.add(len(part))
    except (OSError, ValueError) as ex:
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

    print()
    print(hr("─", C.DIM))
    print_kv("Blocks analyzed",    f"{len(results):,}")
    print_kv("Average entropy",    f"{avg_ent:.4f} bits/byte")
    print_kv("Max entropy",        f"{max_ent:.4f}  {_entropy_label(max_ent)}")
    print_kv("Min entropy",        f"{min_ent:.4f}  {_entropy_label(min_ent)}")
    print_kv("High-entropy blocks (>7.5)", f"{len(high_ent):,}")
    print_kv("All-zero blocks",    f"{len(zeros):,}")
    print(hr("─", C.DIM))

    # Visual entropy bar chart (sampled)
    print(clr("\n  [ Entropy Heatmap (sampled) ]", C.MAGENTA + C.BOLD))
    sample_count = min(60, len(results))
    step = -(-len(results) // sample_count)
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
