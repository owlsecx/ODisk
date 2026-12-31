from __future__ import annotations

import hashlib
import os
import time
from typing import Dict, List, Optional

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .disk_enum import _human_size
from .progress import Progress
from .reports import save_reports
from .runtime import CONFIG, audit, audit_err, audit_warn, ensure_runtime, evidence_size, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 4 — Multi-Algorithm Forensic Hashing
# ═══════════════════════════════════════════════════════════════

HASH_DISPLAY_COLORS = {
    "md5"    : C.YELLOW,
    "sha1"   : C.CYAN,
    "sha256" : C.GREEN,
    "sha512" : C.MAGENTA,
    "blake2b": C.ORANGE,
    "blake2s": C.BLUE,
}


def usable(names: List[str]) -> List[str]:
    """Known algorithms; shake digests have no fixed length and are none here."""
    names = list(dict.fromkeys(str(a).lower().strip() for a in names))
    good  = [a for a in names if a in hashlib.algorithms_guaranteed and not a.startswith("shake")]
    if len(good) < len(names):
        print_warn(f"Unsupported algorithms skipped: {', '.join(a for a in names if a not in good)}")
    return good

def digests_of(path: str, algos: List[str]) -> Dict[str, str]:
    hashers = {a: hashlib.new(a) for a in algos}
    with open_evidence(path) as f, Progress(f"Hashing {os.path.basename(path)}", evidence_size(path)) as bar:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            bar.add(len(chunk))
    return {a: h.hexdigest() for a, h in hashers.items()}

def calculate_hash(device_path: str, custom_algos: Optional[List[str]] = None):
    ensure_runtime()
    print_section(f"Forensic Integrity Hashing — {os.path.basename(device_path)}")
    valid = usable(custom_algos or CONFIG["hash_algorithms"])
    if not valid:
        print_err("No valid hash algorithm named.")
        return
    print_info(f"Algorithms: {', '.join(a.upper() for a in valid)}")
    started = time.time()
    try:
        size    = evidence_size(device_path)
        digests = digests_of(device_path, valid)
    except KeyboardInterrupt:
        print_warn("\nHashing cancelled by operator.")
        audit_warn(f"Hashing cancelled mid-operation on {device_path}")
        return
    except (OSError, ValueError) as e:
        print_err(f"Hash error: {e}")
        audit_err(f"Hash error on {device_path}: {e}")
        return
    elapsed = max(time.time() - started, 0.001)
    print(hr())
    print_kv("Device",   device_path)
    print_kv("Size",     f"{_human_size(size)} ({size:,} bytes)")
    print_kv("Elapsed",  f"{elapsed:.2f} s  ({size / elapsed / 1048576:.1f} MB/s)")
    print(hr("─", C.DIM))
    for algo, digest in digests.items():
        print(f"  {clr(algo.upper().ljust(10), C.WHITE + C.BOLD)}: {clr(digest, HASH_DISPLAY_COLORS.get(algo, C.WHITE) + C.BOLD)}")
    print(hr())
    save_reports("hashreport", device_path, {"size_bytes": size, "elapsed_seconds": round(elapsed, 2), "digests": digests},
                 f"Size     : {_human_size(size)} ({size} bytes)\n" + "".join(f"{a.upper():<12}: {d}\n" for a, d in digests.items()))
    audit("Hashes: " + "; ".join(f"{a}:{d}" for a, d in digests.items()) + f" — device={device_path}")

def compare_hashes(path1: str, path2: str):
    """Compare hash digests of two devices or images."""
    ensure_runtime()
    print_section("Cross-Device Hash Comparison")
    algos = usable(CONFIG["hash_algorithms"])
    if not algos:
        print_err("No valid hash algorithm in the config: nothing was compared.")
        return
    try:
        d1, d2 = digests_of(path1, algos), digests_of(path2, algos)
        s1, s2 = evidence_size(path1), evidence_size(path2)
    except KeyboardInterrupt:
        print_warn("\nComparison cancelled by operator.")
        return
    except (OSError, ValueError) as e:
        print_err(f"Comparison failed: {e}")
        return

    print_kv("Size", f"{s1:,} / {s2:,} bytes")
    print(hr())
    all_match = True
    for algo in d1:
        h1 = d1[algo]
        h2 = d2.get(algo, "—")
        match = h1 == h2
        if not match:
            all_match = False
        status = clr("MATCH  ✔", C.GREEN + C.BOLD) if match else clr("DIFFER ✘", C.RED + C.BOLD)
        print(f"  {clr(algo.upper().ljust(10), C.WHITE)} {status}")
        print_kv(f"  Source", h1)
        print_kv(f"  Target", h2)
        print()
    print(hr())
    if all_match:
        print_ok("All hashes MATCH — the content is the same.")
    else:
        print_err("Hash mismatch — the content differs.")
    audit(f"Hash comparison {path1} vs {path2} — all_match={all_match}")
