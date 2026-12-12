from __future__ import annotations

import hashlib
import os
import time
from datetime import datetime
from typing import Dict, List, Optional

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .disk_enum import _human_size
from .optional_deps import tqdm
from .runtime import CONFIG, _open_private, audit, audit_err, audit_warn, ensure_runtime, open_evidence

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


def calculate_hash(device_path: str, custom_algos: Optional[List[str]] = None):
    ensure_runtime()
    algos = custom_algos or CONFIG.get("hash_algorithms", ["sha256"])
    algos = [a.lower() for a in algos]

    # Validate algos
    supported = set(hashlib.algorithms_guaranteed)
    valid = [a for a in algos if a in supported]
    if not valid:
        print_err("No valid hash algorithms found in config.")
        return
    if len(valid) < len(algos):
        bad = set(algos) - set(valid)
        print_warn(f"Unsupported algorithms skipped: {', '.join(bad)}")

    print_section(f"Forensic Integrity Hashing — {os.path.basename(device_path)}")
    print_info(f"Algorithms: {', '.join(a.upper() for a in valid)}")
    print_info("This may take several minutes for large disks...")
    print()

    hashers = {a: hashlib.new(a) for a in valid}
    start_time = time.time()

    try:
        total_size = 0
        try:
            total_size = os.path.getsize(device_path)
        except:
            pass

        block_size = 4 * 1024 * 1024  # 4 MB

        def _hash_loop(f):
            while True:
                chunk = f.read(block_size)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)

        with open_evidence(device_path) as f:
            if total_size > 0:
                with tqdm(
                    total=total_size, unit="B", unit_scale=True,
                    desc=clr("  Hashing", C.CYAN), bar_format="{l_bar}{bar:40}{r_bar}",
                    leave=True,
                ) as pbar:
                    while True:
                        chunk = f.read(block_size)
                        if not chunk:
                            break
                        for h in hashers.values():
                            h.update(chunk)
                        pbar.update(len(chunk))
            else:
                with tqdm(unit="B", unit_scale=True, desc=clr("  Hashing", C.CYAN), leave=True) as pbar:
                    while True:
                        chunk = f.read(block_size)
                        if not chunk:
                            break
                        for h in hashers.values():
                            h.update(chunk)
                        pbar.update(len(chunk))

        elapsed   = time.time() - start_time
        digests   = {a: hashers[a].hexdigest() for a in valid}
        speed_mbs = (total_size / elapsed / 1024 / 1024) if total_size and elapsed > 0 else 0

        print()
        print(hr())
        print_kv("Device",   device_path)
        print_kv("Size",     _human_size(total_size) if total_size else "Unknown")
        print_kv("Elapsed",  f"{elapsed:.2f} s")
        print_kv("Speed",    f"{speed_mbs:.1f} MB/s" if speed_mbs else "—")
        print(hr("─", C.DIM))

        for algo, digest in digests.items():
            col = HASH_DISPLAY_COLORS.get(algo, C.WHITE)
            print(f"  {clr(algo.upper().ljust(10), C.WHITE + C.BOLD)}: {clr(digest, col + C.BOLD)}")

        print(hr())

        # Save hash report
        _save_hash_report(device_path, digests, total_size, elapsed)
        audit("Hashes: " + "; ".join(f"{a}:{d}" for a, d in digests.items()) +
              f" — device={device_path}")

    except KeyboardInterrupt:
        print_warn("\nHashing cancelled by operator.")
        audit_warn(f"Hashing cancelled mid-operation on {device_path}")
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
    except Exception as e:
        print_err(f"Hash error: {e}")
        audit_err(f"Hash error on {device_path}: {e}")


def _save_hash_report(device_path: str, digests: Dict[str, str], size: int, elapsed: float):
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"hashreport_{os.path.basename(device_path)}_{ts}.txt"
    fpath = os.path.join(CONFIG["report_dir"], fname)
    try:
        with _open_private(fpath) as f:
            f.write("# ODisk Forensic Hash Report\n")
            f.write(f"# Generated : {datetime.now()}\n")
            f.write(f"# Device    : {device_path}\n")
            f.write(f"# Size      : {_human_size(size)} ({size} bytes)\n")
            f.write(f"# Elapsed   : {elapsed:.2f} s\n")
            f.write("─" * 72 + "\n")
            for algo, digest in digests.items():
                f.write(f"{algo.upper():<12}: {digest}\n")
        print_ok(f"Hash report saved → {fpath}")
    except Exception as e:
        print_warn(f"Could not save hash report: {e}")


def compare_hashes(path1: str, path2: str):
    """Compare hash digests of two devices or images."""
    ensure_runtime()
    print_section("Cross-Device Hash Comparison")
    algos = CONFIG.get("hash_algorithms", ["sha256"])

    def _compute(path):
        hashers = {a: hashlib.new(a) for a in algos if a in hashlib.algorithms_guaranteed}
        with open_evidence(path) as f:
            while chunk := f.read(4 * 1024 * 1024):
                for h in hashers.values():
                    h.update(chunk)
        return {a: h.hexdigest() for a, h in hashers.items()}

    try:
        print_info(f"Hashing source : {path1}")
        d1 = _compute(path1)
        print_info(f"Hashing target : {path2}")
        d2 = _compute(path2)
    except Exception as e:
        print_err(f"Comparison failed: {e}")
        return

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
        print_ok("All hashes MATCH — forensic integrity confirmed.")
    else:
        print_err("Hash mismatch detected — images differ or integrity broken!")
    audit(f"Hash comparison {path1} vs {path2} — all_match={all_match}")
