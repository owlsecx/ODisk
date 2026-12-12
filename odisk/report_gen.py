from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime

from .colour_design_system import C, clr, print_err, print_info, print_ok, print_section
from .disk_enum import _human_size
from .optional_deps import tqdm
from .runtime import CONFIG, _open_private, audit, ensure_runtime, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 10 — Forensic Report Generation
# ═══════════════════════════════════════════════════════════════


def generate_report(device_path: str):
    ensure_runtime()
    print_section(f"Forensic Metadata Report — {os.path.basename(device_path)}")
    ts   = datetime.now()
    data = {
        "odisk_version"   : CONFIG.get("version", "1.0"),
        "report_generated": ts.isoformat(),
        "operator"        : os.environ.get("USER", "unknown"),
        "hostname"        : os.uname().nodename,
        "device"          : device_path,
        "analysis"        : {},
    }

    try:
        stat = os.stat(device_path)
        data["analysis"]["file_stat"] = {
            "size_bytes"   : stat.st_size,
            "size_human"   : _human_size(stat.st_size),
            "mode"         : oct(stat.st_mode),
            "inode"        : stat.st_ino,
            "mtime"        : datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "atime"        : datetime.fromtimestamp(stat.st_atime).isoformat(),
            "ctime"        : datetime.fromtimestamp(stat.st_ctime).isoformat(),
        }
    except Exception as e:
        data["analysis"]["file_stat"] = {"error": str(e)}

    try:
        blk = subprocess.check_output(
            ["blockdev", "--getsize64", "--getsz", device_path],
            stderr=subprocess.DEVNULL, text=True
        ).strip().split()
        if blk:
            data["analysis"]["blockdev"] = {
                "size_bytes" : blk[0] if blk else "?",
            }
    except:
        pass

    try:
        with open_evidence(device_path) as f:
            sec0 = f.read(512)
            sec1 = f.read(512)
        mbr_sig = sec0[510:512] == b"\x55\xaa"
        prot_mbr = len(sec0) > 0x1C2 and sec0[0x1BE + 4] == 0xEE
        data["analysis"]["mbr"] = {
            "boot_signature" : mbr_sig,
            "protective_mbr" : prot_mbr,
        }
        gpt = sec1[:8] == b"EFI PART"
        data["analysis"]["gpt"] = {"header_present": gpt}
    except Exception as e:
        data["analysis"]["mbr_gpt"] = {"error": str(e)}

    # Quick SHA-256
    print_info("Computing SHA-256 (for report)...")
    try:
        h = hashlib.sha256()
        size = 0
        with open_evidence(device_path) as f:
            with tqdm(unit="B", unit_scale=True, desc="  SHA-256",
                      bar_format="{l_bar}{bar:30}{r_bar}") as pbar:
                while chunk := f.read(4 * 1024 * 1024):
                    h.update(chunk)
                    size += len(chunk)
                    pbar.update(len(chunk))
        data["analysis"]["sha256"] = h.hexdigest()
    except Exception as e:
        data["analysis"]["sha256"] = f"error: {e}"

    ts_str = ts.strftime("%Y%m%d_%H%M%S")
    base   = os.path.basename(device_path).replace("/", "_")

    # Save JSON
    json_path = os.path.join(CONFIG["report_dir"], f"report_{base}_{ts_str}.json")
    try:
        with _open_private(json_path) as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print_ok(f"JSON report → {json_path}")
    except Exception as e:
        print_err(f"JSON save failed: {e}")

    # Save TXT
    txt_path = os.path.join(CONFIG["report_dir"], f"report_{base}_{ts_str}.txt")
    try:
        with _open_private(txt_path) as f:
            f.write("═" * 72 + "\n")
            f.write("  ODisk Forensic Metadata Report\n")
            f.write("═" * 72 + "\n")
            f.write(f"  Generated    : {data['report_generated']}\n")
            f.write(f"  Operator     : {data['operator']}\n")
            f.write(f"  Hostname     : {data['hostname']}\n")
            f.write(f"  ODisk Ver    : {data['odisk_version']}\n")
            f.write(f"  Device       : {data['device']}\n")
            f.write("─" * 72 + "\n")
            for k, v in data["analysis"].items():
                f.write(f"\n  [{k.upper()}]\n")
                if isinstance(v, dict):
                    for kk, vv in v.items():
                        f.write(f"    {kk:<22}: {vv}\n")
                else:
                    f.write(f"    {v}\n")
            f.write("\n" + "═" * 72 + "\n")
        print_ok(f"TXT report  → {txt_path}")
    except Exception as e:
        print_err(f"TXT save failed: {e}")

    audit(f"Report generated for {device_path} → {json_path}")
