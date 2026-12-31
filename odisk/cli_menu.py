from __future__ import annotations

import argparse
import sys
import time
from typing import List, Optional

from .audit_log import view_audit_log
from .banner import banner, forensic_warning
from .cloning import clone_disk
from .colour_design_system import C, clear, clr, pause, print_err, print_info, print_ok
from .device_select import pick_device, pick_two_devices
from .disk_enum import list_disks
from .entropy import entropy_analysis
from .filesystem_id import filesystem_card
from .hashing import calculate_hash, compare_hashes
from .hex_viewer import hex_dump_sector, read_custom_sector
from .partition_analysis import deep_partition_analysis
from .report_gen import generate_report
from .runtime import (
    CONFIG, VERSION, audit, audit_crit, audit_warn, check_root, config_path,
    ensure_runtime, reset_runtime,
)
from .sector_compare import sector_compare
from .signature_scan import scan_signatures
from .strings_extract import extract_strings

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════

MENU = [
    ("1",  "List & Enumerate Disks",        "Physical drives + partitions",   None),
    ("2",  "Hex Sector View",               "First N bytes, colorized",       None),
    ("3",  "Custom Sector Read",            "Offset + size (.dd supported)",  None),
    ("4",  "MBR / GPT Deep Analysis",       "Partition table, GUIDs, types",  None),
    ("5",  "Forensic Hashing",              "MD5/SHA1/SHA256/SHA512/BLAKE2",  None),
    ("6",  "Hash Comparison",               "Compare two devices/images",     None),
    ("7",  "Disk Cloning (.dd)",            "Forensic image + SHA256 sidecar",None),
    ("8",  "Entropy Analysis",              "Detect crypto/compression zones",None),
    ("9",  "String Extraction",             "ASCII + UTF-16 string carving",  None),
    ("10", "File Signature Scanner",        "Find files by their structure",  None),
    ("11", "Sector Comparison",             "Diff two disks/images sector-by-sector", None),
    ("12", "Forensic Report",              "Metadata, partitions, SHA-256: TXT + JSON + HTML", None),
    ("13", "View Audit Log",               "Show recent operation log",       None),
    ("14", "Reload Config",                "Re-read the config file",        None),
    ("15", "Filesystem Identity",          "Superblock card, no mount",      None),
    ("0",  "Exit",                          "Return to OS",                   None),
]


def print_menu():
    print(clr("\n  ┌─ OPERATIONS ─────────────────────────────────────────┐", C.CYAN))
    for cmd, title, desc, _ in MENU:
        if cmd == "0":
            print(clr("  ├──────────────────────────────────────────────────────┤", C.CYAN + C.DIM))
        n    = clr(f"  {cmd:>2}", C.CYAN + C.BOLD)
        t    = clr(f" {title}", C.WHITE)
        d    = clr(f"  — {desc}", C.DIM)
        print(f"  │ {n} {t}{d}")
    print(clr("  └──────────────────────────────────────────────────────┘", C.CYAN))


def _parse_offset(text: str) -> Optional[int]:
    try:
        value = int(str(text).strip() or "0", 0)
    except ValueError:
        return None
    if value < 0:
        return None
    return value


def menu_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ODisk", description=f"ODisk — Forensic Disk Toolkit {VERSION}",
                                     epilog="Exit code: 0 done, 1 not readable or not accepted, 2 wrong option.")
    parser.add_argument("--version", action="version", version=f"ODisk {VERSION}")
    parser.add_argument("--accept", action="store_true", help="Confirm the forensic warning")
    parser.add_argument("--no-root-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--fsid", metavar="PATH", help="Filesystem identity card, without mounting; saved as TXT, JSON and HTML")
    parser.add_argument("--offset", default="0", help="Byte offset for --fsid (decimal or 0x)")
    args = parser.parse_args(argv)

    if args.fsid is not None:
        if not args.accept:
            if sys.stdin.isatty():
                forensic_warning()
            else:
                print_err("Pass --accept to confirm read-only use.")
                return 1
        offset = _parse_offset(args.offset)
        if offset is None:
            print_err("Invalid --offset")
            return 1
        ensure_runtime()
        return 0 if filesystem_card(args.fsid, offset) else 1

    if not args.accept:
        forensic_warning()
    ensure_runtime()
    check_root()

    try:
        while True:
            clear()
            banner()
            print_menu()

            cmd = input(clr("\n[»] ODisk> ", C.CYAN + C.BOLD)).strip().lower()

            if cmd == "0":
                print(clr("\n  Exiting ODisk Forensic Suite...", C.MAGENTA + C.BOLD))
                audit("ODisk session ended")
                break

            elif cmd == "1":
                list_disks(show_partitions=True)

            elif cmd == "2":
                target = pick_device("Device / .dd path for hex view")
                if target:
                    hex_dump_sector(target)

            elif cmd == "3":
                target = pick_device("Device / .dd / .img path for custom read")
                if target:
                    read_custom_sector(target)

            elif cmd == "4":
                target = pick_device("Device / .dd path for partition analysis")
                if target:
                    deep_partition_analysis(target)

            elif cmd == "5":
                target = pick_device("Device / .dd path for hashing")
                if target:
                    custom = input(clr(
                        f"[?] Algorithms [{', '.join(CONFIG['hash_algorithms'])}] (Enter=default): ", C.WHITE
                    )).strip()
                    algos = [a.strip() for a in custom.split(",")] if custom else None
                    calculate_hash(target, algos)

            elif cmd == "6":
                print_info("Compare two devices or forensic images")
                d1, d2 = pick_two_devices("First device/image", "Second device/image")
                if d1 and d2:
                    compare_hashes(d1, d2)

            elif cmd == "7":
                target = pick_device("Source device / .dd for cloning")
                if target:
                    clone_disk(target)

            elif cmd == "8":
                target = pick_device("Device / .dd for entropy analysis")
                if target:
                    entropy_analysis(target)

            elif cmd == "9":
                target = pick_device("Device / .dd for string extraction")
                if target:
                    extract_strings(target)

            elif cmd == "10":
                target = pick_device("Device / .dd for signature scanning")
                if target:
                    scan_signatures(target)

            elif cmd == "11":
                print_info("Sector-by-sector comparison of two paths")
                d1, d2 = pick_two_devices("Source device/image", "Target device/image")
                if d1 and d2:
                    sector_compare(d1, d2)

            elif cmd == "12":
                target = pick_device("Device / .dd for report generation")
                if target:
                    generate_report(target)

            elif cmd == "13":
                view_audit_log()

            elif cmd == "14":
                reset_runtime()
                ensure_runtime()
                print_ok(f"Configuration reloaded from {config_path()}")

            elif cmd == "15":
                target = pick_device("Image or device for the filesystem identity card")
                if target:
                    raw_off = input(clr("[?] Byte offset (default 0, hex 0x.. allowed): ", C.WHITE)).strip() or "0"
                    off = _parse_offset(raw_off)
                    if off is None:
                        print_err("Invalid offset")
                    else:
                        filesystem_card(target, off)

            else:
                print_err("Invalid choice — enter a number from the menu")
                time.sleep(1)
                continue

            pause()

    except KeyboardInterrupt:
        print(clr("\n\n[!] Session terminated by operator.\n", C.YELLOW))
        audit_warn("Session terminated via keyboard interrupt")
        return 130
    except EOFError:
        print(clr("\n\n  Exiting ODisk Forensic Suite...\n", C.MAGENTA + C.BOLD))
        audit("ODisk session ended (input closed)")
        return 0
    except (OSError, ValueError) as e:
        print_err(f"Critical error: {e}")
        audit_crit(f"Unhandled exception: {e}")
        return 1
    finally:
        print(clr("\n" + "─" * 62, C.CYAN))
        print(clr("  ODisk | owlsec.org | khaled.s.haddad", C.DIM + C.CYAN))
        print(clr("─" * 62 + "\n", C.CYAN))
    return 0
