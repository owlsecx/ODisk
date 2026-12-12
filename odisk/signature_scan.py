from __future__ import annotations

import os
from datetime import datetime

from .colour_design_system import C, clr, hr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .optional_deps import tqdm
from .runtime import CONFIG, _open_private, audit, ensure_runtime, open_evidence

# ═══════════════════════════════════════════════════════════════
# MODULE 8 — Deleted Partition Signature Scanner
# ═══════════════════════════════════════════════════════════════

SIGNATURES = {
    b"\x7fELF"              : "ELF Executable",
    b"\x55\xaa"             : "MBR Boot Signature",
    b"EFI PART"             : "GPT Header",
    b"\xeb\x52\x90NTFS"    : "NTFS VBR",
    b"\xeb\x58\x90MSDOS5.0": "FAT32 VBR",
    b"PK\x03\x04"           : "ZIP Archive",
    b"PK\x05\x06"           : "ZIP End of Central Dir",
    b"\x1f\x8b"             : "GZIP",
    b"BZh"                  : "BZIP2",
    b"\xfd7zXZ\x00"         : "XZ",
    b"\x89PNG\r\n\x1a\n"   : "PNG Image",
    b"\xff\xd8\xff"         : "JPEG Image",
    b"GIF87a"               : "GIF87 Image",
    b"GIF89a"               : "GIF89 Image",
    b"%PDF-"                : "PDF Document",
    b"\xd0\xcf\x11\xe0"    : "MS OLE2 (doc/xls/ppt)",
    b"RIFF"                 : "RIFF (WAV/AVI)",
    b"fLaC"                 : "FLAC Audio",
    b"ID3"                  : "MP3 (ID3 tag)",
    b"OggS"                 : "OGG Audio",
    b"\x00\x00\x01\xba"    : "MPEG Video",
    b"LUKS\xba\xbe"        : "LUKS Encrypted",
    b"SQLite format"        : "SQLite Database",
    b"\x52\x61\x72\x21"    : "RAR Archive",
    b"7z\xbc\xaf\x27\x1c" : "7-Zip Archive",
    b"\x04\x22\x4d\x18"   : "LZ4 Compressed",
    b"\xce\xfa\xed\xfe"   : "Mach-O (macOS Binary) LE",
    b"\xcf\xfa\xed\xfe"   : "Mach-O 64-bit LE",
    b"MZ"                   : "PE/DOS Executable (Windows)",
    b"#!/"                  : "Script (shebang)",
    b"<?php"                : "PHP Script",
    b"<html"                : "HTML Document",
    b"<HTML"                : "HTML Document",
}


def scan_signatures(device_path: str):
    ensure_runtime()
    print_section(f"File Signature Scanner — {os.path.basename(device_path)}")
    max_mb    = CONFIG.get("max_scan_mb", 256)
    max_bytes = max_mb * 1024 * 1024
    block_sz  = 4 * 1024 * 1024
    overlap   = 32  # byte overlap between blocks to catch boundary hits

    print_info(f"Scanning up to {max_mb} MB for {len(SIGNATURES)} known file signatures")
    all_sigs = list(SIGNATURES.items())
    findings = []

    try:
        with open_evidence(device_path) as f:
            buf    = b""
            offset = 0
            with tqdm(total=max_bytes, unit="B", unit_scale=True,
                      desc=clr("  Scanning", C.CYAN), bar_format="{l_bar}{bar:40}{r_bar}") as pbar:
                while offset < max_bytes:
                    chunk = f.read(block_sz)
                    if not chunk:
                        break
                    buf = buf[-overlap:] + chunk
                    buf_offset = offset - min(offset, overlap)
                    for sig, name in all_sigs:
                        pos = 0
                        while True:
                            idx = buf.find(sig, pos)
                            if idx == -1:
                                break
                            abs_pos = buf_offset + idx
                            if not any(abs_pos == x[0] and name == x[1] for x in findings):
                                findings.append((abs_pos, name, sig.hex()))
                            pos = idx + 1
                    offset += len(chunk)
                    pbar.update(len(chunk))
    except PermissionError:
        print_err(f"Permission denied: {device_path}")
        return
    except Exception as e:
        print_err(f"Scan error: {e}")
        return

    findings.sort(key=lambda x: x[0])
    print()
    print_kv("Total signatures found", str(len(findings)))

    if not findings:
        print_warn("No recognizable file signatures found in scanned region.")
        return

    print(hr("─", C.DIM))
    for abs_pos, name, sig_hex in findings[:200]:
        print(f"  {clr(f'0x{abs_pos:012x}', C.MAGENTA)}  {clr(sig_hex.ljust(20), C.DIM)}  {clr(name, C.CYAN)}")
    if len(findings) > 200:
        print_info(f"... and {len(findings) - 200} more (save to file to see all)")
    print(hr("─", C.DIM))

    ans = input(clr("\n[?] Save results to file? (y/N): ", C.YELLOW)).strip().lower()
    if ans in ("y", "yes"):
        ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"sigscan_{os.path.basename(device_path)}_{ts}.txt"
        fpath = os.path.join(CONFIG["report_dir"], fname)
        try:
            with _open_private(fpath) as f:
                f.write(f"# ODisk Signature Scan\n# Device: {device_path}\n# Date: {datetime.now()}\n\n")
                for abs_pos, name, sig_hex in findings:
                    f.write(f"0x{abs_pos:012x}  {sig_hex:<20}  {name}\n")
            print_ok(f"Saved → {fpath}")
            audit(f"Signature scan saved → {fpath} ({len(findings)} hits)")
        except Exception as e:
            print_err(f"Save failed: {e}")
