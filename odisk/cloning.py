from __future__ import annotations

import hashlib
import os
import stat
import time
from datetime import datetime
from typing import Optional

from .colour_design_system import C, clr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .disk_enum import _human_size
from .optional_deps import tqdm
from .runtime import (
    CONFIG, _mkdir, _open_private, audit, audit_err, audit_warn, ensure_runtime,
    is_raw_device, open_evidence,
)

# ═══════════════════════════════════════════════════════════════
# MODULE 5 — Disk Cloning (.dd Forensic Image)
# ═══════════════════════════════════════════════════════════════


def _refuse_clone_dest(source: str, dest: str) -> Optional[str]:
    if os.path.realpath(dest) == os.path.realpath(source):
        return "Refusing to clone a file onto itself."
    if os.path.lexists(dest):
        try:
            st = os.stat(dest)
        except OSError as e:
            return f"Cannot use destination: {e}"
        if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            return "Refusing to write a clone onto a device."
        return "Destination exists. ODisk does not overwrite images."
    parent = os.path.dirname(dest) or "."
    if os.path.isdir(parent) and is_raw_device(parent):
        return "Refusing to write a clone onto a device."
    return None


def clone_disk(source: str):
    ensure_runtime()
    if CONFIG.get("safe_mode", True):
        print_warn("SAFE MODE: the source is opened read-only. The clone is a new file.")
    print_section(f"Forensic Disk Clone — {os.path.basename(source)}")

    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    def_name = f"{os.path.basename(source)}_{ts}.dd"
    def_path = os.path.join(CONFIG["clone_dir"], def_name)

    dest = input(clr(f"[?] Destination .dd path [{def_path}]: ", C.WHITE)).strip() or def_path
    reason = _refuse_clone_dest(source, dest)
    if reason:
        print_err(reason)
        audit_warn(f"Clone refused: {source} → {dest} ({reason})")
        return

    try:
        src_size = os.path.getsize(source)
    except Exception:
        src_size = 0

    print_info(f"Source : {source}  ({_human_size(src_size)})")
    print_info(f"Dest   : {dest}")
    confirm = input(clr("[?] Proceed with cloning? (yes/NO): ", C.YELLOW)).strip().lower()
    if confirm != "yes":
        print_warn("Clone aborted.")
        return

    block_size = 4 * 1024 * 1024
    hasher_sha = hashlib.sha256()
    start_time = time.time()
    cloned     = 0
    errors     = 0

    audit(f"Clone started: {source} → {dest}")

    try:
        _mkdir(os.path.dirname(dest) or ".")
        with open_evidence(source) as src_f:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as dst_f:
                kwargs = {}
                if src_size > 0:
                    kwargs["total"] = src_size
                with tqdm(unit="B", unit_scale=True, desc=clr("  Cloning", C.CYAN),
                          bar_format="{l_bar}{bar:40}{r_bar}", **kwargs) as pbar:
                    while True:
                        if src_size and cloned >= src_size:
                            break
                        try:
                            chunk = src_f.read(block_size)
                        except IOError as ie:
                            print_warn(f"\nRead error at offset {cloned}: {ie} — writing zeros")
                            remain = block_size
                            if src_size:
                                remain = min(block_size, src_size - cloned)
                            chunk = b"\x00" * max(remain, 0)
                            errors += 1
                            try:
                                src_f.seek(cloned + len(chunk))
                            except Exception:
                                break
                            if errors > 64 or not chunk:
                                print_err("Too many read errors. Clone stopped.")
                                break
                        if not chunk:
                            break
                        dst_f.write(chunk)
                        hasher_sha.update(chunk)
                        cloned += len(chunk)
                        pbar.update(len(chunk))

        elapsed  = time.time() - start_time
        speed    = (cloned / elapsed / 1024 / 1024) if elapsed > 0 else 0
        digest   = hasher_sha.hexdigest()

        print()
        print_ok("Clone complete!")
        print_kv("  Bytes cloned",   f"{cloned:,}  ({_human_size(cloned)})")
        print_kv("  Time elapsed",   f"{elapsed:.1f} s  ({speed:.1f} MB/s)")
        print_kv("  Read errors",    str(errors))
        print_kv("  SHA-256 (image)", digest)

        hash_file = dest + ".sha256"
        with _open_private(hash_file) as hf:
            hf.write(f"{digest}  {os.path.basename(dest)}\n")
        print_ok(f"Hash sidecar → {hash_file}")
        audit(f"Clone done: {source} → {dest}, sha256={digest}, errors={errors}")

    except KeyboardInterrupt:
        print_warn("\nClone interrupted by operator.")
        audit_warn(f"Clone interrupted: {source} → {dest}, cloned={cloned}")
    except PermissionError:
        print_err(f"Permission denied: {source}")
    except Exception as e:
        print_err(f"Clone error: {e}")
        audit_err(f"Clone error: {source} → {dest}: {e}")
