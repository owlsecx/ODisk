from __future__ import annotations

import hashlib
import os
import shutil
import stat
import time
from typing import Any, Dict, Optional, Tuple

from .colour_design_system import C, clr, print_err, print_info, print_kv, print_ok, print_section, print_warn
from .disk_enum import _human_size
from .progress import Progress
from .runtime import (
    CONFIG, _mkdir, _open_private, audit, audit_err, audit_warn, ensure_runtime,
    evidence_size, free_base, is_raw_device, open_evidence,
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


def _read_past_errors(src: Any, at: int, size: int, sector: int) -> Tuple[bytes, int]:
    """(data, sectors that cannot be read, filled with zeros). A block with a
    bad sector is read again piece by piece, so that only that sector is lost."""
    out, bad = bytearray(), 0
    while len(out) < size:
        want = min(sector, size - len(out))
        try:
            src.seek(at + len(out))
            part = src.read(want)
            if not part:
                break
        except OSError:
            part = bytes(want)
            bad += 1
        out += part
    return bytes(out), bad

def copy_evidence(source: str, dest: str, size: int, block: int = 4 * 1024 * 1024) -> Dict[str, Any]:
    """Copies size bytes; raises OSError if the copy cannot be written."""
    hasher = hashlib.sha256()
    state: Dict[str, Any] = {"copied": 0, "bad_sectors": 0, "bad_at": [], "sha256": ""}
    with open_evidence(source) as buffered:
        src = buffered.raw                      # no read-ahead over a bad sector
        fd  = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as dst, Progress("Cloning", size) as bar:
            while state["copied"] < size:
                at, want = state["copied"], min(block, size - state["copied"])
                try:
                    src.seek(at)
                    chunk = src.read(want)
                except OSError:
                    chunk, bad = _read_past_errors(src, at, want, 512)
                    state["bad_sectors"] += bad
                    state["bad_at"].append(at)
                if not chunk:
                    break
                dst.write(chunk)
                hasher.update(chunk)
                state["copied"] += len(chunk)
                bar.add(len(chunk))
            dst.flush()
            os.fsync(dst.fileno())
    state["sha256"] = hasher.hexdigest()
    return state

def clone_disk(source: str) -> bool:
    ensure_runtime()
    print_section(f"Forensic Disk Clone — {os.path.basename(source)}")
    print_info("The source is opened read-only. The clone is a new file.")
    try:
        size = evidence_size(source)
        with open_evidence(source):
            pass
    except (OSError, ValueError) as e:
        print_err(f"Cannot read the source: {e}")
        return False

    def_path = free_base(CONFIG["clone_dir"], os.path.basename(source)) + ".dd"
    dest = os.path.expanduser(input(clr(f"[?] Destination .dd path [{def_path}]: ", C.WHITE)).strip()) or def_path
    reason = _refuse_clone_dest(source, dest)
    if not reason:
        folder = os.path.dirname(os.path.abspath(dest))
        while not os.path.isdir(folder):
            folder = os.path.dirname(folder)
        free = shutil.disk_usage(folder).free
        if free < size:
            reason = f"Not enough space: {_human_size(size)} needed, {_human_size(free)} free in {folder}"
    if reason:
        print_err(reason)
        audit_warn(f"Clone refused: {source} → {dest} ({reason})")
        return False

    print_info(f"Source : {source}  ({_human_size(size)}, {size:,} bytes)")
    print_info(f"Dest   : {dest}")
    if input(clr("[?] Proceed with cloning? (yes/NO): ", C.YELLOW)).strip().lower() != "yes":
        print_warn("Clone aborted.")
        return False
    audit(f"Clone started: {source} → {dest}")
    started = time.time()
    problem = ""
    state: Dict[str, Any] = {}
    try:
        _mkdir(os.path.dirname(dest) or ".")
        state = copy_evidence(source, dest, size)
        if state["copied"] != size:
            problem = f"only {state['copied']:,} of {size:,} bytes could be read"
    except KeyboardInterrupt:
        problem = "interrupted by operator"
    except OSError as e:
        problem = str(e)
    if problem:
        # half an image must not be taken for a whole one
        if os.path.exists(dest):
            os.replace(dest, dest + ".incomplete")
            print_warn(f"What was copied is in {dest}.incomplete")
        print_err(f"Clone NOT complete: {problem}")
        audit_err(f"Clone not complete: {source} → {dest}: {problem}")
        return False

    elapsed = max(time.time() - started, 0.001)
    if state["bad_sectors"]:
        print_warn(f"Clone complete, but {state['bad_sectors']} sector(s) could not be read and are zeros in the image:")
        for at in state["bad_at"][:20]:
            print_kv("  in the block at", f"0x{at:x}")
    else:
        print_ok("Clone complete!")
    print_kv("  Bytes cloned",   f"{state['copied']:,}  ({_human_size(state['copied'])})")
    print_kv("  Time elapsed",   f"{elapsed:.1f} s  ({state['copied'] / elapsed / 1048576:.1f} MB/s)")
    print_kv("  SHA-256 (data written)", state["sha256"])
    try:
        with _open_private(dest + ".sha256") as hf:
            hf.write(f"{state['sha256']}  {os.path.basename(dest)}\n")
        print_ok(f"Hash sidecar → {dest}.sha256")
    except OSError as e:
        print_err(f"Hash sidecar not written: {e}")
    audit(f"Clone done: {source} → {dest}, sha256={state['sha256']}, unreadable sectors={state['bad_sectors']}")
    return True
