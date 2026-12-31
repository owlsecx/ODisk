from __future__ import annotations

import os

from .colour_design_system import C, clr, hr, print_err, print_info, print_section, print_warn
from .runtime import ensure_runtime, log_file

# ═══════════════════════════════════════════════════════════════
# MODULE 11 — Audit Log Viewer
# ═══════════════════════════════════════════════════════════════


def view_audit_log():
    ensure_runtime()
    print_section(f"Audit Log — {log_file()}")
    if not os.path.exists(log_file()):
        print_warn("No audit log found yet.")
        return
    try:
        with open(log_file(), encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        show  = lines[-80:] if len(lines) > 80 else lines
        print_info(f"Showing last {len(show)} of {len(lines)} entries")
        print(hr("─", C.DIM))
        for line in show:
            line = line.rstrip()
            if "ERROR" in line or "CRITICAL" in line:
                print(clr(line, C.RED))
            elif "WARNING" in line:
                print(clr(line, C.YELLOW))
            else:
                print(clr(line, C.DIM + C.WHITE))
        print(hr("─", C.DIM))
    except OSError as e:
        print_err(f"Could not read audit log: {e}")
