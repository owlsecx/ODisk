from __future__ import annotations

import os
from typing import Optional, Tuple

from .colour_design_system import C, clr, print_err, print_warn
from .disk_enum import list_disks

# ═══════════════════════════════════════════════════════════════
# DEVICE SELECTION HELPER
# ═══════════════════════════════════════════════════════════════


def pick_device(prompt: str = "Enter device / .dd / .img path") -> Optional[str]:
    list_disks(show_partitions=True)
    target = os.path.expanduser(input(clr(f"\n[?] {prompt}: ", C.WHITE)).strip())
    if not target:
        print_warn("No path entered.")
        return None
    if not os.path.lexists(target):
        print_err(f"Path not found: {target}")
        return None
    return target


def pick_two_devices(p1_msg="First device/image", p2_msg="Second device/image") -> Tuple[Optional[str], Optional[str]]:
    d1 = os.path.expanduser(input(clr(f"[?] {p1_msg}: ", C.WHITE)).strip())
    d2 = os.path.expanduser(input(clr(f"[?] {p2_msg}: ", C.WHITE)).strip())
    if not os.path.lexists(d1):
        print_err(f"Not found: {d1}")
        return None, None
    if not os.path.lexists(d2):
        print_err(f"Not found: {d2}")
        return None, None
    return d1, d2
