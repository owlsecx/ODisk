from __future__ import annotations

import os
import shutil
import sys

# ─── ANSI Color Palette ──────────────────────────────────────


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    GRAY    = "\033[90m"
    UNDERLINE = "\033[4m"
    BG_RED  = "\033[41m"
    BG_BLUE = "\033[44m"
    ITALIC  = "\033[3m"


_ON = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

def color(text: str, *clrs: str) -> str:
    return "".join(clrs) + str(text) + C.RESET if _ON else str(text)

def plain(text) -> str:
    """Names on a disk may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))


def clr(text: str, *clrs: str) -> str:
    return color(text, *clrs)


# ─── Terminal Utilities ──────────────────────────────────────
def clear():
    if os.environ.get("ODISK_NO_CLEAR") or not sys.stdout.isatty():
        return
    print("\033[2J\033[H", end="")


def pause(msg: str = "\n[↩] Press Enter to continue..."):
    input(clr(msg, C.YELLOW))


def term_width() -> int:
    return shutil.get_terminal_size().columns


def hr(ch: str = "─", col: str = C.CYAN) -> str:
    return clr(ch * min(term_width(), 80), col)


def print_section(title: str):
    w = min(term_width(), 80)
    pad = (w - len(title) - 4) // 2
    print(clr("╔" + "═" * (w - 2) + "╗", C.CYAN))
    print(clr("║" + " " * pad, C.CYAN) + clr(f"  {title}  ", C.WHITE + C.BOLD) + clr(" " * (w - 2 - pad - len(title) - 4) + "║", C.CYAN))
    print(clr("╚" + "═" * (w - 2) + "╝", C.CYAN))


def print_ok(msg: str):
    print(clr("[✔] ", C.GREEN + C.BOLD) + clr(msg, C.WHITE))


def print_err(msg: str):
    print(clr("[✘] ", C.RED + C.BOLD) + clr(msg, C.RED), file=sys.stderr)


def print_warn(msg: str):
    print(clr("[!] ", C.YELLOW + C.BOLD) + clr(msg, C.YELLOW))


def print_info(msg: str):
    print(clr("[i] ", C.CYAN) + clr(msg, C.WHITE))


def print_kv(key: str, val: str, kw: int = 28):
    print(f"  {clr(key.ljust(kw), C.CYAN)}: {clr(val, C.WHITE)}")
