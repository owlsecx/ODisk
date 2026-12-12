from __future__ import annotations

import sys

from .colour_design_system import C, clr, hr, print_err, term_width
from .runtime import CONFIG, audit

# ─── Banner ──────────────────────────────────────────────────


def banner():
    ver = CONFIG.get("version", "1.0")
    print(clr(r"""
  ██████╗ ██████╗ ██╗███████╗██╗  ██╗
 ██╔═══██╗██╔══██╗██║██╔════╝██║ ██╔╝
 ██║   ██║██║  ██║██║███████╗█████╔╝ 
 ██║   ██║██║  ██║██║╚════██║██╔═██╗ 
 ╚██████╔╝██████╔╝██║███████║██║  ██╗
  ╚═════╝ ╚═════╝ ╚═╝╚══════╝╚═╝  ╚═╝
""", C.CYAN))
    print(clr(f" Advanced Disk Forensic Suite  v{ver}", C.MAGENTA + C.BOLD))
    print(clr(" MBR│GPT│Identity│Entropy│Clone│Hex│Strings│Compare", C.WHITE))
    print()
    print(clr(" Author  : ", C.DIM + C.WHITE) + clr("khaled.s.haddad", C.CYAN) +
          clr("  │  Website : ", C.DIM + C.WHITE) + clr("owlsec.org", C.CYAN))
    print(clr(" Platform: ", C.DIM + C.WHITE) + clr("OwlSec OS (Debian-based)", C.GRAY))
    print(hr())


# ─── Forensic Warning ────────────────────────────────────────
def forensic_warning():
    w = min(term_width(), 80)
    border = "═" * w
    print(clr(border, C.RED))
    print(clr("  *** FORENSIC WARNING — READ BEFORE PROCEEDING ***", C.RED + C.BOLD))
    print(clr("  This tool operates with DIRECT low-level disk access.", C.YELLOW))
    print(clr("  Any write operation WILL destroy forensic evidence integrity.", C.YELLOW))
    print(clr("  Always use a hardware write-blocker or work on verified images.", C.YELLOW))
    print(clr("  Unauthorized disk access may violate local laws.", C.YELLOW))
    print(clr(border, C.RED))
    print()
    try:
        answer = input(clr("  Type 'ACCEPT' to confirm you understand the risk: ", C.WHITE)).strip()
    except EOFError:
        answer = ""
    if answer != "ACCEPT":
        print_err("Risk not accepted. Exiting.")
        sys.exit(1)
    print()
    audit("Forensic warning accepted by operator")
