from __future__ import annotations

import signal
import sys

from .cli_menu import main as _run
from .colour_design_system import C, clr
from .runtime import audit_warn

# ─── Signal Handler ──────────────────────────────────────────


def _sigint_handler(sig, frame):
    print(clr("\n\n[!] Interrupted. Exiting cleanly...\n", C.YELLOW))
    audit_warn("SIGINT received — user interrupted")
    sys.exit(0)


signal.signal(signal.SIGINT, _sigint_handler)


def main() -> int:
    return _run()


if __name__ == "__main__":
    sys.exit(main())
