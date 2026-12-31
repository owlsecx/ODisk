from __future__ import annotations

import sys

from .cli_menu import menu_main
from .colour_design_system import C, clr
from .interrupt import single_interrupt

def main() -> None:
    single_interrupt()
    try:
        sys.exit(menu_main())
    except EOFError:
        print(clr("\n\n  Input closed. Nothing was done.\n", C.YELLOW))
        sys.exit(1)
    except KeyboardInterrupt:
        print(clr("\n\n[!] Interrupted. Exiting cleanly...\n", C.YELLOW), file=sys.stderr)
        sys.exit(130)

if __name__ == "__main__":
    main()
