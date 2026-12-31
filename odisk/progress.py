from __future__ import annotations

import sys
import time

from .colour_design_system import C, clr

class Progress:
    """A line that is renewed twice a second; silent where nobody watches."""

    def __init__(self, what: str, total: int = 0) -> None:
        self.what, self.total = what, total
        self.done  = 0
        self.start = self.shown = time.time()
        self.live  = sys.stderr.isatty()

    def __enter__(self) -> "Progress":
        return self

    def __exit__(self, *_: object) -> None:
        if self.live:
            print("\r" + " " * 78 + "\r", end="", file=sys.stderr, flush=True)

    def add(self, n: int) -> None:
        self.done += n
        now = time.time()
        if not self.live or now - self.shown < 0.5:
            return
        self.shown = now
        speed = self.done / max(now - self.start, 0.001)
        text  = f"  {self.what}: {self.done / 1048576:,.0f} MB"
        if self.total:
            left  = max(self.total - self.done, 0) / max(speed, 1)
            text += f" of {self.total / 1048576:,.0f} MB  {self.done / self.total * 100:5.1f}%  {int(left // 60)}:{int(left % 60):02d} left"
        print("\r" + clr(f"{text}  ({speed / 1048576:,.0f} MB/s)"[:77].ljust(77), C.CYAN), end="", file=sys.stderr, flush=True)
