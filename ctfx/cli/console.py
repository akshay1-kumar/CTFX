"""Terminal output helpers."""

from __future__ import annotations

import re

from rich.console import Console
from rich.markup import escape

out = Console()
err = Console(stderr=True)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe(value: object) -> str:
    """Make untrusted text printable.

    Challenge data can carry terminal escape sequences, bidirectional overrides and
    Rich markup; show the first two visibly and disarm the third.
    """
    return escape(_CONTROL.sub(lambda m: f"\\x{ord(m[0]):02x}", str(value)))
