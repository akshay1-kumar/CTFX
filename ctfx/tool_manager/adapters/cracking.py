"""Password cracking with a wordlist: John the Ripper.

This reads a file of hashes and tries each word of a wordlist against them. It needs no network
and does not run anything from the challenge. The wordlist and the hash format are supplied by the
caller; the format becomes the value of ``--format`` only, so it cannot turn into another option.
"""

from __future__ import annotations

import re
from typing import Any

from ctfx.tool_manager.adapters import base
from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# John prints each cracked entry as "<password><padding>(<login>)"; the padding is two or more
# spaces, which its status lines ("Loaded ... (Raw-MD5 ...)") never have before the bracket.
_CRACKED = re.compile(r"(.+?)\s{2,}\((.*)\)\s*$")
_STATUS = ("Loaded ", "Note: ", "Warning", "Press ", "Session ", "Using ", "No password")


def parse_john(text: str) -> dict[str, Any]:
    """Cracked passwords John wrote to its output. Empty means it cracked nothing, not a failure."""
    cracked = []
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        hit = _CRACKED.match(line)
        if hit and not line.startswith(_STATUS):
            cracked.append({"password": hit[1].strip()[:200], "login": hit[2][:200]})
    return _limited("cracked", cracked)


OPERATIONS = (
    # A fresh pot in the run folder means every run cracks from scratch and the result is stored.
    Operation("john", "crack", "Crack password hashes with a wordlist", "local_analysis",
              (base.variant("--format={}"), base.wordlist("--wordlist={}"), "--pot=john.pot"),
              parse_john, frozenset({"text"}), saves_files=True),
)  # fmt: skip
