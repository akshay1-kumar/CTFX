"""Memory-image analysis with Volatility 3.

A Volatility plugin (``--plugin windows.pslist``, ``linux.pslist`` and so on) reads the image and
prints a table. CTFX asks for JSON output and flattens it into rows. The plugin name is a variant
token, checked against a strict character set and placed as the final argument, so it cannot turn
into another option; the image is passed with ``-f`` because Volatility needs it before the plugin.

Volatility is run with ``--offline``: the sandbox has no network, so it never tries to download
symbol tables. Windows images whose symbols are not already cached will therefore fail with a
"symbols" error; supply the symbol tables in Volatility's own ``symbols`` directory, or analyse an
image whose symbols are available offline.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from ctfx.tool_manager.adapters import base
from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited


def _collect(items: list[Any], depth: int = 0) -> Iterator[dict[str, Any]]:
    """Flatten Volatility's JSON, which nests tree rows (pstree, etc.) under ``__children``."""
    for item in items:
        if not isinstance(item, dict):
            continue
        row = {key: value for key, value in item.items() if key != "__children"}
        yield {"tree_depth": depth, **row} if depth else row
        yield from _collect(item.get("__children", []), depth + 1)


def parse_volatility(text: str) -> dict[str, Any]:
    data = json.loads(text)  # vol -r json prints a JSON array, even when it is empty
    if not isinstance(data, list):
        raise ValueError("not a Volatility JSON table")
    return _limited("rows", list(_collect(data)))


OPERATIONS = (
    Operation("volatility3", "run",
              "Run a Volatility 3 plugin (needs --plugin, e.g. windows.pslist)", "local_analysis",
              ("-q", "-r", "json", "--offline", "-f", base.source(), base.variant("{}")),
              parse_volatility),
)  # fmt: skip
