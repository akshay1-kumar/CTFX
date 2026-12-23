"""Adapters: how to call each tool, and how to read what it prints."""

from __future__ import annotations

from ctfx.core.errors import NotFoundError
from ctfx.tool_manager.adapters import binary, cracking, files, forensics, memory, network, web
from ctfx.tool_manager.adapters.base import Operation

OPERATIONS = (
    *files.OPERATIONS,
    *forensics.OPERATIONS,
    *network.OPERATIONS,
    *binary.OPERATIONS,
    *cracking.OPERATIONS,
    *memory.OPERATIONS,
    *web.OPERATIONS,
)

__all__ = ["OPERATIONS", "Operation", "get_operation", "operations_for"]


def operations_for(tool: str) -> list[Operation]:
    """The first one is the default."""
    return [op for op in OPERATIONS if op.tool == tool]


def get_operation(tool: str, name: str | None = None) -> Operation:
    operations = operations_for(tool)
    if not operations:
        known = ", ".join(sorted({op.tool for op in OPERATIONS}))
        raise NotFoundError(f"CTFX cannot run {tool!r} yet; it can run {known}")
    for op in operations:
        if name in (None, op.name):
            return op
    names = ", ".join(op.name for op in operations)
    raise NotFoundError(f"{tool} has no operation {name!r}; choose from {names}")
