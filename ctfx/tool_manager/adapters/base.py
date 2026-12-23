"""What an adapter consists of."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

MAX_SECTOR = 2**40


@dataclass(frozen=True)
class Operation:
    """One fixed way of calling a tool on one file.

    ``args`` are constants and the file always comes last as an absolute path, so nothing
    from a challenge can be taken for an option. The only things a caller can add are a
    rules file, given as a path, and a sector number.
    """

    tool: str
    name: str
    summary: str
    action: str  # a name from permissions.yaml
    args: tuple[str, ...]
    parse: Callable[[str], dict[str, Any]]
    accepts: frozenset[str] | None = None  # file types; None means any
    program: str | None = None  # another program of the same package, such as fls
    needs_rules: bool = False
    takes_offset: bool = False
    saves_files: bool = False  # into the output folder of the run
    empty_errors: tuple[str, ...] = ()  # messages that mean "nothing found", not "failed"

    def arguments(
        self, source: str, rules: str | None = None, offset: int | None = None
    ) -> list[str]:
        if self.needs_rules != (rules is not None):
            raise ValueError(
                "a rules file is needed" if self.needs_rules else "takes no rules file"
            )
        if offset is not None and not (self.takes_offset and 0 <= offset <= MAX_SECTOR):
            raise ValueError("this offset cannot be used here")
        return [
            *self.args,
            *(["-o", str(offset)] if offset is not None else []),
            *([rules] if rules is not None else []),
            source,
        ]

    def accepts_type(self, file_type: str | None) -> bool:
        return self.accepts is None or file_type in self.accepts
