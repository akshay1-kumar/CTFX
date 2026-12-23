"""What an adapter consists of."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

MAX_SECTOR = 2**40
# A variant token (hash format, plugin name) becomes the value of one option, never its own
# argument, so a caller cannot smuggle in a flag. Only these characters are allowed.
VARIANT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


@dataclass(frozen=True)
class Slot:
    """A place in ``args`` filled at run time with a value the framework controls.

    ``kind`` is ``variant`` (a token checked against :data:`VARIANT`), ``wordlist`` (a mounted
    path) or ``source`` (the evidence path, for tools that cannot take the file as the last
    argument). ``template`` places the value inside one argument, e.g. ``--format={}``, so the
    value is never a separate argument of its own. When a ``source`` slot is present the evidence
    is filled in there instead of being appended at the end.
    """

    kind: str
    template: str

    def fill(self, value: str) -> str:
        return self.template.format(value)


def variant(template: str) -> Slot:
    return Slot("variant", template)


def wordlist(template: str) -> Slot:
    return Slot("wordlist", template)


def source(template: str = "{}") -> Slot:
    return Slot("source", template)


@dataclass(frozen=True)
class Operation:
    """One fixed way of calling a tool on one file.

    ``args`` are constants, apart from :class:`Slot` placeholders the framework fills, and the
    file comes last as an absolute path (or in a ``source`` slot for tools that need it earlier),
    so nothing from a challenge can be taken for an option. The only things a caller can add are a
    rules file and a wordlist (each as a path), a sector number, and a variant token chosen from
    the tool's fixed set.
    """

    tool: str
    name: str
    summary: str
    action: str  # a name from permissions.yaml
    args: tuple[str | Slot, ...]
    parse: Callable[[str], dict[str, Any]]
    accepts: frozenset[str] | None = None  # file types; None means any
    program: str | None = None  # another program of the same package, such as fls
    needs_rules: bool = False
    takes_offset: bool = False
    saves_files: bool = False  # into the output folder of the run
    targets_url: bool = False  # runs against the session's URL, with network, instead of a file
    empty_errors: tuple[str, ...] = ()  # messages that mean "nothing found", not "failed"

    def _slots(self, kind: str) -> bool:
        return any(isinstance(arg, Slot) and arg.kind == kind for arg in self.args)

    @property
    def needs_wordlist(self) -> bool:
        return self._slots("wordlist")

    @property
    def takes_variant(self) -> bool:
        return self._slots("variant")

    def arguments(
        self,
        source: str,
        rules: str | None = None,
        offset: int | None = None,
        wordlist: str | None = None,
        variant: str | None = None,
    ) -> list[str]:
        if self.needs_rules != (rules is not None):
            raise ValueError(
                "a rules file is needed" if self.needs_rules else "takes no rules file"
            )
        if self.needs_wordlist != (wordlist is not None):
            raise ValueError("a wordlist is needed" if self.needs_wordlist else "takes no wordlist")
        if self.takes_variant != (variant is not None):
            raise ValueError("a format is needed" if self.takes_variant else "takes no format")
        if variant is not None and not VARIANT.fullmatch(variant):
            raise ValueError(f"{variant!r} is not a valid format: letters, digits, . _ - only")
        if offset is not None and not (self.takes_offset and 0 <= offset <= MAX_SECTOR):
            raise ValueError("this offset cannot be used here")
        values = {"variant": variant, "wordlist": wordlist, "source": source}
        filled = []
        for arg in self.args:
            if isinstance(arg, Slot):
                filled.append(arg.fill(values[arg.kind]))  # type: ignore[arg-type]
            else:
                filled.append(arg)
        return [
            *filled,
            *(["-o", str(offset)] if offset is not None else []),
            *([rules] if rules is not None else []),
            *([source] if not self._slots("source") else []),
        ]

    def accepts_type(self, file_type: str | None) -> bool:
        return self.accepts is None or file_type in self.accepts
