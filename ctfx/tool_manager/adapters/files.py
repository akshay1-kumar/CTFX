"""Read-only inspection of a file: file, strings, exiftool and readelf."""

from __future__ import annotations

import json
import re
from typing import Any

from ctfx.tool_manager.adapters.base import Operation

_MAX_LISTED = 200
_URL = re.compile(r"https?://[^\s\"'<>]{4,300}")


def parse_file(text: str) -> dict[str, Any]:
    description = text.strip()
    if not description:
        raise ValueError("no description")
    return {"description": description}


def parse_strings(text: str) -> dict[str, Any]:
    count = 0
    urls: dict[str, None] = {}
    longest: list[tuple[int, int, str]] = []
    for line in text.splitlines():
        offset, _, value = line.strip().partition(" ")
        if not value:
            continue
        count += 1
        if len(urls) < _MAX_LISTED:
            urls.update(dict.fromkeys(_URL.findall(value)))
        longest.append((len(value), int(offset, 16), value))
        if len(longest) > 1000:
            longest = sorted(longest, reverse=True)[:20]
    return {
        "count": count,
        "urls": list(urls)[:_MAX_LISTED],
        "longest": [
            {"offset": offset, "text": value[:500]}
            for _, offset, value in sorted(longest, reverse=True)[:20]
        ],
    }


def parse_exiftool(text: str) -> dict[str, Any]:
    (record,) = json.loads(text)
    # System tags describe CTFX's own copy of the file, not the challenge.
    tags = {
        key: value
        for key, value in record.items()
        if key != "SourceFile" and not key.startswith(("System:", "ExifTool:ExifToolVersion"))
    }
    warnings = [str(tags.pop(k)) for k in list(tags) if k in ("ExifTool:Warning", "ExifTool:Error")]
    return {"tags": tags, "warnings": warnings}


def parse_readelf(text: str) -> dict[str, Any]:
    def header(name: str) -> str:
        match = re.search(rf"^\s+{name}:\s+(.+)$", text, re.M)
        if not match:
            raise ValueError(f"no {name}")
        return match[1].strip()

    kind = header("Type").split(" ")[0]
    stack = re.search(r"^\s+GNU_STACK\s+(?:0x[0-9a-f]+\s+){5}([RWE ]{3})", text, re.M)
    interpreter = re.search(r"\[Requesting program interpreter: (.+)\]", text)
    bind_now = re.search(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\).*(?:BIND_NOW|\bNOW\b)|\(BIND_NOW\)", text)
    has_relro = re.search(r"^\s+GNU_RELRO\s", text, re.M)
    # Num: Value Size Type Bind Vis Ndx Name. Names can be empty, so never match across lines.
    imports = re.findall(r"^ +\d+:(?: +\S+){5} +UND +([^\s@]+)", text, re.M)
    return {
        "class": header("Class"),
        "machine": header("Machine"),
        "type": kind,
        "entry": header("Entry point address"),
        "interpreter": interpreter[1] if interpreter else None,
        "libraries": re.findall(r"\(NEEDED\)\s+Shared library: \[(.+)\]", text),
        "library_path": re.findall(r"\((?:RPATH|RUNPATH)\)\s+Library \w+: \[(.*)\]", text),
        "pie": kind == "DYN" and interpreter is not None,
        # Without a GNU_STACK header the stack is executable by default.
        "nx": stack is not None and "E" not in stack[1],
        "relro": ("full" if bind_now else "partial") if has_relro else "none",
        # Without imports, as in static programs, this cannot be told from here.
        "canary": "__stack_chk_fail" in imports if imports else None,
        "imports": imports[:_MAX_LISTED],
    }


OPERATIONS = (
    Operation("file", "identify", "Describe the file type", "local_analysis",
              ("--brief", "--"), parse_file),
    Operation("strings", "ascii", "Printable text of 6 or more characters", "local_analysis",
              ("--all", "--bytes=6", "--radix=x", "--"), parse_strings),
    Operation("strings", "utf16", "Text stored as UTF-16, as in Windows files", "local_analysis",
              ("--all", "--bytes=6", "--radix=x", "--encoding=l", "--"), parse_strings),
    # The empty -config stops ExifTool from loading a configuration file, which can hold code.
    Operation("exiftool", "metadata", "All metadata", "local_analysis",
              ("-config", "", "-json", "-G1", "-a", "-u"), parse_exiftool),
    Operation("readelf", "headers", "Protections, libraries and imports", "local_analysis",
              ("--wide", "--file-header", "--program-headers", "--dynamic", "--dyn-syms", "--"),
              parse_readelf, frozenset({"elf", "elf-core"})),
)  # fmt: skip
