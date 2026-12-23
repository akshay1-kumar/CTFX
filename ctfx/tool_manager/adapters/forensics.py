"""Read-only forensics: binwalk (scan only), pdfid, pdf-parser, yara, mmls and fls."""

from __future__ import annotations

import re
from typing import Any

from ctfx.tool_manager.adapters.base import Operation

MAX_ROWS = 2000
_PDF = frozenset({"pdf"})
_FILE_SYSTEMS = ("disk-ext", "disk-ntfs", "disk-fat", "disk-iso")
_DISKS = frozenset({*_FILE_SYSTEMS, "disk-mbr", "disk-ewf"})


def _limited(name: str, rows: list[Any]) -> dict[str, Any]:
    """Keep the stored result small; the full output stays in the run folder."""
    return {name: rows[:MAX_ROWS], "count": len(rows), "truncated": len(rows) > MAX_ROWS}


def parse_binwalk(text: str) -> dict[str, Any]:
    if "DESCRIPTION" not in text:
        raise ValueError("no table")
    rows = re.findall(r"^(\d+)\s+0x[0-9A-Fa-f]+\s+(\S.*)$", text, re.M)
    return _limited("signatures", [{"offset": int(o), "description": d.strip()} for o, d in rows])


def parse_pdfid(text: str) -> dict[str, Any]:
    header = re.search(r"^ PDF Header: (.*)$", text, re.M)
    if not header:
        raise ValueError("no PDF header")
    # "/JS 2(1)" means two in total, of which one had its name obfuscated.
    rows = re.findall(r"^ (\S.*?)\s+(\d+)(?:\((\d+)\))?$", text, re.M)
    return {
        "header": header[1],
        "counts": {name: int(count) for name, count, _ in rows},
        "obfuscated": {name: int(hidden) for name, _, hidden in rows if hidden},
    }


def parse_pdf_stats(text: str) -> dict[str, Any]:
    objects = re.search(r"^Indirect object: (\d+)$", text, re.M)
    if not objects:
        raise ValueError("no statistics")
    rows = re.findall(r"^ (/\S+) (\d+): ([\d, ]+)$", text, re.M)
    return {
        "objects": int(objects[1]),
        "names": {
            name: [int(number) for number in numbers.split(",")][:MAX_ROWS]
            for name, _, numbers in rows
        },
    }


def parse_pdf_objects(text: str) -> dict[str, Any]:
    parts = re.split(r"^obj (\d+) (\d+)$", text, flags=re.M)[1:]
    rows = [
        {"object": int(parts[i]), "content": parts[i + 2].strip()[:4000]}
        for i in range(0, len(parts) - 2, 3)
    ]
    return _limited("objects", rows)


def parse_yara(text: str) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for line in text.splitlines():
        if hit := re.match(r"0x([0-9a-f]+):(\$\w*): ?(.*)", line):
            if matches and len(matches[-1]["strings"]) < 50:
                matches[-1]["strings"].append(
                    {"offset": int(hit[1], 16), "name": hit[2], "data": hit[3][:200]}
                )
        elif rule := re.match(r"([A-Za-z_]\w*) ", line):
            matches.append({"rule": rule[1], "strings": []})
    return _limited("matches", matches)


def parse_mmls(text: str) -> dict[str, Any]:
    if not text.strip():
        return _limited("partitions", [])  # a file system without a partition table
    unit = re.search(r"Units are in (\d+)-byte sectors", text)
    if not unit:
        raise ValueError("no sector size")
    rows = re.findall(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$", text, re.M)
    return {
        "sector_size": int(unit[1]),
        **_limited(
            "partitions",
            [
                {"start": int(start), "length": int(length), "description": what.strip()}
                for slot, start, _, length, what in rows
                if slot[0].isdigit()  # leaves out the table itself and unallocated space
            ],
        ),
    }


def parse_fls(text: str) -> dict[str, Any]:
    rows = []
    for line in text.splitlines():
        entry = re.match(r"(\S)/(\S) (\* )?([\d-]+)(\(realloc\))?:\t(.*)", line)
        if not entry:
            raise ValueError("unexpected line")
        if entry[1] == "V" or entry[2] in "Vv":
            continue  # invented by Sleuth Kit, not on the disk
        rows.append(
            {
                "name": entry[6], "inode": entry[4], "directory": entry[2] == "d",
                "deleted": bool(entry[3]), "reallocated": bool(entry[5]),
            }
        )  # fmt: skip
    return {"deleted": sum(r["deleted"] for r in rows), **_limited("files", rows)}


def parse_zsteg(text: str) -> dict[str, Any]:
    # A line is "channel .. kind: value"; progress is written over the same line with \r.
    rows = []
    for line in re.split(r"[\r\n]+", re.sub(r"\x1b\[[0-9;]*m", "", text)):
        if hit := re.match(r"(\S+)\s+\.\. (text|file|zlib): (.*)", line):
            rows.append({"channel": hit[1], "kind": hit[2], "value": hit[3][:500]})
    return _limited("hits", rows)


def parse_foremost(text: str) -> dict[str, Any]:
    rows = re.findall(r"^(\d+):\s+(\S+)\s+([\d.]+ \w+)\s+(\d+)", text, re.M)
    if "Foremost version" not in text:
        raise ValueError("no audit")
    return _limited(
        "carved", [{"name": name, "size": size, "offset": int(o)} for _, name, size, o in rows]
    )


OPERATIONS = (
    Operation("zsteg", "scan", "Data hidden in the lowest bits of pixels", "local_analysis",
              (), parse_zsteg, frozenset({"png", "bmp"})),
    # "carved" is relative to the output folder of the run, the only writable place.
    Operation("foremost", "carve", "Copy out embedded files", "local_analysis",
              ("-v", "-o", "carved", "-i"), parse_foremost, saves_files=True),
    # Without -e or -M binwalk only looks; it never extracts or runs a helper program.
    Operation("binwalk", "scan", "Files embedded in this one", "local_analysis",
              ("--signature",), parse_binwalk),
    Operation("pdfid", "triage", "Risky features of a PDF", "local_analysis",
              (), parse_pdfid, _PDF),
    Operation("pdf-parser", "stats", "Objects and what they contain", "local_analysis",
              ("--stats",), parse_pdf_stats, _PDF),
    Operation("pdf-parser", "javascript", "Objects with JavaScript", "local_analysis",
              ("--search", "javascript", "--raw", "--filter"), parse_pdf_objects, _PDF),
    Operation("yara", "match", "Match YARA rules", "local_analysis",
              ("--print-strings", "--no-warnings"), parse_yara, needs_rules=True),
    Operation("sleuthkit", "partitions", "Partition table (mmls)", "local_analysis",
              (), parse_mmls, _DISKS, program="mmls", empty_errors=("",)),
    Operation("sleuthkit", "files", "Files, also deleted ones (fls)", "local_analysis",
              ("-r", "-p"), parse_fls, _DISKS, program="fls", takes_offset=True),
)  # fmt: skip
