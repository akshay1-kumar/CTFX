"""Turn tool results into findings in one common form."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Observation:
    category: str
    title: str
    description: str
    confidence: float
    severity: str | None = None


def observe(tool: str, operation: str, result: dict[str, Any]) -> list[Observation]:
    reader = _READERS.get((tool, operation))
    return list(reader(result)) if reader else []


def _listed(values: list[str], most: int = 10) -> str:
    rest = f" and {len(values) - most} more" if len(values) > most else ""
    return ", ".join(values[:most]) + rest


def _readelf(result: dict[str, Any]) -> Iterator[Observation]:
    if result["type"] not in ("EXEC", "DYN"):
        return
    weak = []
    if not result["nx"]:
        weak.append("executable stack")
    if result["canary"] is False:
        weak.append("no stack canary")
    if not result["pie"] and result["type"] == "EXEC":
        weak.append("fixed load address (no PIE)")
    if result["relro"] != "full":
        weak.append(f"{result['relro']} RELRO")
    if weak:
        yield Observation("pwn", "Missing binary protections", _listed(weak), 0.9, "info")


def _pdfid(result: dict[str, Any]) -> Iterator[Observation]:
    risky = ("/JS", "/JavaScript", "/AA", "/OpenAction", "/Launch", "/EmbeddedFile", "/RichMedia")
    present = [name for name in risky if result["counts"].get(name)]
    if present:
        yield Observation("forensics", "PDF has active content", _listed(present), 0.8, "medium")
    if result["obfuscated"]:
        names = _listed(sorted(result["obfuscated"]))
        yield Observation("forensics", "PDF hides feature names", names, 0.8, "medium")


def _binwalk(result: dict[str, Any]) -> Iterator[Observation]:
    # Compressed data and copyright strings are part of most formats.
    dull = re.compile(r"Zlib compressed|Copyright|Unix path|TIFF image data", re.I)
    inner = [s for s in result["signatures"] if s["offset"] and not dull.search(s["description"])]
    if inner:
        text = _listed([f"{s['description'].split(',')[0]} at {s['offset']}" for s in inner])
        yield Observation("forensics", "Other files may be embedded", text, 0.5, "info")


def _yara(result: dict[str, Any]) -> Iterator[Observation]:
    for match in result["matches"][:50]:
        text = _listed([f"{s['name']} at {s['offset']}" for s in match["strings"]])
        yield Observation("forensics", f"YARA rule {match['rule']} matched", text, 0.7)


def _fls(result: dict[str, Any]) -> Iterator[Observation]:
    deleted = [f["name"] for f in result["files"] if f["deleted"]]
    if deleted:
        yield Observation("forensics", "Deleted files are listed", _listed(deleted), 0.9, "info")


def _exiftool(result: dict[str, Any]) -> Iterator[Observation]:
    tags = result["tags"]
    where = [f"{k}={v}" for k, v in tags.items() if k.startswith(("GPS:", "Composite:GPS"))]
    if where:
        yield Observation("osint", "File has GPS coordinates", _listed(where), 0.9, "info")
    notes = [
        f"{key}={str(value)[:200]}"
        for key, value in tags.items()
        if re.search(r":(?:\w*Comment|Description|Artist|Author|Title|Keywords)$", key) and value
    ]
    if notes:
        yield Observation("forensics", "Metadata has free text", _listed(notes), 0.7, "info")
    for warning in result["warnings"]:
        if "trailer" in warning.lower():
            title = "Data after the end of the file"
            yield Observation("steganography", title, warning[:300], 0.8, "info")


def _dns(result: dict[str, Any]) -> Iterator[Observation]:
    odd = {
        query["name"]
        for query in result["queries"]
        if re.search(
            r"(?:^|\.)(?:[0-9a-f]{16,}|[a-z0-9+/=_-]{32,})(?:\.|$)", query.get("name", ""), re.I
        )
    }
    if odd:
        text = _listed(sorted(odd))
        yield Observation("network", "DNS names may carry data", text, 0.5, "medium")


def _key(result: dict[str, Any]) -> Iterator[Observation]:
    if result["kind"] != "rsa":
        return
    if result["bits"] < 1024:
        text = f"{result['bits']} bits; numbers this small can often be factored"
        yield Observation("crypto", "Small RSA key", text, 0.9, "medium")
    exponent = int(result["exponent"] or 0)
    if 0 < exponent < 17:
        text = f"e = {exponent}, which is unsafe without padding"
        yield Observation("crypto", "Small RSA exponent", text, 0.8, "info")
    elif exponent.bit_length() > 64:
        text = f"{exponent.bit_length()} bits long, so the private exponent may be small"
        yield Observation("crypto", "Very large RSA exponent", text, 0.7, "info")


def _foremost(result: dict[str, Any]) -> Iterator[Observation]:
    inner = [item["name"] for item in result["carved"] if item["offset"]]
    if inner:
        yield Observation(
            "forensics", "Embedded files were copied out", _listed(inner), 0.7, "info"
        )


_READERS: dict[tuple[str, str], Callable[[dict[str, Any]], Iterator[Observation]]] = {
    ("readelf", "headers"): _readelf,
    ("pdfid", "triage"): _pdfid,
    ("binwalk", "scan"): _binwalk,
    ("yara", "match"): _yara,
    ("foremost", "carve"): _foremost,
    **{("openssl", name): _key for name in ("public-key", "private-key", "certificate")},
    ("sleuthkit", "files"): _fls,
    ("exiftool", "metadata"): _exiftool,
    ("tshark", "dns"): _dns,
}
