"""Find text that looks like a flag. Every hit is a candidate, never a confirmed flag."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import chain, islice
from pathlib import Path
from typing import IO

from ctfx.detection.encodings import MAX_INPUT, peel

_CHUNK = 4 * 1024 * 1024
_OVERLAP = 4096
_XOR_LIMIT = 4096
_DECODE_LIMIT = 64 * 1024 * 1024  # trying encodings is slow, so only the start of huge files
_BODY = rb"\{[ -z|~]{1,200}\}"
_BASE64 = re.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,2000}={0,2}")
_HEX = re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){6,1000}(?![0-9A-Fa-f])")
_TOKENS = (re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}"), re.compile(rb"[!-~]{20,}"))
_MAX_LAYERS = 2000  # shared by all encoded values in one text, so hostile input stays quick
_PLACEHOLDER = re.compile(
    r"\.\.\.|x{3,}|\*{2,}|^_+$|%s|<.*>|\b(?:fake|example|placeholder|redacted|your|sample|dummy)",
    re.I,
)
_PLAIN_BODY = re.compile(r"[A-Za-z0-9_\-!@?$.'+=:#&*]+")


@dataclass(frozen=True)
class Candidate:
    value: str
    confidence: float
    how: str  # plain, utf-16, base64, hex, rot13 or reversed


class FlagDetector:
    def __init__(self, prefixes: Iterable[str]) -> None:
        names = sorted({p.encode() for p in prefixes}, key=len, reverse=True)
        self._names = names
        self._xored = [
            (key, bytes(c ^ key for c in name + b"{")) for name in names for key in range(1, 256)
        ]
        self._plain = self._pattern(names)
        self._rot13 = self._pattern([codecs.encode(n.decode(), "rot13").encode() for n in names])
        backwards = b"|".join(re.escape(name[::-1]) for name in names)
        self._reversed = re.compile(rb"\}[ -z|~]{1,200}\{(?:" + backwards + rb")(?![A-Za-z0-9_])")
        wide = b"|".join(re.escape(_widen(name)) for name in names)
        self._wide = re.compile(rb"(?:" + wide + rb")\{\0(?:[ -z|~]\0){1,200}\}\0")

    @staticmethod
    def _pattern(names: list[bytes]) -> re.Pattern[bytes]:
        joined = b"|".join(re.escape(name) for name in names)
        return re.compile(rb"(?<![A-Za-z0-9_])(?:" + joined + rb")" + _BODY)

    def scan_file(self, path: Path) -> list[Candidate]:
        with path.open("rb") as handle:
            found = [*self._scan_stream(handle)]
        if path.stat().st_size <= MAX_INPUT:
            found += self._layers(path.read_bytes())
        return self._best(found)

    def scan(self, data: bytes) -> list[Candidate]:
        return self._best([*self._scan(data, True), *self._layers(data)])

    def _layers(self, data: bytes) -> Iterator[Candidate]:
        """Undo several encodings in a row, and a one-byte XOR on short values.

        The text is tried as a whole, then each encoded-looking value inside it.
        """
        if not self._names:
            return
        yield from self._undo([("", data), *peel(data)])
        if len(data) <= MAX_INPUT:
            whole = data.strip()
            tokens = dict.fromkeys(t for t in _tokens(data) if t != whole)
            inner = chain.from_iterable(peel(token) for token in tokens)
            yield from self._undo(islice(inner, _MAX_LAYERS))

    def _undo(self, layers: Iterable[tuple[str, bytes]]) -> Iterator[Candidate]:
        for steps, text in layers:
            if steps:
                for hit in self._plain.finditer(text):
                    yield _candidate(hit[0], steps)
            if len(text) > _XOR_LIMIT:
                continue
            for key, start in self._xored:
                if start in text:
                    plain = bytes(c ^ key for c in text)
                    how = f"{steps} > xor 0x{key:02x}".removeprefix(" > ")
                    for hit in self._plain.finditer(plain):
                        yield _candidate(hit[0], how)

    def _scan_stream(self, handle: IO[bytes]) -> Iterator[Candidate]:
        position, tail = 0, b""
        while chunk := handle.read(_CHUNK):
            yield from self._scan(tail + chunk, position < _DECODE_LIMIT)
            tail = (tail + chunk)[-_OVERLAP:]
            position += len(chunk)

    def _scan(self, data: bytes, decode: bool) -> Iterator[Candidate]:
        if not self._names:
            return
        for hit in self._plain.finditer(data):
            yield _candidate(hit[0], "plain")
        for hit in self._wide.finditer(data):
            yield _candidate(hit[0][::2], "utf-16")
        if not decode:
            return
        for hit in self._rot13.finditer(data):
            yield _candidate(codecs.encode(hit[0].decode("ascii"), "rot13").encode(), "rot13")
        for hit in self._reversed.finditer(data):
            yield _candidate(hit[0][::-1], "reversed")
        for pattern, how in ((_BASE64, "base64"), (_HEX, "hex")):
            for hit in pattern.finditer(data):
                for inner in self._plain.finditer(_decode(hit[0], how)):
                    yield _candidate(inner[0], how)

    @staticmethod
    def _best(found: Iterable[Candidate]) -> list[Candidate]:
        best: dict[str, Candidate] = {}
        for item in found:
            if item.value not in best or item.confidence > best[item.value].confidence:
                best[item.value] = item
        return sorted(best.values(), key=lambda c: (-c.confidence, c.value))


def _tokens(data: bytes) -> Iterator[bytes]:
    """Values that may be encoded: runs of base64 characters, and long words for base85."""
    for pattern in _TOKENS:
        yield from pattern.findall(data)


def _widen(text: bytes) -> bytes:
    return b"".join(bytes((char, 0)) for char in text)


def _decode(token: bytes, how: str) -> bytes:
    try:
        if how == "hex":
            return binascii.unhexlify(token)
        body = token.rstrip(b"=").translate(bytes.maketrans(b"-_", b"+/"))
        body = body[: len(body) - (len(body) % 4 == 1)]
        return base64.b64decode(body + b"=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return b""


def _candidate(raw: bytes, how: str) -> Candidate:
    value = raw.decode("ascii")
    body = value[value.index("{") + 1 : -1]
    if _PLACEHOLDER.search(body):
        confidence = 0.15
    elif not _PLAIN_BODY.fullmatch(body):
        confidence = 0.35  # spaces or code punctuation, as in "flag{ return x; }"
    elif len(body) < 4:
        confidence = 0.4
    else:
        confidence = 0.8 if how in ("plain", "utf-16") else 0.75
    return Candidate(value, confidence, how)
