"""Recognise and undo common text encodings, within fixed limits. Nothing is executed."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Callable, Iterator

MAX_INPUT = 64 * 1024
MAX_DEPTH = 6
MAX_RESULTS = 200
_COMMON = frozenset(
    "the and you that was for are with his they this have from one had not but what all were when "
    "your can said there use each which she how their will other about out many then them these so "
    "some her would make like him into time has look two more write see way could people my than "
    "first been call who its now find long down day did get come made may part is it in of to a i "
    "be at on as we he or an if do no up by me".split()
)


def _compact(data: bytes) -> bytes:
    return b"".join(data.split())


def _hex(data: bytes) -> bytes:
    if not re.fullmatch(rb"(?:0x)?(?:[0-9A-Fa-f]{2}){6,}", data):
        return b""
    return binascii.unhexlify(data.removeprefix(b"0x"))


def _base64(data: bytes) -> bytes:
    body = data.rstrip(b"=").translate(bytes.maketrans(b"-_", b"+/"))
    if not re.fullmatch(rb"[A-Za-z0-9+/]{12,}", body) or len(body) % 4 == 1:
        return b""
    return base64.b64decode(body + b"=" * (-len(body) % 4))


def _base32(data: bytes) -> bytes:
    body = data.rstrip(b"=")
    if not re.fullmatch(rb"[A-Z2-7]{16,}", body):
        return b""
    return base64.b32decode(body + b"=" * (-len(body) % 8))


def _base85(data: bytes) -> bytes:
    return base64.b85decode(data) if len(data) >= 15 else b""


def _ascii85(data: bytes) -> bytes:
    return base64.a85decode(data) if len(data) >= 15 else b""


_DECODERS: tuple[tuple[str, Callable[[bytes], bytes]], ...] = (
    ("hex", _hex),
    ("base32", _base32),
    ("base64", _base64),
    ("base85", _base85),
    ("ascii85", _ascii85),
)


def _readable(data: bytes) -> bool:
    return bool(data) and all(32 <= c < 127 or c in b"\t\r\n" for c in data)


def peel(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Undo layers of encoding on a whole text. Yields every layer with the steps taken."""
    if len(data) > MAX_INPUT or not _readable(data):
        return
    queue: list[tuple[tuple[str, ...], bytes]] = [((), data.strip())]
    seen, count = {data.strip()}, 0
    while queue:
        steps, current = queue.pop(0)
        if len(steps) >= MAX_DEPTH:
            continue
        options = [(name, decode, _compact(current)) for name, decode in _DECODERS]
        found = []
        for name, decode, text in options:
            try:
                found.append((name, decode(text)))
            except (ValueError, binascii.Error):
                continue
        if not steps or steps[-1] not in ("reversed", "rot13"):
            found.append(("reversed", current[::-1]))
            found.append(("rot13", codecs.encode(current.decode("ascii"), "rot13").encode()))
        for name, result in found:
            if not result or result in seen:
                continue
            seen.add(result)
            count += 1
            yield " > ".join((*steps, name)), result
            if count >= MAX_RESULTS:
                return
            if _readable(result):
                queue.append(((*steps, name), result))


def looks_encoded(text: str) -> str | None:
    """Name the encoding when a file is nothing but one encoded value."""
    data = text.strip().encode("ascii", "replace")
    body = _compact(data)
    if not 24 <= len(body) <= MAX_INPUT or len(data.split()) > max(1, len(body) // 32):
        return None
    if len(set(body)) < 6:
        return None  # a ruler or a filler
    if _hex(body):
        return "hexadecimal"
    if re.fullmatch(rb"[A-Z2-7]{24,}=*", body):
        return "base32"
    if re.fullmatch(rb"=*[A-Za-z0-9+/_-]{24,}=*", body):
        # A long word or a row of dashes is not base64; encoded data mixes all kinds.
        kinds = (rb"[a-z]", rb"[A-Z]", rb"[0-9]")
        return "base64" if all(re.search(kind, body) for kind in kinds) else None
    alphabet = rb"[0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~-]{40,}"
    # Settings and lists use the same characters, but have short lines.
    long_lines = len(body) >= 40 * len(data.split())
    if long_lines and re.fullmatch(alphabet, body) and len(set(body)) > 24:
        return "base85"
    return None


def _hits(words: list[str]) -> int:
    """Different everyday words. One-letter words turn up by chance, so they do not count."""
    return len({word for word in words if len(word) > 1 and word in _COMMON})


def looks_shifted(text: str) -> bool:
    """Whether some paragraph is English prose with every letter moved by the same amount.

    Other substitutions are not recognised: by letter statistics alone they cannot be told
    from lists of names or words, which are far more common.
    """
    for block in re.split(r"\n\s*\n", text[:MAX_INPUT])[:50]:
        words = re.findall(r"[a-z]+", block.lower())
        if len(words) < 6 or _hits(words) > 1:
            continue
        for shift in range(1, 26):
            moved = ["".join(chr((ord(c) - 97 + shift) % 26 + 97) for c in word) for word in words]
            common = sum(len(word) > 1 and word in _COMMON for word in moved)
            if _hits(moved) >= 4 and common >= 0.3 * len(words):
                return True
    return False
