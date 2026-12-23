"""Identify files by content. Names and extensions are never consulted here."""

from __future__ import annotations

import codecs
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

HEAD_BYTES = 8 * 1024 * 1024
TAIL_BYTES = 64 * 1024
_TEXT_PROBE = 64 * 1024


@dataclass(frozen=True)
class Sample:
    """The parts of a file that identification looks at, so size does not matter."""

    path: Path
    size: int
    head: bytes
    tail: bytes

    @classmethod
    def read(cls, path: Path) -> Sample:
        with path.open("rb") as handle:
            head = handle.read(HEAD_BYTES)
            size = handle.seek(0, 2)
            handle.seek(max(0, size - TAIL_BYTES))
            tail = handle.read(TAIL_BYTES)
        return cls(path, size, head, tail)


# (offset, magic bytes, type). The first match wins.
_MAGIC: tuple[tuple[int, bytes, str], ...] = (
    (0, b"\x7fELF", "elf"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"II*\x00", "tiff"),
    (0, b"MM\x00*", "tiff"),
    (0, b"%PDF-", "pdf"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (0, b"{\\rtf", "rtf"),
    (0, b"\xd4\xc3\xb2\xa1", "pcap"),
    (0, b"\xa1\xb2\xc3\xd4", "pcap"),
    (0, b"\x4d\x3c\xb2\xa1", "pcap"),
    (0, b"\xa1\xb2\x3c\x4d", "pcap"),
    (0, b"\x0a\x0d\x0d\x0a", "pcapng"),
    (0, b"\x1f\x8b\x08", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (257, b"ustar", "tar"),
    (0, b"dex\n", "dex"),
    (0, b"\x00asm", "wasm"),
    (0, b"\xcf\xfa\xed\xfe", "macho"),
    (0, b"\xce\xfa\xed\xfe", "macho"),
    (0, b"EMiL", "memory-lime"),
    (0, b"PAGEDUMP", "memory-windows"),
    (0, b"PAGEDU64", "memory-windows"),
    (0, b"hibr", "memory-windows"),
    (0, b"HIBR", "memory-windows"),
    (0, b"MDMP", "minidump"),
    (0, b"EVF\x09\x0d\x0a\xff\x00", "disk-ewf"),
    (0, b"QFI\xfb", "disk-qcow"),
    (0, b"KDMV", "disk-vmdk"),
    (0, b"LUKS\xba\xbe", "luks"),
    (0, b"hsqs", "disk-squashfs"),
    (3, b"NTFS    ", "disk-ntfs"),
    (0x8001, b"CD001", "disk-iso"),
    (0, b"ElfFile\x00", "evtx"),
    (0, b"regf", "registry"),
    (0, b"SQLite format 3\x00", "sqlite"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (0, b"fLaC", "audio"),
    (0, b"ID3", "audio"),
    (0, b"OggS", "audio"),
    (0, b"\x1aE\xdf\xa3", "video"),
    (4, b"ftyp", "video"),
)

_TEXT_KINDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem", re.compile(r"^-----BEGIN [A-Z0-9 ]+-----", re.M)),
    ("php", re.compile(r"<\?php")),
    ("html", re.compile(r"<!doctype html|<(?:html|head|body|form)[\s>]|\A\s*<title>", re.I)),
    ("shell", re.compile(r"\A#!.*\b(?:ba|z|da)?sh\b")),
    ("python", re.compile(r"\A#!.*python|^(?:from [\w.]+ import |import \w+)", re.M)),
    ("c", re.compile(r"^\s*#include\s*[<\"]", re.M)),
)


def identify(sample: Sample) -> str:
    """Return a type name, or ``unknown``."""
    head = sample.head
    if not sample.size:
        return "empty"
    for offset, magic, kind in _MAGIC:
        if head.startswith(magic, offset):
            if kind == "elf" and head[4:6] in (b"\x01\x01", b"\x02\x01", b"\x01\x02", b"\x02\x02"):
                number = head[16:18] if head[5] == 2 else head[16:18][::-1]
                return "elf-core" if number == b"\0\4" else "elf"
            return kind
    if head.startswith(b"MZ"):
        offset = int.from_bytes(head[60:64], "little")
        return "pe" if head[offset : offset + 4] == b"PE\0\0" else "dos"
    if head.startswith(b"RIFF"):
        return {b"WAVE": "wav", b"WEBP": "webp", b"AVI ": "video"}.get(head[8:12], "unknown")
    if head.startswith(b"BM") and int.from_bytes(head[2:6], "little") == sample.size:
        return "bmp"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        # Shared with fat Mach-O, where this field is a small architecture count.
        return "java-class" if int.from_bytes(head[6:8], "big") >= 45 else "macho"
    if head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "audio"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _zip_kind(sample.path)
    if _is_pyc(head):
        return "pyc"
    if head[0x438:0x43A] == b"\x53\xef":
        return "disk-ext"
    if head[510:512] == b"\x55\xaa" and (head[54:57] == b"FAT" or head[82:87] == b"FAT32"):
        return "disk-fat"
    if head[510:512] == b"\x55\xaa" and _has_partitions(head):
        return "disk-mbr"
    text = decode_text(head)
    if text is not None and "\n```" in text[:_TEXT_PROBE]:
        return "text"  # Markdown; its code blocks would match the rules below
    if text is not None:
        return next((kind for kind, rule in _TEXT_KINDS if rule.search(text[:_TEXT_PROBE])), "text")
    if sample.size >= 16 * 1024 * 1024 and any(
        marker in head or marker in sample.tail
        for marker in (b"Linux version ", b"KDBG", b"\\SystemRoot\\system32\\ntoskrnl.exe")
    ):
        return "memory-raw"
    return "unknown"


def _is_pyc(head: bytes) -> bool:
    # Python 3.7 and later: a version number, CRLF, a small flags field, then a code object.
    # The CRLF alone also matches text files with Windows line endings.
    return (
        len(head) > 16
        and head[2:4] == b"\r\n"
        and 3390 <= int.from_bytes(head[:2], "little") < 4000
        and int.from_bytes(head[4:8], "little") <= 3
        and head[16] & 0x7F == ord("c")
    )


def _has_partitions(head: bytes) -> bool:
    entries = [head[446 + 16 * i : 462 + 16 * i] for i in range(4)]
    used = [entry for entry in entries if any(entry)]
    return bool(used) and all(entry[0] in (0, 0x80) and entry[4] for entry in used)


def _zip_kind(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return "zip"
    if "AndroidManifest.xml" in names:
        return "apk"
    if "[Content_Types].xml" in names:
        return "ooxml"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "zip"


def decode_text(data: bytes, limit: int = 1024 * 1024) -> str | None:
    """Decode ``data`` if it is plausibly text, otherwise return None."""
    chunk = data[:limit]
    if chunk.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return chunk.decode("utf-16", errors="replace")
    if b"\0" in chunk:
        return None
    try:
        # Incremental, so a character cut in half at the limit is not an error.
        text = codecs.getincrementaldecoder("utf-8-sig")().decode(chunk)
    except UnicodeDecodeError:
        text = chunk.decode("latin-1")
        if any("\x7f" <= char <= "\x9f" for char in text[:_TEXT_PROBE]):
            return None
    probe = text[:_TEXT_PROBE]
    control = sum(char < " " and char not in "\b\t\n\r\f\x1b" for char in probe)
    return text if control <= len(probe) * 0.02 else None
