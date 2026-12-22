"""Read metadata from headers. All input is hostile, so every parser is bounded."""

from __future__ import annotations

import logging
import re
import struct
import warnings
import wave
import zipfile
from collections.abc import Callable
from typing import Any

from PIL import ExifTags, Image

from ctfx.detection.signatures import Sample

log = logging.getLogger("ctfx.metadata")

IMAGE_TYPES = frozenset({"png", "jpeg", "gif", "bmp", "tiff", "webp"})
_IMAGE_FORMATS = ("PNG", "JPEG", "GIF", "BMP", "TIFF", "WEBP")
_MACHINES = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}
_PE_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64"}
_RISKY = (
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "scanf",
    "__isoc99_scanf",
    "read",
    "system",
    "printf",
)
_MAX_PACKETS = 200_000


def mime_type(sample: Sample) -> str | None:
    """Ask libmagic; None if it is not installed."""
    try:
        import magic
    except ImportError:
        return None
    try:
        return str(magic.from_buffer(sample.head[: 2 * 1024 * 1024], mime=True))
    except magic.MagicException:
        return None


def extract(kind: str, sample: Sample) -> dict[str, Any]:
    """Return what could be read. A malformed file gives ``{"malformed": True}`` at worst."""
    parser = _PARSERS.get("image" if kind in IMAGE_TYPES else kind)
    result: dict[str, Any] = {}
    if parser:
        try:
            result = parser(sample)
        except Exception as exc:  # hostile input can break third-party parsers in many ways
            log.info("metadata for %s failed: %s", sample.path.name, type(exc).__name__)
            result = {"malformed": True}
    if kind in IMAGE_TYPES | {"pdf", "wav", "audio", "elf", "pe"} and zipfile.is_zipfile(
        sample.path
    ):
        result["appended_zip"] = True
    return result


def _elf(sample: Sample) -> dict[str, Any]:
    data = sample.head
    wide = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    kind, machine = struct.unpack_from(order + "HH", data, 16)
    if wide:
        phoff, shoff = struct.unpack_from(order + "QQ", data, 32)
        phsize, phnum, shsize, shnum = struct.unpack_from(order + "HHHH", data, 54)
    else:
        phoff, shoff = struct.unpack_from(order + "II", data, 28)
        phsize, phnum, shsize, shnum = struct.unpack_from(order + "HHHH", data, 42)

    segments = {}
    for index in range(min(phnum, 128)):
        at = phoff + index * phsize
        segment = struct.unpack_from(order + "I", data, at)[0]
        segments[segment] = struct.unpack_from(order + "I", data, at + (4 if wide else 24))[0]

    section_types = set()
    with sample.path.open("rb") as handle:
        handle.seek(shoff)
        table = handle.read(shsize * min(shnum, 4096))
    if shsize >= 8:
        for at in range(0, len(table) - 7, shsize):
            section_types.add(struct.unpack_from(order + "I", table, at + 4)[0])

    result = {
        "bits": 64 if wide else 32,
        "machine": _MACHINES.get(machine, f"machine {machine}"),
        "elf_type": {1: "relocatable", 2: "executable", 3: "shared or PIE"}.get(kind, str(kind)),
        "dynamic": 2 in segments,
        "stripped": 2 not in section_types,  # SHT_SYMTAB
        # Without PT_GNU_STACK the stack is executable by default.
        "nx": 0x6474E551 in segments and not segments[0x6474E551] & 1,
        "canary": b"__stack_chk_fail" in data,
        "risky_imports": [n for n in _RISKY if b"\0" + n.encode() + b"\0" in data],
    }
    if b"GNU C Library" in data and b"__libc_start_main" in data:
        result["role"] = "libc"
    elif b"_rtld_global" in data and 3 not in segments:  # the loader has no PT_INTERP
        result["role"] = "loader"
    return result


def _pe(sample: Sample) -> dict[str, Any]:
    data = sample.head
    pe = struct.unpack_from("<I", data, 60)[0]
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    flags, magic = struct.unpack_from("<HH", data, pe + 22)
    wide = magic == 0x20B
    clr = pe + 24 + (112 if wide else 96) + 14 * 8
    return {
        "bits": 64 if wide else 32,
        "machine": _PE_MACHINES.get(machine, hex(machine)),
        "dll": bool(flags & 0x2000),
        "dotnet": struct.unpack_from("<I", data, clr)[0] != 0,
        "packed_upx": b"UPX0" in data[:4096],
    }


def _pcap(sample: Sample) -> dict[str, Any]:
    order = "<" if sample.head[0] in (0xD4, 0x4D) else ">"
    link = struct.unpack_from(order + "I", sample.head, 20)[0]
    packets, position = 0, 24
    with sample.path.open("rb") as handle:
        while packets < _MAX_PACKETS and position + 16 <= sample.size:
            handle.seek(position)
            length = struct.unpack(order + "8xI4x", handle.read(16))[0]
            position += 16 + length
            packets += position <= sample.size
    return {
        "link_type": link,
        "wireless": link in (105, 119, 127),
        "packets": packets,
        "packets_truncated": packets >= _MAX_PACKETS,
    }


def _image(sample: Sample) -> dict[str, Any]:
    with warnings.catch_warnings():
        # Only the header is read, so a huge declared size costs nothing.
        warnings.simplefilter("ignore")
        with Image.open(sample.path, formats=_IMAGE_FORMATS) as image:
            result: dict[str, Any] = {
                "width": image.width,
                "height": image.height,
                "mode": image.mode,
                "format": image.format,
            }
            exif = image.getexif()
            tags = {ExifTags.TAGS.get(k, str(k)): str(v)[:200] for k, v in list(exif.items())[:50]}
            comment = image.info.get("comment") or image.info.get("Comment")
            if tags:
                result["exif"] = tags
            if exif.get_ifd(ExifTags.IFD.GPSInfo):
                result["gps"] = True
            if comment:
                raw = comment.decode("latin-1") if isinstance(comment, bytes) else str(comment)
                result["comment"] = raw[:500]
    end = _image_end(result["format"], sample)
    if end is not None and end < sample.size:
        result["trailing_bytes"] = sample.size - end
    return result


def _image_end(image_format: str | None, sample: Sample) -> int | None:
    """Where the image data ends, or None if this format is not checked."""
    if image_format == "PNG":
        position = 8
        with sample.path.open("rb") as handle:
            for _ in range(100_000):
                handle.seek(position)
                header = handle.read(8)
                if len(header) < 8:
                    return None
                position += 12 + int.from_bytes(header[:4], "big")
                if header[4:] == b"IEND":
                    return position
    if image_format == "JPEG":
        marker = sample.tail.rfind(b"\xff\xd9")
        if marker >= 0:
            return sample.size - len(sample.tail) + marker + 2
    return None


def _pdf(sample: Sample) -> dict[str, Any]:
    data = sample.head + (sample.tail if sample.size > len(sample.head) else b"")
    names = ("/JavaScript", "/OpenAction", "/EmbeddedFile", "/Encrypt", "/Launch")
    return {
        "version": data[5:8].decode("latin-1"),
        "features": [n[1:] for n in names if re.search(re.escape(n.encode()) + rb"\b", data)],
    }


def _ole(sample: Sample) -> dict[str, Any]:
    return {"macros": "_VBA_PROJECT".encode("utf-16-le") in sample.head}


def _ooxml(sample: Sample) -> dict[str, Any]:
    with zipfile.ZipFile(sample.path) as archive:
        names = archive.namelist()
    return {"macros": any(n.endswith("vbaProject.bin") for n in names), "entries": len(names)}


def _apk(sample: Sample) -> dict[str, Any]:
    with zipfile.ZipFile(sample.path) as archive:
        names = archive.namelist()
    return {"entries": len(names), "native_libraries": any(n.startswith("lib/") for n in names)}


def _wav(sample: Sample) -> dict[str, Any]:
    with wave.open(str(sample.path), "rb") as audio:
        rate = audio.getframerate()
        return {
            "channels": audio.getnchannels(),
            "sample_rate": rate,
            "bits": audio.getsampwidth() * 8,
            "seconds": round(audio.getnframes() / rate, 2) if rate else 0,
        }


_PARSERS: dict[str, Callable[[Sample], dict[str, Any]]] = {
    "elf": _elf,
    "pe": _pe,
    "pcap": _pcap,
    "image": _image,
    "pdf": _pdf,
    "ole": _ole,
    "ooxml": _ooxml,
    "apk": _apk,
    "wav": _wav,
}
