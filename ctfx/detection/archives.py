"""Unpack archives safely.

Members are written to flat, numbered files. Names stored in the archive are only ever
labels, so path traversal and symlink tricks have nothing to act on.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import re
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from ctfx.config.models import InputLimits

MB = 1024 * 1024
ARCHIVE_TYPES = frozenset({"zip", "tar", "gzip", "bzip2", "xz"})
UNSUPPORTED_TYPES = frozenset({"7z", "rar", "zstd"})
_CHUNK = 256 * 1024
_RATIO_FLOOR = 10 * MB  # small files may compress extremely well without being bombs
_ERRORS = (
    zipfile.BadZipFile,
    tarfile.TarError,
    lzma.LZMAError,
    zlib.error,
    EOFError,
    OSError,
    NotImplementedError,  # unusual zip compression methods
    RuntimeError,
    ValueError,
)


class LimitReached(Exception):
    pass


@dataclass
class Budget:
    """Shared by every archive of a session, so nesting cannot multiply the limits."""

    limits: InputLimits
    files: int = 0
    total: int = 0

    def add_file(self) -> None:
        if self.files >= self.limits.max_archive_files:
            raise LimitReached(f"more than {self.limits.max_archive_files} files")
        self.files += 1

    def add_bytes(self, count: int) -> None:
        self.total += count
        if self.total > self.limits.max_archive_total_mb * MB:
            raise LimitReached(f"more than {self.limits.max_archive_total_mb} MB unpacked")


@dataclass
class Unpacked:
    members: list[tuple[str, Path]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    encrypted: int = 0


def unpack(kind: str, source: Path, label: str, target: Path, budget: Budget) -> Unpacked:
    """Unpack one level. Problems become notes, and members already unpacked are kept."""
    result = Unpacked()
    ratio_limit = max(source.stat().st_size * budget.limits.max_archive_ratio, _RATIO_FLOOR)
    written = 0
    try:
        for name, stream in _members(kind, source, label, result):
            budget.add_file()
            path = target / f"{budget.files:05d}_{_safe_name(name)}"
            try:
                with stream, path.open("xb") as out:
                    while chunk := stream.read(_CHUNK):
                        budget.add_bytes(len(chunk))
                        written += len(chunk)
                        if written > ratio_limit:
                            raise LimitReached(
                                f"compression ratio above {budget.limits.max_archive_ratio}"
                            )
                        out.write(chunk)
            except LimitReached:
                path.unlink(missing_ok=True)
                raise
            except _ERRORS as exc:
                # A damaged member can still hold the interesting part, so keep it.
                result.notes.append(f"{name}: damaged ({type(exc).__name__})")
                if not path.stat().st_size:
                    path.unlink()
                    continue
            result.members.append((name, path))
    except LimitReached as exc:
        result.notes.append(f"stopped unpacking: {exc}")
    except _ERRORS as exc:
        result.notes.append(f"cannot unpack: {type(exc).__name__}")
    if result.encrypted:
        result.notes.append(f"{result.encrypted} encrypted file(s) not unpacked")
    return result


def _members(
    kind: str, source: Path, label: str, result: Unpacked
) -> Iterator[tuple[str, IO[bytes]]]:
    if kind == "tar":
        with tarfile.open(source, "r:") as archive:
            for member in archive:
                if member.isfile() and (stream := archive.extractfile(member)):
                    yield member.name, stream
                elif not member.isdir():
                    result.notes.append(f"{member.name[:200]}: link or device skipped")
    elif kind in ("gzip", "bzip2", "xz"):
        opener: Any = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
        name = Path(label.rsplit("!/", 1)[-1]).name
        yield (
            re.sub(r"\.(gz|bz2|xz)$", "", re.sub(r"\.(tgz|tbz2|txz)$", ".tar", name)),
            opener(source),
        )
    else:
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    result.encrypted += 1
                    continue
                try:
                    stream = archive.open(info)
                except _ERRORS as exc:
                    result.notes.append(f"{info.filename[:200]}: damaged ({type(exc).__name__})")
                    continue
                yield info.filename, stream


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name.replace("\\", "/").rsplit("/", 1)[-1])[-80:]
