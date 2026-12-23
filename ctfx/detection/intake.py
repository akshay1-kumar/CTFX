"""Take a challenge in: preserve it, unpack it, identify every file and classify it."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import stat
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ctfx.classification import Classification, Signal, classify
from ctfx.classification import rules as rule_set
from ctfx.config import AppConfig
from ctfx.config.models import Permission
from ctfx.core.errors import InputError
from ctfx.core.paths import ensure_private_dir
from ctfx.database import SessionStore
from ctfx.database.models import AnalysisSession, AutomationMode, SessionStatus, TargetKind
from ctfx.detection import metadata, urls
from ctfx.detection.archives import ARCHIVE_TYPES, MB, UNSUPPORTED_TYPES, Budget, unpack
from ctfx.detection.signatures import Sample, decode_text, identify

log = logging.getLogger("ctfx.intake")

MAX_DESCRIPTION = 64 * 1024
_FREE_RESERVE = 512 * MB
_PROSE_SCALE = 0.5
# Third-party code says nothing about the challenge and easily outweighs what does.
_BUNDLED = {".git", ".venv", "venv", "node_modules", "site-packages"}


def is_bundled(name: str) -> bool:
    return bool(_BUNDLED & set(re.split(r"/|!/", name)[:-1]))


@dataclass
class Item:
    """One identified file. ``name`` is a label such as ``a.zip!/dir/b.txt``, never a path."""

    name: str
    path: Path
    sha256: str
    size: int
    file_type: str
    mime: str | None
    meta: dict[str, Any]
    kind: str  # original, extracted or downloaded
    parent: str | None = None
    depth: int = 0


@dataclass
class Intake:
    session: AnalysisSession
    items: list[Item] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    url: dict[str, Any] | None = None
    classification: Classification | None = None


class IntakeManager:
    def __init__(self, config: AppConfig, store: SessionStore) -> None:
        self._config = config
        self._store = store
        self._limits = config.settings.limits

    def file(self, source: Path, description: str = "") -> Intake:
        info = _stat(source)
        if not stat.S_ISREG(info.st_mode):
            raise InputError(f"{source} is not a regular file")
        self._check_size(source.name, info.st_size)
        return self._run(
            TargetKind.FILE, str(source.absolute()), description, [(source.name, source)]
        )

    def directory(self, source: Path, description: str = "") -> Intake:
        if not stat.S_ISDIR(_stat(source).st_mode):
            raise InputError(f"{source} is not a directory")
        files, notes = self._walk(source)
        if not files:
            raise InputError(f"{source} contains no readable files")
        return self._run(TargetKind.DIRECTORY, str(source.absolute()), description, files, notes)

    def url(self, text: str, description: str = "", fetch: bool = False) -> Intake:
        url = urls.parse_url(text)
        # The user asks for the request with --fetch, which is the approval this action needs.
        if fetch and self._config.permissions.actions.external_network is Permission.DENY:
            raise InputError("permissions.yaml denies external_network, so --fetch is not allowed")
        return self._run(TargetKind.URL, url.display, description, [], url=url if fetch else None)

    def _run(
        self,
        kind: TargetKind,
        target: str,
        description: str,
        files: list[tuple[str, Path]],
        notes: list[str] | None = None,
        url: urls.ChallengeUrl | None = None,
    ) -> Intake:
        if len(description) > MAX_DESCRIPTION:
            raise InputError(f"The description is longer than {MAX_DESCRIPTION} characters")
        self._check_space(sum(path.stat().st_size for _, path in files))
        session = self._store.create(kind, target, AutomationMode.SEMI, description)
        result = Intake(session, notes=list(notes or []))
        try:
            root = ensure_private_dir(self._config.workspace / session.id)
            if kind is TargetKind.URL:
                result.url = {"url": target, "fetched": False}
            pending = self._preserve(files, root / "original")
            if url:
                pending = [self._download(url, root / "downloaded", result)]
            signals = self._identify_all(pending, root / "extracted", result)
            signals += rule_set.description_signals(description, "description")
            if result.url:
                fetched = result.url if result.url["fetched"] else None
                signals += rule_set.url_signals(target, fetched)
            signals += rule_set.correlate(((i.file_type, i.meta) for i in result.items), signals)
            result.classification = classify(signals, self._config.categories)
            self._store.save_intake(session.id, root, result.items, result.classification)
        except BaseException as exc:
            log.exception("intake of session %s failed", session.id)
            stopped = isinstance(exc, KeyboardInterrupt)
            self._store.set_status(
                session.id, SessionStatus.CANCELLED if stopped else SessionStatus.FAILED
            )
            raise
        return result

    # Collecting input

    def _check_size(self, name: str, size: int) -> None:
        if size > self._limits.max_file_mb * MB:
            raise InputError(f"{name} is larger than max_file_mb ({self._limits.max_file_mb})")

    def _check_space(self, needed: int) -> None:
        free = shutil.disk_usage(ensure_private_dir(self._config.workspace)).free
        if free < needed + _FREE_RESERVE:
            raise InputError(f"Not enough disk space in {self._config.workspace}")

    def _walk(self, source: Path) -> tuple[list[tuple[str, Path]], list[str]]:
        workspace = self._config.workspace.resolve()
        files: list[tuple[str, Path]] = []
        notes: list[str] = []
        total = 0
        errors: list[OSError] = []
        for folder, subfolders, names in os.walk(source, onerror=errors.append):
            subfolders[:] = sorted(
                d for d in subfolders if (Path(folder) / d).resolve() != workspace
            )
            for name in sorted(names):
                path = Path(folder) / name
                label = str(path.relative_to(source))
                info = path.lstat()
                # Links could lead outside the directory, and opening a pipe would hang.
                if not stat.S_ISREG(info.st_mode):
                    notes.append(f"{label}: not a regular file, skipped")
                elif not os.access(path, os.R_OK):
                    notes.append(f"{label}: not readable, skipped")
                else:
                    self._check_size(label, info.st_size)
                    total += info.st_size
                    files.append((label, path))
                if len(files) > self._limits.max_archive_files:
                    raise InputError(
                        f"{source} has more than max_archive_files "
                        f"({self._limits.max_archive_files}) files"
                    )
                if total > self._limits.max_archive_total_mb * MB:
                    raise InputError(
                        f"{source} is larger than max_archive_total_mb "
                        f"({self._limits.max_archive_total_mb})"
                    )
        notes += [f"{error.filename}: {error.strerror}, skipped" for error in errors]
        return files, notes

    def _preserve(self, files: list[tuple[str, Path]], target: Path) -> list[Item]:
        """Copy the originals, so that later work never touches the user's files."""
        ensure_private_dir(target)
        items = []
        for name, source in files:
            copy = target / name
            ensure_private_dir(copy.parent)
            try:
                shutil.copyfile(source, copy)
            except OSError as exc:
                raise InputError(f"Cannot copy {source}: {exc.strerror}") from exc
            items.append(_new_item(name, copy, "original"))
        return items

    def _download(self, url: urls.ChallengeUrl, target: Path, result: Intake) -> Item:
        path = ensure_private_dir(target) / "response"
        self._store.audit("network.request", result.session.id, {"url": url.display})
        response = urls.fetch(
            url,
            path,
            self._limits.max_file_mb * MB,
            self._config.settings.execution.timeout_seconds,
        )
        assert result.url is not None  # noqa: S101 - set by _run just before
        result.url |= {
            "fetched": True,
            "status": response.status,
            "headers": response.headers,
            "cookies": response.cookies,
        }
        result.notes += response.notes
        return _new_item(url.display, path, "downloaded")

    # Identifying files

    def _identify_all(self, pending: list[Item], target: Path, result: Intake) -> list[Signal]:
        budget = Budget(self._limits)
        queue = deque(pending)
        seen: set[str] = set()
        signals: list[Signal] = []
        bundled = 0
        while queue:
            item = queue.popleft()
            result.items.append(item)
            sample = Sample.read(item.path)
            item.file_type = identify(sample)
            item.mime = metadata.mime_type(sample)
            item.meta = metadata.extract(item.file_type, sample)
            if item.sha256 not in seen:  # also stops archives that contain themselves
                queue.extend(self._unpack(item, target, budget, result.notes))
            seen.add(item.sha256)
            text = decode_text(sample.head)
            if is_bundled(item.name):
                bundled += 1
                if text and text.startswith("ref: refs/"):
                    signals.append(
                        Signal("forensics", 0.35, "git", "contains a Git repository", item.name)
                    )
                continue
            signals += rule_set.file_signals(item.file_type, item.meta, item.name)
            if text and item.file_type != "empty":
                signals += rule_set.text_signals(text, item.file_type, item.name)
                if item.file_type == "text" and item.size <= MAX_DESCRIPTION:
                    signals += rule_set.description_signals(text, item.name, _PROSE_SCALE)
            if item.kind == "downloaded" and result.url is not None:
                result.url["file_type"] = item.file_type
                if item.file_type == "html" and text:
                    result.url |= urls.page_metadata(text)
        if bundled:
            result.notes.append(
                f"{bundled} file(s) in dependency or Git folders were identified "
                "but not used for classification"
            )
        return signals

    def _unpack(self, item: Item, target: Path, budget: Budget, notes: list[str]) -> list[Item]:
        kind = "zip" if item.meta.get("appended_zip") else item.file_type
        if kind in UNSUPPORTED_TYPES:
            notes.append(f"{item.name}: {kind} archives cannot be unpacked yet")
        if kind not in ARCHIVE_TYPES:
            return []
        if item.depth >= self._limits.max_archive_depth:
            notes.append(f"{item.name}: nested deeper than max_archive_depth, not unpacked")
            return []
        self._check_space(0)
        unpacked = unpack(kind, item.path, item.name, ensure_private_dir(target), budget)
        notes += [f"{item.name}: {note}" for note in unpacked.notes]
        if unpacked.encrypted:
            item.meta["encrypted_members"] = unpacked.encrypted
        return [
            _new_item(f"{item.name}!/{name}", path, "extracted", item.name, item.depth + 1)
            for name, path in unpacked.members
        ]


def _stat(path: Path) -> os.stat_result:
    try:
        info = path.stat()
    except (OSError, ValueError) as exc:
        raise InputError(f"Cannot open {path}: {getattr(exc, 'strerror', exc)}") from exc
    if not os.access(path, os.R_OK):
        raise InputError(f"Cannot open {path}: Permission denied")
    return info


def _new_item(name: str, path: Path, kind: str, parent: str | None = None, depth: int = 0) -> Item:
    path.chmod(0o400)  # evidence is read-only and never executable
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return Item(name, path, digest, path.stat().st_size, "unknown", None, {}, kind, parent, depth)
