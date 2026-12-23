"""Semi-automatic and fully automatic analysis of a session.

The engine only decides what would be useful. Whether it may run is always decided by the
runner, so neither mode can get around permissions.yaml.
"""

from __future__ import annotations

import fcntl
import logging
import re
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any

from ctfx.automation.runner import MAX_SAVED, Runner, saved_files
from ctfx.config import AppConfig
from ctfx.core.errors import CtfxError, ExecutionError, NotApprovedError
from ctfx.core.paths import ensure_private_dir
from ctfx.database import SessionStore
from ctfx.database.models import (
    AutomationMode,
    Evidence,
    Execution,
    ExecutionStatus,
    SessionStatus,
)
from ctfx.detection.intake import is_bundled
from ctfx.detection.metadata import IMAGE_TYPES
from ctfx.evidence import observe
from ctfx.flag_detector import FlagDetector

log = logging.getLogger("ctfx.engine")

MAX_STEPS = 300
_MEDIA = IMAGE_TYPES | {"wav", "audio", "video"}
_DOCUMENTS = frozenset({"pdf", "ole", "ooxml", "rtf", "lnk"})
_PROGRAMS = frozenset({"elf", "pe", "dos", "macho", "unknown", "elf-core", "minidump"})
_FILE_SYSTEMS = frozenset({"disk-ext", "disk-ntfs", "disk-fat", "disk-iso"})
# (tool, operation, file types, why). All of these only read the file.
_PLAN: tuple[tuple[str, str, frozenset[str], str], ...] = (
    ("file", "identify", _PROGRAMS | _MEDIA | _DOCUMENTS, "confirm the file type"),
    ("exiftool", "metadata", _MEDIA | _DOCUMENTS, "metadata can hold text, places or warnings"),
    ("readelf", "headers", frozenset({"elf", "elf-core"}), "see protections and imports"),
    ("radare2", "info", frozenset({"pe", "macho", "java-class"}), "see protections and imports"),
    ("strings", "ascii", _PROGRAMS, "readable text often gives the first clue"),
    ("strings", "utf16", frozenset({"pe", "minidump"}), "Windows programs store text as UTF-16"),
    ("binwalk", "scan", _MEDIA | {"unknown"}, "look for other files inside"),
    ("zsteg", "scan", frozenset({"png", "bmp"}), "look for data in the lowest bits"),
    ("pdfid", "triage", frozenset({"pdf"}), "look for active content"),
    ("pdf-parser", "stats", frozenset({"pdf"}), "see how the PDF is built"),
    ("sleuthkit", "partitions", frozenset({"disk-mbr", "disk-ewf"}), "find the partitions"),
    ("sleuthkit", "files", _FILE_SYSTEMS, "list files, also deleted ones"),
    ("tshark", "protocols", frozenset({"pcap", "pcapng"}), "see what the capture contains"),
)


@dataclass(frozen=True)
class Step:
    tool: str
    operation: str
    evidence: Evidence
    reason: str
    offset: int | None = None
    rules: Path | None = None


@dataclass
class Summary:
    session_id: str
    done: list[Execution] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    declined: int = 0


Chooser = Callable[[Step], bool]


class Engine:
    def __init__(self, config: AppConfig, store: SessionStore, runner: Runner) -> None:
        self._config = config
        self._store = store
        self._runner = runner
        self._detector = FlagDetector(config.settings.flags.prefixes)

    def plan(self, session_id: str, rules: Path | None = None) -> list[Step]:
        steps: list[Step] = []
        seen: set[tuple[str, ...]] = set()
        for item in self._files(session_id):
            for tool, operation, kinds, reason in _PLAN:
                key = (tool, operation, item.sha256)
                if item.file_type in kinds and key not in seen:
                    seen.add(key)
                    steps.append(Step(tool, operation, item, reason))
            key_operation = self._key_operation(session_id, item)
            if key_operation and ("openssl", item.sha256) not in seen:
                seen.add(("openssl", item.sha256))
                steps.append(
                    Step("openssl", key_operation, item, "see the size and numbers of the key")
                )
            if rules and item.file_type != "empty" and ("yara", item.sha256) not in seen:
                seen.add(("yara", item.sha256))
                steps.append(Step("yara", "match", item, "your rules", rules=rules))
        return steps

    def run(
        self,
        session_id: str,
        mode: AutomationMode,
        choose: Chooser | None = None,
        rules: Path | None = None,
        progress: Callable[[str], None] = lambda _: None,
    ) -> Summary:
        """Full mode runs what is allowed without asking; semi mode runs what is chosen."""
        session = self._store.get(session_id)
        summary = Summary(session.id)
        with self._locked(session.id):
            self._store.begin(session.id, mode)
            try:
                self._work(session.id, mode, choose, rules, progress, summary)
            except BaseException as exc:
                stopped = isinstance(exc, KeyboardInterrupt)
                status = SessionStatus.CANCELLED if stopped else SessionStatus.FAILED
                self._store.set_status(session.id, status)
                raise
            # A person may want to come back to steps that were declined.
            status = SessionStatus.PAUSED if summary.declined else SessionStatus.COMPLETED
            self._store.set_status(session.id, status)
        return summary

    def _work(
        self,
        session_id: str,
        mode: AutomationMode,
        choose: Chooser | None,
        rules: Path | None,
        progress: Callable[[str], None],
        summary: Summary,
    ) -> None:
        root = self._config.workspace / session_id
        progress("Looking for flags")
        for item in self._files(session_id):
            for candidate in self._detector.scan_file(root / item.path):
                self._store.add_flag(
                    session_id, item.id, candidate.value, candidate.confidence, candidate.how
                )
        queue = deque(self.plan(session_id, rules))
        unusable: set[str] = set()
        count = 0
        while queue:
            step = queue.popleft()
            count += 1
            if count > MAX_STEPS:
                summary.skipped.append(f"stopped after {MAX_STEPS} steps; {len(queue) + 1} left")
                break
            if step.tool in unusable:
                continue
            if mode is AutomationMode.SEMI and not (choose and choose(step)):
                summary.declined += 1
                continue
            progress(f"{step.tool} {step.operation}: {step.evidence.name}")
            try:
                record, _ = self._runner.run(
                    session_id, step.tool, step.operation, step.evidence.id,
                    rules=step.rules, offset=step.offset,
                )  # fmt: skip
            except NotApprovedError as exc:
                summary.skipped.append(str(exc))
                continue
            except CtfxError as exc:
                summary.skipped.append(f"{step.tool} on {step.evidence.name}: {exc}")
                if "cannot be used" in str(exc):
                    unusable.add(step.tool)
                continue
            summary.done.append(record)
            self._learn(record, step, root)
            queue.extend(_follow_up(step, record))

    def _learn(self, record: Execution, step: Step, root: Path) -> None:
        if record.status is not ExecutionStatus.SUCCEEDED or record.result is None:
            return
        source = f"{record.tool} {record.operation}"
        for item in observe(record.tool, record.operation, record.result):
            self._store.add_finding(record.session_id, step.evidence.id, source, item)
        # Tools reveal text that is compressed or encoded in the file itself.
        folder = root / str(record.output_dir)
        saved = islice(saved_files(folder / "output"), MAX_SAVED)
        candidates = [c for f in (folder / "stdout", *saved) for c in self._detector.scan_file(f)]
        for candidate in candidates:
            self._store.add_flag(
                record.session_id, step.evidence.id, candidate.value, candidate.confidence,
                f"{source}, {candidate.how}",
            )  # fmt: skip

    def _key_operation(self, session_id: str, item: Evidence) -> str | None:
        """Choose by the first line, as OpenSSL needs to be told what to expect."""
        if item.file_type != "pem":
            return None
        with (self._config.workspace / session_id / item.path).open("rb") as handle:
            match = re.search(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----", handle.read(4096))
        label = match[1].decode() if match else ""
        if label == "PUBLIC KEY":
            return "public-key"
        if label in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"):
            return "private-key"
        return "certificate" if label == "CERTIFICATE" else None

    def _files(self, session_id: str) -> list[Evidence]:
        return [item for item in self._store.evidence(session_id) if not is_bundled(item.name)]

    @contextmanager
    def _locked(self, session_id: str) -> Iterator[None]:
        """Keep two CTFX processes off one session. The system frees the lock after a crash."""
        path = ensure_private_dir(self._config.workspace / session_id) / ".lock"
        with path.open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ExecutionError(f"Session {session_id} is in use by another CTFX") from None
            yield


def _follow_up(step: Step, record: Execution) -> list[Step]:
    """Steps that only make sense after seeing a result."""
    result: dict[str, Any] = record.result or {}
    key = (step.tool, step.operation)

    def then(tool: str, operation: str, reason: str, offset: int | None = None) -> Step:
        return Step(tool, operation, step.evidence, reason, offset)

    if key == ("readelf", "headers") and step.evidence.file_type == "elf":
        # Not core dumps or other formats, and not libc (one_gadget is run by hand on it).
        return [then("ropgadget", "gadgets", "ROP gadgets in case a chain is needed")]
    if key == ("pdfid", "triage") and any(
        result.get("counts", {}).get(n) for n in ("/JS", "/JavaScript")
    ):
        return [then("pdf-parser", "javascript", "the PDF contains JavaScript")]
    if key == ("binwalk", "scan") and observe(*key, result):
        return [then("foremost", "carve", "other files seem to be embedded")]
    if key == ("sleuthkit", "partitions"):
        return [
            then("sleuthkit", "files", f"partition: {part['description']}", part["start"])
            for part in result.get("partitions", [])[:32]
            if not part["description"]
            .lower()
            .startswith(("extended", "dos extended", "linux swap"))
        ]
    if key == ("tshark", "protocols"):
        present = {row["name"] for row in result.get("protocols", [])}
        wanted = (("dns", "dns"), ("http", "http"), ("http", "http-objects"), ("tls", "tls"))
        return [
            then("tshark", operation, f"the capture contains {name}")
            for name, operation in wanted
            if name in present
        ]
    return []
