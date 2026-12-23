"""The one place where CTFX runs a tool on challenge data."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Any

from ctfx.automation import sandbox
from ctfx.automation.approval import ApprovalRequest, Approver, decide, refuse
from ctfx.config import AppConfig
from ctfx.config.models import is_loopback
from ctfx.core.errors import ExecutionError, NotApprovedError, NotFoundError
from ctfx.core.paths import ensure_private_dir
from ctfx.database import SessionStore
from ctfx.database.models import AnalysisSession, Evidence, Execution, ExecutionStatus, TargetKind
from ctfx.detection.urls import parse_url
from ctfx.tool_manager import ToolManager, ToolReport, ToolStatus
from ctfx.tool_manager.adapters import Operation, get_operation

log = logging.getLogger("ctfx.runner")

MAX_SAVED = 500
MAX_RULES = 5 * 1024 * 1024
MAX_WORDLIST = 8 * 1024**3  # a wordlist is mounted read-only, not copied, so this is generous
_USABLE = (ToolStatus.AVAILABLE, ToolStatus.PARTIALLY_SUPPORTED)


class Runner:
    def __init__(
        self, config: AppConfig, store: SessionStore, tools: ToolManager, ask: Approver = refuse
    ) -> None:
        self._config = config
        self._store = store
        self._tools = tools
        self._ask = ask
        self._reports: dict[str, ToolReport] = {}

    def run(
        self,
        session_id: str,
        tool: str,
        operation: str | None = None,
        evidence_id: int | None = None,
        force: bool = False,
        rules: Path | None = None,
        offset: int | None = None,
        wordlist: Path | None = None,
        variant: str | None = None,
    ) -> tuple[Execution, bool]:
        """Run an operation on one file. The flag says whether an earlier result was reused."""
        op = get_operation(tool, operation)
        report = self._report(tool)
        session = self._store.get(session_id)
        session_id = session.id
        word = _check_wordlist(wordlist) if wordlist else None
        extra = _Extra(_check_rules(rules) if rules else None, offset, word, variant)
        program = self._program(op, report)
        url: str | None = None
        evidence: Evidence | None = None
        source: Path | None = None
        if op.targets_url:
            url = self._url_target(op, session)
            source_value = url
        else:
            evidence = self._choose(session_id, evidence_id, op)
            source = self._verified(session_id, evidence)
            source_value = str(source)
        try:
            argv = [program, *extra.arguments(op, source_value)]
        except ValueError as exc:
            raise ExecutionError(f"{tool} {op.name}: {exc}") from None
        limits = self._limits(tool)
        if self._config.settings.execution.sandbox and not sandbox.available():
            raise ExecutionError(
                "The sandbox does not work here. Try `sudo apt install bubblewrap`, or set "
                "execution.sandbox to false in settings.yaml to run tools unprotected"
            )

        key = _cache_key(op, report, evidence, url, extra)
        if not force and (earlier := self._store.find_execution(session_id, key)):
            return earlier, True

        request = ApprovalRequest(tool, op.name, op.action, tuple(argv))
        decision = decide(request, self._config.permissions.actions, self._ask)
        record = self._store.add_execution(
            Execution(
                session_id=session_id, tool=tool, operation=op.name, argv=argv, action=op.action,
                evidence_id=evidence.id if evidence else None, cache_key=key,
            ),
            decision,
        )  # fmt: skip
        if decision not in ("auto", "approved"):
            reason = (
                f"permissions.yaml denies {op.action}"
                if decision == "denied"
                else f"{op.action} was not approved"
            )
            raise NotApprovedError(f"{tool} {op.name} was not run: {reason}")
        return self._execute(record, op, program, source, limits, extra, url), False

    def _url_target(self, op: Operation, session: AnalysisSession) -> str:
        """The session's URL, if its host is allowed. This, not the sandbox, bounds the target."""
        if session.target_kind is not TargetKind.URL:
            raise ExecutionError(
                f"{op.tool} {op.name} needs a URL session; this one targets a "
                f"{session.target_kind.value}. Start one with `ctfx analyze --url`"
            )
        parsed = parse_url(session.target)
        if not self._config.integrations.gateway.allow_remote and not is_loopback(parsed.host):
            raise ExecutionError(
                f"{parsed.host} is not a loopback address; set integrations.gateway.allow_remote "
                "to true to run against a remote target"
            )
        return parsed.display.rstrip("/")  # so a tool can append /FUZZ or a path cleanly

    def _execute(
        self,
        record: Execution,
        op: Operation,
        program: str,
        source: Path | None,
        limits: sandbox.Limits,
        extra: _Extra,
        url: str | None = None,
    ) -> Execution:
        root = self._config.workspace / record.session_id
        folder = ensure_private_dir(root / "runs" / str(record.id))
        protected = self._config.settings.execution.sandbox
        # The sandbox gets our checked copy, so the rules cannot change after the check.
        rules = extra.save(folder) if extra.rules is not None else None
        shown = sandbox.RULES if protected else str(rules)
        word = extra.wordlist[0] if extra.wordlist is not None else None
        shown_word = sandbox.WORDLIST if protected else (str(word) if word else None)
        # A URL target is the same string in or out of the sandbox; a file is mounted at INPUT.
        src = url if url is not None else (sandbox.INPUT if protected else str(source))
        argv = [program, *extra.arguments(op, src, shown, shown_word)]
        self._store.start_execution(record.id, str(folder.relative_to(root)))
        try:
            outcome = sandbox.execute(
                argv,
                source,
                folder,
                limits,
                self._tools.search_path,
                protected,
                rules,
                word,
                network=op.targets_url,
            )
        except BaseException as exc:
            stopped = isinstance(exc, KeyboardInterrupt)
            status = ExecutionStatus.CANCELLED if stopped else ExecutionStatus.FAILED
            self._store.finish_execution(record.id, status, error=type(exc).__name__)
            raise
        for name in ("stdout", "stderr"):
            (folder / name).chmod(0o400)

        result = None
        if outcome.stopped == "timeout":
            status, error = ExecutionStatus.TIMED_OUT, f"stopped after {limits.timeout:.0f} s"
        elif outcome.stopped == "output":
            status = ExecutionStatus.FAILED
            error = f"stopped: more than {limits.output_mb} MB of output"
        elif outcome.exit_code != 0 and not _means_empty(op, folder):
            status = ExecutionStatus.FAILED
            error = _last_line(folder / "stderr") or f"exit code {outcome.exit_code}"
        else:
            try:
                text = (folder / "stdout").read_text(encoding="utf-8", errors="replace")
                result, status, error = op.parse(text), ExecutionStatus.SUCCEEDED, None
                if op.saves_files:
                    result["saved"] = _saved(folder / "output")
            except Exception as exc:  # the output is shaped by hostile input
                log.exception("cannot parse output of %s %s", record.tool, op.name)
                status = ExecutionStatus.FAILED
                error = f"output not understood ({type(exc).__name__})"
        return self._store.finish_execution(
            record.id, status, outcome.exit_code, result=result, error=error
        )

    def _report(self, tool: str) -> ToolReport:
        if tool not in self._reports:
            self._reports[tool] = self._tools.check(self._tools.get(tool))
        report = self._reports[tool]
        if report.status not in _USABLE:
            hint = "; ".join([report.detail, *report.install]).strip("; ")
            raise ExecutionError(f"{tool} cannot be used ({report.status}): {hint}")
        return report

    def _program(self, op: Operation, report: ToolReport) -> str:
        main = Path(str(report.path))
        if op.program is None or op.program == main.name:
            return str(main)
        for path in (main.with_name(op.program), self._tools.program(op.program)):
            if path and path.is_file():
                return str(path)
        raise ExecutionError(f"{op.program}, a part of {op.tool}, was not found")

    def _choose(self, session_id: str, evidence_id: int | None, op: Operation) -> Evidence:
        files = self._store.evidence(session_id)
        if evidence_id is None:
            files = [item for item in files if op.accepts_type(item.file_type)]
            if not files:
                kinds = ", ".join(sorted(op.accepts or ())) or "a file"
                raise ExecutionError(f"{op.tool} {op.name} needs {kinds}; the session has none")
            if len(files) > 1:
                raise ExecutionError(
                    f"{len(files)} files suit {op.tool} {op.name}; choose one with "
                    f"--file NUMBER from `ctfx sessions show {session_id}`"
                )
            return files[0]
        for item in files:
            if item.id == evidence_id:
                if not op.accepts_type(item.file_type):
                    raise ExecutionError(f"{op.tool} {op.name} does not handle {item.file_type}")
                return item
        raise NotFoundError(f"Session {session_id} has no file number {evidence_id}")

    def _verified(self, session_id: str, evidence: Evidence) -> Path:
        """The evidence file, after checking that it is still what was taken in."""
        root = (self._config.workspace / session_id).resolve()
        path = root / evidence.path
        if not path.resolve().is_relative_to(root) or path.is_symlink() or not path.is_file():
            raise ExecutionError(f"Evidence file {evidence.name} is missing from the workspace")
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if digest != evidence.sha256:
            raise ExecutionError(f"Evidence file {evidence.name} has changed since it was taken in")
        return path

    def _limits(self, tool: str) -> sandbox.Limits:
        general = self._config.settings.execution
        override = self._config.tools.tools.get(tool)
        timeout = (override and override.timeout_seconds) or general.timeout_seconds
        return sandbox.Limits(timeout, general.max_memory_mb, general.max_output_mb)


@dataclass(frozen=True)
class _Extra:
    """The optional inputs of an operation. Rules are held as bytes, so they are read once.

    A wordlist is held as its path and a cheap signature (size and mtime); it is mounted read-only
    rather than copied, because it may be very large and needs no integrity guarantee of its own.
    """

    rules: tuple[Path, bytes] | None
    offset: int | None
    wordlist: tuple[Path, str] | None = None
    variant: str | None = None

    def arguments(
        self, op: Operation, source: str, rules: str | None = None, wordlist: str | None = None
    ) -> list[str]:
        path = None if self.rules is None else rules or str(self.rules[0])
        word = None if self.wordlist is None else wordlist or str(self.wordlist[0])
        return op.arguments(source, path, self.offset, word, self.variant)

    def save(self, folder: Path) -> Path:
        assert self.rules is not None  # noqa: S101 - checked by the caller
        copy = folder / "rules.yar"
        copy.write_bytes(self.rules[1])
        copy.chmod(0o400)
        return copy

    def digest(self) -> str | None:
        return hashlib.sha256(self.rules[1]).hexdigest() if self.rules else None


def _check_wordlist(path: Path) -> tuple[Path, str]:
    path = path.expanduser().absolute()
    try:
        if not path.is_file():  # a pipe or device could block or never end
            raise ExecutionError(f"Wordlist {path} is not a regular file")
        stat_result = path.stat()
    except OSError as exc:
        raise ExecutionError(f"Cannot read wordlist {path}: {exc.strerror}") from exc
    if stat_result.st_size == 0:
        raise ExecutionError(f"Wordlist {path} is empty")
    if stat_result.st_size > MAX_WORDLIST:
        raise ExecutionError(f"Wordlist {path} is larger than {MAX_WORDLIST // 1024**3} GB")
    # Size and mtime are enough to notice a changed wordlist without reading gigabytes.
    return path, f"{stat_result.st_size}:{int(stat_result.st_mtime)}"


def _check_rules(path: Path) -> tuple[Path, bytes]:
    path = path.expanduser().absolute()
    try:
        if not path.is_file():  # a pipe or device could block or never end
            raise ExecutionError(f"Rules file {path} is not a regular file")
        with path.open("rb") as handle:
            data = handle.read(MAX_RULES + 1)
    except OSError as exc:
        raise ExecutionError(f"Cannot read rules file {path}: {exc.strerror}") from exc
    if len(data) > MAX_RULES:
        raise ExecutionError(f"Rules file {path} is larger than {MAX_RULES // 1024**2} MB")
    if b"\0" in data:
        raise ExecutionError(f"Rules file {path} is not text; compiled rules are not accepted")
    if re.search(rb"^\s*include\s+\"", data, re.M):
        raise ExecutionError(f"Rules file {path} includes other files, which is not supported")
    return path, data


def saved_files(output: Path) -> Iterator[Path]:
    """Ordinary files a tool made. Links are left out: they could lead anywhere."""
    for parent, folders, names in os.walk(output):
        folders.sort()
        for name in sorted(names):
            path = Path(parent, name)
            if stat.S_ISREG(path.lstat().st_mode):
                yield path


def _saved(output: Path) -> list[dict[str, Any]]:
    rows = []
    for path in islice(saved_files(output), MAX_SAVED):
        path.chmod(0o400)
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        rows.append(
            {
                "name": str(path.relative_to(output)).encode("utf-8", "replace").decode(),
                "size": path.stat().st_size,
                "sha256": digest,
            }
        )
    return rows


def _means_empty(op: Operation, folder: Path) -> bool:
    """Some tools exit with an error when there is simply nothing to report."""
    if not op.empty_errors or (folder / "stdout").stat().st_size:
        return False
    return _last_line(folder / "stderr") in op.empty_errors


def _cache_key(
    op: Operation, report: ToolReport, evidence: Evidence | None, url: str | None, extra: _Extra
) -> str:
    parts = [
        op.tool, op.name, [str(arg) for arg in op.args], report.path, report.version,
        evidence.sha256 if evidence else url, extra.digest(), extra.offset, extra.variant,
        extra.wordlist[1] if extra.wordlist else None,
    ]  # fmt: skip
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _last_line(path: Path) -> str:
    lines = path.read_bytes()[-4096:].decode("utf-8", "replace").strip().splitlines()
    return lines[-1][:300] if lines else ""
