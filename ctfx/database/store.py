"""Operations on analysis sessions and the audit log."""

from __future__ import annotations

import builtins
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ctfx.core.errors import DatabaseError, NotFoundError
from ctfx.core.secrets import redact
from ctfx.database.engine import Database
from ctfx.database.models import (
    AnalysisSession,
    AuditEvent,
    AutomationMode,
    ClassificationRecord,
    Evidence,
    Execution,
    ExecutionStatus,
    Finding,
    FlagCandidate,
    SessionStatus,
    SourceKind,
    TargetKind,
    Verification,
)

if TYPE_CHECKING:
    from ctfx.classification import Classification
    from ctfx.detection.intake import Item
    from ctfx.evidence import Observation

_S = SessionStatus
# Failed and cancelled sessions can be resumed; a completed one is final.
_TRANSITIONS: dict[SessionStatus, set[SessionStatus]] = {
    _S.CREATED: {_S.RUNNING, _S.CANCELLED, _S.FAILED},
    _S.RUNNING: {_S.PAUSED, _S.COMPLETED, _S.FAILED, _S.CANCELLED},
    _S.PAUSED: {_S.RUNNING, _S.CANCELLED},
    _S.FAILED: {_S.RUNNING},
    _S.CANCELLED: {_S.RUNNING},
    _S.COMPLETED: {_S.RUNNING},  # analysed again, for example with other rules
}


class SessionStore:
    def __init__(self, database: Database) -> None:
        self._db = database

    def create(
        self, kind: TargetKind, target: str, mode: AutomationMode, description: str = ""
    ) -> AnalysisSession:
        record = AnalysisSession(
            id=f"{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(4)}",
            target_kind=kind,
            target=target,
            mode=mode,
            description=description,
        )
        with self._db.session() as db:
            db.add(record)
            _audit(db, "session.created", record.id, {"kind": kind, "mode": mode})
        return record

    def get(self, id_or_prefix: str) -> AnalysisSession:
        """Find a session by its full ID or by any unambiguous beginning of it."""
        with self._db.session() as db:
            return _find(db, id_or_prefix)

    def list(self, limit: int = 20) -> builtins.list[AnalysisSession]:
        query = select(AnalysisSession).order_by(
            AnalysisSession.created_at.desc(), AnalysisSession.id
        )
        with self._db.session() as db:
            return list(db.scalars(query.limit(limit)))

    def count(self) -> int:
        with self._db.session() as db:
            return db.scalar(select(func.count()).select_from(AnalysisSession)) or 0

    def set_status(self, session_id: str, status: SessionStatus) -> AnalysisSession:
        with self._db.session() as db:
            record = _find(db, session_id)
            if status not in _TRANSITIONS[record.status]:
                raise DatabaseError(
                    f"Session {record.id} cannot go from {record.status} to {status}"
                )
            _audit(db, "session.status", record.id, {"from": record.status, "to": status})
            record.status = status
        return record

    def begin(self, session_id: str, mode: AutomationMode) -> None:
        """Start or continue an analysis. The caller holds the lock of the session, so runs
        that still say RUNNING belong to a process that died."""
        with self._db.session() as db:
            record = _find(db, session_id)
            query = select(Execution).where(
                Execution.session_id == record.id,
                Execution.status.in_((ExecutionStatus.RUNNING, ExecutionStatus.APPROVED)),
            )
            for lost in db.scalars(query):
                lost.status, lost.error = ExecutionStatus.FAILED, "interrupted"
                _audit(db, "execution.interrupted", record.id, {"execution": lost.id})
            before = record.status
            if before is not SessionStatus.RUNNING and _S.RUNNING not in _TRANSITIONS[before]:
                raise DatabaseError(f"Session {record.id} is {before} and cannot be continued")
            record.status, record.mode = SessionStatus.RUNNING, mode
            _audit(db, "session.status", record.id, {"from": before, "to": "running", "mode": mode})

    def add_finding(
        self, session_id: str, evidence_id: int, source: str, item: Observation
    ) -> None:
        """Store an observation of a tool, once. It starts out unverified."""
        with self._db.session() as db:
            same = select(Finding.id).where(
                Finding.session_id == session_id,
                Finding.evidence_id == evidence_id,
                Finding.source == source,
                Finding.title == item.title,
                Finding.description == item.description,
            )
            if db.scalar(same.limit(1)) is None:
                db.add(
                    Finding(
                        session_id=session_id,
                        evidence_id=evidence_id,
                        source=source,
                        source_kind=SourceKind.TOOL,
                        category=item.category,
                        title=item.title,
                        description=item.description,
                        severity=item.severity,
                        confidence=item.confidence,
                    )
                )

    def add_flag(
        self, session_id: str, evidence_id: int, value: str, confidence: float, how: str
    ) -> None:
        """Store a candidate once per session, keeping the more confident sighting."""
        with self._db.session() as db:
            query = select(FlagCandidate).where(
                FlagCandidate.session_id == session_id, FlagCandidate.value == value
            )
            known = db.scalar(query)
            if known is None:
                db.add(
                    FlagCandidate(
                        session_id=session_id,
                        evidence_id=evidence_id,
                        value=value,
                        confidence=confidence,
                        source=how[:64],
                        source_kind=SourceKind.TOOL,
                    )
                )
            elif confidence > known.confidence:
                known.confidence, known.source = confidence, how[:64]
                known.evidence_id = evidence_id

    def findings(self, session_id: str) -> builtins.list[Finding]:
        query = select(Finding).where(Finding.session_id == session_id).order_by(Finding.id)
        with self._db.session() as db:
            return [*db.scalars(query)]

    def flags(self, session_id: str) -> builtins.list[FlagCandidate]:
        query = select(FlagCandidate).where(FlagCandidate.session_id == session_id)
        query = query.order_by(FlagCandidate.confidence.desc(), FlagCandidate.id)
        with self._db.session() as db:
            return [*db.scalars(query)]

    def verify(self, session_id: str, kind: str, number: int, verdict: Verification) -> None:
        """Record a person's verdict on a finding or a flag candidate."""
        with self._db.session() as db:
            session = _find(db, session_id)
            record: Finding | FlagCandidate | None = (
                db.get(Finding, number) if kind == "finding" else db.get(FlagCandidate, number)
            )
            if record is None or record.session_id != session.id:
                raise NotFoundError(f"Session {session.id} has no {kind} number {number}")
            if record.source_kind is SourceKind.AI and verdict is Verification.CONFIRMED:
                raise DatabaseError("AI output cannot be confirmed; record your own finding")
            record.verification = verdict
            _audit(db, f"{kind}.verdict", session.id, {"number": number, "verdict": verdict})

    def save_intake(
        self, session_id: str, root: Path, items: Iterable[Item], result: Classification
    ) -> None:
        """Store identified files, with paths relative to the session folder, and the result."""
        with self._db.session() as db:
            db.add_all(
                Evidence(
                    session_id=session_id,
                    kind=item.kind,
                    path=str(item.path.relative_to(root)),
                    sha256=item.sha256,
                    size=item.size,
                    source="ctfx",
                    name=item.name,
                    file_type=item.file_type,
                    mime=item.mime,
                    meta=item.meta,
                    parent=item.parent,
                )
                for item in items
            )
            db.add(
                ClassificationRecord(
                    session_id=session_id,
                    category=result.category,
                    confidence=result.confidence,
                    result=result.as_dict(),
                )
            )
            detail = {"category": result.category, "confidence": result.confidence}
            _audit(db, "session.classified", session_id, detail)

    def evidence(self, session_id: str) -> builtins.list[Evidence]:
        query = select(Evidence).where(Evidence.session_id == session_id).order_by(Evidence.id)
        with self._db.session() as db:
            return [*db.scalars(query)]

    def classification(self, session_id: str) -> dict[str, Any] | None:
        query = select(ClassificationRecord.result).where(
            ClassificationRecord.session_id == session_id
        )
        with self._db.session() as db:
            return db.scalar(query.order_by(ClassificationRecord.id.desc()).limit(1))

    def add_execution(self, record: Execution, decision: str) -> Execution:
        """Record a run together with the permission decision, before anything starts."""
        allowed = decision in ("auto", "approved")
        record.status = ExecutionStatus.APPROVED if allowed else ExecutionStatus.DENIED
        with self._db.session() as db:
            db.add(record)
            db.flush()
            detail = {
                "execution": record.id,
                "tool": record.tool,
                "operation": record.operation,
                "action": record.action,
                "argv": record.argv,
            }
            _audit(db, f"permission.{decision}", record.session_id, detail)
        return record

    def start_execution(self, execution_id: int, output_dir: str) -> None:
        with self._db.session() as db:
            record = db.get_one(Execution, execution_id)
            if record.status is not ExecutionStatus.APPROVED:
                raise DatabaseError(f"Execution {execution_id} is not approved")
            record.status = ExecutionStatus.RUNNING
            record.started_at = datetime.now(UTC)
            record.output_dir = output_dir

    def finish_execution(
        self,
        execution_id: int,
        status: ExecutionStatus,
        exit_code: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> Execution:
        with self._db.session() as db:
            record = db.get_one(Execution, execution_id)
            record.status, record.exit_code = status, exit_code
            record.result, record.error = result, error
            record.finished_at = datetime.now(UTC)
            detail = {"execution": execution_id, "status": status}
            _audit(db, "execution.finished", record.session_id, detail)
        return record

    def find_execution(self, session_id: str, cache_key: str) -> Execution | None:
        """The latest successful run with the same tool, options and file content."""
        query = select(Execution).where(
            Execution.session_id == session_id,
            Execution.cache_key == cache_key,
            Execution.status == ExecutionStatus.SUCCEEDED,
        )
        with self._db.session() as db:
            return db.scalar(query.order_by(Execution.id.desc()).limit(1))

    def executions(self, session_id: str) -> builtins.list[Execution]:
        query = select(Execution).where(Execution.session_id == session_id).order_by(Execution.id)
        with self._db.session() as db:
            return [*db.scalars(query)]

    def audit(
        self, event: str, session_id: str | None = None, detail: dict[str, Any] | None = None
    ) -> None:
        with self._db.session() as db:
            _audit(db, event, session_id, detail or {})

    def audit_events(self, session_id: str) -> builtins.list[AuditEvent]:
        query = select(AuditEvent).where(AuditEvent.session_id == session_id)
        with self._db.session() as db:
            return list(db.scalars(query.order_by(AuditEvent.id)))


def _find(db: Session, id_or_prefix: str) -> AnalysisSession:
    query = select(AnalysisSession).where(
        AnalysisSession.id.startswith(id_or_prefix, autoescape=True)
    )
    matches = db.scalars(query.limit(2)).all() if id_or_prefix else []
    if not matches:
        raise NotFoundError(f"No session matches {id_or_prefix!r}")
    if len(matches) > 1:
        raise NotFoundError(f"{id_or_prefix!r} matches more than one session; use a longer ID")
    return matches[0]


def _audit(db: Session, event: str, session_id: str | None, detail: dict[str, Any]) -> None:
    db.add(AuditEvent(event=event, session_id=session_id, detail=_redact_values(detail)))


def _redact_values(value: Any) -> Any:
    if isinstance(value, str):
        return redact(str(value))
    if isinstance(value, dict):
        return {key: _redact_values(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_redact_values(item) for item in value]
    return value
