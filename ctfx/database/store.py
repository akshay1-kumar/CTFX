"""Operations on analysis sessions and the audit log."""

from __future__ import annotations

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
    SessionStatus,
    TargetKind,
)

if TYPE_CHECKING:
    from ctfx.classification import Classification
    from ctfx.detection.intake import Item

_S = SessionStatus
# Failed and cancelled sessions can be resumed; a completed one is final.
_TRANSITIONS: dict[SessionStatus, set[SessionStatus]] = {
    _S.CREATED: {_S.RUNNING, _S.CANCELLED, _S.FAILED},
    _S.RUNNING: {_S.PAUSED, _S.COMPLETED, _S.FAILED, _S.CANCELLED},
    _S.PAUSED: {_S.RUNNING, _S.CANCELLED},
    _S.FAILED: {_S.RUNNING},
    _S.CANCELLED: {_S.RUNNING},
    _S.COMPLETED: set(),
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

    def list(self, limit: int = 20) -> list[AnalysisSession]:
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

    def evidence(self, session_id: str) -> list[Evidence]:
        query = select(Evidence).where(Evidence.session_id == session_id).order_by(Evidence.id)
        with self._db.session() as db:
            return [*db.scalars(query)]

    def classification(self, session_id: str) -> dict[str, Any] | None:
        query = select(ClassificationRecord.result).where(
            ClassificationRecord.session_id == session_id
        )
        with self._db.session() as db:
            return db.scalar(query.order_by(ClassificationRecord.id.desc()).limit(1))

    def audit(
        self, event: str, session_id: str | None = None, detail: dict[str, Any] | None = None
    ) -> None:
        with self._db.session() as db:
            _audit(db, event, session_id, detail or {})

    def audit_events(self, session_id: str) -> list[AuditEvent]:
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
