"""Tables. The rules that matter for trust are enforced by the database as well as by code."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class SessionStatus(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TargetKind(StrEnum):
    URL = "url"
    FILE = "file"
    DIRECTORY = "directory"


class AutomationMode(StrEnum):
    SEMI = "semi"
    FULL = "full"


class SourceKind(StrEnum):
    TOOL = "tool"
    APPLICATION = "application"
    AI = "ai"
    USER = "user"


class Verification(StrEnum):
    UNVERIFIED = "unverified"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ExecutionStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


class UtcDateTime(TypeDecorator[datetime]):
    """SQLite drops time zones; store UTC and give aware values back."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        return value.replace(tzinfo=UTC) if value else None


def _now() -> datetime:
    return datetime.now(UTC)


def _enum(kind: type[StrEnum]) -> SqlEnum:
    """Store the value, not the member name, with a CHECK constraint."""
    return SqlEnum(
        kind,
        native_enum=False,
        create_constraint=True,
        name=kind.__name__.lower(),
        values_callable=lambda members: [member.value for member in members],
    )


class Base(DeclarativeBase):
    pass


class AnalysisSession(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target_kind: Mapped[TargetKind] = mapped_column(_enum(TargetKind))
    target: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, default="")
    mode: Mapped[AutomationMode] = mapped_column(_enum(AutomationMode))
    status: Mapped[SessionStatus] = mapped_column(
        _enum(SessionStatus), default=SessionStatus.CREATED
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now, onupdate=_now)


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("session_id", "sha256", "path"),
        CheckConstraint("length(sha256) = 64", name="sha256_length"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int]
    source: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now)
    # Since schema 2. ``name`` is the label shown to people, such as a.zip!/b.txt.
    name: Mapped[str] = mapped_column(Text, default="", server_default="")
    file_type: Mapped[str | None] = mapped_column(String(32))
    mime: Mapped[str | None] = mapped_column(String(128))
    meta: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    parent: Mapped[str | None] = mapped_column(Text)


class ClassificationRecord(Base):
    """Since schema 2. The newest row of a session is the current classification."""

    __tablename__ = "classifications"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    category: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[float]
    result: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now)


class Execution(Base):
    __tablename__ = "executions"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    tool: Mapped[str] = mapped_column(String(64))
    argv: Mapped[list[str]] = mapped_column(JSON)
    action: Mapped[str] = mapped_column(String(32))
    status: Mapped[ExecutionStatus] = mapped_column(
        _enum(ExecutionStatus), default=ExecutionStatus.PENDING
    )
    exit_code: Mapped[int | None]
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    # Since schema 3. Output is in ``output_dir``, relative to the session folder.
    operation: Mapped[str] = mapped_column(String(64), default="", server_default="")
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"))
    cache_key: Mapped[str | None] = mapped_column(String(64), index=True)
    output_dir: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON)


class _Claim:
    """Columns shared by findings and flag candidates."""

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"))
    source: Mapped[str] = mapped_column(String(64))
    source_kind: Mapped[SourceKind] = mapped_column(_enum(SourceKind))
    confidence: Mapped[float]
    verification: Mapped[Verification] = mapped_column(
        _enum(Verification), default=Verification.UNVERIFIED
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now)


def _claim_rules() -> tuple[CheckConstraint, ...]:
    return (
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence_range"),
        CheckConstraint(
            "source_kind <> 'ai' OR verification <> 'confirmed'", name="ai_never_confirmed"
        ),
    )


class Finding(_Claim, Base):
    __tablename__ = "findings"
    __table_args__ = _claim_rules()

    category: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(16))


class FlagCandidate(_Claim, Base):
    __tablename__ = "flag_candidates"
    __table_args__ = (UniqueConstraint("session_id", "value"), *_claim_rules())

    value: Mapped[str] = mapped_column(Text)


class AuditEvent(Base):
    """Append-only: triggers created with the schema refuse UPDATE and DELETE."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    # Not a foreign key: an audit entry must be able to outlive its session.
    session_id: Mapped[str | None] = mapped_column(String(32), index=True)
    event: Mapped[str] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=_now)
