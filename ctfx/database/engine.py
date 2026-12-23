"""Open the database, create it on first use, and upgrade older versions."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import URL, Connection, create_engine, event, inspect
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from ctfx.core.errors import DatabaseError
from ctfx.core.paths import ensure_private_dir
from ctfx.database.models import Base

SCHEMA_VERSION = 3


def _add_identification(conn: Connection) -> None:
    # Written out rather than taken from the models, which will keep changing.
    for statement in (
        "ALTER TABLE evidence ADD COLUMN name TEXT DEFAULT '' NOT NULL",
        "ALTER TABLE evidence ADD COLUMN file_type VARCHAR(32)",
        "ALTER TABLE evidence ADD COLUMN mime VARCHAR(128)",
        "ALTER TABLE evidence ADD COLUMN meta JSON",
        "ALTER TABLE evidence ADD COLUMN parent TEXT",
        "CREATE TABLE classifications (id INTEGER NOT NULL PRIMARY KEY, "
        "session_id VARCHAR(32) NOT NULL REFERENCES sessions (id), "
        "category VARCHAR(32) NOT NULL, confidence FLOAT NOT NULL, "
        "result JSON NOT NULL, created_at DATETIME NOT NULL)",
        "CREATE INDEX ix_classifications_session_id ON classifications (session_id)",
    ):
        conn.exec_driver_sql(statement)


def _add_execution_details(conn: Connection) -> None:
    for statement in (
        "ALTER TABLE executions ADD COLUMN operation VARCHAR(64) DEFAULT '' NOT NULL",
        "ALTER TABLE executions ADD COLUMN evidence_id INTEGER REFERENCES evidence (id)",
        "ALTER TABLE executions ADD COLUMN cache_key VARCHAR(64)",
        "ALTER TABLE executions ADD COLUMN output_dir TEXT",
        "ALTER TABLE executions ADD COLUMN error TEXT",
        "ALTER TABLE executions ADD COLUMN result JSON",
        "CREATE INDEX ix_executions_cache_key ON executions (cache_key)",
    ):
        conn.exec_driver_sql(statement)


# MIGRATIONS[n] upgrades version n to n + 1. Never edit one that has been released.
MIGRATIONS: dict[int, Callable[[Connection], None]] = {
    1: _add_identification,
    2: _add_execution_details,
}

_AUDIT_TRIGGERS = tuple(
    f"CREATE TRIGGER audit_log_no_{verb.lower()} BEFORE {verb} ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
    for verb in ("UPDATE", "DELETE")
)


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        ensure_private_dir(path.parent)
        try:
            path.touch(mode=0o600, exist_ok=True)
        except OSError as exc:
            raise DatabaseError(f"Cannot open {path}: {exc.strerror}") from exc
        self.engine = create_engine(URL.create("sqlite", database=str(path)))
        event.listen(self.engine, "connect", _on_connect)
        event.listen(self.engine, "begin", _on_begin)
        try:
            self._prepare()
        except DBAPIError as exc:
            self.close()
            raise DatabaseError(f"Cannot use {path}: {exc.orig}") from exc
        except DatabaseError:
            self.close()
            raise

    def _prepare(self) -> None:
        with self.engine.begin() as conn:
            version = self._version(conn)
            if version == SCHEMA_VERSION:
                return
            if version > SCHEMA_VERSION:
                raise DatabaseError(
                    f"{self.path} was made by a newer CTFX (schema {version}, "
                    f"this version supports {SCHEMA_VERSION})"
                )
            if version == 0:
                if inspect(conn).get_table_names():
                    raise DatabaseError(f"{self.path} is not a CTFX database")
                Base.metadata.create_all(conn)
                for statement in _AUDIT_TRIGGERS:
                    conn.exec_driver_sql(statement)
            else:
                for step in range(version, SCHEMA_VERSION):
                    MIGRATIONS[step](conn)
            conn.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION:d}")

    @staticmethod
    def _version(conn: Connection) -> int:
        return int(conn.exec_driver_sql("PRAGMA user_version").scalar_one())

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Commit on success, roll back on any error."""
        with Session(self.engine, expire_on_commit=False) as session, session.begin():
            yield session

    def check(self) -> list[str]:
        """Return integrity problems; an empty list means the file is sound."""
        with self.engine.connect() as conn:
            rows = conn.exec_driver_sql("PRAGMA quick_check").scalars().all()
        return [] if rows == ["ok"] else [str(row) for row in rows]

    def close(self) -> None:
        self.engine.dispose()


def _on_connect(dbapi_connection: Any, _record: Any) -> None:
    # Python's sqlite3 commits around DDL by itself, which would leave a half-made
    # schema after a failure. Turn that off and issue BEGIN in _on_begin.
    dbapi_connection.isolation_level = None
    dbapi_connection.execute("PRAGMA busy_timeout = 10000")
    dbapi_connection.execute("PRAGMA foreign_keys = ON")


def _on_begin(conn: Connection) -> None:
    # Taking the write lock at once lets busy_timeout queue concurrent CTFX processes;
    # upgrading a read transaction later would fail immediately instead.
    conn.exec_driver_sql("BEGIN IMMEDIATE")
