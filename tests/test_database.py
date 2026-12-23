import sqlite3
import stat
import subprocess
import sys

import pytest
from sqlalchemy.exc import IntegrityError

from ctfx.core.errors import DatabaseError, NotFoundError
from ctfx.database import SCHEMA_VERSION, Database, SessionStore, engine
from ctfx.database.models import (
    AutomationMode,
    Evidence,
    Finding,
    SessionStatus,
    SourceKind,
    TargetKind,
    Verification,
)


def make(store, target="/tmp/a.zip"):
    return store.create(TargetKind.FILE, target, AutomationMode.SEMI)


def finding(session_id, /, **changes):
    values = {
        "session_id": session_id,
        "source": "test",
        "source_kind": SourceKind.TOOL,
        "confidence": 0.5,
        "category": "misc",
        "title": "t",
        "description": "d",
    }
    return Finding(**values | changes)


def test_file_is_private_and_survives_reopening(database, store):
    record = make(store)
    assert stat.S_IMODE(database.path.stat().st_mode) == 0o600
    database.close()
    again = Database(database.path)
    loaded = SessionStore(again).get(record.id)
    assert loaded.created_at == record.created_at and loaded.created_at.tzinfo
    assert again.check() == []
    again.close()


def test_lookup_by_prefix(store):
    first, second = make(store), make(store)
    assert store.get(first.id[:-1]).id == first.id or first.id[:-1] == second.id[:-1]
    for text, message in (("2", "more than one"), ("", "No session"), ("%", "No session")):
        with pytest.raises(NotFoundError, match=message):
            store.get(text)


def test_list_is_newest_first_and_limited(store):
    ids = [make(store).id for _ in range(3)]
    assert [r.id for r in store.list()] == ids[::-1]
    assert len(store.list(2)) == 2 and store.count() == 3


def test_status_changes_are_checked_and_audited(store):
    record = make(store)
    store.set_status(record.id, SessionStatus.RUNNING)
    store.set_status(record.id, SessionStatus.COMPLETED)
    with pytest.raises(DatabaseError, match="cannot go from completed"):
        store.set_status(record.id, SessionStatus.PAUSED)  # only a new analysis may follow
    assert store.get(record.id).status is SessionStatus.COMPLETED
    events = store.audit_events(record.id)
    assert [e.event for e in events] == ["session.created", "session.status", "session.status"]
    assert events[-1].detail == {"from": "running", "to": "completed"}


def test_audit_detail_is_redacted(store):
    store.audit("x", "s", {"argv": ["--key", "sk-abcdefghijklmnop1234"], "n": 1})
    assert store.audit_events("s")[0].detail == {"argv": ["--key", "[REDACTED]"], "n": 1}


@pytest.mark.parametrize("statement", ["DELETE FROM audit_log", "UPDATE audit_log SET event='x'"])
def test_audit_log_is_append_only(database, store, statement):
    make(store)
    with sqlite3.connect(database.path) as raw, pytest.raises(sqlite3.Error, match="append-only"):
        raw.execute(statement)
    raw.close()


@pytest.mark.parametrize(
    "changes",
    [
        {"source_kind": SourceKind.AI, "verification": Verification.CONFIRMED},
        {"confidence": 1.5},
        {"session_id": "missing"},
        {"evidence_id": 999},
    ],
)
def test_database_refuses_invalid_findings(database, store, changes):
    record = make(store)
    with pytest.raises(IntegrityError), database.session() as db:
        db.add(finding(record.id, **changes))


def test_valid_findings_are_stored(database, store):
    record = make(store)
    with database.session() as db:
        item = Evidence(
            session_id=record.id, kind="original", path="a", sha256="0" * 64, size=1, source="user"
        )
        db.add(item)
        db.flush()
        db.add(finding(record.id, evidence_id=item.id, verification=Verification.CONFIRMED))
        db.add(finding(record.id, source_kind=SourceKind.AI))
    with database.session() as db:
        assert db.query(Finding).count() == 2


def test_refuses_foreign_newer_and_corrupt_files(tmp_path):
    foreign, newer, corrupt = (tmp_path / n for n in ("f.db", "n.db", "c.db"))
    for path, sql in ((foreign, "CREATE TABLE t(x)"), (newer, "PRAGMA user_version = 99")):
        raw = sqlite3.connect(path)
        raw.execute(sql)
        raw.commit()
        raw.close()
    corrupt.write_bytes(b"this is not a database" * 100)
    for path, message in ((foreign, "not a CTFX"), (newer, "newer"), (corrupt, "Cannot use")):
        before = path.read_bytes()
        with pytest.raises(DatabaseError, match=message):
            Database(path)
        assert path.read_bytes() == before


def test_failed_creation_leaves_nothing_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_AUDIT_TRIGGERS", ("NOT SQL",))
    with pytest.raises(DatabaseError):
        Database(tmp_path / "x.db")
    monkeypatch.undo()
    Database(tmp_path / "x.db").close()  # would fail with "not a CTFX database"


def test_migration_runs_once_and_keeps_data(database, store, monkeypatch):
    record = make(store)
    database.close()
    calls = []

    def upgrade(conn):
        calls.append(1)
        conn.exec_driver_sql("ALTER TABLE sessions ADD COLUMN extra TEXT")

    monkeypatch.setattr(engine, "SCHEMA_VERSION", SCHEMA_VERSION + 1)
    monkeypatch.setitem(engine.MIGRATIONS, SCHEMA_VERSION, upgrade)
    for _ in range(2):
        db = Database(database.path)
        assert SessionStore(db).get(record.id).id == record.id
        db.close()
    assert calls == [1]


def test_concurrent_first_use(tmp_path):
    code = (
        "import sys; from pathlib import Path; from ctfx.database import *;"
        "from ctfx.database.models import *;"
        "s = SessionStore(Database(Path(sys.argv[1])));"
        "[s.create(TargetKind.FILE, 'x', AutomationMode.FULL) for _ in range(5)]"
    )
    path = tmp_path / "shared.db"
    procs = [subprocess.Popen([sys.executable, "-c", code, str(path)]) for _ in range(4)]
    assert [p.wait(timeout=60) for p in procs] == [0] * 4
    db = Database(path)
    assert SessionStore(db).count() == 20
    db.close()


V1_EVIDENCE = """
CREATE TABLE sessions (id VARCHAR(32) NOT NULL PRIMARY KEY, target_kind VARCHAR(9) NOT NULL,
  target TEXT NOT NULL, description TEXT NOT NULL, mode VARCHAR(4) NOT NULL,
  status VARCHAR(9) NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);
CREATE TABLE evidence (id INTEGER NOT NULL PRIMARY KEY,
  session_id VARCHAR(32) NOT NULL REFERENCES sessions (id), kind VARCHAR(32) NOT NULL,
  path TEXT NOT NULL, sha256 VARCHAR(64) NOT NULL, size INTEGER NOT NULL,
  source VARCHAR(64) NOT NULL, created_at DATETIME NOT NULL);
CREATE TABLE executions (id INTEGER NOT NULL PRIMARY KEY,
  session_id VARCHAR(32) NOT NULL REFERENCES sessions (id), tool VARCHAR(64) NOT NULL,
  argv JSON NOT NULL, action VARCHAR(32) NOT NULL, status VARCHAR(9) NOT NULL,
  exit_code INTEGER, started_at DATETIME, finished_at DATETIME);
INSERT INTO sessions VALUES ('s1', 'file', '/a', '', 'semi', 'created',
  '2026-12-22 00:00:00.000000', '2026-12-22 00:00:00.000000');
INSERT INTO evidence VALUES (1, 's1', 'original', 'a', '%s', 1, 'user',
  '2026-12-22 00:00:00.000000');
PRAGMA user_version = 1;
""" % ("0" * 64)


def test_upgrade_from_schema_1(tmp_path, database):
    """The tables as Phase 1 created them, limited to those that the upgrade touches."""
    raw = sqlite3.connect(tmp_path / "old.db")
    raw.executescript(V1_EVIDENCE)
    raw.close()
    old = Database(tmp_path / "old.db")
    store = SessionStore(old)
    row = store.evidence("s1")[0]
    assert (row.name, row.file_type, row.meta) == ("", None, None)
    assert store.classification("s1") is None
    assert store.executions("s1") == []
    for table in ("evidence", "classifications", "executions"):
        columns = []
        for db in (old, database):
            with db.engine.connect() as conn:
                info = conn.exec_driver_sql(f"PRAGMA table_info({table})").all()
            columns.append({(c.name, c.type.replace("DOUBLE", "FLOAT"), c.notnull) for c in info})
        assert columns[0] == columns[1]
    old.close()
