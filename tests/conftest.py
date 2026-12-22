import os

import pytest

from ctfx.core.paths import AppPaths
from ctfx.database import Database, SessionStore


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """No test may read or write the developer's real CTFX files."""
    for name in list(os.environ):
        if name.startswith("CTFX"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("CTFX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")


@pytest.fixture
def paths():
    return AppPaths.from_env()


@pytest.fixture
def write_config(paths):
    def write(name, text):
        paths.config_dir.mkdir(parents=True, exist_ok=True)
        (paths.config_dir / f"{name}.yaml").write_text(text)

    return write


@pytest.fixture
def database(paths):
    db = Database(paths.data_dir / "ctfx.db")
    yield db
    db.close()


@pytest.fixture
def store(database):
    return SessionStore(database)
