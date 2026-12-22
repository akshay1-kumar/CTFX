import logging
import stat
import sys
from pathlib import Path

import pytest

from ctfx.core import secrets
from ctfx.core.errors import CtfxError
from ctfx.core.logs import setup_logging
from ctfx.core.paths import AppPaths, ensure_private_dir


@pytest.fixture(autouse=True)
def forget_secrets(monkeypatch):
    monkeypatch.setattr(secrets, "_known", set())
    monkeypatch.setitem(sys.modules, "keyring", None)  # never touch the real keyring


def test_paths_xdg_and_relative_values_ignored():
    paths = AppPaths.from_env({"XDG_CONFIG_HOME": "/x/conf", "XDG_DATA_HOME": "relative"})
    assert paths.config_dir == Path("/x/conf/ctfx")
    assert paths.data_dir == Path.home() / ".local/share/ctfx"


def test_private_dir(tmp_path):
    made = ensure_private_dir(tmp_path / "a")
    assert stat.S_IMODE(made.stat().st_mode) == 0o700
    (tmp_path / "file").touch()
    with pytest.raises(CtfxError, match="Cannot create"):
        ensure_private_dir(tmp_path / "file" / "b")


def test_secret_comes_from_environment_and_is_redacted(monkeypatch):
    monkeypatch.setenv("CTFX_TEST_KEY", "plain-looking-value")
    assert "plain-looking-value" in secrets.redact("plain-looking-value")
    assert secrets.get_secret("CTFX_TEST_KEY") == "plain-looking-value"
    assert secrets.redact("got plain-looking-value!") == "got [REDACTED]!"
    assert secrets.get_secret("CTFX_TEST_MISSING") is None


@pytest.mark.parametrize(
    ("text", "leak"),
    [
        ("key sk-abcdefghijklmnop1234", "abcdefgh"),
        ("Authorization: Bearer abc.def.ghi123", "abc.def"),
        ("http://user:hunter2@host/", "hunter2"),
    ],
)
def test_redacts_credential_shapes(text, leak):
    assert leak not in secrets.redact(text)


def test_log_redacts_arguments_and_tracebacks(tmp_path, monkeypatch):
    monkeypatch.setenv("CTFX_TEST_KEY", "s3cr3t-value")
    secrets.get_secret("CTFX_TEST_KEY")
    path = setup_logging(tmp_path / "logs", "INFO")
    logger = logging.getLogger("ctfx.test")
    logger.info("using %s", "s3cr3t-value")
    try:
        raise RuntimeError("bad s3cr3t-value")
    except RuntimeError:
        logger.exception("failed")
    text = path.read_text()
    assert "RuntimeError" in text and "s3cr3t-value" not in text
    setup_logging(tmp_path / "logs", "INFO")
    assert len(logging.getLogger("ctfx").handlers) == 1
