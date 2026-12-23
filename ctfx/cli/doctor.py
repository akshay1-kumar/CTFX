"""Checks behind ``ctfx doctor``. They cover CTFX itself; `ctfx tools` checks the security tools."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from ctfx.automation import sandbox
from ctfx.config import AppConfig, load_config
from ctfx.core.errors import CtfxError
from ctfx.core.paths import AppPaths, ensure_private_dir
from ctfx.database import SCHEMA_VERSION, Database
from ctfx.tool_manager import ToolManager

MIN_FREE_GB = 2


class Status(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str


def run_checks(paths: AppPaths) -> list[Check]:
    checks = [_python(), _user()]
    try:
        config = load_config(paths)
    except CtfxError as exc:
        # The remaining checks depend on configured locations.
        return [*checks, Check("Configuration", Status.FAIL, str(exc))]
    count = len(config.user_files)
    source = f"defaults + {count} user file(s)" if count else "defaults"
    return [
        *checks,
        Check("Configuration", Status.OK, source),
        _writable("Workspace", config.workspace),
        _writable("Logs", paths.log_dir),
        _database(config.database),
        _disk(config.workspace),
        _libmagic(),
        _sandbox(config),
        _tools(config),
    ]


def _python() -> Check:
    version = ".".join(map(str, sys.version_info[:3]))
    status = Status.OK if sys.version_info >= (3, 11) else Status.FAIL
    return Check("Python", status, version)


def _sandbox(config: AppConfig) -> Check:
    if not config.settings.execution.sandbox:
        return Check("Sandbox", Status.WARN, "switched off in settings.yaml")
    if not sandbox.available():
        return Check("Sandbox", Status.FAIL, "not working; try `sudo apt install bubblewrap`")
    return Check("Sandbox", Status.OK, "bubblewrap works")


def _tools(config: AppConfig) -> Check:
    try:
        manager = ToolManager(config)
    except CtfxError as exc:
        return Check("Security tools", Status.FAIL, str(exc))
    found = sum(manager.installed(tool_id) for tool_id in manager.catalog)
    detail = f"{found} of {len(manager.catalog)} found; `ctfx tools` checks them"
    return Check("Security tools", Status.OK, detail)


def _libmagic() -> Check:
    try:
        import magic  # noqa: F401
    except ImportError:
        return Check("libmagic", Status.WARN, "not found, so no MIME types; apt install libmagic1")
    return Check("libmagic", Status.OK, "available")


def _user() -> Check:
    if os.geteuid() == 0:
        return Check("User", Status.WARN, "running as root; use a normal account")
    return Check("User", Status.OK, "not root")


def _writable(name: str, path: Path) -> Check:
    try:
        ensure_private_dir(path)
        with tempfile.TemporaryFile(dir=path):
            pass
    except (CtfxError, OSError) as exc:
        return Check(name, Status.FAIL, f"{path}: {exc}")
    return Check(name, Status.OK, str(path))


def _database(path: Path) -> Check:
    try:
        database = Database(path)
        try:
            problems = database.check()
        finally:
            database.close()
    except CtfxError as exc:
        return Check("Database", Status.FAIL, str(exc))
    if problems:
        return Check("Database", Status.FAIL, "; ".join(problems[:3]))
    return Check("Database", Status.OK, f"{path} (schema {SCHEMA_VERSION})")


def _disk(path: Path) -> Check:
    try:
        free = shutil.disk_usage(path).free / 1024**3
    except OSError as exc:
        return Check("Disk space", Status.WARN, f"cannot check: {exc.strerror}")
    status = Status.OK if free >= MIN_FREE_GB else Status.WARN
    return Check("Disk space", status, f"{free:.1f} GB free")
