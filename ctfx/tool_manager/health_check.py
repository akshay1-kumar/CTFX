"""Check that the tools found really work, and work out their status."""

from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from typing import Any

from ctfx.config import AppConfig
from ctfx.core.errors import ConfigError, NotFoundError
from ctfx.core.secrets import get_secret
from ctfx.tool_manager.discovery import Finder, Location
from ctfx.tool_manager.registry import Tool, load_catalog

log = logging.getLogger("ctfx.tools")

PROBE_TIMEOUT = 30
_MAX_OUTPUT = 64 * 1024
_WORKERS = 6
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Everything else, API keys above all, is withheld from the tools being checked.
_ENV_KEEP = (
    "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "GEM_HOME", "GEM_PATH", "JAVA_HOME",
)  # fmt: skip


class ToolStatus(StrEnum):
    AVAILABLE = "AVAILABLE"
    MISSING = "MISSING"
    INSTALLED_BUT_UNAVAILABLE = "INSTALLED_BUT_UNAVAILABLE"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    CONFIGURATION_REQUIRED = "CONFIGURATION_REQUIRED"
    VERSION_INCOMPATIBLE = "VERSION_INCOMPATIBLE"


@dataclass(frozen=True)
class ToolReport:
    id: str
    name: str
    status: ToolStatus
    path: str | None = None
    version: str | None = None
    operational: bool | None = None  # None: not started, so not known
    detail: str = ""
    categories: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    integration: list[str] = field(default_factory=list)
    action: str = ""
    privileges: str | None = None
    install: list[str] = field(default_factory=list)
    note: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _Probe:
    ok: bool
    version: str | None = None
    problem: str = ""
    impostor: bool = False


class ToolManager:
    def __init__(self, config: AppConfig, finder: Finder | None = None) -> None:
        self.catalog = load_catalog()
        self._overrides = config.tools.tools
        if unknown := sorted(set(self._overrides) - set(self.catalog)):
            raise ConfigError(f"tools.yaml: unknown tool(s): {', '.join(unknown)}")
        self._finder = finder or Finder()

    @property
    def search_path(self) -> str:
        return self._finder.path

    def program(self, name: str) -> Path | None:
        return self._finder.program(name)

    def get(self, tool_id: str) -> Tool:
        if tool_id not in self.catalog:
            raise NotFoundError(f"No tool called {tool_id!r}; see `ctfx tools`")
        return self.catalog[tool_id]

    def select(self, category: str | None = None) -> list[Tool]:
        return [t for t in self.catalog.values() if category is None or category in t.categories]

    def installed(self, tool_id: str) -> bool:
        """Quick look for the files; does not run or verify anything."""
        tool = self.get(tool_id)
        override = self._overrides.get(tool_id)
        if override and not override.enabled:
            return False
        return bool(self._finder.locate(tool, override.path if override else None))

    def check_all(
        self, tools: Iterable[Tool], run: bool = True, progress: Callable[[], None] = lambda: None
    ) -> list[ToolReport]:
        def one(tool: Tool) -> ToolReport:
            report = self.check(tool, run)
            progress()
            return report

        # Fill the shared caches once instead of in every thread.
        _ = self._packages, run and self._isolate
        with ThreadPoolExecutor(_WORKERS) as pool:
            return list(pool.map(one, tools))

    def check(self, tool: Tool, run: bool = True) -> ToolReport:
        """Report on one tool. With ``run=False`` nothing is started."""
        override = self._overrides.get(tool.id)
        if override and not override.enabled:
            return _report(tool, ToolStatus.CONFIGURATION_REQUIRED, "disabled in tools.yaml")
        locations = self._finder.locate(tool, override.path if override else None)
        if not locations:
            where = f"nothing at {override.path}" if override and override.path else ""
            return _report(tool, ToolStatus.MISSING, where)

        location, probe = locations[0], None
        if run:
            for location in locations:  # noqa: B007 - the last one tried is the one reported
                probe = self._probe(tool, location)
                if probe is None or not probe.impostor:
                    break
            if probe and probe.impostor:
                return _report(tool, ToolStatus.MISSING, f"{location.path} is a different program")
        version = (
            (probe and probe.version) or location.version or self._static_version(tool, location)
        )
        if version:
            version = re.sub(r"[+~](?:dfsg|ds).*$", "", version)  # Debian's repackaging mark
        status, detail = self._judge(tool, probe, version)
        return _report(
            tool, status, detail, str(location.path), version, probe.ok if probe else None
        )

    def _judge(
        self, tool: Tool, probe: _Probe | None, version: str | None
    ) -> tuple[ToolStatus, str]:
        lacking = [name for name in (*tool.requires, *tool.also) if not self._finder.program(name)]
        if lacking:
            return ToolStatus.INSTALLED_BUT_UNAVAILABLE, f"needs {', '.join(lacking)}"
        if probe and not probe.ok:
            return ToolStatus.INSTALLED_BUT_UNAVAILABLE, probe.problem
        if tool.min and version and _numbers(version) < _numbers(tool.min):
            return ToolStatus.VERSION_INCOMPATIBLE, f"needs {tool.min} or newer"
        if tool.secret and not get_secret(tool.secret):
            return ToolStatus.CONFIGURATION_REQUIRED, f"set {tool.secret}"
        if tool.limitation:
            return ToolStatus.PARTIALLY_SUPPORTED, tool.limitation
        return ToolStatus.AVAILABLE, "" if probe else "found, but not started to check it"

    def _probe(self, tool: Tool, location: Location) -> _Probe | None:
        if location.module:
            code, output = self._run([str(location.path), "-c", f"import {location.module}"])
            return _Probe(code == 0, None, "" if code == 0 else _explain(code, output))
        if tool.probe is False:
            return None
        code, output = self._run([str(location.path), *tool.probe])
        if tool.identity and tool.identity not in output:
            return _Probe(False, impostor=True)
        if tool.plain:
            return _Probe(code == 0, None, "" if code == 0 else _explain(code, output))
        # The exit code matters: a traceback has version numbers too, as in lib/python3.14/.
        match = re.search(tool.pattern, output)
        if match and (code == 0 or (tool.any_exit and code is not None and 0 < code < 126)):
            return _Probe(True, match[1].rstrip("."))
        return _Probe(False, None, _explain(code, output))

    def _static_version(self, tool: Tool, location: Location) -> str | None:
        """Read the version from a file or the package database instead of starting the tool."""
        program = location.path.resolve()
        if version := _version_from_file(tool, program):
            return version
        if tool.apt in self._packages and _owns(tool.apt, program):
            # 1:2.5.0-0kali1 is epoch 1, version 2.5.0, Kali revision 0kali1.
            return re.sub(r"^\d+:|-[^-]*$", "", self._packages[tool.apt])
        return None

    @cached_property
    def _packages(self) -> dict[str, str]:
        """Versions of all installed Debian packages; empty on other systems."""
        query = ["/usr/bin/dpkg-query", "-W", "-f", "${Package} ${Version}\\n"]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        code, output = _execute(query, env, limit=8 * 1024 * 1024)
        if code != 0:
            return {}
        return dict(line.split(" ", 1) for line in output.splitlines() if " " in line)

    @cached_property
    def _isolate(self) -> list[str]:
        """Prefix that removes network access, if this system allows it."""
        unshare = self._finder.program("unshare")
        prefix = [str(unshare), "--map-current-user", "--net", "--"] if unshare else []
        if prefix and _execute([*prefix, "true"], self._environment)[0] == 0:
            return prefix
        log.warning("network isolation is not available for tool checks")
        return []

    @cached_property
    def _environment(self) -> dict[str, str]:
        kept = {name: os.environ[name] for name in _ENV_KEEP if name in os.environ}
        # No DISPLAY: a check must never open a window.
        return kept | {
            "PATH": self._finder.path,
            "TERM": "dumb",
            "NO_COLOR": "1",
            "PWNLIB_NOTERM": "1",
        }

    def _run(self, argv: list[str]) -> tuple[int | None, str]:
        return _execute([*self._isolate, *argv], self._environment)


def _execute(
    argv: list[str], env: dict[str, str], limit: int = _MAX_OUTPUT
) -> tuple[int | None, str]:
    """Run in an empty folder without input. The code is None after a timeout."""
    with tempfile.TemporaryDirectory(prefix="ctfx-") as folder, tempfile.TemporaryFile() as out:
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed arguments from the catalogue
                argv, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT, start_new_session=True,
            )  # fmt: skip
        except OSError as exc:
            return 127, exc.strerror or type(exc).__name__
        code: int | None
        try:
            code = process.wait(PROBE_TIMEOUT)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            # The tool may have left children behind, also after a normal exit.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        out.seek(0)
        return code, _ANSI.sub("", out.read(limit).decode("utf-8", "replace"))


def _explain(code: int | None, output: str) -> str:
    if code is None:
        return f"no answer within {PROBE_TIMEOUT} s"
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    reason = f"stopped by signal {-code}" if code < 0 else f"exit code {code}"
    return f"check failed ({reason}): {lines[-1][:160]}" if lines else f"check failed ({reason})"


def _version_from_file(tool: Tool, program: Path) -> str | None:
    if tool.version_file:
        try:
            text = (program.parent / tool.version_file.path).read_text(errors="replace")
        except OSError:
            return None
        if match := re.search(tool.version_file.pattern, text):
            return match[1]
    return None


def _owns(package: str, program: Path) -> bool:
    """Whether the Debian package installed this very file, and not just one of that name."""
    for name in (package, f"{package}:amd64", f"{package}:arm64"):
        try:
            listing = Path(f"/var/lib/dpkg/info/{name}.list").read_text(errors="replace")
        except OSError:
            continue
        return str(program) in listing.splitlines()
    return False


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version)[:4])


def _report(
    tool: Tool,
    status: ToolStatus,
    detail: str = "",
    path: str | None = None,
    version: str | None = None,
    operational: bool | None = None,
) -> ToolReport:
    return ToolReport(
        id=tool.id, name=tool.name, status=status, path=path, version=version,
        operational=operational, detail=detail, categories=tool.categories,
        capabilities=tool.does, integration=list(tool.via), action=tool.action,
        privileges=tool.privileges, install=[] if path else tool.install_advice(), note=tool.note,
    )  # fmt: skip
