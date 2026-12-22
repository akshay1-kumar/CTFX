"""Find programs and Python packages without running anything."""

from __future__ import annotations

import glob
import os
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from importlib.metadata import distributions
from pathlib import Path

from ctfx.tool_manager.registry import PythonPackage, Tool

# Common install locations that are often missing from PATH.
_EXTRA_DIRS = (
    "~/.local/bin", "~/bin", "~/go/bin", "~/.cargo/bin", "~/.local/share/gem/ruby/*/bin",
    "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/snap/bin",
)  # fmt: skip


@dataclass(frozen=True)
class Location:
    path: Path  # the program, or the interpreter that has the package
    version: str | None = None  # known already for Python packages
    module: str | None = None  # what to import, for Python packages


class Finder:
    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        env = os.environ if environ is None else environ
        # Relative and empty entries mean the current directory, which may hold challenge files.
        folders = [p for p in env.get("PATH", "").split(os.pathsep) if os.path.isabs(p)]
        for pattern in _EXTRA_DIRS:
            folders += sorted(glob.glob(os.path.expanduser(pattern)), reverse=True)
        self.path = os.pathsep.join(dict.fromkeys(folders))
        self._python = list(_python_environments())

    def program(self, name: str) -> Path | None:
        return next(self._programs(name), None)

    def _programs(self, name: str) -> Iterator[Path]:
        # Splitting an empty string gives [""], which would mean the current directory.
        for folder in filter(None, self.path.split(os.pathsep)):
            candidate = Path(folder) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                yield candidate

    def locate(self, tool: Tool, override: Path | None = None) -> list[Location]:
        """Every match, best first. An override is the only place looked at."""
        if tool.python:
            environments = _environment_of(override) if override else self._python
            return [hit for package in tool.python for hit in _find_package(package, environments)]
        if override:
            path = override.expanduser()
            return [Location(path)] if path.is_file() else []
        found = [path for name in tool.bin for path in self._programs(name)]
        for pattern in tool.paths:
            matches = sorted(glob.glob(os.path.expanduser(pattern)), reverse=True)
            found += [Path(match) for match in matches if os.path.isfile(match)]
        unique = {path.resolve(): path for path in reversed(found)}
        return [Location(path) for path in found if unique[path.resolve()] == path]


def _python_environments() -> Iterator[tuple[Path, list[str]]]:
    """Interpreters with the package folders they use: CTFX's own, the system's, then pipx."""
    yield Path(sys.executable), [entry for entry in sys.path if entry]
    system = Path("/usr/bin/python3")
    if system.exists():
        version = system.resolve().name  # such as python3.14
        yield (
            system,
            [
                os.path.expanduser(f"~/.local/lib/{version}/site-packages"),
                f"/usr/local/lib/{version}/dist-packages",
                "/usr/lib/python3/dist-packages",
            ],
        )
    pipx = os.environ.get("PIPX_HOME") or os.path.expanduser("~/.local/share/pipx")
    for python in sorted(glob.glob(f"{pipx}/venvs/*/bin/python")):
        yield from _environment_of(Path(python))


def _environment_of(python: Path) -> list[tuple[Path, list[str]]]:
    python = python.expanduser()
    folders = glob.glob(str(python.parent.parent / "lib" / "python3*" / "site-packages"))
    return [(python, folders)] if python.is_file() else []


def _find_package(
    package: PythonPackage, environments: list[tuple[Path, list[str]]]
) -> list[Location]:
    found = []
    for python, folders in environments:
        for installed in distributions(name=package.dist, path=folders):
            found.append(Location(python, installed.version, package.module))
            break
    return found
