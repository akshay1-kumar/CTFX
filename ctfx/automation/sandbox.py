"""Run one command with bubblewrap: no network, read-only files, limited resources."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from functools import cache
from pathlib import Path

MB = 1024 * 1024
BWRAP = "/usr/bin/bwrap"
PRLIMIT = "/usr/bin/prlimit"
INPUT = "/tmp/input"  # noqa: S108 - paths inside the sandbox, on its private /tmp
OUTPUT = "/tmp/output"  # noqa: S108
RULES = "/tmp/rules"  # noqa: S108
WORDLIST = "/tmp/wordlist"  # noqa: S108
_POLL = 0.05
# The home folder is hidden, except for the places where users install programs.
_HOME_PROGRAMS = (
    ".local/bin", ".local/lib", ".local/opt", ".local/share/pipx", ".local/share/gem",
    ".local/share/uv", "bin", "go/bin", ".cargo/bin", ".pyenv",
)  # fmt: skip


@dataclass(frozen=True)
class Limits:
    timeout: float
    memory_mb: int
    output_mb: int


@dataclass(frozen=True)
class Outcome:
    exit_code: int | None  # None when it was stopped
    stopped: str = ""  # "timeout", "output" or empty


@cache
def available() -> bool:
    """Whether the sandbox really starts here, not just whether it is installed."""
    if not (os.access(BWRAP, os.X_OK) and os.access(PRLIMIT, os.X_OK)):
        return False
    test = [BWRAP, "--ro-bind", "/", "/", "--unshare-all", "--", "/bin/true"]
    try:
        return subprocess.run(test, capture_output=True, timeout=10).returncode == 0  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return False


def _wrap(
    program: Path,
    source: Path | None,
    output: Path,
    scratch_mb: int,
    rules: Path | None,
    wordlist: Path | None = None,
    network: bool = False,
) -> list[str]:
    home = Path.home()
    command = [BWRAP, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
    # These live in memory, so without a size a tool could use all of it.
    for folder in ("/dev/shm", "/tmp", "/run", str(home)):  # noqa: S108
        command += ["--size", str(scratch_mb * MB), "--tmpfs", folder]
    command += ["--remount-ro", "/dev"]
    for name in _HOME_PROGRAMS:
        command += ["--ro-bind-try", str(home / name), str(home / name)]
    # A program configured in another place that is hidden needs its own folder.
    hidden = (home, Path("/tmp"), Path("/run"))  # noqa: S108
    for path in dict.fromkeys((program, program.resolve())):
        if any(path.is_relative_to(place) for place in hidden):
            shown = path if path.parent in hidden else path.parent
            command += ["--ro-bind", str(shown), str(shown)]
    if rules:
        command += ["--ro-bind", str(rules), RULES]
    if wordlist:
        command += ["--ro-bind", str(wordlist), WORDLIST]
    if source is not None:
        command += ["--ro-bind", str(source), INPUT]
    # Everything is unshared; network tools (against a URL target) get the network back only.
    net = ["--share-net"] if network else []
    return [
        *command, "--bind", str(output), OUTPUT,
        "--chdir", OUTPUT, "--unshare-all", *net, "--die-with-parent", "--new-session", "--",
    ]  # fmt: skip


def execute(
    argv: list[str],
    source: Path | None,
    folder: Path,
    limits: Limits,
    search_path: str,
    sandbox: bool,
    rules: Path | None = None,
    wordlist: Path | None = None,
    network: bool = False,
) -> Outcome:
    """Run ``argv``, writing ``stdout``, ``stderr`` and ``output/`` in ``folder``."""
    output = folder / "output"
    output.mkdir(mode=0o700)
    bounded = [
        PRLIMIT, "--core=0", f"--as={limits.memory_mb * MB}", f"--fsize={limits.output_mb * MB}",
        "--", *argv,
    ]  # fmt: skip
    command = (
        [
            *_wrap(Path(argv[0]), source, output, limits.output_mb, rules, wordlist, network),
            *bounded,
        ]
        if sandbox
        else bounded
    )
    # Nothing else is passed on, so API keys never reach a tool.
    env = {
        "HOME": str(Path.home()), "PATH": search_path, "LC_ALL": "C.UTF-8",
        "TERM": "dumb", "NO_COLOR": "1",
    }  # fmt: skip
    with (folder / "stdout").open("xb") as out, (folder / "stderr").open("xb") as err:
        process = subprocess.Popen(  # noqa: S603 - an argument list built by an adapter
            command, cwd=output, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            start_new_session=True,
        )  # fmt: skip
        try:
            return _wait(process, folder, limits)
        finally:
            # Also on Ctrl-C, and for children left behind after a normal exit.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def _wait(process: subprocess.Popen[bytes], folder: Path, limits: Limits) -> Outcome:
    deadline = time.monotonic() + limits.timeout
    maximum = limits.output_mb * MB
    while True:
        try:
            code = process.wait(_POLL)
        except subprocess.TimeoutExpired:
            code = None
        # The per-file limit is set by prlimit; this catches many files as well.
        if _size(folder) >= maximum:
            return Outcome(None, "output")
        if code is not None:
            return Outcome(code)
        if time.monotonic() > deadline:
            return Outcome(None, "timeout")


def _size(folder: Path) -> int:
    total = 0
    for parent, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.lstat(os.path.join(parent, name)).st_size
            except OSError:
                pass  # removed by the tool in the meantime
    return total
