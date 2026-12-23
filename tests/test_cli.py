import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ctfx import __version__
from ctfx.cli import doctor
from ctfx.cli.console import safe
from ctfx.cli.main import app
from ctfx.database.models import AutomationMode, TargetKind

ROOT = Path(__file__).parent.parent


def run(*args, code=0):
    result = CliRunner().invoke(app, list(args))
    assert result.exit_code == code, result.output
    return result


def test_version_and_help():
    assert run("--version").output == f"ctfx {__version__}\n"
    assert "doctor" in run("--help").output


def test_home_screen():
    output = run().output
    assert __version__ in output and "11 enabled" in output


def test_doctor():
    assert "CTFX doctor" in run("doctor").output
    checks = {c["name"]: c["status"] for c in json.loads(run("doctor", "--json").output)}
    assert checks["Database"] == checks["Configuration"] == checks["Workspace"] == "ok"


def test_doctor_reports_broken_configuration(write_config):
    write_config("ai", "mode: banana")
    checks = json.loads(run("doctor", "--json", code=1).output)
    assert checks[-1]["status"] == "fail" and "mode" in checks[-1]["detail"]


def test_doctor_reports_unusable_workspace(write_config, tmp_path):
    (tmp_path / "file").touch()
    write_config("settings", f"workspace: {tmp_path}/file")
    checks = {c["name"]: c["status"] for c in json.loads(run("doctor", "--json", code=1).output)}
    assert checks["Workspace"] == "fail" and checks["Database"] == "ok"


def test_doctor_warns_about_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert doctor._user().status is doctor.Status.WARN


def test_config_commands(paths):
    assert "created" in run("config", "init").output
    assert "kept" in run("config", "init").output
    assert "valid" in run("config", "validate").output
    assert str(paths.config_dir) in run("config", "path").output
    shown = run("config", "show", "permissions").output
    assert "privileged: approval" in shown and "gateway" not in shown
    assert "gateway" in run("config", "show").output


def test_configuration_error_is_a_message_not_a_traceback(write_config):
    write_config("permissions", "actions:\n  privileged: auto")
    result = run("sessions", code=2)
    assert "actions.privileged" in result.output and "Traceback" not in result.output


def test_early_error_is_printed_once(write_config):
    write_config("settings", "log_level: LOUD")
    result = subprocess.run(
        [sys.executable, "-m", "ctfx", "sessions"], cwd=ROOT, capture_output=True, text=True
    )
    assert result.returncode == 2 and result.stdout == ""
    assert result.stderr.count("settings.yaml is not valid") == 1


def test_sessions(store):
    assert "No sessions yet" in run("sessions").output
    record = store.create(TargetKind.FILE, "/x/[red]evil\x1b[2J.zip", AutomationMode.FULL)
    output = run("sessions").output
    assert "\x1b[2J" not in output and "[red]evil" in output
    assert json.loads(run("sessions", "--json").output)[0]["id"] == record.id
    assert "session.created" in run("sessions", "show", record.id[:12]).output
    detail = json.loads(run("sessions", "show", record.id, "--json").output)
    assert detail["history"][0]["event"] == "session.created"
    assert "No session matches" in run("sessions", "show", "nope", code=4).output
    run("sessions", "--limit", "0", code=2)


def test_safe_shows_hidden_characters():
    assert safe("a\x1b[31m\u202eb\nc") == "a\\x1b[31m\\x202eb\nc"


@pytest.mark.parametrize("command", [["ctfx.py"], ["-m", "ctfx"]])
def test_entry_points(command):
    result = subprocess.run(
        [sys.executable, *command, "--version"], cwd=ROOT, capture_output=True, text=True
    )
    assert result.stdout.strip() == f"ctfx {__version__}", result.stderr


def test_template_command_generates_a_pwntools_skeleton(paths, store, tmp_path):
    import samples

    from ctfx.config import load_config
    from ctfx.detection.intake import IntakeManager

    binary = tmp_path / "vuln"
    binary.write_bytes(samples.elf(imports=("gets", "printf"), extra=b"__stack_chk_fail"))
    session = IntakeManager(load_config(paths, {}), store).file(binary).session.id

    output = run("template", session).output
    assert output.startswith("#!/usr/bin/env python3")
    assert "exe = context.binary = ELF('vuln')" in output
    assert "context.arch = 'amd64'" in output and "gets()" in output

    destination = tmp_path / "exploit.py"
    run("template", session, "--host", "10.0.0.1", "--port", "4000", "-o", str(destination))
    written = destination.read_text()
    assert "HOST, PORT = '10.0.0.1', 4000" in written and os.access(destination, os.X_OK)
