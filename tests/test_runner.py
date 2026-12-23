import contextlib
import functools
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import samples
from test_cli import run
from test_tools import assert_gone

from ctfx import scaffold
from ctfx.automation import runner as runner_module
from ctfx.automation import sandbox
from ctfx.automation.approval import ApprovalRequest, decide, refuse
from ctfx.automation.runner import _USABLE, Runner
from ctfx.config import load_config
from ctfx.config.models import ActionPermissions
from ctfx.core.errors import DatabaseError, ExecutionError, NotApprovedError, NotFoundError
from ctfx.database.models import Execution, ExecutionStatus
from ctfx.detection.intake import IntakeManager
from ctfx.tool_manager import ToolManager
from ctfx.tool_manager.adapters import (
    OPERATIONS,
    Operation,
    binary,
    cracking,
    files,
    get_operation,
    memory,
    web,
)

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="bubblewrap does not work here")
GUARDED = [name for name in ActionPermissions.model_fields if name != "local_analysis"]


@pytest.fixture
def setup(paths, store, tmp_path, monkeypatch):
    """A session with one file, and a stand-in for the `file` program."""

    def make(script="cat", ask=refuse, parse=lambda text: {"text": text}, action="local_analysis",
             data=b"evidence", name="input.bin", **env):  # fmt: skip
        folder = tmp_path / "fakebin"
        folder.mkdir(exist_ok=True)
        program = folder / "fake"
        program.write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo 1.2.3 && exit\n{script}\n')
        program.chmod(0o755)
        config = load_config(paths, {"CTFX__TOOLS__TOOLS__FILE__PATH": str(program)} | env)
        operation = Operation("file", "fake", "", action, ("--",), parse)
        monkeypatch.setattr(runner_module, "get_operation", lambda *_: operation)
        source = tmp_path / name
        source.write_bytes(data)
        session = IntakeManager(config, store).file(source).session.id
        return Runner(config, store, ToolManager(config), ask), session, config

    return make


# Approval


def request(action):
    return ApprovalRequest("t", "o", action, ("t",))


def permissions(**changes):
    base = dict.fromkeys(ActionPermissions.model_fields, "approval") | {"local_analysis": "auto"}
    return ActionPermissions(**base | changes)


def test_decisions():
    yes, asked = (lambda r: asked.append(r) or True), []
    assert decide(request("local_analysis"), permissions(), refuse) == "auto"
    assert decide(request("local_analysis"), permissions(local_analysis="deny"), yes) == "denied"
    assert decide(request("made_up"), permissions(), yes) == "denied" and asked == []
    for action in GUARDED:
        assert decide(request(action), permissions(), refuse) == "refused"
        assert decide(request(action), permissions(), yes) == "approved"
        assert decide(request(action), permissions(**{action: "deny"}), yes) == "denied"


@pytest.mark.parametrize("answer", [None, "yes", 1, "no", [True]])
def test_only_true_counts_as_approval(answer):
    assert decide(request("privileged"), permissions(), lambda _: answer) == "refused"


@needs_sandbox
@pytest.mark.parametrize("action", GUARDED)
def test_guarded_action_does_not_run_without_approval(setup, store, action):
    runner, session, config = setup(action=action)
    with pytest.raises(NotApprovedError):
        runner.run(session, "file")
    record = store.executions(session)[0]
    assert record.status is ExecutionStatus.DENIED and record.started_at is None
    assert not (config.workspace / session / "runs").exists()
    assert store.audit_events(session)[-1].event == "permission.refused"


@needs_sandbox
def test_approved_run_shows_the_exact_command(setup, store):
    seen = []
    runner, session, config = setup(
        "echo ok", ask=lambda r: seen.append(r) or True, action="intrusive"
    )
    record, _ = runner.run(session, "file")
    assert record.status is ExecutionStatus.SUCCEEDED
    assert list(seen[0].argv) == record.argv and seen[0].action == "intrusive"
    assert record.argv[-1] == str(config.workspace / session / "original" / "input.bin")


def test_unapproved_execution_cannot_be_started(store, setup):
    _, session, _ = setup()
    record = store.add_execution(
        Execution(session_id=session, tool="t", argv=[], action="privileged"), "refused"
    )
    with pytest.raises(DatabaseError, match="not approved"):
        store.start_execution(record.id, "x")


# Sandbox


@needs_sandbox
def test_sandbox_isolation(setup, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENAI_API_KEY", "top-secret-value")
    home = tmp_path / "home-folder"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_rsa").write_text("private")
    (home / ".local" / "bin").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    runner, session, config = setup(
        f"""
        echo "home: $(ls -A {home}) ssh: $(cat {home}/.ssh/id_rsa 2>&1)"
        echo "workspace: $(ls {tmp_path}/home 2>&1)"
        echo "processes: $(ls /proc | grep -c '^[0-9]')"
        echo gone > {home}/x
        for f in /etc/ctfx-test /usr/ctfx-test "$2"; do (echo bad > $f) 2>/dev/null && echo "WROTE $f"; done
        echo "input: $(cat "$2")"
        echo made > result.txt
        env
        """
    )
    record, _ = runner.run(session, "file")
    text = record.result["text"]
    assert "home: .local ssh: cat:" in text and "WROTE" not in text
    assert "No such file" in text.split("workspace:")[1].splitlines()[0]
    assert int(text.split("processes: ")[1].split()[0]) < 10
    assert "input: evidence" in text and "top-secret-value" not in text
    assert not (home / "x").exists()  # it went to a temporary folder
    folder = config.workspace / session / record.output_dir
    assert (folder / "output" / "result.txt").read_text() == "made\n"
    assert (config.workspace / session / "original" / "input.bin").read_bytes() == b"evidence"


@needs_sandbox
def test_sandbox_has_no_network(setup):
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        code = f"import socket; socket.create_connection(('127.0.0.1', {port}), 3)"
        script = f'/usr/bin/python3 -c "{code}" && echo connected'
        runner, session, _ = setup(script)
        assert runner.run(session, "file")[0].status is ExecutionStatus.FAILED
        runner, session, _ = setup(script, CTFX__SETTINGS__EXECUTION__SANDBOX="false")
        assert "connected" in runner.run(session, "file")[0].result["text"]


@needs_sandbox
def test_timeout_kills_everything(setup):
    marker = f"3{os.getpid()}"  # an unusual duration, to recognise the process by
    runner, session, _ = setup(
        f"sleep {marker} & sleep {marker}", CTFX__SETTINGS__EXECUTION__TIMEOUT_SECONDS="1"
    )
    start = time.monotonic()
    record, _ = runner.run(session, "file")
    assert record.status is ExecutionStatus.TIMED_OUT and "1 s" in record.error
    assert time.monotonic() - start < 10
    time.sleep(0.3)
    assert subprocess.run(["pgrep", "-f", f"sleep {marker}"], capture_output=True).stdout == b""


@needs_sandbox
@pytest.mark.parametrize(
    "script",
    ["yes", "yes > file", "i=0; while :; do i=$((i+1)); head -c 200000 /dev/zero > f$i; done"],
)
def test_output_limit(setup, script):
    runner, session, config = setup(script, CTFX__SETTINGS__EXECUTION__MAX_OUTPUT_MB="2")
    record, _ = runner.run(session, "file")
    assert record.status is ExecutionStatus.FAILED and "2 MB" in record.error
    folder = config.workspace / session / record.output_dir
    assert sum(f.stat().st_size for f in folder.rglob("*") if f.is_file()) < 100_000_000


@needs_sandbox
def test_folders_in_memory_are_limited(setup, tmp_path, monkeypatch):
    home = tmp_path / "home-folder"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # Many files, since each one is limited by itself already.
    script = f"""
    for d in /dev/shm /tmp /run {home} /dev; do
      for i in 1 2 3 4 5 6; do head -c 1500000 /dev/zero > $d/f$i; done 2>/dev/null
      echo "$d $(cat $d/f? 2>/dev/null | wc -c)"
    done"""
    runner, session, _ = setup(script, CTFX__SETTINGS__EXECUTION__MAX_OUTPUT_MB="3")
    sizes = dict(x.split() for x in runner.run(session, "file")[0].result["text"].splitlines())
    assert len(sizes) == 5 and sizes["/dev"] == "0"
    assert all(int(size) <= 3 * 1024 * 1024 for size in sizes.values())


@needs_sandbox
def test_memory_limit(setup):
    script = "/usr/bin/python3 -c 'x = bytearray(900_000_000); print(len(x))'"
    runner, session, _ = setup(script, CTFX__SETTINGS__EXECUTION__MAX_MEMORY_MB="500")
    record, _ = runner.run(session, "file")
    assert record.status is ExecutionStatus.FAILED and "MemoryError" in record.error


def test_no_silent_fallback_without_sandbox(setup, store, monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: False)
    runner, session, _ = setup()
    with pytest.raises(ExecutionError, match="sandbox"):
        runner.run(session, "file")
    assert store.executions(session) == []


def test_unsandboxed_run_kills_children(setup, tmp_path):
    pid = tmp_path / "pid"
    runner, session, _ = setup(
        f"sleep 300 & echo $! > {pid}", CTFX__SETTINGS__EXECUTION__SANDBOX="false"
    )
    assert runner.run(session, "file")[0].status is ExecutionStatus.SUCCEEDED
    assert_gone(int(pid.read_text()))


# Runner


@needs_sandbox
def test_result_is_stored_and_reused(setup, store):
    runner, session, _ = setup("date +%N")
    first, reused = runner.run(session, "file")
    assert not reused and first.exit_code == 0 and first.finished_at >= first.started_at
    second, reused = runner.run(session, "file")
    assert reused and second.id == first.id
    third, reused = runner.run(session, "file", force=True)
    assert not reused and third.id != first.id
    assert len(store.executions(session)) == 2


@needs_sandbox
def test_failures_are_recorded_and_not_reused(setup, store):
    runner, session, _ = setup("echo first >&2; echo 'bad header' >&2; exit 3")
    for _ in range(2):
        record, reused = runner.run(session, "file")
        assert not reused
        assert (record.status, record.exit_code, record.error) == ("failed", 3, "bad header")


@needs_sandbox
def test_unparsable_output(setup):
    runner, session, _ = setup("echo '['", parse=json.loads)
    record, _ = runner.run(session, "file")
    assert record.status is ExecutionStatus.FAILED and "not understood" in record.error


@needs_sandbox
@pytest.mark.parametrize("name", ["-rf", "$(touch pwned)", "a b;id", "--version", "é\n"])
def test_hostile_file_names(setup, name):
    runner, session, _ = setup('[ $# = 2 ] && cat "$2"', name=name)
    record, _ = runner.run(session, "file")
    assert record.result == {"text": "evidence"}


@needs_sandbox
def test_interrupt_is_recorded(setup, store, monkeypatch):
    started = []

    def interrupted(process, *_):
        started.append(process.pid)
        raise KeyboardInterrupt

    monkeypatch.setattr(sandbox, "_wait", interrupted)
    runner, session, _ = setup("sleep 300")
    with pytest.raises(KeyboardInterrupt):
        runner.run(session, "file")
    assert store.executions(session)[0].status is ExecutionStatus.CANCELLED
    assert_gone(started[0])


def test_changed_evidence_is_refused(setup, tmp_path):
    runner, session, config = setup()
    copy = config.workspace / session / "original" / "input.bin"
    copy.chmod(0o600)
    copy.write_bytes(b"tampered")
    with pytest.raises(ExecutionError, match="has changed"):
        runner.run(session, "file")
    copy.unlink()
    copy.symlink_to(tmp_path / "input.bin")  # the same content, but outside the workspace
    with pytest.raises(ExecutionError, match="missing"):
        runner.run(session, "file")
    copy.unlink()
    with pytest.raises(ExecutionError, match="missing"):
        runner.run(session, "file")


def test_unusable_tool_and_wrong_file(setup, paths, store):
    runner, session, _ = setup()
    with pytest.raises(NotFoundError, match="no file number"):
        runner.run(session, "file", evidence_id=999)
    with pytest.raises(NotFoundError, match="No session"):
        runner.run("nope", "file")
    broken = load_config(paths, {"CTFX__TOOLS__TOOLS__FILE__PATH": "/nonexistent"})
    with pytest.raises(ExecutionError, match="MISSING"):
        Runner(broken, store, ToolManager(broken)).run(session, "file")


# Adapters


def test_operations_are_well_formed():
    assert len({(op.tool, op.name) for op in OPERATIONS}) == len(OPERATIONS)
    catalog = ToolManager.__init__.__globals__["load_catalog"]()
    for op in OPERATIONS:
        assert op.tool in catalog and op.action in ActionPermissions.model_fields
        rules = "/r" if op.needs_rules else None
        wordlist = "/w" if op.needs_wordlist else None
        variant = "raw-md5" if op.takes_variant else None
        argv = op.arguments("/x", rules, wordlist=wordlist, variant=variant)
        # The evidence is always present as a value we control: last, or inside a source slot.
        assert any("/x" in arg for arg in argv) and (argv[-1] == "/x" or op._slots("source"))
    assert get_operation("strings").name == "ascii"
    with pytest.raises(NotFoundError, match="choose from"):
        get_operation("strings", "nope")
    with pytest.raises(NotFoundError, match="cannot run"):
        get_operation("nmap")


def test_strings_parser():
    text = "     a1 short text\n    1ff see https://a.example/x?y=1 now\n"
    result = files.parse_strings(text)
    assert result["count"] == 2 and result["urls"] == ["https://a.example/x?y=1"]
    assert result["longest"][0] == {"offset": 0x1FF, "text": "see https://a.example/x?y=1 now"}
    many = "".join(f"{i:7x} {'a' * (i % 50 + 6)}\n" for i in range(5000))
    assert files.parse_strings(many)["count"] == 5000


def test_exiftool_parser():
    text = json.dumps(
        [{"SourceFile": "/w", "System:FileName": "x", "GPS:Lat": "1", "ExifTool:Warning": "odd"}]
    )
    assert files.parse_exiftool(text) == {"tags": {"GPS:Lat": "1"}, "warnings": ["odd"]}


@pytest.mark.parametrize(
    "parser",
    [files.parse_file, files.parse_exiftool, files.parse_readelf, binary.parse_ropgadget,
     binary.parse_one_gadget],
)  # fmt: skip
def test_parsers_reject_empty_output(parser):
    with pytest.raises((ValueError, json.JSONDecodeError)):
        parser("")


def test_ropgadget_parser():
    text = (
        "Gadgets information\n"
        "============================================================\n"
        "0x0000000000401196 : pop rdi ; ret\n"
        "0x00000000004011a0 : pop rsi ; pop r15 ; ret\n"
        "0x000000000040101a : ret\n"
        "0x0000000000401200 : pop rdi ; ret\n"  # a later duplicate keeps the first address
        "\nUnique gadgets found: 3\n"
    )
    result = binary.parse_ropgadget(text)
    assert result["total"] == 3 and result["count"] == 4
    assert result["useful"] == {"pop rdi ; ret": 0x401196, "ret": 0x40101A}
    assert result["gadgets"][1] == {"address": 0x4011A0, "gadget": "pop rsi ; pop r15 ; ret"}


def test_one_gadget_parser():
    text = (
        '0x4f302 execve("/bin/sh", rsp+0x40, environ)\n'
        "constraints:\n"
        "  rsp & 0xf == 0\n"
        "  rcx == NULL\n"
        "\n"
        '0x4f322 execve("/bin/sh", rsp+0x40, environ)\n'
        "constraints:\n"
        "  [rsp+0x40] == NULL\n"
    )
    result = binary.parse_one_gadget(text)
    assert result["count"] == 2
    assert result["gadgets"][0] == {
        "offset": 0x4F302,
        "command": 'execve("/bin/sh", rsp+0x40, environ)',
        "constraints": ["rsp & 0xf == 0", "rcx == NULL"],
    }


def test_john_parser():
    text = (
        "Loaded 1 password hash (Raw-MD5 [MD5 256/256 AVX2 8x3])\n"
        "Note: Minimum length forced\n"
        "s3cr3t!\x1b[0m          (?\x1b[0m)     \n"
        "hunter2          (admin)\n"
    )
    result = cracking.parse_john(text)
    assert result["count"] == 2
    assert result["cracked"][0] == {"password": "s3cr3t!", "login": "?"}
    assert result["cracked"][1] == {"password": "hunter2", "login": "admin"}
    assert cracking.parse_john("")["cracked"] == []  # nothing cracked is not a failure


def test_variant_token_cannot_become_another_argument():
    john = get_operation("john")
    good = john.arguments("/x", wordlist="/w", variant="raw-md5")
    assert good == ["--format=raw-md5", "--wordlist=/w", "--pot=john.pot", "/x"]
    for bad in ("raw-md5 --fork=99", "raw md5", "a;b", "--foo", "raw/md5"):
        with pytest.raises(ValueError, match="valid format"):
            john.arguments("/x", wordlist="/w", variant=bad)
    with pytest.raises(ValueError, match="wordlist is needed"):
        john.arguments("/x", variant="raw-md5")
    with pytest.raises(ValueError, match="format is needed"):
        john.arguments("/x", wordlist="/w")


def test_volatility_parser_flattens_rows_and_trees():
    flat = '[{"PID": 4, "ImageFileName": "System"}, {"PID": 88, "ImageFileName": "smss.exe"}]'
    result = memory.parse_volatility(flat)
    assert result["count"] == 2 and result["rows"][0] == {"PID": 4, "ImageFileName": "System"}
    tree = '[{"PID": 4, "__children": [{"PID": 88, "__children": []}]}]'
    rows = memory.parse_volatility(tree)["rows"]
    assert rows == [{"PID": 4}, {"tree_depth": 1, "PID": 88}]
    assert memory.parse_volatility("[]")["rows"] == []  # a plugin that found nothing
    with pytest.raises((ValueError, json.JSONDecodeError)):
        memory.parse_volatility("not json")


def test_volatility_command_puts_the_image_before_the_plugin():
    argv = get_operation("volatility3").arguments("/tmp/input", variant="windows.pslist")
    assert argv == ["-q", "-r", "json", "--offline", "-f", "/tmp/input", "windows.pslist"]
    with pytest.raises(ValueError, match="valid format"):
        get_operation("volatility3").arguments("/tmp/input", variant="windows.pslist; rm -rf /")


@needs_sandbox
@pytest.mark.skipif(not shutil.which("vol"), reason="needs volatility3")
def test_real_volatility_runs_in_the_sandbox(paths, store, tmp_path):
    # No real image here, so the plugin cannot succeed; this proves vol runs, offline, in the
    # sandbox and that CTFX records a clean failure rather than hanging on a symbol download.
    (tmp_path / "mem.raw").write_bytes(b"not a memory image" * 100)
    config = load_config(paths, {})
    session = IntakeManager(config, store).file(tmp_path / "mem.raw").session.id
    record, _ = Runner(config, store, ToolManager(config)).run(
        session, "volatility3", variant="windows.pslist", force=True
    )
    assert record.status is ExecutionStatus.FAILED and record.error


@needs_sandbox
@pytest.mark.skipif(not shutil.which("john"), reason="needs john")
def test_real_john_cracks_a_known_hash(paths, store, tmp_path):
    secret = "s3cr3t!"
    (tmp_path / "wl.txt").write_text(f"letmein\npassword\n{secret}\nsunshine\n")
    digest = hashlib.md5(secret.encode()).hexdigest()  # noqa: S324 - a CTF hash, not security
    (tmp_path / "hashes.txt").write_text(digest + "\n")
    config = load_config(paths, {})
    session = IntakeManager(config, store).file(tmp_path / "hashes.txt").session.id
    record, _ = Runner(config, store, ToolManager(config)).run(
        session, "john", wordlist=tmp_path / "wl.txt", variant="raw-md5"
    )
    assert record.status is ExecutionStatus.SUCCEEDED, record.error
    assert [c["password"] for c in record.result["cracked"]] == [secret]
    assert any(f["name"] == "john.pot" for f in record.result["saved"])


@needs_sandbox
@pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")
def test_real_ropgadget_lists_gadgets(paths, store, tmp_path):
    tools = ToolManager(load_config(paths, {}))
    if tools.check(tools.get("ropgadget")).status not in _USABLE:
        pytest.skip("ROPgadget is not available")
    source = tmp_path / "a.c"
    source.write_text("int main(void) { return 0; }")
    built = subprocess.run(
        ["gcc", "-no-pie", "-fno-stack-protector", "-w", "-o", tmp_path / "a", source],
        capture_output=True,
    )
    if built.returncode:
        pytest.skip(f"gcc cannot build this: {built.stderr[-200:]!r}")
    config = load_config(paths, {})
    session = IntakeManager(config, store).file(tmp_path / "a").session.id
    record, _ = Runner(config, store, ToolManager(config)).run(session, "ropgadget")
    assert record.status is ExecutionStatus.SUCCEEDED, record.error
    assert record.result["total"] > 0 and "ret" in record.result["useful"]


@pytest.fixture
def real(paths, store, tmp_path):
    """Run the real tool on a file."""

    def go(data, tool, operation=None):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is not installed")
        config = load_config(paths, {})
        (tmp_path / "sample").write_bytes(data)
        session = IntakeManager(config, store).file(tmp_path / "sample").session.id
        record, _ = Runner(config, store, ToolManager(config)).run(session, tool, operation)
        assert record.status is ExecutionStatus.SUCCEEDED, record.error
        return record.result

    return go


@needs_sandbox
def test_real_file_strings_and_exiftool(real):
    assert "PNG image data, 1 x 1" in real(samples.png(), "file")["description"]
    text = b"\0\0http://a.example/flag\0\0\0" + "wide text here".encode("utf-16-le") + b"\0\0"
    assert real(text, "strings")["urls"] == ["http://a.example/flag"]
    assert real(text, "strings", "utf16")["longest"][0]["text"] == "wide text here"
    result = real(samples.png(b"extra"), "exiftool")
    assert result["tags"]["PNG:ImageWidth"] == 1 and "Trailer" in result["warnings"][0]
    assert not any(
        "System" in key or "/home" in str(value) for key, value in result["tags"].items()
    )


@needs_sandbox
@pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")
@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (["-fstack-protector-all", "-pie", "-fPIE", "-Wl,-z,relro,-z,now"],
         {"pie": True, "nx": True, "relro": "full", "canary": True, "type": "DYN"}),
        (["-fno-stack-protector", "-no-pie", "-z", "execstack", "-Wl,-z,norelro"],
         {"pie": False, "nx": False, "relro": "none", "canary": False, "type": "EXEC"}),
        (["-fno-stack-protector", "-no-pie", "-Wl,-z,relro,-z,lazy", "-Wl,-rpath,/opt/x"],
         {"pie": False, "nx": True, "relro": "partial", "canary": False, "library_path": ["/opt/x"]}),
        (["-static", "-no-pie"], {"pie": False, "canary": None, "libraries": [], "interpreter": None}),
    ],
)  # fmt: skip
def test_real_readelf_reports_how_the_program_was_built(real, tmp_path, flags, expected):
    source = tmp_path / "a.c"
    source.write_text(
        "#include <stdio.h>\nint main(int c, char **v) { char b[9]; return puts(v[0]) + b[c]; }"
    )
    built = subprocess.run(["gcc", *flags, "-w", "-o", tmp_path / "a", source], capture_output=True)
    if built.returncode:
        pytest.skip(f"gcc cannot build this: {built.stderr[-200:]!r}")
    result = real((tmp_path / "a").read_bytes(), "readelf")
    assert {key: result[key] for key in expected} == expected
    if result["libraries"]:
        assert "puts" in result["imports"] and all(
            name.strip(":0123456789") for name in result["imports"]
        )


# Web tools (against a URL target)


@contextlib.contextmanager
def _http_server(directory):
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

    handler = functools.partial(Quiet, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_whatweb_parser():
    text = (
        '[{"target":"http://h/","http_status":200,"plugins":'
        '{"HTTPServer":{"string":["nginx"]},"Title":{"string":["Portal"]},'
        '"Country":{"string":["ZZ"]}}}]'
    )
    result = web.parse_whatweb(text)
    assert result["status"] == 200 and result["server"] == "nginx" and result["title"] == "Portal"
    assert result["technologies"] == ["Country", "HTTPServer", "Title"]
    with pytest.raises((ValueError, json.JSONDecodeError)):
        web.parse_whatweb("")


def test_ffuf_parser():
    assert web.parse_ffuf("secret.html\n\nindex.html\n")["found"] == [
        {"path": "secret.html"},
        {"path": "index.html"},
    ]
    assert web.parse_ffuf("")["found"] == []  # found nothing, not a failure


def test_web_commands_place_the_url_as_a_value():
    assert get_operation("whatweb").arguments("http://h/") == [
        "--log-json=-",
        "--max-threads=4",
        "http://h/",
    ]
    ffuf = get_operation("ffuf").arguments("http://h", wordlist="/w")
    assert ffuf[:4] == ["-u", "http://h/FUZZ", "-w", "/w"] and "-s" in ffuf
    assert get_operation("nikto").arguments("http://h/") == ["-h", "http://h/", "-ask", "no"]
    assert get_operation("sqlmap").arguments("http://h/?id=1") == [
        "-u",
        "http://h/?id=1",
        "--batch",
        "--disable-coloring",
    ]


def test_nikto_parser():
    text = (
        "- Nikto v2.6.1\n"
        "+ Target IP:          127.0.0.1\n"
        "+ Server: SimpleHTTP/0.6 Python/3.14\n"
        "+ [013587] /: Suggested security header missing: content-security-policy.\n"
        "+ /admin/: This might be interesting.\n"
        "+ 8141 requests: 4 errors and 2 items reported on the remote host\n"
        "+ 1 host(s) tested\n"
    )
    result = web.parse_nikto(text)
    assert result["server"] == "SimpleHTTP/0.6 Python/3.14" and result["count"] == 2
    assert result["findings"][0] == {
        "id": "013587",
        "text": "/: Suggested security header missing: content-security-policy.",
    }
    assert result["findings"][1] == {"id": None, "text": "/admin/: This might be interesting."}


def test_sqlmap_parser():
    nothing = "[17:15:24] [INFO] testing\nall tested parameters do not appear to be injectable\n"
    assert web.parse_sqlmap(nothing) == {
        "injectable": False,
        "parameters": [],
        "techniques": [],
        "dbms": None,
    }
    found = (
        "sqlmap identified the following injection point(s)\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Type: time-based blind\n"
        "[INFO] the back-end DBMS is MySQL\n"
    )
    result = web.parse_sqlmap("\x1b[32m" + found)
    assert result["injectable"] and result["parameters"] == ["id (GET)"]
    assert result["techniques"] == ["boolean-based blind", "time-based blind"]
    assert result["dbms"] == "MySQL"


# Exploit scaffolding (pwntools template, generated from recorded ELF metadata)


def test_pwntools_template_tailors_to_the_binary():
    meta = {
        "bits": 64,
        "machine": "x86-64",
        "elf_type": "shared or PIE",
        "dynamic": True,
        "nx": True,
        "canary": False,
        "risky_imports": ["gets", "printf"],
    }
    script = scaffold.pwntools_template(meta, "vuln", host="1.2.3.4", port=1337)
    assert script.startswith("#!/usr/bin/env python3")
    assert "from pwn import *" in script
    assert "exe = context.binary = ELF('vuln')" in script
    assert "context.arch = 'amd64'" in script
    assert "HOST, PORT = '1.2.3.4', 1337" in script
    assert "gets()" in script and "ROP(exe)" in script  # overflow + NX hints
    assert "PIE" in script and "randomised" in script
    assert "io.interactive()" in script and "cyclic_find" in script


def test_pwntools_template_notes_missing_nx_and_canary():
    meta = {"bits": 32, "machine": "x86", "nx": False, "canary": True, "risky_imports": []}
    script = scaffold.pwntools_template(meta, "chall", libc="./libc.so.6")
    assert "context.arch = 'i386'" in script
    assert "libc = ELF('./libc.so.6')" in script
    assert "stack is executable" in script  # no NX
    assert "canary" in script.lower()
    assert "HOST, PORT = '127.0.0.1', 1337" in script  # defaults when none given


@needs_sandbox
@pytest.mark.skipif(not shutil.which("nikto"), reason="needs nikto")
def test_real_nikto_scans_a_local_server(paths, store, tmp_path):
    (tmp_path / "index.html").write_text("<html><title>x</title></html>")
    with _http_server(tmp_path) as port:
        config = load_config(paths, {})
        session = IntakeManager(config, store).url(f"http://127.0.0.1:{port}/").session.id
        runner = Runner(config, store, ToolManager(config), lambda _: True)
        record, _ = runner.run(session, "nikto")
    assert record.status is ExecutionStatus.SUCCEEDED, record.error
    assert record.result["server"] and "Python" in record.result["server"]


@pytest.mark.skipif(not shutil.which("whatweb"), reason="needs whatweb")
def test_web_tool_needs_a_url_session(paths, store, tmp_path):
    (tmp_path / "f.bin").write_bytes(b"data")
    config = load_config(paths, {})
    session = IntakeManager(config, store).file(tmp_path / "f.bin").session.id
    runner = Runner(config, store, ToolManager(config), lambda _: True)
    with pytest.raises(ExecutionError, match="needs a URL session"):
        runner.run(session, "whatweb")


@pytest.mark.skipif(not shutil.which("whatweb"), reason="needs whatweb")
def test_remote_target_blocked_unless_allowed(paths, store):
    config = load_config(paths, {})
    session = IntakeManager(config, store).url("http://10.1.2.3/").session.id
    runner = Runner(config, store, ToolManager(config), lambda _: True)
    with pytest.raises(ExecutionError, match="loopback"):
        runner.run(session, "whatweb")


@pytest.mark.skipif(not shutil.which("whatweb"), reason="needs whatweb")
def test_web_scan_needs_approval(paths, store):
    config = load_config(paths, {})
    session = IntakeManager(config, store).url("http://127.0.0.1:1/").session.id
    runner = Runner(config, store, ToolManager(config))  # default: refuse
    with pytest.raises(NotApprovedError):
        runner.run(session, "whatweb")


@needs_sandbox
@pytest.mark.skipif(not shutil.which("whatweb"), reason="needs whatweb")
def test_real_whatweb_identifies_a_local_server(paths, store, tmp_path):
    (tmp_path / "index.html").write_text("<html><title>CTF Portal</title><body></body></html>")
    with _http_server(tmp_path) as port:
        config = load_config(paths, {})
        session = IntakeManager(config, store).url(f"http://127.0.0.1:{port}/").session.id
        runner = Runner(config, store, ToolManager(config), lambda _: True)  # approve
        record, _ = runner.run(session, "whatweb")
    assert record.status is ExecutionStatus.SUCCEEDED, record.error
    assert record.result["status"] == 200 and record.result["title"] == "CTF Portal"


@needs_sandbox
@pytest.mark.skipif(not shutil.which("ffuf"), reason="needs ffuf")
def test_real_ffuf_finds_paths_on_a_local_server(paths, store, tmp_path):
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "index.html").write_text("root")
    (srv / "secret.html").write_text("flag")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("secret.html\nmissing.html\nindex.html\n")
    with _http_server(srv) as port:
        config = load_config(paths, {})
        session = IntakeManager(config, store).url(f"http://127.0.0.1:{port}/").session.id
        runner = Runner(config, store, ToolManager(config), lambda _: True)
        record, _ = runner.run(session, "ffuf", wordlist=wordlist)
    assert record.status is ExecutionStatus.SUCCEEDED, record.error
    found = {row["path"] for row in record.result["found"]}
    assert "secret.html" in found and "missing.html" not in found


# Commands


@needs_sandbox
def test_cli_run(tmp_path, write_config):
    (tmp_path / "x").write_bytes(samples.png())
    session = json.loads(run("analyze", "--file", str(tmp_path / "x"), "--json").output)
    number = session["files"][0]["number"]
    data = json.loads(run("run", session["session"], "file", "--json").output)
    assert data["status"] == "succeeded" and data["file"] == number and not data["reused"]
    assert Path(data["output"], "stdout").read_text().startswith("PNG")
    assert "earlier result" in run("run", session["session"], "file", "-f", str(number)).output
    assert "needs elf" in run("run", session["session"], "readelf", code=6).output
    shown = run("sessions", "show", session["session"]).output
    assert "file identify" in shown and "permission.auto" in shown
    assert "utf16" in run("tools", "show", "strings").output
    write_config("permissions", "actions:\n  local_analysis: approval\n")
    # The test runner has no terminal, so nobody can approve.
    assert "not approved" in run("run", session["session"], "strings", code=7).output


def test_cli_does_not_turn_output_into_emoji():
    code = "from ctfx.cli.console import out, safe; out.print(safe('IFD0:Compression: :skull:'))"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.stdout == "IFD0:Compression: :skull:\n"
