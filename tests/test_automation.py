import base64
import codecs
import fcntl
import json
import shutil
import ssl
import struct
import subprocess

import pytest
import samples
from test_cli import run

from ctfx.automation import sandbox
from ctfx.automation.engine import Engine
from ctfx.automation.runner import MAX_RULES, Runner, saved_files
from ctfx.config import load_config
from ctfx.core.errors import DatabaseError, ExecutionError, NotFoundError
from ctfx.database.models import (
    AutomationMode,
    Execution,
    ExecutionStatus,
    SessionStatus,
    Verification,
)
from ctfx.detection.intake import IntakeManager
from ctfx.evidence import Observation, observe
from ctfx.flag_detector import FlagDetector
from ctfx.reports import collect, render
from ctfx.tool_manager import ToolManager
from ctfx.tool_manager.adapters import forensics, network

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="bubblewrap does not work here")
FULL, SEMI = AutomationMode.FULL, AutomationMode.SEMI
PDF = (
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
)


HTTP_BODY = b"file sent over http"


def http_pcap(ask=b"GET /f.bin HTTP/1.1\r\nHost: h.example\r\n\r\n", port=80):
    """One request and one answer over TCP."""
    client, server = b"\x0a\0\0\1", b"\x0a\0\0\2"
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n"
    )
    answer = head % len(HTTP_BODY) + HTTP_BODY

    def packet(source, target, ports, seq, ack, flags, data=b""):
        tcp = struct.pack(">HHIIBBHHH", *ports, seq, ack, 5 << 4, flags, 8192, 0, 0) + data
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + source + target
        frame = bytes(12) + b"\x08\0" + ip + tcp
        return struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame

    up, down = (5000, port), (port, 5000)
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
        (
            packet(client, server, up, 0, 0, 2),
            packet(server, client, down, 0, 1, 18),
            packet(client, server, up, 1, 1, 24, ask),
            packet(server, client, down, 1, 1 + len(ask), 24, answer),
        )
    )


def needs(*tools):
    missing = [tool for tool in tools if not shutil.which(tool)]
    return pytest.mark.skipif(bool(missing), reason=f"needs {missing}")


@pytest.fixture
def world(paths, store, tmp_path):
    def make(data, name="sample", ask=None, **env):
        config = load_config(paths, env)
        source = tmp_path / name
        source.write_bytes(data)
        session = IntakeManager(config, store).file(source).session.id
        extra = {"ask": ask} if ask else {}
        runner = Runner(config, store, ToolManager(config), **extra)
        return Engine(config, store, runner), runner, session, config

    return make


# Flags


@pytest.fixture
def detector():
    return FlagDetector(["CTF", "HICAS", "flag"])


@pytest.mark.parametrize(
    ("data", "how"),
    [
        (b"xx HICAS{r3al_one} yy", "plain"),
        (b"\0" + "HICAS{r3al_one}".encode("utf-16-le"), "utf-16"),
        (base64.b64encode(b"the answer: HICAS{r3al_one}"), "base64"),
        (base64.urlsafe_b64encode(b"HICAS{r3al_one}").rstrip(b"="), "base64"),
        (b"HICAS{r3al_one}".hex().encode(), "hex"),
        (codecs.encode("HICAS{r3al_one}", "rot13").encode(), "rot13"),
        (b"HICAS{r3al_one}"[::-1], "reversed"),
    ],
)
def test_flag_encodings(detector, data, how):
    assert [(c.value, c.how) for c in detector.scan(data)] == [("HICAS{r3al_one}", how)]


@pytest.mark.parametrize(
    "data",
    [b"", b"HICAS{}", b"HICAS{never closed", b"XHICAS{abcd}", b"HICAS {abcd}", b"HICAS{\x01\x02}",
     b"other{abcd}", b"A" * 5000, bytes(range(256)) * 20],
)  # fmt: skip
def test_not_flags(detector, data):
    assert detector.scan(data) == []


def test_placeholders_and_code_rank_below_real_flags(detector):
    found = detector.scan(b"flag{your_flag_here} flag{...} flag{ return x; } HICAS{s0lid_0ne}")
    assert found[0].value == "HICAS{s0lid_0ne}" and found[0].confidence == 0.8
    assert all(item.confidence < 0.5 for item in found[1:]) and len(found) == 4


def test_flag_across_a_chunk_border(detector, tmp_path):
    path = tmp_path / "big"
    path.write_bytes(b"." * (4 * 1024 * 1024 - 5) + b"HICAS{on_the_border}" + b"." * 100)
    assert [c.value for c in detector.scan_file(path)] == ["HICAS{on_the_border}"]


def test_no_prefixes_means_no_flags():
    assert FlagDetector([]).scan(b"flag{abcd}") == []


# Parsers


def test_pdfid_parser_sees_obfuscated_names():
    text = "PDFiD 0.2.10 x\n PDF Header: %PDF-1.1\n obj   7\n /JS   2(1)\n /Colors > 2^24   0\n"
    result = forensics.parse_pdfid(text)
    assert result["counts"] == {"obj": 7, "/JS": 2, "/Colors > 2^24": 0}
    assert result["obfuscated"] == {"/JS": 1}


def test_fls_parser():
    text = "r/r * 13(realloc):\tgone.png\nd/d 11:\tdir\nV/V 99:\t$OrphanFiles\nv/v 98:\t$MBR\n"
    result = forensics.parse_fls(text)
    assert [(f["name"], f["deleted"], f["reallocated"]) for f in result["files"]] == [
        ("gone.png", True, True), ("dir", False, False),
    ]  # fmt: skip
    assert result["deleted"] == 1


def test_long_results_are_cut_and_say_so():
    text = "DECIMAL HEXADECIMAL DESCRIPTION\n" + "".join(
        f"{i}  0x{i:X}  thing\n" for i in range(3000)
    )
    result = forensics.parse_binwalk(text)
    assert (len(result["signatures"]), result["count"], result["truncated"]) == (2000, 3000, True)


@pytest.mark.parametrize(
    ("parser", "text"),
    [
        (forensics.parse_binwalk, ""), (forensics.parse_pdfid, ""), (forensics.parse_pdf_stats, ""),
        (forensics.parse_mmls, "junk"), (forensics.parse_fls, "junk"),
        (network.parse_protocols, ""), (network._table("x", "a", "b"), "only one column\n"),
    ],
)  # fmt: skip
def test_parsers_reject_what_they_do_not_know(parser, text):
    with pytest.raises(ValueError, match=r"\w"):
        parser(text)


# Adapters with the real tools


@needs_sandbox
@needs("yara")
def test_yara_rules(world, tmp_path, store):
    _, runner, session, config = world(b"needle in a haystack")
    rules = tmp_path / "my rules; id.yar"
    rules.write_text('rule found { strings: $a = "needle" condition: $a }')
    record, _ = runner.run(session, "yara", rules=rules)
    assert record.result["matches"] == [
        {"rule": "found", "strings": [{"offset": 0, "name": "$a", "data": "needle"}]}
    ]
    folder = config.workspace / session / record.output_dir
    assert (folder / "rules.yar").read_bytes() == rules.read_bytes()
    assert runner.run(session, "yara", rules=rules)[1]
    rules.write_text("rule changed { condition: true }")  # other rules are another run
    record, reused = runner.run(session, "yara", rules=rules)
    assert not reused and record.result["matches"][0]["rule"] == "changed"
    rules.write_text("rule broken {")
    assert runner.run(session, "yara", rules=rules)[0].status is ExecutionStatus.FAILED


@needs_sandbox
@needs("yara")
def test_unsafe_rules_files_are_refused(world, tmp_path, store):
    import os

    _, runner, session, _ = world(b"data")
    rules = tmp_path / "r.yar"
    for content, message in (
        (b'include "/etc/passwd"\nrule a { condition: true }', "includes"),
        (b"YARA\0\0compiled", "compiled"),
        (b"/" * (MAX_RULES + 1), "larger"),
    ):
        rules.write_bytes(content)
        with pytest.raises(ExecutionError, match=message):
            runner.run(session, "yara", rules=rules)
    os.mkfifo(tmp_path / "pipe")
    for path in (tmp_path / "pipe", tmp_path, tmp_path / "missing"):
        with pytest.raises(ExecutionError, match="regular file"):
            runner.run(session, "yara", rules=path)
    with pytest.raises(ExecutionError, match="needed"):
        runner.run(session, "yara")
    with pytest.raises(ExecutionError, match="takes no rules"):
        rules.write_text("x")
        runner.run(session, "file", rules=rules)
    with pytest.raises(ExecutionError, match="offset"):
        runner.run(session, "file", offset=5)
    assert store.executions(session) == []


@needs_sandbox
@needs("mmls", "fls", "mkfs.ext4", "sfdisk", "debugfs")
def test_disk_image_with_a_deleted_file(world, tmp_path, store):
    part = tmp_path / "part.img"
    part.write_bytes(bytes(8 * 1024 * 1024))
    (tmp_path / "f.txt").write_text("hello")
    quiet = {"check": True, "capture_output": True}
    subprocess.run(["mkfs.ext4", "-q", "-O", "^has_journal", part], **quiet)
    for command in (f"write {tmp_path / 'f.txt'} kept.txt", f"write {tmp_path / 'f.txt'} gone.txt",
                    "rm gone.txt"):  # fmt: skip
        subprocess.run(["debugfs", "-w", "-R", command, part], **quiet)
    disk = tmp_path / "disk.img"
    disk.write_bytes(bytes(10 * 1024 * 1024))
    subprocess.run(["sfdisk", "-q", disk], input=b"2048,16384,83\n", **quiet)
    data = bytearray(disk.read_bytes())
    data[2048 * 512 : 2048 * 512 + part.stat().st_size] = part.read_bytes()

    engine, _, session, _ = world(bytes(data), "whole.img")
    summary = engine.run(session, FULL)
    assert [(r.tool, r.operation) for r in summary.done] == [
        ("sleuthkit", "partitions"), ("sleuthkit", "files"),
    ]  # fmt: skip
    assert summary.done[0].result["partitions"][0]["start"] == 2048
    files = {f["name"]: f["deleted"] for f in summary.done[1].result["files"]}
    assert files["kept.txt"] is False and files["gone.txt"] is True
    assert any("Deleted" in f.title for f in store.findings(session))


def test_mmls_without_partition_table():
    assert forensics.parse_mmls("") == {"partitions": [], "count": 0, "truncated": False}


@needs_sandbox
@needs("pdfid", "pdf-parser", "exiftool")
def test_full_analysis_of_a_pdf(world, store):
    engine, _, session, _ = world(PDF, "a.pdf")
    summary = engine.run(session, FULL)
    ran = [(r.tool, r.operation, r.status) for r in summary.done]
    assert all(status is ExecutionStatus.SUCCEEDED for *_, status in ran), ran
    assert ("pdf-parser", "javascript") in [r[:2] for r in ran]
    assert store.get(session).status is SessionStatus.COMPLETED
    finding = next(f for f in store.findings(session) if "active" in f.title)
    assert finding.verification is Verification.UNVERIFIED
    count = len(store.executions(session))
    again = engine.run(session, FULL)  # allowed, and everything is reused
    assert len(again.done) == len(ran) and len(store.executions(session)) == count
    assert len(store.findings(session)) == len({f.title for f in store.findings(session)})


@needs_sandbox
@needs("binwalk", "foremost")
def test_embedded_file_is_carved_and_searched(world, store):
    inner = samples.png()
    engine, _, session, config = world(bytes(range(1, 200)) * 30 + inner + bytes(600), "x.dat")
    summary = engine.run(session, FULL)
    carve = next(r for r in summary.done if r.tool == "foremost")
    assert carve.status is ExecutionStatus.SUCCEEDED
    saved = [f for f in carve.result["saved"] if f["name"].endswith(".png")]
    assert len(saved) == 1 and len(saved[0]["sha256"]) == 64
    path = config.workspace / session / carve.output_dir / "output" / saved[0]["name"]
    assert path.stat().st_mode & 0o777 == 0o400 and path.read_bytes().startswith(b"\x89PNG")


@needs_sandbox
@needs("zsteg")
def test_flag_in_the_lowest_bits(world, store, tmp_path):
    from PIL import Image

    message = b"HICAS{in_the_low_bits} " * 6
    bits = [byte >> (7 - i) & 1 for byte in message for i in range(8)]
    bits += [0] * (64 * 64 * 3 - len(bits))
    image = Image.new("RGB", (64, 64))
    image.putdata([tuple(200 | bits[i + c] for c in range(3)) for i in range(0, len(bits), 3)])
    image.save(tmp_path / "lsb.png")
    engine, _, session, _ = world((tmp_path / "lsb.png").read_bytes(), "a.png")
    engine.run(session, FULL)
    (flag,) = store.flags(session)
    assert flag.value == "HICAS{in_the_low_bits}" and flag.source.startswith("zsteg")


@needs_sandbox
@needs("tshark")
def test_http_objects_are_saved(world, store):
    pcap = http_pcap()
    engine, _, session, _ = world(pcap, "a.pcap")
    summary = engine.run(session, FULL)
    ran = {r.operation: r for r in summary.done if r.tool == "tshark"}
    assert ran["http"].result["messages"][0]["uri"] == "/f.bin"
    (saved,) = ran["http-objects"].result["saved"]
    assert saved["size"] == len(HTTP_BODY)


@needs_sandbox
@needs("tshark")
def test_tls_server_name(world):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(
        incoming, outgoing, server_hostname="tls.example"
    )
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    engine, _, session, _ = world(http_pcap(outgoing.read(), 443), "tls.pcap")
    ran = {r.operation: r for r in engine.run(session, FULL).done}
    (hello,) = ran["tls"].result["handshakes"]
    assert hello["server_name"] == "tls.example" and hello["destination"] == "10.0.0.2"


@needs_sandbox
@needs("openssl")
def test_keys(world, store, tmp_path):
    def openssl(*args):
        return subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)

    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:512", "-out", "k")
    openssl("pkey", "-in", "k", "-pubout", "-out", "p")
    openssl("req", "-x509", "-key", "k", "-subj", "/CN=a.example", "-out", "c")
    openssl("pkey", "-in", "k", "-aes128", "-passout", "pass:abcd", "-out", "locked")
    modulus = int(openssl("rsa", "-in", "k", "-noout", "-modulus").stdout.split(b"=")[1], 16)
    secret = openssl("pkey", "-in", "k", "-noout", "-text").stdout.decode()
    private = secret.split("privateExponent:")[1].split("prime1")[0].split()[1]
    for name, operation in (("k", "private-key"), ("p", "public-key"), ("c", "certificate")):
        engine, _, session, _ = world((tmp_path / name).read_bytes(), f"{name}.pem")
        (record,) = engine.run(session, FULL).done
        assert record.operation == operation and record.status is ExecutionStatus.SUCCEEDED
        assert record.result["modulus"] == str(modulus) and record.result["bits"] == 512
        assert private not in json.dumps(record.result)
        assert [f.title for f in store.findings(session)] == ["Small RSA key"]
    assert record.result["subject"].replace(" ", "") == "CN=a.example"
    # OpenSSL must give up on a locked key, not wait for a password.
    _, runner, session, _ = world((tmp_path / "locked").read_bytes(), "locked.pem")
    assert runner.run(session, "openssl", "private-key")[0].status is ExecutionStatus.FAILED


@needs_sandbox
@needs("ROPgadget", "gcc")
def test_ropgadget_follows_readelf_for_an_elf(world, tmp_path):
    (tmp_path / "a.c").write_text("int main(void) { return 0; }")
    built = subprocess.run(
        ["gcc", "-no-pie", "-fno-stack-protector", "-w", "-o", tmp_path / "a", tmp_path / "a.c"],
        capture_output=True,
    )
    if built.returncode:
        pytest.skip(f"gcc cannot build this: {built.stderr[-200:]!r}")
    engine, _, session, _ = world((tmp_path / "a").read_bytes(), "prog")
    summary = engine.run(session, FULL)
    ran = {(r.tool, r.operation): r for r in summary.done}
    assert ("readelf", "headers") in ran  # the step the gadget search follows
    gadgets = ran.get(("ropgadget", "gadgets"))
    assert gadgets is not None and gadgets.status is ExecutionStatus.SUCCEEDED
    assert gadgets.result["total"] > 0 and "ret" in gadgets.result["useful"]


@needs_sandbox
@needs("rabin2", "gcc")
def test_radare2_agrees_with_readelf(world, tmp_path):
    (tmp_path / "a.c").write_text('#include <stdio.h>\nint main(void) { return puts("x"); }')
    subprocess.run(["gcc", "-o", tmp_path / "a", tmp_path / "a.c"], check=True)
    _, runner, session, _ = world((tmp_path / "a").read_bytes(), "prog")
    ours = runner.run(session, "radare2")[0].result
    other = runner.run(session, "readelf")[0].result
    assert ours["info"]["nx"] == other["nx"] and ours["info"]["canary"] == other["canary"]
    assert "puts" in [item["name"] for item in ours["imports"]] and "puts" in other["imports"]


def test_links_made_by_a_tool_are_not_followed(tmp_path):
    (tmp_path / "real").write_bytes(b"x")
    (tmp_path / "link").symlink_to("/etc/passwd")
    assert [p.name for p in saved_files(tmp_path)] == ["real"]


# Engine and permissions


@needs_sandbox
@pytest.mark.parametrize("setting", ["approval", "deny"])
def test_full_mode_never_gets_around_permissions(world, store, setting):
    env = {"CTFX__PERMISSIONS__ACTIONS__LOCAL_ANALYSIS": setting}
    engine, _, session, config = world(samples.png(), "a.png", **env)
    summary = engine.run(session, FULL)
    assert summary.done == [] and summary.skipped
    assert {r.status for r in store.executions(session)} == {ExecutionStatus.DENIED}
    assert not (config.workspace / session / "runs").exists()
    assert collect(store, session)["not_approved"]


@needs_sandbox
@needs("exiftool")
def test_semi_mode_runs_only_what_is_chosen(world, store):
    engine, _, session, _ = world(samples.png(), "a.png")
    offered = []

    def choose(step):
        offered.append(step.tool)
        return step.tool == "exiftool"

    summary = engine.run(session, SEMI, choose)
    assert [r.tool for r in summary.done] == ["exiftool"] and "file" in offered
    assert summary.declined == len(offered) - 1
    assert store.get(session).status is SessionStatus.PAUSED
    assert engine.run(session, FULL).done  # and it can be continued
    assert store.get(session).status is SessionStatus.COMPLETED


@needs_sandbox
def test_semi_mode_without_a_chooser_runs_nothing(world, store):
    engine, _, session, _ = world(samples.png(), "a.png")
    assert engine.run(session, SEMI).done == [] and store.executions(session) == []


@needs_sandbox
def test_missing_tool_is_skipped_once(world, store):
    env = {"CTFX__TOOLS__TOOLS__EXIFTOOL__PATH": "/nonexistent"}
    engine, _, session, _ = world(samples.png(), "a.png", **env)
    summary = engine.run(session, FULL)
    assert len(summary.skipped) == 1 and "exiftool" in summary.skipped[0]
    assert "file" in [r.tool for r in summary.done]


@needs_sandbox
def test_recovery_after_a_crash(world, store):
    engine, _, session, _ = world(b"HICAS{after_crash}" + bytes(range(256)), "x.bin")
    # What a killed process leaves behind.
    store.begin(session, FULL)
    lost = store.add_execution(
        Execution(session_id=session, tool="file", argv=[], action="local_analysis"), "auto"
    )
    store.start_execution(lost.id, "runs/0")
    engine.run(session, FULL)
    record = next(r for r in store.executions(session) if r.id == lost.id)
    assert (record.status, record.error) == (ExecutionStatus.FAILED, "interrupted")
    assert store.get(session).status is SessionStatus.COMPLETED


@needs_sandbox
def test_interrupt_then_resume_reuses_results(world, store, monkeypatch):
    engine, runner, session, _ = world(samples.png(), "a.png")
    original, calls = runner.run, []

    def flaky(*args, **kwargs):
        if len(calls) == 1:
            calls.append("stop")
            raise KeyboardInterrupt
        calls.append(args[1])
        return original(*args, **kwargs)

    monkeypatch.setattr(runner, "run", flaky)
    with pytest.raises(KeyboardInterrupt):
        engine.run(session, FULL)
    assert store.get(session).status is SessionStatus.CANCELLED
    before = {r.id for r in store.executions(session)}
    summary = engine.run(session, FULL)
    assert summary.done[0].id in before  # not run a second time
    assert store.get(session).status is SessionStatus.COMPLETED


def test_one_process_per_session(world, store):
    engine, _, session, config = world(b"x")
    folder = config.workspace / session
    with (folder / ".lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        with pytest.raises(ExecutionError, match="in use"):
            engine.run(session, FULL)
    assert store.get(session).status is SessionStatus.CREATED


# Findings


def test_findings_are_stored_once_and_judged_by_people(world, store):
    _, _, session, _ = world(b"x")
    evidence = store.evidence(session)[0].id
    item = Observation("forensics", "Title", "text", 0.5)
    store.add_finding(session, evidence, "tool op", item)
    store.add_finding(session, evidence, "tool op", item)
    (finding,) = store.findings(session)
    store.add_flag(session, evidence, "CTF{x}", 0.4, "plain")
    store.add_flag(session, evidence, "CTF{x}", 0.8, "strings ascii, plain")
    store.add_flag(session, evidence, "CTF{x}", 0.1, "hex")
    (flag,) = store.flags(session)
    assert flag.confidence == 0.8 and flag.verification is Verification.UNVERIFIED
    store.verify(session, "finding", finding.id, Verification.CONFIRMED)
    assert len(collect(store, session)["confirmed_findings"]) == 1
    with pytest.raises(NotFoundError):
        store.verify(session, "flag", 999, Verification.CONFIRMED)


def test_ai_output_cannot_be_confirmed(world, store):
    from ctfx.database.models import Finding, SourceKind

    _, _, session, _ = world(b"x")
    with store._db.session() as db:
        db.add(
            Finding(session_id=session, source="ai", source_kind=SourceKind.AI, category="misc",
                    title="t", description="d", confidence=0.9)
        )  # fmt: skip
    (finding,) = store.findings(session)
    with pytest.raises(DatabaseError, match="AI"):
        store.verify(session, "finding", finding.id, Verification.CONFIRMED)


def test_observations():
    safe = {"type": "DYN", "nx": True, "canary": True, "pie": True, "relro": "full"}
    assert observe("readelf", "headers", safe) == []
    weak = safe | {"nx": False, "relro": "none"}
    assert "executable stack" in observe("readelf", "headers", weak)[0].description
    assert observe("readelf", "headers", safe | {"type": "REL", "nx": False}) == []
    assert observe("nothing", "known", {}) == []


# Reports


def test_reports_escape_hostile_text(world, store):
    bad = "<script>alert(1)</script> [x](javascript:1) ![i](http://evil.example/p.png) | \x1b[31m\u202e"
    _, _, session, _ = world(b"x", "<img src=x onerror=alert(1)>.txt")
    evidence = store.evidence(session)[0].id
    store.add_finding(session, evidence, "t", Observation("misc", bad, bad, 0.5))
    store.add_flag(session, evidence, "CTF{<b>|`x`}", 0.8, "plain")
    data = collect(store, session)
    page, text = render(data, "html"), render(data, "markdown")
    assert "<script" not in page and "<img" not in page and "<b>" not in page
    assert "default-src 'none'" in page
    assert "\x1b" not in page + text and "\u202e" not in page + text
    assert "\\<script\\>" in text and "](" not in text and "http://evil" not in text
    row = next(line for line in text.splitlines() if "javascript" in line)
    assert row.replace("\\|", "").count("|") == 8
    assert json.loads(render(data, "json"))["flag_candidates"][0]["value"] == "CTF{<b>|`x`}"
    assert "not verified" in text and "Limitations" in page


# Commands


@needs_sandbox
def test_cli_full_run_and_report(tmp_path):
    (tmp_path / "x.bin").write_bytes(b"\x01\x02 HICAS{cli_works} " + bytes(range(256)))
    target = str(tmp_path / "x.bin")
    data = json.loads(run("analyze", "--file", target, "--mode", "full", "--json").output)
    session = data["session"]["id"]
    assert data["session"]["status"] == "completed"
    flag = data["flag_candidates"][0]
    assert flag["value"] == "HICAS{cli_works}" and flag["verification"] == "unverified"
    assert "HICAS" in run("report", session).output
    page = tmp_path / "r.html"
    run("report", session, "--format", "html", "-o", str(page))
    assert page.read_text().startswith("<!DOCTYPE html>")
    assert "Cannot write" in run("report", session, "-o", str(page), code=5).output
    run("verify", session, "flag", str(flag["id"]), "confirmed")
    shown = json.loads(run("report", session, "--format", "json").output)
    assert shown["flag_candidates"][0]["verification"] == "confirmed"
    again = json.loads(run("resume", session, "--mode", "full", "--json").output)
    assert again["flag_candidates"][0]["verification"] == "confirmed"
    assert len(again["commands"]) == len(shown["commands"])


def test_cli_semi_mode_without_a_terminal_never_waits(tmp_path):
    (tmp_path / "a.png").write_bytes(samples.png())
    output = run("analyze", "--file", str(tmp_path / "a.png"), "--mode", "semi").output
    assert "Proposed steps" in output and "exiftool" in output
