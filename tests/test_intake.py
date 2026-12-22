import hashlib
import json
import os
import stat

import pytest
import samples
from test_cli import run
from test_urls import server  # noqa: F401

from ctfx.config import load_config
from ctfx.core.errors import InputError
from ctfx.database.models import SessionStatus
from ctfx.detection import intake
from ctfx.detection.intake import IntakeManager


@pytest.fixture
def manager(paths, store):
    return IntakeManager(load_config(paths, {}), store)


def types(result):
    return {item.name: item.file_type for item in result.items}


def test_original_is_preserved_hashed_and_read_only(manager, store, tmp_path):
    source = tmp_path / "x.jpg"
    source.write_bytes(samples.elf(["gets"]))
    source.chmod(0o755)
    result = manager.file(source)
    item = result.items[0]
    assert (
        item.file_type == "elf" and item.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
    )
    assert stat.S_IMODE(item.path.stat().st_mode) == 0o400
    assert stat.S_IMODE(source.stat().st_mode) == 0o755
    row = store.evidence(result.session.id)[0]
    assert (row.path, row.sha256, row.file_type) == ("original/x.jpg", item.sha256, "elf")
    assert store.classification(result.session.id)["category"] == result.classification.category
    assert store.audit_events(result.session.id)[-1].event == "session.classified"


def test_names_do_not_affect_classification(manager, tmp_path):
    results = []
    for name in ("pwn_crypto_web.pcap", "a"):
        (tmp_path / name).write_bytes(samples.png())
        results.append(manager.file(tmp_path / name).classification)
    assert results[0].scores == results[1].scores


def test_nested_archives_are_identified(manager, tmp_path):
    inner = samples.tarred({"cap": samples.pcap()}, compress=True)
    (tmp_path / "c.zip").write_bytes(samples.zipped({"d/inner.tgz": inner, "readme": b"hi"}))
    result = manager.file(tmp_path / "c.zip")
    assert types(result) == {
        "c.zip": "zip",
        "c.zip!/d/inner.tgz": "gzip",
        "c.zip!/readme": "text",
        "c.zip!/d/inner.tgz!/inner.tar": "tar",
        "c.zip!/d/inner.tgz!/inner.tar!/cap": "pcap",
    }
    assert result.classification.category == "network"
    assert result.items[-1].parent == "c.zip!/d/inner.tgz!/inner.tar"


def test_depth_limit_and_repeated_archives(manager, tmp_path):
    data = b"end"
    for _ in range(8):
        data = samples.zipped({"n": data})
    (tmp_path / "deep").write_bytes(data)
    result = manager.file(tmp_path / "deep")
    assert len(result.items) == 6 and "max_archive_depth" in result.notes[-1]
    same = samples.zipped({"n": b"x"})
    (tmp_path / "twice").write_bytes(samples.zipped({"a": same, "b": same}))
    assert len(manager.file(tmp_path / "twice").items) == 4


def test_zip_hidden_in_image_is_unpacked(manager, tmp_path):
    (tmp_path / "a.png").write_bytes(samples.png(samples.zipped({"flag.txt": b"x"})))
    result = manager.file(tmp_path / "a.png")
    assert types(result)["a.png!/flag.txt"] == "text"
    assert result.classification.category == "steganography"


def test_encrypted_archive(manager, tmp_path):
    (tmp_path / "a").write_bytes(samples.zipped({"s": b"x"}, encrypted=True))
    result = manager.file(tmp_path / "a")
    assert "john" in result.classification.recommended_tools and "encrypted" in result.notes[0]


def test_directory(manager, tmp_path):
    root = tmp_path / "chal"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "vuln").write_bytes(samples.elf())
    (root / "libc").write_bytes(samples.elf(["__libc_start_main"], extra=b"GNU C Library"))
    (root / "link").symlink_to("/etc/passwd")
    os.mkfifo(root / "pipe")  # opening this would hang
    result = manager.directory(root)
    assert set(types(result)) == {"sub/vuln", "libc"}
    assert len([n for n in result.notes if "not a regular file" in n]) == 2
    assert result.classification.category == "pwn"


def test_bundled_code_does_not_count(manager, tmp_path):
    root = tmp_path / "chal"
    (root / "node_modules").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "node_modules" / "x").write_bytes(samples.elf())
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / "a.php").write_text("<?php ?>")
    result = manager.directory(root)
    assert len(result.items) == 3
    assert result.classification.category == "web"
    assert result.classification.secondary_categories == ["forensics"]


def test_workspace_inside_directory_is_not_copied_into_itself(manager, tmp_path):
    (tmp_path / "a.txt").write_text("x")
    manager.file(tmp_path / "a.txt")
    names = types(manager.directory(tmp_path))
    assert "a.txt" in names and not any("workspace" in name for name in names)


def test_bad_input_creates_no_session(manager, store, tmp_path, paths, write_config):
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "empty").mkdir()
    for call in (
        lambda: manager.file(tmp_path / "missing"),
        lambda: manager.file(tmp_path),
        lambda: manager.file(tmp_path / "pipe"),
        lambda: manager.directory(tmp_path / "empty"),
        lambda: manager.directory(tmp_path / "missing"),
        lambda: manager.url("nope"),
    ):
        with pytest.raises(InputError):
            call()
    (tmp_path / "big").write_bytes(bytes(1024 * 1024 + 1))
    small = load_config(paths, {"CTFX__SETTINGS__LIMITS__MAX_FILE_MB": "1"})
    with pytest.raises(InputError, match="max_file_mb"):
        IntakeManager(small, store).file(tmp_path / "big")
    assert store.count() == 0


@pytest.mark.parametrize(
    ("error", "status"),
    [(RuntimeError, SessionStatus.FAILED), (KeyboardInterrupt, SessionStatus.CANCELLED)],
)
def test_interrupted_intake_is_recorded(manager, store, tmp_path, monkeypatch, error, status):
    def boom(*args):
        raise error

    monkeypatch.setattr(intake, "identify", boom)
    (tmp_path / "a").write_text("x")
    with pytest.raises(error):
        manager.file(tmp_path / "a")
    assert store.list()[0].status is status


def test_url_without_fetch_makes_no_request(manager, store, server):  # noqa: F811
    base, seen = server
    result = manager.url(base.replace("//", "//me:pw@") + "/page")
    assert result.classification.category == "web" and seen == []
    assert "pw" not in store.get(result.session.id).target


def test_url_with_fetch(manager, store, server):  # noqa: F811
    base, _ = server
    result = manager.url(base + "/page", fetch=True)
    assert result.url["title"] == "T" and result.url["forms"] == 1
    assert "network.request" in [e.event for e in store.audit_events(result.session.id)]
    download = manager.url(base + "/file", fetch=True)
    assert download.items[0].file_type == "elf"
    assert download.classification.category == "reverse"


def test_denied_network_blocks_fetch(paths, store, write_config, server):  # noqa: F811
    base, seen = server
    write_config("permissions", "actions:\n  external_network: deny")
    with pytest.raises(InputError, match="denies"):
        IntakeManager(load_config(paths, {}), store).url(base, fetch=True)
    assert seen == []


def test_cli(tmp_path):
    (tmp_path / "c.zip").write_bytes(samples.zipped({"[red]\x1b[2J": samples.pcap()}))
    output = run("analyze", "--file", str(tmp_path / "c.zip")).output
    assert "network" in output and "\x1b[2J" not in output and "[red]" in output
    data = json.loads(run("analyze", "--dir", str(tmp_path), "--json").output)
    assert {"category", "confidence", "secondary_categories", "recommended_tools"} <= set(data)
    shown = json.loads(run("sessions", "show", data["session"], "--json").output)
    assert shown["classification"]["category"] == data["category"]
    assert len(shown["files"]) == len(data["files"])
    assert "Classification" in run("sessions", "show", data["session"]).output
    (tmp_path / "d.txt").write_text("Category: OSINT")
    url = ("analyze", "--url", "http://a.example/")
    assert "osint" in run(*url, "--description-file", str(tmp_path / "d.txt")).output


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ((), 2),
        (("--file", "a", "--url", "http://a/"), 2),
        (("--file", "a", "--fetch"), 2),
        (("--file", "/nonexistent"), 5),
        (("--url", "http://a/", "--description-file", "/nonexistent"), 5),
        (("--url", "http://a/", "--description", "x", "--description-file", "y"), 2),
    ],
)
def test_cli_errors(args, code):
    run("analyze", *args, code=code)
