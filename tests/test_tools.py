import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_cli import run

from ctfx.classification import rules
from ctfx.config import load_config
from ctfx.core.errors import ConfigError, NotFoundError
from ctfx.tool_manager import Tool, ToolManager, ToolStatus, discovery, health_check, load_catalog
from ctfx.tool_manager.discovery import Finder

# Section 4 of the specification.
SPECIFIED = """
nmap whatweb burp zap caido mitmproxy ffuf gobuster feroxbuster dirsearch sqlmap nikto wpscan
wafw00f testssl nuclei httpx katana arjun dalfox xsstrike playwright selenium wireshark tshark
tcpdump dumpcap capinfos editcap mergecap zeek suricata snort arkime networkminer scapy netcat
socat cyberchef john hashcat hash-identifier hashid rsactftool pycryptodome sympy openssl ciphey
featherduster autopsy sleuthkit volatility3 yara exiftool binwalk foremost scalpel bulk-extractor
photorec testdisk pdfid pdf-parser oletools strings file xxd steghide stegseek zsteg stegsolve
sonic-visualiser audacity openstego theharvester amass subfinder assetfinder dnsx sherlock maigret
spiderfoot shodan recon-ng maltego whois dig nslookup ghidra radare2 rizin cutter gdb pwndbg gef
ida-free binary-ninja angr frida readelf objdump ltrace strace jadx apktool pwntools ropgadget
ropper checksec one_gadget seccomp-tools patchelf qemu mobsf objection adb docker podman trivy
grype syft checkov kube-bench scoutsuite
""".split()


@pytest.fixture
def bin_dir(tmp_path, monkeypatch):
    """The only place where programs can be found, apart from the shell the fakes need."""
    monkeypatch.setattr(discovery, "_EXTRA_DIRS", ())
    folder = tmp_path / "bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", str(folder))
    return folder


@pytest.fixture
def fake(bin_dir):
    def make(name, script="echo version 1.2.3"):
        path = bin_dir / name
        path.write_text(f"#!/bin/sh\nPATH=/usr/bin:/bin\n{script}\n")
        path.chmod(0o755)
        return path

    return make


@pytest.fixture
def manager(paths, bin_dir):
    def make(tools=None):
        env = {"CTFX__TOOLS__TOOLS": json.dumps(tools)} if tools else {}
        return ToolManager(load_config(paths, env))

    return make


def tool(**changes):
    values = {
        "id": "demo", "name": "Demo", "categories": ["misc"], "action": "local_analysis",
        "via": ["cli"], "does": ["x"], "bin": ["demo"], "apt": "demo",
    }  # fmt: skip
    return Tool(**values | changes)


# Catalogue


def test_catalogue_covers_the_specification():
    catalog = load_catalog()
    assert set(SPECIFIED) <= set(catalog)
    assert all(t.install_advice() for t in catalog.values())


def test_catalogue_agrees_with_the_rest_of_ctfx(paths):
    config = load_config(paths, {})
    catalog = load_catalog()
    assert {c for t in catalog.values() for c in t.categories} == set(config.categories.categories)
    recommended = {name for c in config.categories.categories.values() for name in c.tools}
    recommended |= {n for row in rules._BY_TYPE.values() for _, _, names in row for n in names}
    for rule in (*rules._CONTENT_RULES, *rules._DESCRIPTION_RULES):
        recommended |= set(rule.tools)
    source = Path(rules.__file__).read_text()
    recommended |= {
        n for n in re.findall(r'"([a-z0-9_-]+)"', source[source.index("def file_signals") :])
        if n in ("ropgadget", "one_gadget", "patchelf", "aircrack-ng", "pdf-parser", "whatweb")
    }  # fmt: skip
    assert recommended <= set(catalog)


@pytest.mark.parametrize(
    "changes",
    [
        {"bin": []},
        {"python": [{"dist": "a", "module": "a"}]},
        {"python": [{"dist": "a", "module": "os; import x"}], "bin": []},
        {"action": "nonsense"},
        {"apt": None},
        {"pattern": "no group"},
        {"url": "http://insecure.example"},
        {"surprise": 1},
    ],
)
def test_invalid_catalogue_entries(changes):
    with pytest.raises(ValueError):
        tool(**changes)


# Discovery


def test_relative_path_entries_are_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(discovery, "_EXTRA_DIRS", ())
    monkeypatch.chdir(tmp_path)
    (tmp_path / "demo").write_text("#!/bin/sh\n")
    (tmp_path / "demo").chmod(0o755)
    assert Finder({"PATH": ".::bin"}).program("demo") is None
    assert Finder({"PATH": f".:{tmp_path}"}).program("demo") == tmp_path / "demo"


def test_locate_order_globs_and_override(fake, bin_dir, tmp_path):
    first, second = fake("b"), fake("a")
    (bin_dir / "link").symlink_to(first)
    (bin_dir / "noexec").write_text("")
    (tmp_path / "app-1").mkdir()
    (tmp_path / "app-1" / "run").write_text("")
    finder = Finder()
    demo = tool(bin=["b", "link", "noexec", "a"], paths=[f"{tmp_path}/app-*/run"])
    found = [location.path for location in finder.locate(demo)]
    assert found == [first, second, tmp_path / "app-1" / "run"]
    assert [x.path for x in finder.locate(demo, second)] == [second]
    assert finder.locate(demo, tmp_path / "nothing") == []


def test_python_package_found_in_its_environment(tmp_path, manager):
    site = tmp_path / "env" / "lib" / "python3.12" / "site-packages"
    (site / "demo_lib-2.5.dist-info").mkdir(parents=True)
    (site / "demo_lib-2.5.dist-info" / "METADATA").write_text("Name: demo-lib\nVersion: 2.5\n")
    python = tmp_path / "env" / "bin" / "python"
    python.parent.mkdir()
    python.write_text(f'#!/bin/sh\nPYTHONPATH={site} exec {sys.executable} "$@"\n')
    python.chmod(0o755)
    packages = [{"dist": "absent", "module": "absent"}, {"dist": "demo-lib", "module": "demo_lib"}]
    library = tool(python=packages, bin=[], via=["python"])
    location = Finder().locate(library, python)[0]
    assert (location.path, location.version, location.module) == (python, "2.5", "demo_lib")
    probe = manager()._probe(library, location)
    assert not probe.ok and "No module named" in probe.problem
    (site / "demo_lib.py").write_text("")
    assert manager()._probe(library, location).ok


# Status


def check(manager, demo, run=True, overrides=None):
    made = manager()
    made._overrides = overrides or {}
    return made.check(demo, run)


@pytest.mark.parametrize(
    ("script", "changes", "status", "detail"),
    [
        ("echo version 1.2.3", {}, "AVAILABLE", ""),
        ("echo 'Demo 1.2.3' >&2", {}, "AVAILABLE", ""),
        ("echo 'lib/python3.14/x.py'; exit 1", {}, "INSTALLED_BUT_UNAVAILABLE", "exit code 1"),
        ("echo 1.2.3; exit 1", {"any_exit": True}, "AVAILABLE", ""),
        ("echo 1.2.3; kill -9 $$", {"any_exit": True}, "INSTALLED_BUT_UNAVAILABLE", "signal 9"),
        ("printf '\\033[1m1.2.3\\033[0m'", {}, "AVAILABLE", ""),
        ("echo hello", {"plain": True}, "AVAILABLE", ""),
        ("echo no; exit 3", {"plain": True}, "INSTALLED_BUT_UNAVAILABLE", "exit code 3"),
        ("echo broken", {}, "INSTALLED_BUT_UNAVAILABLE", "broken"),
        ("echo 1.2.3; kill -SEGV $$", {}, "INSTALLED_BUT_UNAVAILABLE", "signal 11"),
        ("echo 1.2.3", {"identity": "Real Demo"}, "MISSING", "different program"),
        ("echo 1.2.3", {"min": "1.10"}, "VERSION_INCOMPATIBLE", "needs 1.10"),
        ("echo 1.2.3", {"min": "1.2"}, "AVAILABLE", ""),
        ("echo 1.2.3", {"requires": ["java-x"]}, "INSTALLED_BUT_UNAVAILABLE", "needs java-x"),
        ("echo 1.2.3", {"also": ["demo-x"]}, "INSTALLED_BUT_UNAVAILABLE", "needs demo-x"),
        ("echo 1.2.3", {"secret": "CTFX_ABSENT"}, "CONFIGURATION_REQUIRED", "set CTFX_ABSENT"),
        ("echo 1.2.3", {"limitation": "by hand"}, "PARTIALLY_SUPPORTED", "by hand"),
    ],
)
def test_status(fake, manager, script, changes, status, detail):
    fake("demo", script)
    report = check(manager, tool(**changes))
    assert report.status == status and detail in report.detail
    if status == "AVAILABLE":
        assert report.operational is True and report.install == []


def test_missing_tool_has_advice(manager):
    report = check(manager, tool(pipx="demo2"))
    assert report.status is ToolStatus.MISSING and report.path is None
    assert report.install == ["sudo apt install demo", "pipx install demo2"]


def test_impostor_does_not_hide_the_real_tool(fake, manager):
    fake("one", "echo Other 9.9.9")
    real = fake("two", "echo Real 1.2.3")
    report = check(manager, tool(bin=["one", "two"], identity="Real"))
    assert (report.path, report.version) == (str(real), "1.2.3")


def test_configured_secret_is_accepted_but_never_shown(fake, manager, monkeypatch):
    monkeypatch.setenv("CTFX_DEMO_KEY", "hunter2-hunter2")
    fake("demo")
    report = check(manager, tool(secret="CTFX_DEMO_KEY"))
    assert report.status is ToolStatus.AVAILABLE and "hunter2" not in str(report.as_dict())


def test_overrides(fake, manager, tmp_path):
    path = fake("elsewhere", "echo 7.9")
    made = manager({"nmap": {"path": str(path)}, "ffuf": {"enabled": False}})
    report = made.check(made.get("nmap"))
    assert (report.path, report.version) == (str(path), "7.9")
    assert made.check(made.get("ffuf")).detail == "disabled in tools.yaml"
    assert made.installed("nmap") and not made.installed("ffuf")
    with pytest.raises(ConfigError, match="nmpa"):
        manager({"nmpa": {"enabled": False}})
    with pytest.raises(NotFoundError):
        made.get("nmpa")


# Safety of the checks


def test_tools_are_not_started_when_they_must_not_be(fake, manager, tmp_path):
    marker = tmp_path / "started"
    fake("demo", f"touch {marker}; echo 1.2.3")
    report = check(manager, tool(probe=False))
    assert report.operational is None and "not started" in report.detail
    assert check(manager, tool(), run=False).operational is None
    assert not marker.exists()


def test_probe_environment(fake, manager, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENAI_API_KEY", "top-secret-value")
    monkeypatch.setenv("DISPLAY", ":0")
    seen = tmp_path / "seen"
    fake("demo", f"{{ env; echo cwd=$(pwd) files=$(ls -A | wc -l); cat; }} > {seen}; echo 1.2.3")
    assert check(manager, tool()).status is ToolStatus.AVAILABLE
    text = seen.read_text()
    assert "top-secret-value" not in text and "DISPLAY" not in text
    assert "files=0" in text and str(Path.cwd()) not in text


def test_hanging_tool_and_its_children_are_killed(fake, manager, monkeypatch, tmp_path):
    monkeypatch.setattr(health_check, "PROBE_TIMEOUT", 1)
    pid_file = tmp_path / "pid"
    fake("demo", f"sleep 300 & echo $! > {pid_file}; wait")
    start = time.monotonic()
    report = check(manager, tool())
    assert report.status == "INSTALLED_BUT_UNAVAILABLE" and "no answer" in report.detail
    assert time.monotonic() - start < 10
    assert_gone(int(pid_file.read_text()))


def test_child_left_behind_is_killed(fake, manager, tmp_path):
    pid_file = tmp_path / "pid"
    fake("demo", f"sleep 300 & echo $! > {pid_file}; echo 1.2.3")
    assert check(manager, tool()).status is ToolStatus.AVAILABLE
    assert_gone(int(pid_file.read_text()))


def assert_gone(pid):
    for _ in range(50):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            return
        if state == "Z":
            return
        time.sleep(0.05)
    pytest.fail(f"process {pid} is still running")


def test_huge_output_is_cut(fake, manager):
    fake("demo", "echo 1.2.3; head -c 5000000 /dev/zero | tr '\\0' x")
    assert check(manager, tool()).version == "1.2.3"


def _can_isolate():
    unshare = shutil.which("unshare", path="/usr/bin:/bin")
    command = [unshare or "false", "--map-current-user", "--net", "--", "/bin/true"]
    return subprocess.run(command, capture_output=True).returncode == 0


@pytest.mark.skipif(not _can_isolate(), reason="this system does not allow network namespaces")
def test_checks_have_no_network(fake, manager, bin_dir):
    os.symlink(shutil.which("unshare", path="/usr/bin:/bin"), bin_dir / "unshare")
    os.symlink("/bin/true", bin_dir / "true")
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        code = f"import socket; socket.create_connection(('127.0.0.1', {port}), 3); print('1.2.3')"
        fake("demo", f'{sys.executable} -c "{code}"')
        report = check(manager, tool())
        assert report.status == "INSTALLED_BUT_UNAVAILABLE"
        (bin_dir / "unshare").unlink()  # the same tool does connect without isolation
        assert check(manager, tool()).status is ToolStatus.AVAILABLE


# Versions without starting the tool


def test_version_from_file(fake, manager, tmp_path):
    fake("demo")
    (tmp_path / "app.properties").write_text("application.version=12.1\n")
    source = {"path": "../app.properties", "pattern": r"version=(\S+)"}
    assert check(manager, tool(probe=False, version_file=source)).version == "12.1"


def test_package_version_only_for_files_of_the_package(fake, manager, monkeypatch):
    if not Path("/usr/bin/dpkg-query").exists():
        pytest.skip("needs a Debian system")
    fake("sh")
    assert check(manager, tool(bin=["sh"], apt="coreutils", probe=False)).version is None
    monkeypatch.setenv("PATH", "/usr/bin")
    version = check(manager, tool(bin=["env"], apt="coreutils", probe=False)).version
    assert re.match(r"\d+\.\d+", version or "")


# Commands


def test_cli_lists_tools(fake):
    fake("nmap", "echo Nmap version 7.99")
    data = {t["id"]: t for t in json.loads(run("tools", "-c", "network", "--json").output)}
    assert data["nmap"]["status"] == "AVAILABLE" and data["nmap"]["version"] == "7.99"
    assert data["socat"]["status"] == "MISSING" and "ghidra" not in data
    output = run("tools", "-c", "network").output
    assert "7.99" in output and "sudo apt install socat" in output
    assert "nmap" not in [t["id"] for t in json.loads(run("tools", "--missing", "--json").output)]
    assert "unknown category" in run("tools", "-c", "nope", code=2).output


def test_cli_quick_starts_nothing(fake, tmp_path):
    fake("nmap", f"touch {tmp_path}/started")
    data = {t["id"]: t for t in json.loads(run("tools", "--quick", "--json").output)}
    assert data["nmap"]["operational"] is None and data["nmap"]["path"]
    assert not (tmp_path / "started").exists()


def test_cli_show_analyze_and_doctor(fake, tmp_path, write_config):
    fake("nmap", "echo Nmap version 7.99")
    assert "7.99" in run("tools", "show", "nmap").output
    assert json.loads(run("tools", "show", "socat", "--json").output)["install"]
    run("tools", "show", "nope", code=4)
    fake("exiftool")
    (tmp_path / "a.gif").write_bytes(b"GIF89a" + bytes(20))
    data = json.loads(run("analyze", "--file", str(tmp_path / "a.gif"), "--json").output)
    assert "exiftool" not in data["missing_tools"] and "zsteg" in data["missing_tools"]
    assert "zsteg (missing)" in run("analyze", "--file", str(tmp_path / "a.gif")).output
    checks = {c["name"]: c for c in json.loads(run("doctor", "--json").output)}
    assert re.match(r"\d+ of 1\d\d found", checks["Security tools"]["detail"])
    write_config("tools", "tools:\n  nmpa:\n    enabled: false\n")
    checks = {c["name"]: c for c in json.loads(run("doctor", "--json", code=1).output)}
    assert "nmpa" in checks["Security tools"]["detail"]
