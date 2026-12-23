"""Web tools that act on the session's URL: whatweb (recon), ffuf (content discovery), nikto
(server scan) and sqlmap (SQL injection).

These are the only adapters that use the network. They run against the URL of a ``--url`` session,
never a file, and only after the runner has checked the host against ``integrations.gateway`` and
the action against ``permissions.yaml`` (whatweb is ``external_network``; ffuf and nikto are
``active_scan``; sqlmap is ``exploitation``; all ask for approval). The URL and the wordlist are
the only caller-supplied values, and each is placed inside a single argument, so neither can turn
into another option.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ctfx.tool_manager.adapters import base
from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def parse_whatweb(text: str) -> dict[str, Any]:
    # whatweb prints its brief human summary to stdout as well as the JSON, so pick out the first
    # target object and decode just that, ignoring anything around it.
    start = text.find('{"target"')
    if start < 0:
        raise ValueError("no whatweb result")
    entry, _ = json.JSONDecoder().raw_decode(text[start:])
    plugins = entry.get("plugins", {}) if isinstance(entry, dict) else {}

    def first(name: str) -> str | None:
        value = plugins.get(name, {}).get("string")
        return value[0] if value else None

    return {
        "target": entry.get("target"),
        "status": entry.get("http_status"),
        "server": first("HTTPServer"),
        "title": first("Title"),
        "technologies": sorted(plugins),
    }


def parse_ffuf(text: str) -> dict[str, Any]:
    """In silent mode ffuf prints one matched path per line. No lines means nothing was found."""
    found = [{"path": line.strip()} for line in text.splitlines() if line.strip()]
    return _limited("found", found)


_NIKTO_SKIP = ("Target ", "Platform", "Start Time", "End Time", "No CGI", "Root page")


def parse_nikto(text: str) -> dict[str, Any]:
    """Nikto writes each result on a '+ ' line; keep the real findings and the server banner."""
    server = None
    findings = []
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()
        if body.startswith("Server: "):
            server = body[len("Server: ") :].strip()[:200]
        elif body.startswith(_NIKTO_SKIP) or "host(s) tested" in body:
            continue
        elif re.match(r"\d+ requests?:", body):
            continue
        else:
            hit = re.match(r"\[([0-9a-fA-F]+)\]\s*(.*)", body)  # findings carry a hex id
            if hit:
                findings.append({"id": hit[1], "text": hit[2][:400]})
            else:
                findings.append({"id": None, "text": body[:400]})
    return {"server": server, **_limited("findings", findings)}


_SQL_DBMS = re.compile(r"back-end DBMS(?:\s+is|:)\s*(.+)", re.I)


def parse_sqlmap(text: str) -> dict[str, Any]:
    """Injection points sqlmap reported. No 'Parameter:' block means nothing was injectable."""
    text = _ANSI.sub("", text)
    parameters, techniques, dbms = [], [], None
    for raw in text.splitlines():
        line = raw.strip()
        if param := re.match(r"Parameter:\s*(.+)", line):
            parameters.append(param[1].strip()[:200])
        elif kind := re.match(r"Type:\s*(.+)", line):
            techniques.append(kind[1].strip()[:200])
        elif found := _SQL_DBMS.search(line):
            dbms = found[1].strip()[:200]
    return {
        "injectable": bool(parameters),
        "parameters": parameters[:50],
        "techniques": techniques[:50],
        "dbms": dbms,
    }


OPERATIONS = (
    Operation("whatweb", "identify", "Server, title and technologies of a URL", "external_network",
              ("--log-json=-", "--max-threads=4"), parse_whatweb, targets_url=True),
    # FUZZ marks where each word is tried; -s prints only the matched paths.
    Operation("ffuf", "discover", "Find paths under a URL with a wordlist", "active_scan",
              ("-u", base.source("{}/FUZZ"), "-w", base.wordlist("{}"), "-mc",
               "200,204,301,302,307,401,403,405", "-s"),
              parse_ffuf, targets_url=True),
    Operation("nikto", "scan", "Scan a web server for known issues", "active_scan",
              ("-h", base.source("{}"), "-ask", "no"), parse_nikto, targets_url=True),
    Operation("sqlmap", "test", "Test a URL's parameters for SQL injection", "exploitation",
              ("-u", base.source("{}"), "--batch", "--disable-coloring"),
              parse_sqlmap, targets_url=True),
)  # fmt: skip
