"""Read-only analysis of capture files with TShark. Names are never resolved."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited

_CAPTURES = frozenset({"pcap", "pcapng"})


def parse_protocols(text: str) -> dict[str, Any]:
    if "Protocol Hierarchy Statistics" not in text:
        raise ValueError("no statistics")
    rows = re.findall(r"^( *)(\S+)\s+frames:(\d+) bytes:(\d+)", text, re.M)
    return _limited(
        "protocols",
        [
            {"name": name, "level": len(indent) // 2, "frames": int(frames), "bytes": int(size)}
            for indent, name, frames, size in rows
        ],
    )


def _table(name: str, *columns: str) -> Callable[[str], dict[str, Any]]:
    def parse(text: str) -> dict[str, Any]:
        rows = []
        for line in text.splitlines():
            values = line.split("\t")
            if len(values) != len(columns):
                raise ValueError("unexpected number of columns")
            rows.append({c: v[:2000] for c, v in zip(columns, values, strict=True) if v})
        return _limited(name, rows)

    return parse


def _fields(shown: str, *names: str) -> tuple[str, ...]:
    # escape=y, the default, keeps tabs and newlines inside a value from breaking the table.
    chosen = [part for name in names for part in ("-e", name)]
    return (
        "-n",
        "-T",
        "fields",
        "-E",
        "separator=/t",
        "-E",
        "escape=y",
        *chosen,
        "-Y",
        shown,
        "-r",
    )


def parse_nothing(_text: str) -> dict[str, Any]:
    """For tools that only save files; the runner lists those."""
    return {}


OPERATIONS = (
    Operation("tshark", "http-objects", "Save files sent over HTTP", "local_analysis",
              ("-n", "-q", "--export-objects", "http,objects", "-r"), parse_nothing, _CAPTURES,
              saves_files=True),
    Operation("tshark", "protocols", "Protocol hierarchy", "local_analysis",
              ("-n", "-q", "-z", "io,phs", "-r"), parse_protocols, _CAPTURES),
    Operation("tshark", "dns", "DNS queries", "local_analysis",
              _fields("dns.flags.response == 0", "frame.number", "ip.src", "dns.qry.name"),
              _table("queries", "frame", "source", "name"), _CAPTURES),
    Operation("tshark", "http", "HTTP requests and responses", "local_analysis",
              _fields("http.request or http.response", "frame.number", "http.host",
                      "http.request.method", "http.request.uri", "http.response.code",
                      "http.content_type", "http.server"),
              _table("messages", "frame", "host", "method", "uri", "status", "type", "server"),
              _CAPTURES),
    Operation("tshark", "tls", "Server names in TLS handshakes", "local_analysis",
              _fields("tls.handshake.type == 1", "frame.number", "ip.dst",
                      "tls.handshake.extensions_server_name"),
              _table("handshakes", "frame", "destination", "server_name"), _CAPTURES),
)  # fmt: skip
