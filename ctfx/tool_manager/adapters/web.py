"""Web tools that act on the session's URL: whatweb (recon) and ffuf (content discovery).

These are the only adapters that use the network. They run against the URL of a ``--url`` session,
never a file, and only after the runner has checked the host against ``integrations.gateway`` and
the action against ``permissions.yaml`` (whatweb is ``external_network``, ffuf is ``active_scan``,
both ask for approval). The URL and the wordlist are the only caller-supplied values, and each is
placed inside a single argument, so neither can turn into another option.
"""

from __future__ import annotations

import json
from typing import Any

from ctfx.tool_manager.adapters import base
from ctfx.tool_manager.adapters.base import Operation
from ctfx.tool_manager.adapters.forensics import _limited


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


OPERATIONS = (
    Operation("whatweb", "identify", "Server, title and technologies of a URL", "external_network",
              ("--log-json=-", "--max-threads=4"), parse_whatweb, targets_url=True),
    # FUZZ marks where each word is tried; -s prints only the matched paths.
    Operation("ffuf", "discover", "Find paths under a URL with a wordlist", "active_scan",
              ("-u", base.source("{}/FUZZ"), "-w", base.wordlist("{}"), "-mc",
               "200,204,301,302,307,401,403,405", "-s"),
              parse_ffuf, targets_url=True),
)  # fmt: skip
