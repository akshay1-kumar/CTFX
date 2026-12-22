"""Check challenge URLs and, only when asked, make one request."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

import httpx

from ctfx.core.errors import InputError

_MAX_REDIRECTS = 5
_HEADERS = ("server", "x-powered-by", "content-type", "content-disposition", "via")


@dataclass(frozen=True)
class ChallengeUrl:
    original: str
    display: str  # without credentials; the only form that is stored
    parts: SplitResult

    @property
    def host(self) -> str:
        return self.parts.hostname or ""


@dataclass
class Fetched:
    status: int
    headers: dict[str, str]
    cookies: list[str]
    size: int
    notes: list[str] = field(default_factory=list)


def parse_url(text: str) -> ChallengeUrl:
    text = text.strip()
    # urlsplit silently drops newlines and tabs, so look for them first.
    if len(text) > 8192 or re.search(r"[\x00-\x20\x7f\\]", text):
        raise InputError(
            "The URL is too long or contains spaces, backslashes or control characters"
        )
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise InputError(f"Not a valid URL: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise InputError("The URL must start with http:// or https://")
    if not parts.hostname:
        raise InputError("The URL has no host name")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = host if port is None else f"{host}:{port}"
    return ChallengeUrl(text, urlunsplit(parts._replace(netloc=netloc)), parts)


def fetch(url: ChallengeUrl, target: Path, max_bytes: int, timeout: float) -> Fetched:
    """GET the URL into ``target``. Redirects to another host are reported, not followed."""
    notes: list[str] = []
    current = url.original
    deadline = time.monotonic() + timeout
    try:
        with httpx.Client(
            timeout=min(timeout, 30), headers={"User-Agent": "ctfx/5"}, follow_redirects=False
        ) as client:
            for _ in range(_MAX_REDIRECTS + 1):
                with client.stream("GET", current) as response:
                    if response.has_redirect_location:
                        following = urljoin(current, response.headers["location"])
                        next_url = parse_url(following)
                        if next_url.host == url.host:
                            notes.append(f"redirected to {next_url.display}")
                            current = following
                            continue
                        notes.append(f"redirect to another host not followed: {next_url.display}")
                    size = 0
                    with target.open("xb") as out:
                        for chunk in response.iter_bytes():
                            size += len(chunk)
                            if size > max_bytes:
                                raise InputError("The response is larger than max_file_mb")
                            if time.monotonic() > deadline:
                                raise InputError(f"The download took longer than {timeout:.0f} s")
                            out.write(chunk)
                    headers = {k: response.headers[k] for k in _HEADERS if k in response.headers}
                    return Fetched(
                        response.status_code,
                        headers,
                        sorted(set(client.cookies.keys())),
                        size,
                        notes,
                    )
    except (httpx.HTTPError, httpx.InvalidURL, httpx.CookieConflict) as exc:
        raise InputError(f"Could not fetch {url.display}: {type(exc).__name__}") from exc
    raise InputError(f"{url.display} redirected more than {_MAX_REDIRECTS} times")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.forms = 0
        self.scripts: list[str] = []
        self.comments: list[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._in_title = tag == "title"
        self.forms += tag == "form"
        source = dict(attrs).get("src")
        if tag == "script" and source:
            self.scripts.append(source[:300])

    def handle_endtag(self, tag: str) -> None:
        self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data.strip()[:200]

    def handle_comment(self, data: str) -> None:
        self.comments.append(data.strip()[:300])


def page_metadata(html: str) -> dict[str, Any]:
    parser = _PageParser()
    parser.feed(html)
    return {
        "title": parser.title[:200],
        "forms": parser.forms,
        "scripts": parser.scripts[:20],
        "comments": parser.comments[:20],
    }
