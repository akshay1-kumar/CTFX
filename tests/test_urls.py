import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ctfx.core.errors import InputError
from ctfx.detection.urls import fetch, page_metadata, parse_url


@pytest.mark.parametrize(
    "text",
    [
        "", "example.com", "ftp://a/", "file:///etc/passwd", "javascript:alert(1)", "http://",
        "http://a b/", "http://a\n.com/", "http://a\\b/", "http://a:99999/", "http://a:x/",
        "http://[::1/", "http://" + "a" * 9000,
    ],
)  # fmt: skip
def test_invalid_urls(text):
    with pytest.raises(InputError):
        parse_url(text)


@pytest.mark.parametrize(
    ("text", "display"),
    [
        (" https://a.example:8443/x?q=1#f ", "https://a.example:8443/x?q=1#f"),
        ("http://user:pass@10.0.0.1/", "http://10.0.0.1/"),
        ("http://[::1]:80/", "http://[::1]:80/"),
    ],
)
def test_valid_urls_never_show_credentials(text, display):
    assert parse_url(text).display == display


@pytest.fixture
def server():
    """A real HTTP server on loopback."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            location = {"/hop": "/page", "/loop": "/loop", "/away": "http://other.invalid/x"}
            body = b"<title>T</title><form>" if self.path == "/page" else b"\x7fELF" * 100
            self.send_response(302 if self.path in location else 200)
            if self.path in location:
                self.send_header("Location", location[self.path])
            self.send_header("Set-Cookie", "session=1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    seen = []
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()
    httpd.server_close()


def test_fetch_follows_same_host_only(server, tmp_path):
    base, seen = server
    result = fetch(parse_url(base + "/hop"), tmp_path / "a", 10_000, 5)
    assert result.status == 200 and result.cookies == ["session"] and seen == ["/hop", "/page"]
    assert (tmp_path / "a").read_bytes().startswith(b"<title>")
    result = fetch(parse_url(base + "/away"), tmp_path / "b", 10_000, 5)
    assert result.status == 302 and "not followed" in result.notes[0]


def test_fetch_failures(server, tmp_path):
    base, _ = server
    with pytest.raises(InputError, match="redirected more than"):
        fetch(parse_url(base + "/loop"), tmp_path / "a", 10_000, 5)
    with pytest.raises(InputError, match="larger than"):
        fetch(parse_url(base + "/big"), tmp_path / "b", 100, 5)
    with pytest.raises(InputError, match="Could not fetch"):
        fetch(parse_url("http://127.0.0.1:1/"), tmp_path / "c", 100, 5)


def test_page_metadata():
    page = "<title>Shop</title><!-- todo --><form><script src='/a.js'></script></form>"
    assert page_metadata(page) == {
        "title": "Shop", "forms": 1, "scripts": ["/a.js"], "comments": ["todo"],
    }  # fmt: skip
