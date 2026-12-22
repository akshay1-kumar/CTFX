"""Secret lookup and redaction. Configuration files hold only the *names* of secrets."""

from __future__ import annotations

import os
import re

KEYRING_SERVICE = "ctfx"
REDACTED = "[REDACTED]"

_known: set[str] = set()
_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{30,}"),
    re.compile(r"(?<=Bearer )[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
)


def get_secret(name: str) -> str | None:
    """Look ``name`` up in the environment, then in the system keyring if it is installed."""
    value = os.environ.get(name) or _from_keyring(name)
    if value:
        _known.add(value)
    return value or None


def _from_keyring(name: str) -> str | None:
    try:
        import keyring
        from keyring.errors import KeyringError
    except ImportError:
        return None
    try:
        return keyring.get_password(KEYRING_SERVICE, name)
    except KeyringError:
        return None


def redact(text: str) -> str:
    """Mask every secret looked up so far, and strings shaped like common credentials."""
    for value in sorted(_known, key=len, reverse=True):
        text = text.replace(value, REDACTED)
    for pattern in _PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text
