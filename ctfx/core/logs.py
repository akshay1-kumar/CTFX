"""File logging with secret redaction."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from ctfx.core.paths import ensure_private_dir
from ctfx.core.secrets import redact

# Until setup_logging runs, stay silent instead of using Python's stderr fallback.
logging.getLogger("ctfx").addHandler(logging.NullHandler())


class RedactingFormatter(logging.Formatter):
    """Redacts the finished line, so tracebacks and arguments are covered too."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(log_dir: Path, level: str) -> Path:
    """Send ``ctfx.*`` loggers to a rotating file. Calling it again replaces the handler."""
    log_file = ensure_private_dir(log_dir) / "ctfx.log"
    logger = logging.getLogger("ctfx")
    for old in list(logger.handlers):
        logger.removeHandler(old)
        old.close()
    handler = RotatingFileHandler(
        log_file, maxBytes=5_000_000, backupCount=3, encoding="utf-8", delay=True
    )
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return log_file
