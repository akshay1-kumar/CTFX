"""Where CTFX keeps its files.

XDG locations are used by default. Setting ``CTFX_HOME`` puts everything under one directory.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ctfx.core.errors import CtfxError


@dataclass(frozen=True)
class AppPaths:
    config_dir: Path
    data_dir: Path
    state_dir: Path

    @property
    def log_dir(self) -> Path:
        return self.state_dir / "logs"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> AppPaths:
        env = os.environ if environ is None else environ
        if home := env.get("CTFX_HOME"):
            root = Path(home).expanduser().absolute()
            return cls(root / "config", root / "data", root / "state")

        def xdg(variable: str, fallback: str) -> Path:
            value = env.get(variable, "")
            # The XDG specification says relative values must be ignored.
            base = Path(value) if os.path.isabs(value) else Path.home() / fallback
            return base / "ctfx"

        return cls(
            xdg("XDG_CONFIG_HOME", ".config"),
            xdg("XDG_DATA_HOME", ".local/share"),
            xdg("XDG_STATE_HOME", ".local/state"),
        )


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` readable only by the user. An existing directory is left as it is."""
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise CtfxError(f"Cannot create directory {path}: {exc.strerror}") from exc
    return path
