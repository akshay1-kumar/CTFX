"""The tool catalogue."""

from __future__ import annotations

import re
from functools import cache
from importlib.resources import files
from typing import Annotated, Literal

import yaml
from pydantic import AfterValidator, Field, TypeAdapter, model_validator

from ctfx.config.models import ActionPermissions, Identifier, SecretName, StrictModel

DEFAULT_PATTERN = r"(\d+(?:\.\d+)+)"
Integration = Literal["cli", "python", "rest", "websocket", "extension", "gui"]


def _one_group(value: str) -> str:
    if re.compile(value).groups != 1:
        raise ValueError("pattern needs exactly one group")
    return value


def _known_action(value: str) -> str:
    if value not in ActionPermissions.model_fields:
        raise ValueError("not an action in permissions.yaml")
    return value


Pattern = Annotated[str, AfterValidator(_one_group)]
Action = Annotated[str, AfterValidator(_known_action)]


class PythonPackage(StrictModel):
    dist: str
    module: Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_.]*$")]


class VersionFile(StrictModel):
    path: str  # relative to the program's folder
    pattern: Pattern


class Tool(StrictModel):
    id: Identifier = ""
    name: str
    categories: Annotated[list[Identifier], Field(min_length=1)]
    action: Action
    via: Annotated[list[Integration], Field(min_length=1)]
    does: Annotated[list[str], Field(min_length=1)]
    bin: list[str] = []
    also: list[str] = []
    paths: list[str] = []
    python: list[PythonPackage] = []
    probe: list[str] | Literal[False] = ["--version"]
    pattern: Pattern = DEFAULT_PATTERN
    plain: bool = False
    any_exit: bool = False
    identity: str | None = None
    untested: bool = False
    version_file: VersionFile | None = None
    min: Annotated[str, Field(pattern=r"^\d+(\.\d+)*$")] | None = None
    requires: list[str] = []
    secret: SecretName | None = None
    privileges: str | None = None
    limitation: str | None = None
    apt: str | None = None
    pipx: str | None = None
    gem: str | None = None
    url: Annotated[str, Field(pattern=r"^https://")] | None = None
    note: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Tool:
        if bool(self.python) == bool(self.bin):
            raise ValueError("give either bin or python")
        if not (self.apt or self.pipx or self.gem or self.url):
            raise ValueError("no installation advice")
        return self

    def install_advice(self) -> list[str]:
        """What the user can do to install it. CTFX only ever displays this."""
        lines = []
        if self.apt:
            lines.append(f"sudo apt install {self.apt}")
        if self.pipx:
            lines.append(f"pipx install {self.pipx}")
        if self.gem:
            lines.append(f"gem install --user-install {self.gem}")
        if self.url:
            lines.append(f"See {self.url}")
        return lines


@cache
def load_catalog() -> dict[str, Tool]:
    text = (files("ctfx.tool_manager") / "catalog.yaml").read_text(encoding="utf-8")
    raw = {key: value | {"id": key} for key, value in yaml.safe_load(text).items()}
    return TypeAdapter(dict[str, Tool]).validate_python(raw)
