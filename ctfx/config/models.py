"""Schemas for the six configuration files. Unknown keys are errors, so typos are caught."""

from __future__ import annotations

import ipaddress
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _check_endpoint(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("must be an http:// or https:// URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("must not contain credentials; use api_key_env")
    return value


Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]*$")]
# Deliberately strict: a pasted API key does not look like a variable name.
SecretName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
Endpoint = Annotated[str, AfterValidator(_check_endpoint)]
Positive = Annotated[int, Field(gt=0)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


# settings.yaml
class InputLimits(StrictModel):
    max_file_mb: Positive
    max_archive_depth: Positive
    max_archive_files: Positive
    max_archive_total_mb: Positive
    max_archive_ratio: Positive


class ExecutionLimits(StrictModel):
    timeout_seconds: Positive
    max_retries: Annotated[int, Field(ge=0, le=10)]
    max_parallel: Annotated[int, Field(gt=0, le=64)]
    max_memory_mb: Positive
    max_output_mb: Positive
    sandbox: bool


class FlagSettings(StrictModel):
    prefixes: list[Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,32}$")]]


class Settings(StrictModel):
    workspace: Path | None
    database: Path | None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"]
    limits: InputLimits
    execution: ExecutionLimits
    flags: FlagSettings


# tools.yaml
class ToolOverride(StrictModel):
    enabled: bool = True
    path: Path | None = None
    timeout_seconds: Positive | None = None


class ToolsConfig(StrictModel):
    tools: dict[Identifier, ToolOverride]


# categories.yaml
class Category(StrictModel):
    name: str
    enabled: bool = True
    tools: list[Identifier] = []  # recommended when the evidence names no better ones


class CategoriesConfig(StrictModel):
    categories: dict[Identifier, Category]


# permissions.yaml
class Permission(StrEnum):
    AUTO = "auto"
    APPROVAL = "approval"
    DENY = "deny"


Guarded = Literal[Permission.APPROVAL, Permission.DENY]


class ActionPermissions(StrictModel):
    """Guarded actions cannot be ``auto``: the type itself rules it out."""

    local_analysis: Permission
    external_network: Guarded
    active_scan: Guarded
    exploitation: Guarded
    intrusive: Guarded
    destructive: Guarded
    privileged: Guarded


class PermissionsConfig(StrictModel):
    actions: ActionPermissions


# integrations.yaml
class Gateway(StrictModel):
    host: str
    port: Annotated[int, Field(ge=1024, le=65535)]
    allow_remote: bool
    token_env: SecretName

    @model_validator(mode="after")
    def _loopback_unless_allowed(self) -> Gateway:
        if not self.allow_remote and not is_loopback(self.host):
            raise ValueError("host must be a loopback address unless allow_remote is true")
        return self


class Application(StrictModel):
    enabled: bool = True
    path: Path | None = None
    endpoint: Endpoint | None = None
    api_key_env: SecretName | None = None


class IntegrationsConfig(StrictModel):
    gateway: Gateway
    applications: dict[Identifier, Application]


# ai.yaml
class AIMode(StrEnum):
    OFF = "off"
    ASSIST = "assist"
    ACTIVE = "active"


class AIPrivacy(StrictModel):
    allow_cloud: bool
    send_raw_files: bool
    redact_secrets: bool


class AIProvider(StrictModel):
    kind: Literal["local", "cloud"]
    endpoint: Endpoint | None = None
    api_key_env: SecretName | None = None
    model: str | None = None

    @model_validator(mode="after")
    def _local_means_loopback(self) -> AIProvider:
        # Otherwise a remote server could be labelled local to get around allow_cloud.
        if self.kind == "local" and (
            self.endpoint is None or not is_loopback(urlsplit(self.endpoint).hostname or "")
        ):
            raise ValueError("a local provider needs a loopback endpoint")
        return self


class AIConfig(StrictModel):
    mode: AIMode
    provider: Identifier
    privacy: AIPrivacy
    providers: dict[Identifier, AIProvider]

    @model_validator(mode="after")
    def _provider_is_usable(self) -> AIConfig:
        chosen = self.providers.get(self.provider)
        if chosen is None:
            raise ValueError("provider is not listed under providers")
        if self.mode is not AIMode.OFF:
            if chosen.kind == "cloud" and not self.privacy.allow_cloud:
                raise ValueError("a cloud provider needs privacy.allow_cloud: true")
            if not chosen.model:
                raise ValueError("the selected provider has no model configured")
        return self
