"""Load configuration: packaged defaults, then the user's files, then environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from ctfx.config.models import (
    AIConfig,
    CategoriesConfig,
    IntegrationsConfig,
    PermissionsConfig,
    Settings,
    ToolsConfig,
)
from ctfx.core.errors import ConfigError
from ctfx.core.paths import AppPaths, ensure_private_dir

CONFIG_FILES: dict[str, type[BaseModel]] = {
    "settings": Settings,
    "tools": ToolsConfig,
    "categories": CategoriesConfig,
    "permissions": PermissionsConfig,
    "integrations": IntegrationsConfig,
    "ai": AIConfig,
}
ENV_PREFIX = "CTFX__"


@dataclass(frozen=True)
class AppConfig:
    settings: Settings
    tools: ToolsConfig
    categories: CategoriesConfig
    permissions: PermissionsConfig
    integrations: IntegrationsConfig
    ai: AIConfig
    paths: AppPaths
    user_files: tuple[Path, ...]

    @property
    def workspace(self) -> Path:
        return _resolve(self.settings.workspace, self.paths.data_dir / "workspace")

    @property
    def database(self) -> Path:
        return _resolve(self.settings.database, self.paths.data_dir / "ctfx.db")


def _resolve(value: Path | None, default: Path) -> Path:
    return value.expanduser().absolute() if value else default


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys silently; for permissions that is a trap."""


def _unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    seen = set()
    for key_node, _ in node.value:
        if key_node.value in seen and isinstance(key_node, yaml.ScalarNode):
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key_node.value!r}", key_node.start_mark
            )
        if isinstance(key_node, yaml.ScalarNode):
            seen.add(key_node.value)
    loader.flatten_mapping(node)
    return loader.construct_mapping(node, deep=True)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _parse(text: str, source: str) -> Any:
    try:
        # _UniqueKeyLoader derives from SafeLoader, so no objects can be constructed.
        return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        # The full YAML error quotes the file, which could show a pasted secret.
        problem = getattr(exc, "problem", None) or "invalid syntax"
        raise ConfigError(f"{source}: YAML error{where}: {problem}") from None


def _parse_mapping(text: str, source: str) -> dict[str, Any]:
    data = _parse(text, source)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: expected key: value settings at the top level")
    return data


def _merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Merge mappings key by key. Lists and single values are replaced whole."""
    merged = dict(base)
    for key, value in override.items():
        current = merged.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            merged[key] = _merge(current, value)
        else:
            merged[key] = value
    return merged


def _env_overrides(environ: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    """``CTFX__SETTINGS__LIMITS__MAX_FILE_MB=10`` sets ``limits.max_file_mb`` in settings."""
    result: dict[str, dict[str, Any]] = {}
    for variable in sorted(environ):
        if not variable.startswith(ENV_PREFIX):
            continue
        name, *keys = variable[len(ENV_PREFIX) :].lower().split("__")
        if name not in CONFIG_FILES or not keys or not all(keys):
            raise ConfigError(f"{variable}: expected {ENV_PREFIX}<FILE>__<KEY>")
        nested: Any = _parse(environ[variable], variable)
        for key in reversed(keys):
            nested = {key: nested}
        result[name] = _merge(result.get(name, {}), nested)
    return result


def default_text(name: str) -> str:
    return (files("ctfx.config") / f"{name}.yaml").read_text(encoding="utf-8")


def load_config(paths: AppPaths, environ: Mapping[str, str] | None = None) -> AppConfig:
    overrides = _env_overrides(os.environ if environ is None else environ)
    loaded: dict[str, Any] = {}
    user_files = []
    for name, model in CONFIG_FILES.items():
        data = _parse_mapping(default_text(name), f"built-in {name}.yaml")
        user_file = paths.config_dir / f"{name}.yaml"
        try:
            user_text = user_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            pass
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"Cannot read {user_file}: {type(exc).__name__}") from exc
        else:
            data = _merge(data, _parse_mapping(user_text, str(user_file)))
            user_files.append(user_file)
        data = _merge(data, overrides.get(name, {}))
        try:
            loaded[name] = model.model_validate(data)
        except ValidationError as exc:
            raise ConfigError(_describe(name, exc)) from None
    return AppConfig(**loaded, paths=paths, user_files=tuple(user_files))


def _describe(name: str, exc: ValidationError) -> str:
    """List the problems without the rejected values, since one could be a pasted secret."""
    lines = [f"{name}.yaml is not valid:"]
    for error in exc.errors(include_input=False, include_url=False, include_context=False):
        location = ".".join(str(part) for part in error["loc"]) or "(file)"
        lines.append(f"  {location}: {error['msg']}")
    return "\n".join(lines)


def init_user_config(paths: AppPaths) -> tuple[list[Path], list[Path]]:
    """Write commented-out templates. Existing files are never touched.

    Everything is commented out so that later changes to the defaults still take effect.
    Returns the files created and the files that already existed.
    """
    ensure_private_dir(paths.config_dir)
    created, kept = [], []
    for name in CONFIG_FILES:
        target = paths.config_dir / f"{name}.yaml"
        lines = [f"# {line}".rstrip() for line in default_text(name).splitlines()]
        header = "# Uncomment a setting, with its parent keys, to override the default.\n#\n"
        try:
            with target.open("x", encoding="utf-8") as handle:
                handle.write(header + "\n".join(lines) + "\n")
        except FileExistsError:
            kept.append(target)
        except OSError as exc:
            raise ConfigError(f"Cannot write {target}: {exc.strerror}") from exc
        else:
            created.append(target)
    return created, kept
