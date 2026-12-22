"""The ``ctfx`` command."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from rich.panel import Panel
from rich.progress import Progress
from rich.table import Table
from typer.core import TyperGroup

from ctfx import __version__
from ctfx.cli.console import err, out, safe
from ctfx.cli.doctor import Status, run_checks
from ctfx.config import CONFIG_FILES, AppConfig, init_user_config, load_config
from ctfx.core.errors import CtfxError, InputError
from ctfx.core.logs import setup_logging
from ctfx.core.paths import AppPaths
from ctfx.database import Database, SessionStore
from ctfx.database.models import AnalysisSession, Evidence
from ctfx.detection.intake import IntakeManager, Item
from ctfx.tool_manager import ToolManager, ToolReport, ToolStatus

log = logging.getLogger("ctfx.cli")


class CtfxGroup(TyperGroup):
    """Turns expected errors into one message and an exit code."""

    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except CtfxError as exc:
            log.error("%s", exc)
            err.print(f"[bold red]Error:[/] {safe(exc)}", soft_wrap=True)
            raise typer.Exit(exc.exit_code) from exc


app = typer.Typer(
    cls=CtfxGroup,
    help="CTFX: AI-optional CTF analysis and automation.",
    invoke_without_command=True,
    pretty_exceptions_show_locals=False,  # locals could contain secrets
)
config_app = typer.Typer(help="Show, check and create configuration.", no_args_is_help=True)
sessions_app = typer.Typer(help="List and inspect sessions.", invoke_without_command=True)
tools_app = typer.Typer(help="Find security tools and check them.", invoke_without_command=True)
app.add_typer(config_app, name="config")
app.add_typer(tools_app, name="tools")
app.add_typer(sessions_app, name="sessions")

ConfigName = StrEnum("ConfigName", {name: name for name in CONFIG_FILES})
JsonOption = Annotated[bool, typer.Option("--json", help="Print JSON.")]


def _load() -> AppConfig:
    paths = AppPaths.from_env()
    config = load_config(paths)
    setup_logging(paths.log_dir, config.settings.log_level)
    return config


@contextmanager
def _store(config: AppConfig) -> Iterator[SessionStore]:
    database = Database(config.database)
    try:
        yield SessionStore(database)
    finally:
        database.close()


def _print_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


def _version(value: bool) -> None:
    if value:
        typer.echo(f"ctfx {__version__}")
        raise typer.Exit


@app.callback()
def root(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    if ctx.invoked_subcommand is not None:
        return
    config = _load()
    with _store(config) as store:
        count = store.count()
    enabled = sum(c.enabled for c in config.categories.categories.values())
    grid = Table.grid(padding=(0, 2))
    grid.add_row("Workspace", safe(config.workspace))
    grid.add_row("Sessions", str(count))
    grid.add_row("Categories", f"{enabled} enabled")
    grid.add_row("AI", str(config.ai.mode))
    out.print(Panel(grid, title=f"CTFX {__version__}", expand=False))
    out.print("Run [bold]ctfx --help[/] for commands, or [bold]ctfx doctor[/] to check the setup.")


@app.command()
def doctor(as_json: JsonOption = False) -> None:
    """Check that CTFX itself is set up correctly."""
    checks = run_checks(AppPaths.from_env())
    if as_json:
        _print_json([asdict(check) for check in checks])
    else:
        colours = {Status.OK: "green", Status.WARN: "yellow", Status.FAIL: "red"}
        table = Table("Check", "Status", "Detail", title="CTFX doctor")
        for check in checks:
            colour = colours[check.status]
            table.add_row(check.name, f"[{colour}]{check.status.upper()}[/]", safe(check.detail))
        out.print(table)
    if any(check.status is Status.FAIL for check in checks):
        raise typer.Exit(1)


@app.command()
def analyze(
    file: Annotated[Path | None, typer.Option("--file", "-f", help="File or archive.")] = None,
    directory: Annotated[Path | None, typer.Option("--dir", "-d", help="Directory.")] = None,
    url: Annotated[str | None, typer.Option("--url", "-u", help="Challenge URL.")] = None,
    description: Annotated[str, typer.Option(help="Challenge description.")] = "",
    description_file: Annotated[
        Path | None, typer.Option(help="Read the description from a file.")
    ] = None,
    fetch: Annotated[
        bool, typer.Option("--fetch", help="With --url: send one GET request to it.")
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """Identify a challenge's files and category. Nothing is executed.

    Without --fetch, no network request is made.
    """
    if sum(value is not None for value in (file, directory, url)) != 1:
        raise typer.BadParameter("give exactly one of --file, --dir or --url")
    if fetch and url is None:
        raise typer.BadParameter("--fetch needs --url")
    if description_file:
        if description:
            raise typer.BadParameter("give --description or --description-file, not both")
        try:
            description = description_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise InputError(f"Cannot read {description_file}: {exc.strerror}") from exc
    config = _load()
    with _store(config) as store, err.status("Identifying..."):
        manager = IntakeManager(config, store)
        if file is not None:
            result = manager.file(file, description)
        elif directory is not None:
            result = manager.directory(directory, description)
        else:
            result = manager.url(url or "", description, fetch)
    assert result.classification is not None  # noqa: S101 - always set on success
    classification = result.classification.as_dict()
    tools = ToolManager(config)
    missing = [t for t in classification["recommended_tools"] if not tools.installed(t)]
    classification["missing_tools"] = missing
    if as_json:
        _print_json(
            {
                "session": result.session.id,
                **classification,
                "url": result.url,
                "files": [_file_dict(item) for item in result.items],
                "notes": result.notes,
            }
        )
        return
    _print_files(result.items)
    if result.url:
        for key, value in result.url.items():
            if value not in ("", [], {}):
                out.print(f"[bold]{key}[/]: {safe(value)}", soft_wrap=True)
    _print_classification(classification)
    for note in result.notes[:20]:
        out.print(f"[yellow]Note:[/] {safe(note)}", soft_wrap=True)
    if len(result.notes) > 20:
        out.print(f"[yellow]...and {len(result.notes) - 20} more notes (see --json)[/]")
    out.print(f"\nSession [bold]{result.session.id}[/]")


def _file_dict(item: Item | Evidence) -> dict[str, Any]:
    return {
        "name": item.name,
        "file_type": item.file_type,
        "mime": item.mime,
        "size": item.size,
        "sha256": item.sha256,
        "kind": item.kind,
        "parent": item.parent,
        "metadata": item.meta,
    }


def _print_files(items: Sequence[Item | Evidence], limit: int = 40) -> None:
    if not items:
        return
    table = Table("File", "Type", "Size", "Details", title=f"Files ({len(items)})")
    for item in items[:limit]:
        meta = {k: v for k, v in (item.meta or {}).items() if v not in (None, False, "", [])}
        details = ", ".join(k if v is True else f"{k}={v}" for k, v in meta.items())
        table.add_row(safe(item.name), item.file_type, f"{item.size:,}", safe(details[:160]))
    out.print(table)
    if len(items) > limit:
        out.print(f"...and {len(items) - limit} more files (see --json)")


def _print_classification(data: dict[str, Any]) -> None:
    grid = Table.grid(padding=(0, 2))
    if data["confidence"]:
        grid.add_row("Category", f"[bold green]{data['category']}[/]  score {data['confidence']}")
    else:
        grid.add_row("Category", "[yellow]unknown[/]: too little evidence")
    if data["secondary_categories"]:
        also = (f"{name} {data['scores'][name]}" for name in data["secondary_categories"])
        grid.add_row("Also", ", ".join(also))
    if data["recommended_tools"]:
        missing = data.get("missing_tools", [])
        names = (
            f"[dim]{tool} (missing)[/]" if tool in missing else tool
            for tool in data["recommended_tools"]
        )
        grid.add_row("Tools", ", ".join(names))
    for signal in data["evidence"][:8]:
        reason = f"{signal['category']} +{signal['weight']:.2f}  {signal['reason']}"
        grid.add_row("Because", safe(f"{reason}  ({signal['source'][:60]})"))
    out.print(Panel(grid, title="Classification", expand=False))


_STATUS_STYLE = {
    ToolStatus.AVAILABLE: "green",
    ToolStatus.PARTIALLY_SUPPORTED: "cyan",
    ToolStatus.MISSING: "dim",
}


@tools_app.callback()
def tools(
    ctx: typer.Context,
    category: Annotated[str | None, typer.Option("--category", "-c", help="Only these.")] = None,
    missing: Annotated[bool, typer.Option("--missing", help="Only tools not found.")] = False,
    quick: Annotated[
        bool, typer.Option("--quick", help="Only look for files; do not start any tool.")
    ] = False,
    as_json: JsonOption = False,
) -> None:
    """Without a subcommand: list the tools with their status.

    Tools are started only to report their version, without network access where possible.
    """
    if ctx.invoked_subcommand is not None:
        return
    config = _load()
    if category is not None and category not in config.categories.categories:
        names = ", ".join(config.categories.categories)
        raise typer.BadParameter(f"unknown category; choose from {names}")
    manager = ToolManager(config)
    selected = manager.select(category)
    with Progress(console=err, transient=True) as progress:
        task = progress.add_task("Checking tools", total=len(selected))
        reports = manager.check_all(selected, not quick, lambda: progress.advance(task))
    if missing:
        reports = [r for r in reports if r.status is ToolStatus.MISSING]
    if as_json:
        _print_json([report.as_dict() for report in reports])
        return
    table = Table("Tool", "Status", "Version", "Permission", "Detail", title="Security tools")
    for report in reports:
        style = _STATUS_STYLE.get(report.status, "yellow")
        detail = report.detail or ("; ".join(report.install) if not report.path else "")
        table.add_row(
            report.id, f"[{style}]{report.status}[/]", safe(report.version or "-"),
            report.action, safe(detail),
        )  # fmt: skip
    out.print(table)
    counts = {s: sum(r.status is s for r in reports) for s in ToolStatus}
    out.print(", ".join(f"{count} {status}" for status, count in counts.items() if count))


@tools_app.command("show")
def tools_show(tool_id: str, as_json: JsonOption = False) -> None:
    """Check one tool and show everything known about it."""
    manager = ToolManager(_load())
    report: ToolReport = manager.check(manager.get(tool_id))
    data = report.as_dict()
    if as_json:
        _print_json(data)
        return
    grid = Table.grid(padding=(0, 2))
    for key, value in data.items():
        if key == "operational":
            value = {True: "yes", False: "no", None: "not checked"}[value]
        if value:
            grid.add_row(key, safe(", ".join(value) if isinstance(value, list) else value))
    out.print(Panel(grid, title=report.name, expand=False))


@config_app.command("show")
def config_show(
    name: Annotated[ConfigName | None, typer.Argument(help="Only this file.")] = None,
) -> None:
    """Print the effective configuration."""
    config = _load()
    names = [name.value] if name else list(CONFIG_FILES)
    for item in names:
        data = getattr(config, item).model_dump(mode="json")
        typer.echo(f"# {item}.yaml\n{yaml.safe_dump(data, sort_keys=False)}")


@config_app.command("path")
def config_path() -> None:
    """Show where CTFX keeps its files."""
    config = _load()
    for label, path in (
        ("config", config.paths.config_dir),
        ("workspace", config.workspace),
        ("database", config.database),
        ("logs", config.paths.log_dir),
    ):
        typer.echo(f"{label}: {path}")


@config_app.command("validate")
def config_validate() -> None:
    """Check the configuration and list the user files in effect."""
    config = _load()
    out.print("[green]Configuration is valid.[/]")
    for path in config.user_files:
        out.print(f"  {safe(path)}", soft_wrap=True)


@config_app.command("init")
def config_init() -> None:
    """Create commented-out config templates. Existing files are kept."""
    created, kept = init_user_config(AppPaths.from_env())
    for path in created:
        out.print(f"[green]created[/] {safe(path)}", soft_wrap=True)
    for path in kept:
        out.print(f"[yellow]kept[/]    {safe(path)}", soft_wrap=True)


def _as_dict(record: AnalysisSession) -> dict[str, Any]:
    return {
        "id": record.id,
        "status": record.status,
        "mode": record.mode,
        "target_kind": record.target_kind,
        "target": record.target,
        "description": record.description,
        "created_at": record.created_at.isoformat(),
        "updated_at": record.updated_at.isoformat(),
    }


@sessions_app.callback()
def sessions(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option(min=1, max=1000, help="How many to list.")] = 20,
    as_json: JsonOption = False,
) -> None:
    if ctx.invoked_subcommand is not None:
        return
    with _store(_load()) as store:
        records = store.list(limit)
    if as_json:
        _print_json([_as_dict(record) for record in records])
        return
    if not records:
        out.print("No sessions yet.")
        return
    table = Table("ID", "Created (UTC)", "Status", "Mode", "Target", title="Sessions")
    for record in records:
        table.add_row(
            record.id,
            f"{record.created_at:%Y-%m-%d %H:%M}",
            record.status,
            record.mode,
            safe(record.target),
        )
    out.print(table)


@sessions_app.command("show")
def sessions_show(session_id: str, as_json: JsonOption = False) -> None:
    """Show one session and its history. A unique beginning of the ID is enough."""
    with _store(_load()) as store:
        record = store.get(session_id)
        events = store.audit_events(record.id)
        files = store.evidence(record.id)
        classification = store.classification(record.id)
    data = _as_dict(record)
    if as_json:
        data["classification"] = classification
        data["files"] = [_file_dict(item) for item in files]
        data["history"] = [
            {"time": e.created_at.isoformat(), "event": e.event, "detail": e.detail} for e in events
        ]
        _print_json(data)
        return
    grid = Table.grid(padding=(0, 2))
    for key, value in data.items():
        grid.add_row(key, safe(value))
    out.print(Panel(grid, title="Session", expand=False))
    _print_files(files)
    if classification:
        _print_classification(classification)
    for entry in events:
        detail = safe(json.dumps(entry.detail)) if entry.detail else ""
        out.print(f"{entry.created_at:%Y-%m-%d %H:%M:%S}  {safe(entry.event)}  {detail}")


def main() -> None:
    app()
