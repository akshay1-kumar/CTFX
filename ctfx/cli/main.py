"""The ``ctfx`` command."""

from __future__ import annotations

import json
import logging
import sys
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
from ctfx.automation.approval import ApprovalRequest
from ctfx.automation.engine import Engine, Step
from ctfx.automation.runner import Runner
from ctfx.cli.console import err, out, safe
from ctfx.cli.doctor import Status, run_checks
from ctfx.config import CONFIG_FILES, AppConfig, init_user_config, load_config
from ctfx.core.errors import CtfxError, InputError
from ctfx.core.logs import setup_logging
from ctfx.core.paths import AppPaths
from ctfx.database import Database, SessionStore
from ctfx.database.models import (
    AnalysisSession,
    AutomationMode,
    Evidence,
    Execution,
    ExecutionStatus,
    Verification,
)
from ctfx.detection.intake import IntakeManager
from ctfx.evaluation import evaluate, load_manifest
from ctfx.reports import collect, render
from ctfx.scaffold import pwntools_template
from ctfx.tool_manager import ToolManager, ToolReport, ToolStatus
from ctfx.tool_manager.adapters import operations_for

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

ConfigName = StrEnum("ConfigName", {name: name for name in CONFIG_FILES})  # type: ignore[misc]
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
    mode: Annotated[
        AutomationMode | None,
        typer.Option("--mode", help="Also analyse: semi asks, full does not."),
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
        stored = store.evidence(result.session.id)
    assert result.classification is not None  # noqa: S101 - always set on success
    classification = result.classification.as_dict()
    tools = ToolManager(config)
    missing = [t for t in classification["recommended_tools"] if not tools.installed(t)]
    classification["missing_tools"] = missing
    if mode and as_json:
        _print_json(_analyse(config, result.session.id, mode, None, quiet=True))
        return
    if as_json:
        _print_json(
            {
                "session": result.session.id,
                **classification,
                "url": result.url,
                "files": [_file_dict(item) for item in stored],
                "notes": result.notes,
            }
        )
        return
    _print_files(stored)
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
    if mode:
        _analyse(config, result.session.id, mode, None)


def _choose(step: Step) -> bool:
    err.print(f"\n[bold]{step.tool} {step.operation}[/] on {safe(step.evidence.name)}")
    err.print(f"  Why: {safe(step.reason)}. It only reads the file, inside the sandbox.")
    return typer.confirm("Run it?", default=True, err=True)


def _analyse(
    config: AppConfig,
    session_id: str,
    mode: AutomationMode,
    rules: Path | None,
    quiet: bool = False,
) -> dict[str, Any]:
    """Run the engine and return the report data."""
    interactive = sys.stdin.isatty()
    semi = mode is AutomationMode.SEMI
    with _store(config) as store:
        session_id = store.get(session_id).id
        # Full mode never asks: whatever needs approval is recorded and left out.
        runner = (
            Runner(config, store, ToolManager(config), _ask)
            if semi and interactive
            else Runner(config, store, ToolManager(config))
        )
        engine = Engine(config, store, runner)
        if semi and not interactive:
            plan = engine.plan(session_id, rules)
            if not quiet:
                out.print("No terminal to ask on, so nothing was run. Proposed steps:")
                for step in plan:
                    name = safe(step.evidence.name)
                    out.print(f"  {step.tool} {step.operation} on {name}: {step.reason}")
            data = collect(store, session_id)
            data["proposed_steps"] = [
                {"tool": s.tool, "operation": s.operation, "file": s.evidence.id, "why": s.reason}
                for s in plan
            ]
            return data
        if semi:
            summary = engine.run(session_id, mode, _choose, rules)
        else:
            with err.status("Analysing...") as status:
                summary = engine.run(
                    session_id, mode, None, rules, lambda text: status.update(safe(text))
                )
        data = collect(store, session_id)
        data["skipped"] = summary.skipped
    if quiet:
        return data
    failed = len(data["errors"])
    out.print(f"\nRan {len(summary.done)} step(s), {failed} failed, {summary.declined} declined.")
    for note in summary.skipped[:20]:
        out.print(f"[yellow]Skipped:[/] {safe(note)}", soft_wrap=True)
    for finding in data["unverified_observations"]:
        text = f"{finding['title']}: {finding['description'][:200]}"
        out.print(f"[cyan]Observation[/] {safe(text)}", soft_wrap=True)
    for flag in data["flag_candidates"][:20]:
        text = f"{flag['value']}  ({flag['found_by']}, confidence {flag['confidence']})"
        out.print(f"[bold magenta]Flag candidate[/] {safe(text)}", soft_wrap=True)
    if not data["flag_candidates"]:
        out.print("No flag candidates.")
    out.print(f"Report: ctfx report {session_id}")
    return data


@app.command("resume")
def resume(
    session_id: str,
    mode: Annotated[AutomationMode | None, typer.Option("--mode", help="semi or full.")] = None,
    rules: Annotated[Path | None, typer.Option("--rules", help="Also match YARA rules.")] = None,
    as_json: JsonOption = False,
) -> None:
    """Analyse a session, or continue one that was stopped. Earlier results are reused."""
    config = _load()
    if mode is None:
        with _store(config) as store:
            mode = store.get(session_id).mode
    data = _analyse(config, session_id, mode, rules, quiet=as_json)
    if as_json:
        _print_json(data)


class ReportFormat(StrEnum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


@app.command("report")
def report(
    session_id: str,
    report_format: Annotated[ReportFormat, typer.Option("--format")] = ReportFormat.MARKDOWN,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="New file.")] = None,
) -> None:
    """Print the report of a session, or write it to a new file."""
    with _store(_load()) as store:
        text = render(collect(store, session_id), report_format)
    if output is None:
        # Not through Rich: this is meant to be redirected.
        typer.echo(text, nl=False)
        return
    try:
        with output.open("x", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        raise InputError(f"Cannot write {output}: {exc.strerror}") from exc
    out.print(f"Wrote {safe(output)}", soft_wrap=True)


@app.command("evaluate")
def evaluate_command(
    manifest: Annotated[Path, typer.Argument(help="YAML file with labelled challenges.")],
    description: Annotated[
        bool, typer.Option("--description/--no-description", help="Use the challenge text.")
    ] = True,
    tools: Annotated[bool, typer.Option("--tools/--no-tools", help="Also run tools.")] = True,
    as_json: JsonOption = False,
) -> None:
    """Measure classification, flags and tools against labelled challenges."""
    config = _load()
    data = evaluate(config, load_manifest(manifest), manifest.parent, description, tools)
    if as_json:
        _print_json(data)
        return
    found = data["classification"]
    out.print(f"[bold]{safe(data['name'])}[/]: {found['correct']} of {found['cases']} correct")
    for case in data["cases"]:
        good = case["predicted"] == case["expected"]
        text = f"{case['id']}: expected {case['expected']}, got {case['predicted']}"
        colour = "green" if good else "red"
        out.print(f"  [{colour}]{safe(text)}[/] ({case['confidence']}) {safe(case['error'])}")
    shown = {key: data[key] for key in ("classification", "flags", "tools") if data[key]}
    out.print(safe(yaml.safe_dump(shown, sort_keys=False)))


@app.command("verify")
def verify(
    session_id: str,
    kind: Annotated[str, typer.Argument(help="finding or flag")],
    number: int,
    verdict: Annotated[Verification, typer.Argument(help="Your verdict.")],
) -> None:
    """Record your own verdict on a finding or a flag candidate."""
    if kind not in ("finding", "flag"):
        raise typer.BadParameter("give finding or flag")
    with _store(_load()) as store:
        store.verify(session_id, kind, number, verdict)
    out.print(f"{kind} {number}: {verdict}")


def _ask(request: ApprovalRequest) -> bool:
    """Put the exact command to the user. Without a terminal the answer is no."""
    if not sys.stdin.isatty():
        return False
    err.print(f"[bold]{request.tool} {request.operation}[/] needs approval: {request.action}")
    err.print(f"  {safe(' '.join(request.argv))}", soft_wrap=True)
    return typer.confirm("Run this command?", default=False, err=True)


@app.command("run")
def run_tool(
    session_id: Annotated[str, typer.Argument(help="Session, or the beginning of its ID.")],
    tool: Annotated[str, typer.Argument(help="A tool with operations.")],
    operation: Annotated[str | None, typer.Option("--op", help="See `ctfx tools show`.")] = None,
    file: Annotated[int | None, typer.Option("--file", "-f", help="File number.")] = None,
    rules: Annotated[Path | None, typer.Option("--rules", help="YARA rules file.")] = None,
    offset: Annotated[
        int | None, typer.Option("--offset", min=0, help="Start sector of a partition, for fls.")
    ] = None,
    wordlist: Annotated[
        Path | None, typer.Option("--wordlist", help="Wordlist file, for cracking.")
    ] = None,
    fmt: Annotated[
        str | None, typer.Option("--format", help="Hash format for john, e.g. raw-md5.")
    ] = None,
    plugin: Annotated[
        str | None, typer.Option("--plugin", help="Volatility 3 plugin, e.g. windows.pslist.")
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Ignore an earlier result.")] = False,
    as_json: JsonOption = False,
) -> None:
    """Run a tool on a file of a session, inside a sandbox."""
    if fmt is not None and plugin is not None:
        raise typer.BadParameter("give --format or --plugin, not both")
    config = _load()
    with _store(config) as store:
        runner = Runner(config, store, ToolManager(config), _ask)
        record, reused = runner.run(
            session_id,
            tool,
            operation,
            file,
            force,
            rules,
            offset,
            wordlist=wordlist,
            variant=fmt or plugin,
        )
    folder = config.workspace / record.session_id / (record.output_dir or "")
    if as_json:
        _print_json(_run_dict(record) | {"reused": reused, "output": str(folder)})
    else:
        colour = "green" if record.status is ExecutionStatus.SUCCEEDED else "red"
        note = " (earlier result; --force runs it again)" if reused else ""
        out.print(f"[bold]{record.tool} {record.operation}[/] [{colour}]{record.status}[/]{note}")
        if record.error:
            out.print(safe(record.error), soft_wrap=True)
        if record.result:
            text = yaml.safe_dump(record.result, sort_keys=False, allow_unicode=True, width=1000)
            lines = text.splitlines()
            out.print(safe("\n".join(lines[:60])), soft_wrap=True)
            if len(lines) > 60:
                out.print(f"[yellow]...{len(lines) - 60} more lines (see --json)[/]")
        out.print(f"Full output: {safe(folder)}", soft_wrap=True)
    if record.status is not ExecutionStatus.SUCCEEDED:
        raise typer.Exit(1)


@app.command("template")
def template(
    session_id: Annotated[str, typer.Argument(help="Session, or the beginning of its ID.")],
    file: Annotated[
        int | None, typer.Option("--file", "-f", help="File number of the ELF.")
    ] = None,
    host: Annotated[
        str | None, typer.Option("--host", help="Remote host, for the REMOTE stub.")
    ] = None,
    port: Annotated[
        int | None, typer.Option("--port", min=1, max=65535, help="Remote port.")
    ] = None,
    libc: Annotated[
        str | None, typer.Option("--libc", help="Path to a libc to load as well.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write here, else stdout.")
    ] = None,
) -> None:
    """Generate a pwntools exploit skeleton from an ELF's detected properties."""
    with _store(_load()) as store:
        session = store.get(session_id)
        files = store.evidence(session.id)
    if file is not None:
        chosen = next((item for item in files if item.id == file), None)
        if chosen is None:
            raise typer.BadParameter(f"session {session.id} has no file number {file}")
        if chosen.file_type != "elf":
            raise typer.BadParameter(f"file {file} is {chosen.file_type}, not an elf")
    else:
        elves = [item for item in files if item.file_type == "elf"]
        if not elves:
            raise typer.BadParameter("the session has no ELF; add one or pass --file")
        if len(elves) > 1:
            numbers = ", ".join(str(item.id) for item in elves)
            raise typer.BadParameter(f"several ELFs ({numbers}); choose one with --file")
        chosen = elves[0]
    script = pwntools_template(
        chosen.meta or {},
        chosen.name or f"file{chosen.id}",
        host=host,
        port=port,
        libc=libc,
        stored_path=str(_load().workspace / session.id / chosen.path),
    )
    if output is not None:
        output.write_text(script)
        output.chmod(0o755)
        out.print(f"Wrote {safe(output)}")
    else:
        typer.echo(script)


def _run_dict(record: Execution) -> dict[str, Any]:
    return {
        "id": record.id,
        "tool": record.tool,
        "operation": record.operation,
        "status": record.status,
        "action": record.action,
        "file": record.evidence_id,
        "argv": record.argv,
        "exit_code": record.exit_code,
        "error": record.error,
        "started_at": record.started_at and record.started_at.isoformat(),
        "finished_at": record.finished_at and record.finished_at.isoformat(),
        "result": record.result,
    }


def _file_dict(item: Evidence) -> dict[str, Any]:
    return {
        "number": item.id,
        "name": item.name,
        "file_type": item.file_type,
        "mime": item.mime,
        "size": item.size,
        "sha256": item.sha256,
        "kind": item.kind,
        "parent": item.parent,
        "metadata": item.meta,
    }


def _print_files(items: Sequence[Evidence], limit: int = 40) -> None:
    if not items:
        return
    table = Table("No.", "File", "Type", "Size", "Details", title=f"Files ({len(items)})")
    for item in items[:limit]:
        meta = {k: v for k, v in (item.meta or {}).items() if v not in (None, False, "", [])}
        details = ", ".join(k if v is True else f"{k}={v}" for k, v in meta.items())
        number = str(item.id)
        size = f"{item.size:,}"
        table.add_row(number, safe(item.name), item.file_type, size, safe(details[:160]))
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
    data["operations"] = [f"{op.name} ({op.summary})" for op in operations_for(tool_id)]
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
        runs = store.executions(record.id)
        classification = store.classification(record.id)
    data = _as_dict(record)
    if as_json:
        data["classification"] = classification
        data["files"] = [_file_dict(item) for item in files]
        data["runs"] = [_run_dict(item) for item in runs]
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
    for item in runs:
        out.print(
            f"Run {item.id}: {item.tool} {item.operation} on file {item.evidence_id}: {item.status}"
        )
    for entry in events:
        detail = safe(json.dumps(entry.detail)) if entry.detail else ""
        out.print(f"{entry.created_at:%Y-%m-%d %H:%M:%S}  {safe(entry.event)}  {detail}")


def main() -> None:
    app()
