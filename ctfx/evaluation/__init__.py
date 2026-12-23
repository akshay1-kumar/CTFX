"""Measure CTFX against labelled challenges.

Labels are only read when results are compared. Each case runs through the normal intake and
full automatic mode in a temporary workspace, under the permissions of the user.
"""

from __future__ import annotations

import tempfile
from collections import Counter
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, ValidationError

from ctfx.automation.engine import Engine
from ctfx.automation.runner import Runner
from ctfx.config import AppConfig
from ctfx.config.models import StrictModel
from ctfx.core.errors import CtfxError, InputError
from ctfx.core.paths import AppPaths
from ctfx.database import Database, SessionStore
from ctfx.database.models import AutomationMode, ExecutionStatus
from ctfx.detection.intake import IntakeManager
from ctfx.tool_manager import ToolManager

FLAG_THRESHOLD = 0.5
_BINS = ((0.0, 0.3), (0.3, 0.5), (0.5, 0.7), (0.7, 0.9), (0.9, 1.01))


class Case(StrictModel):
    id: str
    path: Path  # a file or folder, relative to the manifest
    category: str
    description: str = ""
    # Leave these out when the truth is not known: the case is then not scored on them.
    flags: list[str] | None = None
    tools: list[str] | None = None  # tools that automatic mode ought to run


class Manifest(StrictModel):
    name: str
    origin: str  # where the labels come from
    cases: list[Case] = Field(min_length=1)


@dataclass
class Result:
    id: str
    expected: str
    predicted: str
    confidence: float
    secondary: list[str]
    recommended: list[str]
    label_in_text: bool  # the text names its category, so this case proves nothing
    flags: list[str]
    ran: list[str]
    failed: list[str]
    skipped: list[str]
    error: str = ""


def load_manifest(path: Path) -> Manifest:
    try:
        return Manifest.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc.strerror}") from exc
    except (yaml.YAMLError, ValidationError, UnicodeDecodeError) as exc:
        raise InputError(f"{path} is not a valid manifest: {exc}") from exc


def evaluate(
    config: AppConfig, manifest: Manifest, base: Path, use_description: bool = True,
    run_tools: bool = True,
) -> dict[str, Any]:  # fmt: skip
    unknown = {case.category for case in manifest.cases} - set(config.categories.categories)
    if unknown:
        raise InputError(f"Unknown categories in the manifest: {', '.join(sorted(unknown))}")
    results = []
    with tempfile.TemporaryDirectory(prefix="ctfx-eval-") as folder:
        root = Path(folder)
        private = replace(
            config,
            paths=AppPaths(root / "config", root / "data", root / "state"),
            settings=config.settings.model_copy(update={"workspace": None}),
        )
        database = Database(root / "eval.db")
        try:
            store = SessionStore(database)
            for case in manifest.cases:
                results.append(_run(private, store, case, base, use_description, run_tools))
        finally:
            database.close()
    return {
        "name": manifest.name,
        "origin": manifest.origin,
        "used_description": use_description,
        "classification": classification_metrics(results),
        "flags": flag_metrics(manifest.cases, results) if run_tools else None,
        "tools": tool_metrics(manifest.cases, results) if run_tools else None,
        "cases": [asdict(result) for result in results],
    }


def _run(
    config: AppConfig, store: SessionStore, case: Case, base: Path, described: bool, tools: bool
) -> Result:
    source = base / case.path
    text = case.description if described else ""
    result = Result(case.id, case.category, "error", 0.0, [], [], False, [], [], [], [])
    try:
        intake = IntakeManager(config, store)
        taken = intake.directory(source, text) if source.is_dir() else intake.file(source, text)
        found = taken.classification
        assert found is not None  # noqa: S101 - intake always classifies
        result.predicted, result.confidence = found.category, found.confidence
        result.secondary, result.recommended = found.secondary_categories, found.recommended_tools
        result.label_in_text = any(item["rule"] == "stated" for item in found.evidence)
        if tools:
            runner = Runner(config, store, ToolManager(config))
            session = taken.session.id
            summary = Engine(config, store, runner).run(session, AutomationMode.FULL)
            for record in summary.done:
                good = record.status is ExecutionStatus.SUCCEEDED
                (result.ran if good else result.failed).append(f"{record.tool} {record.operation}")
            result.skipped = summary.skipped
            result.flags = [f.value for f in store.flags(session) if f.confidence >= FLAG_THRESHOLD]
    except CtfxError as exc:
        result.error = str(exc)
    return result


def _ratio(part: float, whole: float) -> float | None:
    """None, not zero, when there was nothing to measure."""
    return round(part / whole, 3) if whole else None


def _scores(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    return {
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
    }


def classification_metrics(results: list[Result]) -> dict[str, Any]:
    used = [r for r in results if not r.label_in_text]
    right = sum(r.predicted == r.expected for r in used)
    listed = sum(r.expected in (r.predicted, *r.secondary) for r in used)
    per_category = {}
    for name in sorted({r.expected for r in used}):
        tp = sum(r.predicted == name == r.expected for r in used)
        fp = sum(r.predicted == name != r.expected for r in used)
        fn = sum(r.expected == name != r.predicted for r in used)
        per_category[name] = {"cases": tp + fn, **_scores(tp, fp, fn)}
    calibration, gap = [], 0.0
    for low, high in _BINS:
        group = [r for r in used if low <= r.confidence < high]
        if group:
            mean = sum(r.confidence for r in group) / len(group)
            accuracy = sum(r.predicted == r.expected for r in group) / len(group)
            gap += abs(mean - accuracy) * len(group) / len(used)
            calibration.append(
                {"from": low, "to": min(high, 1.0), "cases": len(group),
                 "mean_score": round(mean, 3), "accuracy": round(accuracy, 3)}
            )  # fmt: skip
    f1 = [entry["f1"] or 0.0 for entry in per_category.values()]
    largest = max(Counter(r.expected for r in used).values(), default=0)
    return {
        "cases": len(used),
        "excluded_label_in_text": [r.id for r in results if r.label_in_text],
        "accuracy": _ratio(right, len(used)),
        "correct": right,
        "expected_among_all_suggestions": _ratio(listed, len(used)),
        "always_guessing_the_largest_category": _ratio(largest, len(used)),
        "undecided": sum(r.confidence == 0 for r in used),
        "macro_f1": _ratio(sum(f1), len(f1)),
        "per_category": per_category,
        "calibration": calibration,
        "calibration_error": round(gap, 3) if used else None,
        "confusion": sorted(
            [expected, predicted, count]
            for (expected, predicted), count in Counter(
                (r.expected, r.predicted) for r in used if r.expected != r.predicted
            ).items()
        ),
    }


def flag_metrics(cases: list[Case], results: list[Result]) -> dict[str, Any]:
    tp = fp = fn = scored = 0
    for case, result in zip(cases, results, strict=True):
        if case.flags is None:
            continue
        scored += 1
        expected, found = set(case.flags), set(result.flags)
        tp += len(expected & found)
        fp += len(found - expected)
        fn += len(expected - found)
    return {
        "cases": scored, "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        **_scores(tp, fp, fn), "threshold": FLAG_THRESHOLD,
    }  # fmt: skip


def tool_metrics(cases: list[Case], results: list[Result]) -> dict[str, Any]:
    wanted = hit = extra = scored = 0
    for case, result in zip(cases, results, strict=True):
        if case.tools is None:
            continue
        scored += 1
        ran = {name.split(" ")[0] for name in result.ran}
        wanted += len(set(case.tools))
        hit += len(set(case.tools) & ran)
        extra += len(ran - set(case.tools))
    return {
        "cases": scored, "expected": wanted, "expected_and_run": hit, "run_but_not_expected": extra,
        "recall": _ratio(hit, wanted),
        "steps_succeeded": sum(len(r.ran) for r in results),
        "steps_failed": sum(len(r.failed) for r in results),
        "steps_skipped": sum(len(r.skipped) for r in results),
        "case_errors": [f"{r.id}: {r.error}" for r in results if r.error],
    }  # fmt: skip
