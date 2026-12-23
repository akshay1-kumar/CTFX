import json

import pytest
from test_automation import needs_sandbox
from test_cli import run

from ctfx.config import load_config
from ctfx.core.errors import InputError
from ctfx.evaluation import (
    Case,
    Result,
    classification_metrics,
    evaluate,
    flag_metrics,
    load_manifest,
)


def result(name, expected, predicted, confidence=0.8, **extra):
    values = {"secondary": [], "recommended": [], "label_in_text": False, "flags": [], "ran": [],
              "failed": [], "skipped": []} | extra  # fmt: skip
    return Result(name, expected, predicted, confidence, **values)


def test_metrics_worked_out_by_hand():
    data = classification_metrics(
        [
            result("1", "web", "web"),
            result("2", "web", "crypto", 0.4, secondary=["web"]),
            result("3", "crypto", "crypto"),
            result("4", "misc", "misc", 0.0),
            result("5", "pwn", "pwn", label_in_text=True),
        ]
    )
    assert data["cases"] == 4 and data["excluded_label_in_text"] == ["5"]
    assert data["accuracy"] == 0.75 and data["expected_among_all_suggestions"] == 1.0
    assert data["always_guessing_the_largest_category"] == 0.5 and data["undecided"] == 1
    web = {"cases": 2, "precision": 1.0, "recall": 0.5, "f1": 0.667}
    assert data["per_category"]["web"] == web
    assert data["per_category"]["crypto"]["precision"] == 0.5
    # (2 * |0.8 - 1| + |0.4 - 0| + |0 - 1|) / 4
    assert data["calibration_error"] == 0.45
    assert data["confusion"] == [["web", "crypto", 1]]


def test_flags_are_scored_only_where_the_truth_is_known():
    cases = [Case(id="1", path="x", category="misc", flags=["a", "b"]),
             Case(id="2", path="x", category="misc", flags=[]),
             Case(id="3", path="x", category="misc")]  # fmt: skip
    results = [result("1", "misc", "misc", flags=["a", "c"]), result("2", "misc", "misc"),
               result("3", "misc", "misc", flags=["zzz"])]  # fmt: skip
    data = flag_metrics(cases, results)
    assert (data["cases"], data["true_positives"]) == (2, 1)
    assert (data["false_positives"], data["false_negatives"], data["f1"]) == (1, 1, 0.5)


def test_nothing_to_measure_is_not_zero():
    assert classification_metrics([])["accuracy"] is None and flag_metrics([], [])["f1"] is None


@needs_sandbox
def test_evaluate_command(tmp_path, paths):
    (tmp_path / "a.txt").write_text("nothing here HICAS{found_it}")
    (tmp_path / "b.txt").write_text("Category: Web\nx")
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "name: t\norigin: me\ncases:\n"
        "- {id: a, path: a.txt, category: misc, flags: ['HICAS{found_it}']}\n"
        "- {id: b, path: b.txt, category: web}\n- {id: c, path: gone, category: web}\n"
    )
    data = json.loads(run("evaluate", str(manifest), "--json").output)
    assert data["classification"]["excluded_label_in_text"] == ["b"]
    assert data["flags"]["true_positives"] == 1 and data["flags"]["false_positives"] == 0
    assert data["cases"][2]["predicted"] == "error" and data["tools"]["case_errors"]
    assert "1 of 2 correct" in run("evaluate", str(manifest), "--no-tools").output
    assert (
        "No sessions" in run("sessions").output
        or json.loads(run("sessions", "--json").output) == []
    )
    manifest.write_text("name: t\ncases: []\n")
    run("evaluate", str(manifest), code=5)
    manifest.write_text("name: t\norigin: x\ncases:\n- {id: a, path: a.txt, category: nope}\n")
    with pytest.raises(InputError, match="nope"):
        evaluate(load_config(paths, {}), load_manifest(manifest), tmp_path)
