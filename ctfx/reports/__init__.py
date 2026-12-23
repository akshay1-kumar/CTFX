"""Reports in JSON, Markdown and HTML. Challenge text in them is untrusted and is escaped."""

from __future__ import annotations

import html
import json
import re
from datetime import UTC, datetime
from typing import Any

from ctfx import __version__
from ctfx.core.secrets import redact
from ctfx.database import SessionStore
from ctfx.database.models import ExecutionStatus, Verification

LIMITATIONS = (
    "Category scores rank the categories; they are not measured probabilities.",
    "Flag candidates are pattern matches. CTFX does not check or submit flags.",
    "Findings are unverified until a person confirms them.",
    "Only tools with an adapter are run; other recommended tools need to be used by hand.",
)
FORMATS = ("markdown", "html", "json")


def collect(store: SessionStore, session_id: str) -> dict[str, Any]:
    session = store.get(session_id)
    names = {item.id: item.name for item in store.evidence(session.id)}
    findings = [
        {
            "id": f.id, "title": f.title, "description": f.description, "category": f.category,
            "severity": f.severity, "confidence": f.confidence, "source": f.source,
            "source_kind": f.source_kind, "verification": f.verification,
            "evidence": names.get(f.evidence_id or 0), "time": f.created_at.isoformat(),
        }
        for f in store.findings(session.id)
    ]  # fmt: skip
    runs = store.executions(session.id)
    return {
        "ctfx_version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "session": {
            "id": session.id, "target_kind": session.target_kind, "target": session.target,
            "description": session.description, "mode": session.mode, "status": session.status,
            "created_at": session.created_at.isoformat(),
        },
        "classification": store.classification(session.id),
        "flag_candidates": [
            {
                "id": f.id, "value": f.value, "confidence": f.confidence, "found_by": f.source,
                "verification": f.verification, "evidence": names.get(f.evidence_id or 0),
            }
            for f in store.flags(session.id)
        ],
        "confirmed_findings": [f for f in findings if f["verification"] == Verification.CONFIRMED],
        "unverified_observations": [
            f for f in findings if f["verification"] == Verification.UNVERIFIED
        ],
        "rejected_findings": [f for f in findings if f["verification"] == Verification.REJECTED],
        "evidence": [
            {
                "number": e.id, "name": e.name, "type": e.file_type, "size": e.size,
                "sha256": e.sha256, "kind": e.kind,
            }
            for e in store.evidence(session.id)
        ],
        "commands": [
            {
                "id": r.id, "tool": r.tool, "operation": r.operation, "action": r.action,
                "status": r.status, "command": r.argv, "evidence": names.get(r.evidence_id or 0),
                "started_at": r.started_at and r.started_at.isoformat(), "error": r.error,
            }
            for r in runs
        ],
        "errors": [
            f"{r.tool} {r.operation}: {r.error or r.status}"
            for r in runs
            if r.status not in (ExecutionStatus.SUCCEEDED, ExecutionStatus.DENIED)
        ],
        "not_approved": [
            f"{r.tool} {r.operation} ({r.action})"
            for r in runs
            if r.status is ExecutionStatus.DENIED
        ],
        "limitations": list(LIMITATIONS),
    }  # fmt: skip


def render(data: dict[str, Any], kind: str) -> str:
    if kind == "json":
        return redact(json.dumps(data, indent=2, default=str))
    return redact(_html(data) if kind == "html" else _markdown(data))


Table = tuple[str, tuple[str, ...], list[tuple[Any, ...]]]


def _tables(data: dict[str, Any]) -> list[Table]:
    """The content shared by Markdown and HTML."""
    session, found = data["session"], data["classification"]
    columns = ("No.", "Finding", "Details", "Category", "Confidence", "Source", "File")

    def rows(key: str) -> list[tuple[Any, ...]]:
        return [
            (f["id"], f["title"], f["description"], f["category"], f["confidence"], f["source"],
             f["evidence"])
            for f in data[key]
        ]  # fmt: skip

    summary: list[tuple[Any, ...]] = [
        ("Target", session["target"]), ("Description", session["description"] or "-"),
        ("Session", session["id"]), ("Mode", session["mode"]), ("Status", session["status"]),
        ("Created", session["created_at"]),
    ]  # fmt: skip
    if found:
        unsure = "" if found["confidence"] else " (too little evidence)"
        summary += [
            ("Category", f"{found['category']}, score {found['confidence']}{unsure}"),
            ("Also possible", ", ".join(found["secondary_categories"]) or "-"),
            ("Recommended tools", ", ".join(found["recommended_tools"]) or "-"),
        ]
    result: list[Table] = [
        ("Challenge", ("", ""), summary),
        ("Flag candidates (not verified by CTFX)",
         ("No.", "Candidate", "Confidence", "Found by", "Status", "File"),
         [(f["id"], f["value"], f["confidence"], f["found_by"], f["verification"], f["evidence"])
          for f in data["flag_candidates"]]),
        ("Confirmed findings", columns, rows("confirmed_findings")),
        ("Unverified observations", columns, rows("unverified_observations")),
        ("Why this category", ("Category", "Weight", "Observation", "Source"),
         [(e["category"], e["weight"], e["reason"], e["source"])
          for e in (found or {}).get("evidence", [])]),
        ("Files", ("No.", "Name", "Type", "Size", "SHA-256"),
         [(e["number"], e["name"], e["type"], e["size"], e["sha256"]) for e in data["evidence"]]),
        ("Commands", ("No.", "Status", "Permission", "Command"),
         [(c["id"], c["status"], c["action"], " ".join(c["command"])) for c in data["commands"]]),
        ("Errors", ("Error",), [(e,) for e in data["errors"]]),
        ("Not run, because approval is needed", ("Operation",),
         [(e,) for e in data["not_approved"]]),
        ("Limitations", ("",), [(e,) for e in data["limitations"]]),
    ]  # fmt: skip
    return result


def _clean(value: Any) -> str:
    text = "-" if value is None else str(value)
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", text)
    return text if len(text) <= 1000 else text[:1000] + " (cut)"


def _cell(value: Any) -> str:
    """Backslash escapes stop challenge text from becoming links, images or HTML."""
    text = re.sub(r"([\\`*_{}\[\]()#+!|<>~&])", r"\\\1", _clean(value))
    # Break the pattern that Markdown viewers turn into links on their own.
    return re.sub(r"(?i)\b(https?|ftp|www)(?=[:.])", "\\1\u200b", text)


def _markdown(data: dict[str, Any]) -> str:
    lines = [
        "# CTFX report",
        "",
        f"Generated {data['generated_at']} by CTFX {data['ctfx_version']}",
    ]
    for title, columns, rows in _tables(data):
        lines += ["", f"## {title}", ""]
        if not rows:
            lines.append("None.")
        elif len(columns) == 1:
            lines += [f"- {_cell(row[0])}" for row in rows]
        else:
            lines += [f"| {' | '.join(columns)} |", "|" + "---|" * len(columns)]
            lines += [f"| {' | '.join(_cell(value) for value in row)} |" for row in rows]
    return "\n".join(lines) + "\n"


_STYLE = """
:root { color-scheme: light dark; }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 70rem; margin: 2rem auto; padding: 0 1rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; }
th, td { text-align: left; vertical-align: top; padding: .4rem .6rem; }
th, td { border-bottom: 1px solid #8886; }
td { overflow-wrap: anywhere; min-width: 3rem; }
"""


def _html(data: dict[str, Any]) -> str:
    def text(value: Any) -> str:
        return html.escape(_clean(value))

    parts = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        # Nothing may load or run, even if escaping were to fail somewhere.
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>CTFX report {text(data['session']['id'])}</title><style>{_STYLE}</style></head>",
        f"<body><h1>CTFX report</h1><p>Generated {text(data['generated_at'])} "
        f"by CTFX {text(data['ctfx_version'])}</p>",
    ]
    for title, columns, rows in _tables(data):
        parts.append(f"<h2>{text(title)}</h2>")
        if not rows:
            parts.append("<p>None.</p>")
        elif len(columns) == 1:
            parts.append("<ul>" + "".join(f"<li>{text(row[0])}</li>" for row in rows) + "</ul>")
        else:
            head = "".join(f"<th>{text(name)}</th>" for name in columns) if any(columns) else ""
            body = "".join(
                "<tr>" + "".join(f"<td>{text(value)}</td>" for value in row) + "</tr>"
                for row in rows
            )
            parts.append(f'<div class="scroll"><table><tr>{head}</tr>{body}</table></div>')
    return "\n".join(parts) + "</body></html>\n"
