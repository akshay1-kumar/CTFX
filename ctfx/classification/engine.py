"""Combine signals into scores.

A signal says "this observation points to that category, this strongly". Independent
signals are combined as 1 - (1 - a)(1 - b)..., so evidence adds up but never exceeds 1.
The weights are hand-set judgements: a score ranks categories and is not a measured
probability of being right.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from ctfx.config.models import CategoriesConfig

THRESHOLD = 0.3
MAX_CONFIDENCE = 0.98
MAX_TOOLS = 8


@dataclass(frozen=True)
class Signal:
    category: str
    weight: float
    rule: str  # equal rules count once, so 100 images are no stronger than one
    reason: str
    source: str
    tools: tuple[str, ...] = ()


@dataclass(frozen=True)
class Classification:
    category: str
    confidence: float
    secondary_categories: list[str]
    recommended_tools: list[str]
    scores: dict[str, float]
    evidence: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify(signals: Iterable[Signal], config: CategoriesConfig) -> Classification:
    enabled = {name: c for name, c in config.categories.items() if c.enabled}
    strongest: dict[tuple[str, str], Signal] = {}
    for signal in signals:
        key = (signal.category, signal.rule)
        if signal.category in enabled and (
            key not in strongest or signal.weight > strongest[key].weight
        ):
            strongest[key] = signal
    used = sorted(strongest.values(), key=lambda s: (-s.weight, s.category, s.rule))

    doubt: dict[str, float] = {}
    for signal in used:
        doubt[signal.category] = doubt.get(signal.category, 1.0) * (1 - signal.weight)
    scores = {name: min(1 - value, MAX_CONFIDENCE) for name, value in doubt.items()}
    ranked = sorted(scores, key=lambda name: (-scores[name], name))
    chosen = [name for name in ranked if scores[name] >= THRESHOLD]

    tools: dict[str, None] = {}
    for name in chosen:
        for signal in used:
            if signal.category == name:
                tools.update(dict.fromkeys(signal.tools))
    for name in chosen[:1]:
        tools.update(dict.fromkeys(enabled[name].tools))

    return Classification(
        # Too little evidence is reported as misc with no confidence, not as a guess.
        category=chosen[0] if chosen else "misc",
        confidence=round(scores[chosen[0]], 2) if chosen else 0.0,
        secondary_categories=chosen[1:],
        recommended_tools=list(tools)[:MAX_TOOLS],
        scores={name: round(scores[name], 2) for name in ranked},
        evidence=[asdict(signal) for signal in used],
    )
