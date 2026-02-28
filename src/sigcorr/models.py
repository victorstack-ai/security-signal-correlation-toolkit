from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Event:
    event_id: str
    source: str
    timestamp: datetime
    fields: dict[str, Any]
    raw: dict[str, Any]


@dataclass(frozen=True)
class Indicator:
    source: str
    field: str
    op: str
    value: Any
    score: int
    label: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    description: str
    window_minutes: int
    min_score: int
    indicators: list[Indicator]
    remediation: list[str]

