from __future__ import annotations

from dataclasses import asdict
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from sigcorr.models import Event, Indicator, Rule


def _matches(event: Event, indicator: Indicator) -> bool:
    value = event.fields.get(indicator.field)
    if indicator.op == "eq":
        return value == indicator.value
    if indicator.op == "contains":
        return value is not None and str(indicator.value) in str(value)
    if indicator.op == "gte":
        try:
            return float(value) >= float(indicator.value)
        except (TypeError, ValueError):
            return False
    raise ValueError(f"Unsupported op: {indicator.op}")


def load_rules(path: str | Path) -> list[Rule]:
    with Path(path).open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}
    raw_rules = payload.get("rules", [])
    rules: list[Rule] = []
    for raw_rule in raw_rules:
        indicators = [
            Indicator(
                source=item["source"],
                field=item["field"],
                op=item["op"],
                value=item["value"],
                score=int(item["score"]),
                label=item.get("label", f"{item['source']}:{item['field']}"),
            )
            for item in raw_rule["indicators"]
        ]
        rules.append(
            Rule(
                rule_id=raw_rule["id"],
                name=raw_rule["name"],
                description=raw_rule.get("description", ""),
                window_minutes=int(raw_rule["window_minutes"]),
                min_score=int(raw_rule["min_score"]),
                indicators=indicators,
                remediation=list(raw_rule.get("remediation", [])),
            )
        )
    return rules


def correlate(events: list[Event], rules: list[Rule]) -> list[dict[str, Any]]:
    ordered_events = sorted(events, key=lambda e: e.timestamp)
    detections: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()

    for rule in rules:
        window = timedelta(minutes=rule.window_minutes)
        for anchor in ordered_events:
            window_end = anchor.timestamp + window
            window_events = [
                event
                for event in ordered_events
                if anchor.timestamp <= event.timestamp <= window_end
            ]
            matched_indicators: list[dict[str, Any]] = []
            evidence_ids: list[str] = []
            total_score = 0
            matched_sources: set[str] = set()

            for indicator in rule.indicators:
                evidence = next(
                    (
                        event
                        for event in window_events
                        if event.source == indicator.source and _matches(event, indicator)
                    ),
                    None,
                )
                if evidence is None:
                    continue
                total_score += indicator.score
                matched_sources.add(indicator.source)
                evidence_ids.append(evidence.event_id)
                matched_indicators.append(
                    {
                        "indicator": asdict(indicator),
                        "event_id": evidence.event_id,
                        "event_timestamp": evidence.timestamp.isoformat(),
                    }
                )

            if total_score < rule.min_score or len(matched_sources) < 2:
                continue
            evidence_key = tuple(sorted(set(evidence_ids)))
            dedupe_key = (rule.rule_id, evidence_key)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)

            detections.append(
                {
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "description": rule.description,
                    "window_start": anchor.timestamp.isoformat(),
                    "window_end": window_end.isoformat(),
                    "score": total_score,
                    "min_score": rule.min_score,
                    "matched_sources": sorted(matched_sources),
                    "matches": matched_indicators,
                    "remediation": rule.remediation,
                }
            )
    return sorted(detections, key=lambda d: d["score"], reverse=True)

