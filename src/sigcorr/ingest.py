from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sigcorr.models import Event

TIME_KEYS = ("timestamp", "ts", "time", "@timestamp")


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        normalized = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    raise ValueError(f"Unsupported timestamp value: {value!r}")


def _extract_timestamp(payload: dict[str, Any]) -> datetime:
    for key in TIME_KEYS:
        if key in payload:
            return parse_timestamp(payload[key])
    raise ValueError(f"Missing timestamp in payload keys: {sorted(payload.keys())}")


def load_events(path: str | Path, source: str) -> list[Event]:
    events: list[Event] = []
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            payload = json.loads(stripped)
            if not isinstance(payload, dict):
                raise ValueError(f"{file_path}:{line_number} must be a JSON object")
            event_source = str(payload.get("source", source))
            timestamp = _extract_timestamp(payload)
            event_id = str(payload.get("event_id", f"{event_source}-{line_number}"))
            events.append(
                Event(
                    event_id=event_id,
                    source=event_source,
                    timestamp=timestamp,
                    fields=payload,
                    raw=payload,
                )
            )
    return events

