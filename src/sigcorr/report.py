from __future__ import annotations

from typing import Any


def build_report(detections: list[dict[str, Any]], total_events: int) -> dict[str, Any]:
    high = sum(1 for item in detections if item["score"] >= 8)
    medium = sum(1 for item in detections if 5 <= item["score"] < 8)
    low = sum(1 for item in detections if item["score"] < 5)
    return {
        "summary": {
            "total_events": total_events,
            "detections": len(detections),
            "severity": {"high": high, "medium": medium, "low": low},
        },
        "detections": detections,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    summary = report["summary"]
    lines.append("# Security Signal Correlation Report")
    lines.append("")
    lines.append(f"- Total events analyzed: {summary['total_events']}")
    lines.append(f"- Detections: {summary['detections']}")
    sev = summary["severity"]
    lines.append(f"- Severity split: high={sev['high']}, medium={sev['medium']}, low={sev['low']}")
    lines.append("")
    if not report["detections"]:
        lines.append("No toxic combinations detected.")
        return "\n".join(lines) + "\n"

    for idx, item in enumerate(report["detections"], start=1):
        lines.append(f"## {idx}. {item['rule_name']} ({item['score']}/{item['min_score']})")
        lines.append("")
        lines.append(f"- Rule ID: `{item['rule_id']}`")
        lines.append(f"- Window: `{item['window_start']}` to `{item['window_end']}`")
        lines.append(f"- Matched sources: {', '.join(item['matched_sources'])}")
        lines.append("- Evidence:")
        for match in item["matches"]:
            label = match["indicator"]["label"]
            lines.append(f"  - `{match['event_id']}` matched `{label}` at `{match['event_timestamp']}`")
        if item.get("remediation"):
            lines.append("- Remediation guidance:")
            for tip in item["remediation"]:
                lines.append(f"  - {tip}")
        lines.append("")
    return "\n".join(lines)

