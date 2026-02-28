from __future__ import annotations

import argparse
import json
from pathlib import Path

from sigcorr.ingest import load_events
from sigcorr.report import build_report, render_markdown
from sigcorr.rules import correlate, load_rules


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sigcorr",
        description="Correlate weak security indicators across CI/CD, app logs, and edge telemetry.",
    )
    parser.add_argument("--ci", help="Path to CI/CD JSONL events")
    parser.add_argument("--app", help="Path to app JSONL events")
    parser.add_argument("--edge", help="Path to edge JSONL events")
    parser.add_argument("--rules", required=True, help="Path to YAML rules file")
    parser.add_argument(
        "--output",
        default="correlation-report.json",
        help="Path to JSON output report",
    )
    parser.add_argument("--markdown-out", help="Optional path for markdown report")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    if not any((args.ci, args.app, args.edge)):
        raise SystemExit("At least one input stream is required: --ci, --app, or --edge")

    events = []
    if args.ci:
        events.extend(load_events(args.ci, source="ci"))
    if args.app:
        events.extend(load_events(args.app, source="app"))
    if args.edge:
        events.extend(load_events(args.edge, source="edge"))

    rules = load_rules(args.rules)
    detections = correlate(events=events, rules=rules)
    report = build_report(detections=detections, total_events=len(events))

    output_path = Path(args.output)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.markdown_out:
        markdown_path = Path(args.markdown_out)
        markdown_path.write_text(render_markdown(report), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

