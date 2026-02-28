# Security Signal Correlation Toolkit

Correlates weak indicators across CI/CD, application logs, and edge telemetry to detect toxic combinations before they become incidents.

## Why this exists

Most security incidents are not triggered by a single obvious alert. They emerge from multiple low-signal events that look harmless in isolation:

- a pipeline policy bypass in CI
- a mild auth-failure anomaly in app telemetry
- a temporary WAF challenge spike at the edge

This toolkit fuses those streams within a configurable time window and raises only combinations that cross a risk threshold, then attaches remediation guidance.

## Features

- JSONL ingest for `ci`, `app`, and `edge` event streams
- Configurable YAML rule engine with weighted indicators
- Sliding-window toxic-combination correlation
- JSON report output for automation
- Markdown report output for humans
- Test coverage for end-to-end detection path

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

Run the bundled example:

```bash
sigcorr \
  --ci examples/ci.jsonl \
  --app examples/app.jsonl \
  --edge examples/edge.jsonl \
  --rules rules/default_rules.yaml \
  --output correlation-report.json \
  --markdown-out correlation-report.md
```

Outputs:

- `correlation-report.json`: machine-consumable detections and severity summary
- `correlation-report.md`: analyst-friendly report with evidence and remediation tips

## Rule format

Rules are defined in YAML under `rules/default_rules.yaml`:

- `window_minutes`: lookback window for correlation
- `min_score`: minimum score required to alert
- `indicators[]`: event conditions with per-indicator score
- `remediation[]`: operational guidance included in reports

Supported indicator operators:

- `eq`
- `contains`
- `gte`

## Validate

```bash
python -m pytest
```
