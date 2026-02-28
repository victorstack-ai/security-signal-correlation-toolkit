from sigcorr.ingest import load_events
from sigcorr.rules import correlate, load_rules


def test_default_rules_detect_toxic_combination() -> None:
    ci_events = load_events("examples/ci.jsonl", source="ci")
    app_events = load_events("examples/app.jsonl", source="app")
    edge_events = load_events("examples/edge.jsonl", source="edge")
    rules = load_rules("rules/default_rules.yaml")

    detections = correlate(ci_events + app_events + edge_events, rules)

    assert detections
    top = detections[0]
    assert top["rule_id"] == "ci-app-edge-priv-esc"
    assert top["score"] >= top["min_score"]
    assert "ci" in top["matched_sources"]
    assert "app" in top["matched_sources"]
    assert "edge" in top["matched_sources"]

