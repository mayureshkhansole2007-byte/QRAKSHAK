"""Tests for detection quality and latency metrics (Phase 3)."""

import json
from pathlib import Path

import pytest

from integration.metrics import (
    build_detection_performance,
    compute_classification_metrics_from_confusion,
    evaluate_correlation_accuracy,
    load_offline_eval_metrics,
)
from integration.service import QRakshakService


def test_classification_metrics_from_confusion_matrix():
    metrics = compute_classification_metrics_from_confusion(tn=90, fp=10, fn=5, tp=95)
    assert metrics["accuracy"] == 0.925
    assert metrics["precision"] == round(95 / 105, 4)
    assert metrics["recall"] == round(95 / 100, 4)
    assert metrics["fpr"] == 0.1
    expected_f1 = 2 * (95 / 105) * (95 / 100) / ((95 / 105) + (95 / 100))
    assert metrics["f1"] == round(expected_f1, 4)


def test_offline_eval_metrics_from_bundled_report():
    offline = load_offline_eval_metrics()
    assert offline["status"] == "available"
    cm = offline["confusion_matrix"]
    assert cm == {"tn": 91168, "fp": 12659, "fn": 11913, "tp": 82561}
    assert offline["metrics"]["accuracy"] == 0.8761
    assert offline["metrics"]["precision"] == 0.8671
    assert offline["metrics"]["recall"] == 0.8739
    assert offline["metrics"]["f1"] == 0.8705
    assert offline["metrics"]["fpr"] == 0.1219


def test_missing_or_invalid_eval_report(tmp_path):
    missing = load_offline_eval_metrics(tmp_path / "does_not_exist.json")
    assert missing["status"] == "unavailable"
    assert "not found" in missing["reason"].lower()

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    parsed_err = load_offline_eval_metrics(bad_json)
    assert parsed_err["status"] == "unavailable"

    zero_cm = tmp_path / "zero_cm.json"
    zero_cm.write_text(
        json.dumps({"metrics": {"confusion_matrix": {"tn": 0, "fp": 0, "fn": 0, "tp": 0}}}),
        encoding="utf-8",
    )
    zero_res = load_offline_eval_metrics(zero_cm)
    assert zero_res["status"] == "unavailable"

    svc = QRakshakService(":memory:")
    try:
        perf = build_detection_performance(
            svc,
            eval_report_path=tmp_path / "does_not_exist.json",
            benchmark_latency={"status": "unavailable", "avg_latency_ms": None, "reason": "skipped"},
        )
        by_key = {m["key"]: m for m in perf["metrics"]}
        for key in ("accuracy", "precision", "recall", "f1", "fpr"):
            assert by_key[key]["status"] == "unavailable"
            assert by_key[key]["value"] is None
    finally:
        svc.close()


def test_correlation_accuracy_labelled_and_invalid_ground_truth(tmp_path):
    # Default: no labelled dataset -> unavailable
    default_corr = evaluate_correlation_accuracy(None)
    assert default_corr["status"] == "unavailable"
    assert default_corr["value"] is None

    # Incomplete ground-truth entry -> unavailable
    incomplete = evaluate_correlation_accuracy(
        [{"email_event": {"event_id": "E1"}, "login_event": {"event_id": "L1"}}]
    )
    assert incomplete["status"] == "unavailable"

    # Malformed file -> unavailable
    bad_file = tmp_path / "corr_bad.json"
    bad_file.write_text("[]", encoding="utf-8")
    assert evaluate_correlation_accuracy(bad_file)["status"] == "unavailable"

    # Valid labelled cases -> accurate measurement
    cases = [
        {
            "email_event": {
                "event_id": "E1",
                "user_id": "asha@example.com",
                "timestamp": "2026-12-28T09:00:00Z",
                "risk": "HIGH",
            },
            "login_event": {
                "event_id": "L1",
                "user_id": "asha@example.com",
                "timestamp": "2026-12-29T09:00:00Z",
                "status": "LOGIN ALERT",
            },
            "expected_correlated": True,
        },
        {
            "email_event": {
                "event_id": "E2",
                "user_id": "asha@example.com",
                "timestamp": "2026-12-28T09:00:00Z",
                "risk": "LOW",
            },
            "login_event": {
                "event_id": "L2",
                "user_id": "asha@example.com",
                "timestamp": "2026-12-29T09:00:00Z",
                "status": "LOGIN ALERT",
            },
            "expected_correlated": False,
        },
    ]
    valid_corr = evaluate_correlation_accuracy(cases)
    assert valid_corr["status"] == "available"
    assert valid_corr["value"] == 1.0
    assert "2/2" in valid_corr["display_value"]


@pytest.mark.enable_socket
def test_api_analytics_detection_performance_and_dashboard_contract(tmp_path):
    from fastapi.testclient import TestClient
    from app import create_app

    app = create_app(db_path=str(tmp_path / "metrics_api.db"))
    with TestClient(app) as client:
        # Before any live scan, offline + benchmark metrics are available, live latency is unavailable.
        initial = client.get("/api/analytics").raise_for_status().json()
        perf = initial["detection_performance"]
        assert perf["offline_evaluation"]["status"] == "available"
        assert perf["correlation_evaluation"]["status"] == "unavailable"
        assert perf["latency"]["benchmark"]["status"] == "available"
        assert perf["latency"]["benchmark"]["avg_latency_ms"] > 0
        assert perf["latency"]["live"]["status"] == "unavailable"

        # Trigger one live URL scan and verify live latency updates.
        client.post("/api/url/analyze", json={"url": "https://www.python.org"}).raise_for_status()
        after = client.get("/api/analytics").raise_for_status().json()
        live = after["detection_performance"]["latency"]["live"]
        assert live["status"] == "available"
        assert live["sample_count"] >= 1
        assert live["avg_latency_ms"] >= 0

        # Dashboard compatibility: verify all 7 summary cards have required fields.
        cards = after["detection_performance"]["metrics"]
        assert len(cards) == 7
        for card in cards:
            assert {
                "key",
                "name",
                "category",
                "status",
                "value",
                "display_value",
                "explanation",
                "source",
            }.issubset(card.keys())

    # Verify Reports UI code references detection_performance cleanly.
    app_js = Path("static/app.js").read_text(encoding="utf-8")
    assert "detection_performance" in app_js
    assert "detectionPerformanceSection" in app_js
    assert "performanceCard" in app_js
