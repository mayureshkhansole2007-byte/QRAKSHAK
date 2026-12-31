from datetime import datetime
import pytest
from pathlib import Path
from copy import deepcopy

from fastapi.testclient import TestClient

from app import create_app
from integration.pipeline import correlate_events


pytestmark = pytest.mark.enable_socket


def test_local_demo_page_and_assets_need_no_external_resources(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-page.db"))) as client:
        page = client.get("/demo/mfa-fatigue")
        assert page.status_code == 200
        assert "QRakshak security demonstration" in page.text
        assert "dummy demonstration values only" in page.text
        assert "/static/mfa-demo.js" in page.text
        assert "http://" not in page.text and "https://" not in page.text
        assert 'type="button">Continue simulation</button>' in page.text
        assert client.get("/static/mfa-demo.js").status_code == 200
        assert client.get("/static/mfa-demo.css").status_code == 200
        assert "body: JSON.stringify({ confirmed: true, user_id: 'asha@example.com' })" in client.get("/static/mfa-demo.js").text
        assert "userField.value" in client.get("/static/mfa-demo.js").text
        assert "passwordField.value" in client.get("/static/mfa-demo.js").text
        assert "addEventListener('click'" in client.get("/static/mfa-demo.js").text
        assert "addEventListener('submit'" not in client.get("/static/mfa-demo.js").text


def test_mfa_demo_returns_safe_metadata_and_only_persists_synthetic_login(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-events.db"))) as client:
        response = client.post("/api/demo/mfa-fatigue", json={"confirmed": True})
        assert response.status_code == 200
        payload = response.json()
        events = payload["events"]
        assert payload["simulated"] is True
        assert [event["event_type"] for event in events] == [
            "mock_interaction_started",
            "mock_interaction_completed",
            "mfa_prompt_displayed",
            "mfa_prompt_displayed",
            "repeated_mfa_attempts_simulated",
            "simulation_completed",
        ]
        assert len({event["event_id"] for event in events}) == len(events)
        timestamps = [datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")) for event in events]
        assert timestamps == sorted(timestamps)
        for event in events:
            assert event["simulated"] is True
            assert event["provenance"] == "local_qrakshak_security_demo"
            assert event["user_id"] == "asha@example.com"
            assert set(event) == {"event_id", "event_type", "timestamp", "user_id", "simulated", "provenance"}
            assert not any(word in key.casefold() for key in event for word in ("password", "credential", "secret"))
        saved_emails = client.get("/api/emails").json()["emails"]
        assert [item["email_id"] for item in saved_emails] == [payload["email_analysis"]["email_id"]]
        saved_logins = client.get("/api/logins").json()["logins"]
        assert len(saved_logins) == 1
        assert saved_logins[0]["simulated"] is True
        assert saved_logins[0]["demo_source"] == "local_qrakshak_mfa_fatigue_demo"


def test_demo_requires_confirmation_and_does_not_change_normal_api_routes(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-isolation.db"))) as client:
        assert client.post("/api/demo/mfa-fatigue", json={"confirmed": False}).status_code == 422
        assert client.get("/health").status_code == 200
        assert client.get("/api/emails").status_code == 200
        assert client.get("/api/logins").status_code == 200
        assert client.get("/api/correlations").status_code == 200


def test_demo_generates_module_c_login_for_normalized_victim(tmp_path):
    baseline = Path("sample_data/module_c/normal_logins.csv")
    original = baseline.read_bytes()
    with TestClient(create_app(db_path=str(tmp_path / "demo-login.db"))) as client:
        response = client.post(
            "/api/demo/mfa-fatigue",
            json={"confirmed": True, "user_id": " Asha@Example.com "},
        )
        assert response.status_code == 200
        body = response.json()
        login = body["login_analysis"]
        assert login["login_id"] == "LOGIN-DEMO-MFA-ASHA"
        assert login["user_id"] == "asha@example.com"
        assert login["simulated"] is True
        assert login["demo_source"] == "local_qrakshak_mfa_fatigue_demo"
        assert login["timestamp"] == "2026-12-29T10:01:06Z"
        assert body["events"][-1]["timestamp"] < login["timestamp"]
        assert login["signals"] == ["New device", "Repeated MFA attempts", "Impossible travel"]
        assert login["status"] == "LOGIN ALERT"
        assert login["signal_reasons"]["new_device"] == "New device signal"
        assert login["signal_reasons"]["mfa_fatigue"] == "Repeated MFA attempts signal"
        assert login["signal_reasons"]["impossible_travel"] == "Impossible travel signal"
        assert baseline.read_bytes() == original
        saved = client.get("/api/logins").json()["logins"]
        assert [row["login_id"] for row in saved] == ["LOGIN-DEMO-MFA-ASHA"]


def test_demo_rejects_mismatch_and_repeated_completion_is_idempotent(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-idempotency.db"))) as client:
        assert client.post(
            "/api/demo/mfa-fatigue",
            json={"confirmed": True, "user_id": "rahul@example.com"},
        ).status_code == 403
        first = client.post("/api/demo/mfa-fatigue", json={"confirmed": True}).json()
        second = client.post("/api/demo/mfa-fatigue", json={"confirmed": True}).json()
        assert first["login_analysis"]["login_id"] == second["login_analysis"]["login_id"]
        assert client.get("/api/logins").json()["logins"] == [first["login_analysis"]]


def test_demo_login_uses_module_c_without_changing_thresholds():
    from module_c.login_analyzer import PROVISIONAL_MIN_ALERT_SIGNALS
    from module_c.mfa_detection import PROVISIONAL_MFA_THRESHOLD

    assert PROVISIONAL_MIN_ALERT_SIGNALS == 2
    assert PROVISIONAL_MFA_THRESHOLD == 3


def test_demo_correlation_rejects_other_users_wrong_time_and_ineligible_events(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-correlation-rules.db"))) as client:
        body = client.post("/api/demo/mfa-fatigue", json={"confirmed": True}).json()
        email = body["email_analysis"]
        login = body["login_analysis"]
        assert body["correlation"]["status"] == "Possible cross-channel correlation"

        other_user = {**login, "user_id": "rahul@example.com"}
        assert correlate_events([email], [other_user]) == []

        before_email = {**login, "timestamp": "2026-12-29T04:29:00Z"}
        before_result = correlate_events([email], [before_email])
        assert before_result[0]["status"] == "No correlation: Login did not happen after email"

        outside_window = {**login, "timestamp": "2027-01-02T05:00:00Z"}
        outside_result = correlate_events([email], [outside_window])
        assert outside_result[0]["status"] == "No correlation: Outside 72-hour window"

        no_alert = {**login, "status": "NO LOGIN ALERT"}
        assert correlate_events([email], [no_alert]) == []

        low_email = deepcopy(email)
        low_email["risk_level"] = "LOW"
        low_email["email_event"]["risk"] = "LOW"
        assert correlate_events([low_email], [login]) == []


def test_demo_timeline_is_complete_chronological_and_persisted_without_unrelated_records(tmp_path):
    with TestClient(create_app(db_path=str(tmp_path / "demo-timeline.db"))) as client:
        body = client.post("/api/demo/mfa-fatigue", json={"confirmed": True}).json()
        timeline = body["timeline"]["timeline"]
        types = [event["event_type"] for event in timeline]
        for required in (
            "email",
            "email_urgency_analysis",
            "pdf_attachment_extracted",
            "qr",
            "url",
            "mock_interaction_started",
            "mock_interaction_completed",
            "mfa_prompt_displayed",
            "repeated_mfa_attempts_simulated",
            "simulation_completed",
            "login",
            "module_c_anomaly_detection",
            "cross_channel_correlation",
        ):
            assert required in types
        moments = [datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")) for event in timeline]
        assert moments == sorted(moments)
        ordered_ids = [event["event_id"] for event in timeline]
        assert ordered_ids.index("LOGIN-DEMO-MFA-ASHA") < ordered_ids.index("LOGIN-DEMO-MFA-ASHA-DETECTION")
        assert ordered_ids.index("LOGIN-DEMO-MFA-ASHA-DETECTION") < ordered_ids.index(
            f"CORR-{body['email_analysis']['email_id']}-LOGIN-DEMO-MFA-ASHA"
        )
        assert all(event["user_id"] == "asha@example.com" for event in timeline)
        assert {event["event_id"] for event in timeline if event["event_type"] == "login"} == {
            "LOGIN-DEMO-MFA-ASHA"
        }
        assert all(event["simulated"] is True for event in timeline if event["event_type"].startswith("mock_") or event["event_type"].startswith("mfa_") or event["event_type"] == "repeated_mfa_attempts_simulated")
        assert body["correlation"]["email_event_id"] == body["email_analysis"]["email_id"]
        assert body["correlation"]["login_event_id"] == "LOGIN-DEMO-MFA-ASHA"
        assert len(client.get("/api/correlations").json()["correlations"]) == 1
        assert len(client.get("/api/emails").json()["emails"]) == 1
        assert len(client.get("/api/logins").json()["logins"]) == 1
