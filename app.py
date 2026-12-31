"""QRakshak backend API and offline safety dashboard.

Run:
    uvicorn app:app --reload
    python -m integration.cli serve

Then open http://127.0.0.1:8000/ for the dashboard (JSON API docs at /docs).
Email bodies are accepted as raw RFC 822 / .eml bytes, e.g.:
    curl --data-binary "@module_a/samples/02_qr_in_pdf.eml" http://127.0.0.1:8000/api/emails/analyze
"""

from __future__ import annotations

import csv
import logging
import os
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from integration import DEFAULT_DB_PATH, QRakshakService
from integration.pipeline import assemble_timeline
from integration.service import LOGIN_OPTION_KEYS
from integration.scan_tools import example_scans, read_logins, scan_image
from module_a import MAX_EMAIL_BYTES
from module_b.url_analyzer import URLAnalyzer

PROJECT_ROOT = Path(__file__).resolve().parent
STATIC_DIR = PROJECT_ROOT / "static"
APPROVED_LOGIN_HISTORY_DIR = (PROJECT_ROOT / "sample_data" / "module_c").resolve()


def _resolve_approved_history_path(raw_path: str) -> Path:
    """Restrict history_path to existing files inside sample_data/module_c."""
    cleaned = raw_path.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="'history_path' must not be empty.")
    candidate = Path(cleaned)
    if candidate.is_absolute():
        raise HTTPException(
            status_code=403,
            detail="Absolute 'history_path' is not allowed; use a path inside sample_data/module_c.",
        )
    resolved = (PROJECT_ROOT / candidate).resolve()
    try:
        resolved.relative_to(APPROVED_LOGIN_HISTORY_DIR)
    except ValueError as exc:
        raise HTTPException(
            status_code=403,
            detail="'history_path' must stay inside sample_data/module_c.",
        ) from exc
    if not resolved.is_file():
        raise HTTPException(status_code=400, detail="Approved history file not found.")
    return resolved


async def _read_bounded_body(request: Request, max_bytes: int = MAX_EMAIL_BYTES) -> bytes:
    """Read request body up to max_bytes, rejecting oversized payloads with HTTP 413."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from exc
        if declared < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if declared > max_bytes:
            raise HTTPException(
                status_code=413, detail=f"Payload exceeds maximum size of {max_bytes} bytes."
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413, detail=f"Payload exceeds maximum size of {max_bytes} bytes."
            )
        chunks.append(chunk)
    return b"".join(chunks)


class URLAnalyzeRequest(BaseModel):
    url: str
    email_id: str | None = None
    user_id: str | None = None


class LoginFiles(BaseModel):
    events: str
    history: str
    include_batch_history: bool = False


class DemoInteractionRequest(BaseModel):
    confirmed: bool
    user_id: str = "asha@example.com"


def create_app(db_path: str | None = None, url_analyzer: Any = None) -> FastAPI:
    """Build the FastAPI app. ``db_path`` defaults to env QRAKSHAK_DB or data/qrakashak.db."""
    instance: QRakshakService | None = None
    ml_ready: bool | None = None

    def service() -> QRakshakService:
        nonlocal instance
        if instance is None:
            path = db_path or os.environ.get("QRAKSHAK_DB", DEFAULT_DB_PATH)
            analyzer = url_analyzer if url_analyzer is not None else URLAnalyzer()
            instance = QRakshakService(db_path=path, url_analyzer=analyzer)
        return instance

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal instance, ml_ready
        backend = service()
        try:
            # Wait for the worker's shared analyzer before accepting requests.
            # Custom analyzers implementing only analyze() remain supported.
            preload = getattr(backend.url_analyzer, "preload", None)
            if callable(preload):
                ml_ready = await run_in_threadpool(preload)
                if not ml_ready:
                    logging.getLogger(__name__).error(
                        "URL model unavailable. Check Module B artifacts and restart the worker."
                    )
            yield
        finally:
            backend.close()
            instance = None
            ml_ready = None

    app = FastAPI(
        lifespan=lifespan,
        title="QRakshak API",
        version="1.0.0",
        description=(
            "Offline quishing-to-incident backend integrating Module A (email/QR/UPI), "
            "Module B (URL phishing intelligence) and Module C (login anomalies, "
            "correlation, timeline, analytics)."
        ),
    )
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/demo/mfa-fatigue", include_in_schema=False)
    def mfa_demo_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "mfa-demo.html")

    @app.post("/api/demo/mfa-fatigue")
    def simulate_mfa_demo(payload: DemoInteractionRequest) -> dict[str, Any]:
        """Return simulated interaction events and one Module C analyzed demo login."""
        if not payload.confirmed:
            raise HTTPException(status_code=422, detail="Complete the local demo interaction first.")
        victim_id = payload.user_id.strip().lower()
        if victim_id != "asha@example.com":
            raise HTTPException(status_code=403, detail="Demo identity does not match the configured victim.")
        start = datetime(2026, 12, 29, 10, 1, tzinfo=timezone.utc)
        event_specs = [
            ("DEMO-MOCK-START", "mock_interaction_started", 0),
            ("DEMO-MOCK-COMPLETE", "mock_interaction_completed", 1),
            ("DEMO-MFA-PROMPT-1", "mfa_prompt_displayed", 2),
            ("DEMO-MFA-PROMPT-2", "mfa_prompt_displayed", 3),
            ("DEMO-MFA-REPEATED", "repeated_mfa_attempts_simulated", 4),
            ("DEMO-MFA-COMPLETE", "simulation_completed", 5),
        ]
        events = [
            {
                "event_id": event_id,
                "event_type": event_type,
                "timestamp": (start + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z"),
                "user_id": victim_id,
                "simulated": True,
                "provenance": "local_qrakshak_security_demo",
            }
            for event_id, event_type, offset in event_specs
        ]
        backend = service()
        login_id = "LOGIN-DEMO-MFA-ASHA"
        existing = next(
            (item for item in backend.list_login_events() if item.get("login_id") == login_id),
            None,
        )
        if existing is None:
            login_input = {
                "login_id": login_id,
                "user_id": victim_id,
                "timestamp": "2026-12-29T10:01:06Z",
                "latitude": 28.6139,
                "longitude": 77.2090,
                "device_id": "DEMO-UNRECOGNIZED-DEVICE",
                "ip_address": "203.0.113.77",
                "mfa_attempts": 4,
                "is_vpn": False,
                "status": "success",
            }
            history_path = PROJECT_ROOT / "sample_data" / "module_c" / "normal_logins.csv"
            analyzed = backend.process_login_events([login_input], history_path)[0]
            existing = {
                **analyzed,
                "simulated": True,
                "demo_source": "local_qrakshak_mfa_fatigue_demo",
            }
            backend.db.save_login_events([existing])
        demo_source = "local_qrakshak_mfa_fatigue_demo"
        backend.db.save_demo_events(events, demo_source)

        demo_email = backend.ingest_email_file(
            PROJECT_ROOT / "module_a" / "samples" / "20_urgent_qr_demo.eml"
        )
        if demo_email["user_id"].strip().lower() != victim_id:
            raise HTTPException(status_code=409, detail="Demo email recipient does not match the victim identity.")
        if demo_email.get("risk_level") != "HIGH":
            raise HTTPException(status_code=409, detail="Demo email does not meet existing high-risk correlation eligibility.")

        persisted_email = backend.get_email(demo_email["email_id"])
        persisted_login = next(
            item for item in backend.list_login_events() if item.get("login_id") == existing["login_id"]
        )
        if persisted_email is None or persisted_login.get("status") != "LOGIN ALERT":
            raise HTTPException(status_code=409, detail="Persisted demo records are not correlation-eligible.")
        correlations = backend.correlate_events([persisted_email], [persisted_login], persist=True)
        correlation = next(
            (item for item in correlations if item.get("status") == "Possible cross-channel correlation"),
            None,
        )
        if correlation is None:
            raise HTTPException(status_code=409, detail="Demo events did not meet existing correlation rules.")

        email_timestamp = datetime.fromisoformat(demo_email["email"]["timestamp"].replace("Z", "+00:00"))
        extra_events = [
            {
                "event_id": f"{demo_email['email_id']}-URGENCY",
                "event_type": "email_urgency_analysis",
                "timestamp": (email_timestamp + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
                "user_id": victim_id,
                "risk_level": demo_email["urgency_analysis"]["severity"],
                "analysis_type": "rule_based",
                "provenance": "email_urgency_analyzer",
                "simulated": False,
                "demo_fixture": True,
                "evidence": demo_email["urgency_analysis"],
            },
            {
                "event_id": f"{demo_email['email_id']}-PDF-1",
                "event_type": "pdf_attachment_extracted",
                "timestamp": (email_timestamp + timedelta(seconds=2)).isoformat().replace("+00:00", "Z"),
                "user_id": victim_id,
                "provenance": "module_a_pdf_extraction",
                "simulated": False,
                "demo_fixture": True,
                "evidence": {"filename": "synthetic-access-notice.pdf", "qr_payload_count": len(demo_email["email"].get("qr_payloads", []))},
            },
            {
                **correlation,
                "event_id": f"CORR-{demo_email['email_id']}-{existing['login_id']}",
                "event_type": "cross_channel_correlation",
                "timestamp": (datetime.fromisoformat(existing["timestamp"].replace("Z", "+00:00")) + timedelta(seconds=2)).isoformat().replace("+00:00", "Z"),
                "user_id": victim_id,
                "provenance": "module_c_correlation_engine",
                "simulated": False,
                "demo_fixture": True,
                "evidence": {
                    **(correlation.get("evidence") or {}),
                    "email_event_id": correlation["email_event_id"],
                    "login_event_id": correlation["login_event_id"],
                    "confidence_score": correlation.get("confidence_score"),
                    "time_difference_hours": correlation.get("time_difference_hours"),
                },
            },
            {
                "event_id": f"{existing['login_id']}-DETECTION",
                "event_type": "module_c_anomaly_detection",
                "timestamp": (datetime.fromisoformat(existing["timestamp"].replace("Z", "+00:00")) + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
                "user_id": victim_id,
                "risk_level": existing["status"],
                "provenance": "module_c_login_engine",
                "simulated": False,
                "demo_fixture": True,
                "evidence": {"signals": existing["signals"], "signal_reasons": existing["signal_reasons"]},
            },
        ]
        backend.db.save_demo_events(extra_events, demo_source)
        demo_email_for_timeline = {
            **persisted_email,
            "email_event": {
                **persisted_email["email_event"],
                "simulated": True,
                "provenance": "synthetic_urgent_qr_email_fixture",
                "demo_fixture": True,
            },
            "qr_events": [
                {**event, "simulated": True, "provenance": "module_a_qr_decode", "demo_fixture": True}
                for event in persisted_email.get("qr_events", [])
            ],
            "url_events": [
                {**event, "simulated": True, "provenance": "module_b_url_analysis", "demo_fixture": True}
                for event in persisted_email.get("url_events", [])
            ],
        }
        timeline = assemble_timeline(
            email_results=[demo_email_for_timeline],
            login_results=[persisted_login],
            extra_events=backend.db.list_demo_events(demo_source),
        )
        correlation["correlation_id"] = f"CORR-{demo_email['email_id']}-{existing['login_id']}"
        return {
            "simulated": True,
            "events": events,
            "email_analysis": demo_email,
            "login_analysis": existing,
            "correlation": correlation,
            "timeline": timeline,
        }

    @app.get("/health")
    def health(response: Response) -> dict[str, Any]:
        if ml_ready is False:
            response.status_code = 503
        return {
            "status": "degraded" if ml_ready is False else "ok",
            "ml_ready": ml_ready,
            "modules": ["module_a", "module_b", "module_c", "integration"],
            "offline": True,
        }

    @app.post("/api/url/analyze")
    def analyze_url(payload: URLAnalyzeRequest) -> dict[str, Any]:
        """Static/string-only Module B URL check used by the local UI."""
        return service().analyze_url(
            payload.url, email_id=payload.email_id, user_id=payload.user_id
        )

    @app.get("/api/scans/examples")
    def examples() -> list[dict]:
        return example_scans(service())

    @app.post("/api/qr/analyze")
    async def analyze_qr(request: Request) -> list[dict]:
        raw = await _read_bounded_body(request)
        try:
            return await run_in_threadpool(scan_image, raw, service())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/emails/analyze")
    async def analyze_email(request: Request) -> dict[str, Any]:
        raw = await _read_bounded_body(request)
        try:
            return await run_in_threadpool(service().analyze_email, raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/emails")
    async def ingest_email(request: Request) -> dict[str, Any]:
        raw = await _read_bounded_body(request)
        try:
            return await run_in_threadpool(service().ingest_email, raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/emails")
    def list_emails(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, Any]:
        return {"emails": service().list_emails(limit=limit)}

    @app.get("/api/emails/{email_id}")
    def get_email(email_id: str) -> dict[str, Any]:
        payload = service().get_email(email_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Email not found")
        return payload

    @app.post("/api/logins/analyze")
    def analyze_logins(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        events = payload.get("events")
        if not isinstance(events, list):
            raise HTTPException(
                status_code=422, detail="'events' must be a list of login event objects"
            )
        history = payload.get("history")
        history_path = payload.get("history_path")
        if history is None and history_path is None:
            raise HTTPException(
                status_code=422,
                detail="Provide 'history' (list of login records) or 'history_path' (CSV)",
            )
        if history is not None and not isinstance(history, list):
            raise HTTPException(status_code=422, detail="'history' must be a list")
        if history_path is not None and not isinstance(history_path, str):
            raise HTTPException(status_code=422, detail="'history_path' must be a string")

        options = {key: payload[key] for key in LOGIN_OPTION_KEYS if key in payload}
        history_source: Any = (
            _resolve_approved_history_path(history_path) if history is None else history
        )
        try:
            results = service().process_login_events(events, history_source, **options)
        except (ValueError, TypeError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "results": results,
            "alerts": [r for r in results if r.get("status") == "LOGIN ALERT"],
        }

    @app.post("/api/logins/import")
    def import_logins(files: LoginFiles) -> dict[str, Any]:
        try:
            history = read_logins(files.history)
            events = read_logins(files.events)
        except (csv.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return analyze_logins(
            {
                "events": events,
                "history": history,
                "include_batch_history": files.include_batch_history,
            }
        )

    @app.get("/api/logins")
    def list_logins() -> dict[str, Any]:
        return {"logins": service().list_login_events()}

    @app.post("/api/correlations/run")
    def run_correlations(payload: dict[str, Any] | None = Body(default=None)) -> dict[str, Any]:
        raw_window = (payload or {}).get("window_hours", 72.0)
        try:
            window_hours = float(raw_window)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="'window_hours' must be a number") from exc
        if window_hours <= 0:
            raise HTTPException(status_code=422, detail="'window_hours' must be positive")
        results = service().correlate_stored(window_hours=window_hours)
        return {
            "results": results,
            "possible_count": sum(
                1 for r in results if r.get("status") == "Possible cross-channel correlation"
            ),
        }

    @app.get("/api/correlations")
    def list_correlations(only_possible: bool = False) -> dict[str, Any]:
        return {"correlations": service().list_correlations(only_possible=only_possible)}

    @app.get("/api/timeline")
    def get_timeline(user_id: str | None = None) -> dict[str, Any]:
        return service().build_timeline(user_id=user_id)

    @app.get("/api/analytics")
    def get_analytics() -> dict[str, Any]:
        analytics = service().analytics()
        analytics["emails_by_risk"] = service().email_risk_summary()
        analytics["detection_performance"] = service().detection_performance()
        return analytics

    return app


app = create_app()
