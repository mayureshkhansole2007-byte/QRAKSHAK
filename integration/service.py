"""Service layer orchestrating Modules A, B and C with SQLite persistence."""

from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from time import perf_counter
from typing import Any, Iterable, Mapping

from module_a import MAX_EMAIL_BYTES
from module_b.url_analyzer import URLAnalyzer, analyze_url as analyze_url_string
from module_c.analytics import compute_incident_analytics
from module_c.login_engine import analyze_login_events
from module_c.login_reader import load_login_logs

from . import pipeline
from .database import QRakshakDatabase
from .login_ids import with_login_ids
from .metrics import build_detection_performance, measure_benchmark_latency

DEFAULT_DB_PATH = "data/qrakashak.db"

LOGIN_OPTION_KEYS = (
    "min_logins",
    "mfa_threshold",
    "speed_threshold",
    "min_signals",
    "assume_utc",
    "include_batch_history",
)


class QRakshakService:
    """High-level backend service used by the API and CLI."""

    def __init__(
        self,
        db_path: str | Path | QRakshakDatabase = DEFAULT_DB_PATH,
        url_analyzer: URLAnalyzer | None = None,
    ) -> None:
        self.db = db_path if isinstance(db_path, QRakshakDatabase) else QRakshakDatabase(db_path)
        self.url_analyzer = url_analyzer
        # A bounded set of locks lets concurrent copies share one analysis without
        # holding the database lock while processing attachments.
        self._ingest_locks = [threading.Lock() for _ in range(256)]
        self._latency_lock = threading.Lock()
        self._live_latencies_ms: dict[str, list[float]] = {
            "url": [],
            "email": [],
            "login": [],
            "correlation": [],
        }
        self._benchmark_latency: dict[str, Any] | None = None

    def _record_latency(self, stage: str, elapsed_ms: float) -> None:
        with self._latency_lock:
            samples = self._live_latencies_ms.setdefault(stage, [])
            samples.append(round(elapsed_ms, 2))
            if len(samples) > 500:
                del samples[:-500]

    # ---------- URL analysis (Module B, string-only) ----------
    def analyze_url(
        self,
        url: str,
        email_id: str | None = None,
        user_id: str | None = None,
    ) -> dict[str, Any]:
        """Run Module B static URL analysis with the shared cached analyzer."""
        t0 = perf_counter()
        if self.url_analyzer is not None:
            result = self.url_analyzer.analyze(url=url, email_id=email_id, user_id=user_id)
        else:
            result = analyze_url_string(url=url, email_id=email_id, user_id=user_id)
        self._record_latency("url", (perf_counter() - t0) * 1000.0)
        return result

    # ---------- Emails (Module A -> Module B) ----------
    def analyze_email(self, raw_email: bytes) -> dict[str, Any]:
        """Analyze .eml bytes without persisting the result."""
        t0 = perf_counter()
        result = pipeline.analyze_email(raw_email, url_analyzer=self.url_analyzer)
        self._record_latency("email", (perf_counter() - t0) * 1000.0)
        return result

    def analyze_email_file(self, path: str | Path) -> dict[str, Any]:
        return self.analyze_email(Path(path).read_bytes())

    def ingest_email(self, raw_email: bytes) -> dict[str, Any]:
        """Reuse stored analysis for exact repeats, retaining email_id uniqueness."""
        if len(raw_email) > MAX_EMAIL_BYTES:
            raise ValueError("Email is larger than 10 MB")
        digest = hashlib.sha256(raw_email).digest()
        with self._ingest_locks[digest[0]]:
            existing = self.db.get_email_by_digest(digest)
            if existing is not None:
                return {**existing, "duplicate": True}
            result = self.analyze_email(raw_email)
            if self.db.save_email_analysis(result, raw_sha256=digest):
                return {**result, "duplicate": False}
            existing = self.db.get_email(result["email_id"])
            return {**(existing or result), "duplicate": True}

    def ingest_email_file(self, path: str | Path) -> dict[str, Any]:
        return self.ingest_email(Path(path).read_bytes())

    def ingest_email_folder(self, folder: str | Path) -> dict[str, Any]:
        """Ingest every .eml in a folder, skipping duplicates and surviving bad files."""
        folder = Path(folder)
        files: list[dict[str, Any]] = []
        for path in sorted(folder.glob("*.eml")):
            row: dict[str, Any] = {
                "file": path.name,
                "status": "ok",
                "email_id": None,
                "risk_level": None,
                "error": None,
            }
            try:
                result = self.ingest_email(path.read_bytes())
                row["email_id"] = result.get("email_id")
                row["risk_level"] = result.get("risk_level")
                if result.get("duplicate"):
                    row["status"] = "duplicate"
            except Exception as exc:  # one bad email must not stop the batch
                row["status"] = "error"
                row["error"] = str(exc)
            files.append(row)

        def count(status: str) -> int:
            return sum(1 for row in files if row["status"] == status)

        summary = {
            "total": len(files),
            "ok": count("ok"),
            "duplicate": count("duplicate"),
            "error": count("error"),
            "high_risk": sum(
                1 for row in files if row["status"] == "ok" and row["risk_level"] == "HIGH"
            ),
        }
        return {"summary": summary, "files": files}

    def get_email(self, email_id: str) -> dict[str, Any] | None:
        return self.db.get_email(email_id)

    def list_emails(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.db.list_emails(limit=limit)

    # ---------- Logins (Module C) ----------
    def process_login_events(
        self,
        login_events: Any,
        login_history: Any,
        **options: Any,
    ) -> list[dict[str, Any]]:
        """Analyze login events against history, persist results and return them.

        Both ``login_events`` and ``login_history`` accept a CSV path, a pandas
        DataFrame, or an iterable of dicts (whatever Module C accepts).
        """
        unknown = set(options) - set(LOGIN_OPTION_KEYS)
        if unknown:
            raise TypeError(f"Unknown login analysis option(s): {', '.join(sorted(unknown))}")
        assume_utc = bool(options.get("assume_utc", False))
        if isinstance(login_events, (str, Path)):
            login_events = load_login_logs(login_events, assume_utc=assume_utc)
        if isinstance(login_history, (str, Path)):
            login_history = load_login_logs(login_history, assume_utc=assume_utc)
        t0 = perf_counter()
        analyzed = analyze_login_events(login_events, login_history, **options)
        results = [with_login_ids(event) for event in analyzed]
        self.db.save_login_events(results)
        self._record_latency("login", (perf_counter() - t0) * 1000.0)
        return results

    def list_login_events(self, limit: int | None = None) -> list[dict[str, Any]]:
        return self.db.list_login_events(limit=limit)

    # ---------- Correlation (Module C) ----------
    def correlate_events(
        self,
        email_results: Iterable[Mapping[str, Any]],
        login_results: Iterable[Mapping[str, Any]],
        window_hours: float = 72.0,
        persist: bool = True,
    ) -> list[dict[str, Any]]:
        """Correlate analyzed emails/email events with login results."""
        results = pipeline.correlate_events(
            email_results, login_results, window_hours=window_hours
        )
        if persist:
            self.db.save_correlations(results)
        return results

    def correlate_stored(self, window_hours: float = 72.0) -> list[dict[str, Any]]:
        """Atomically replace saved pairs from the current stored inputs."""
        t0 = perf_counter()
        results = self.db.refresh_correlations(
            lambda emails, logins: pipeline.correlate_events(
                emails, logins, window_hours=window_hours
            )
        )
        self._record_latency("correlation", (perf_counter() - t0) * 1000.0)
        return results

    def list_correlations(self, only_possible: bool = False) -> list[dict[str, Any]]:
        return self.db.list_correlations(only_possible=only_possible)

    # ---------- Timeline and analytics (Module C) ----------
    def build_timeline(
        self,
        user_id: str | None = None,
        email_results: Iterable[Mapping[str, Any]] | None = None,
        login_results: Iterable[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        emails = (
            list(email_results)
            if email_results is not None
            else self.db.list_email_analyses()
        )
        logins = (
            list(login_results)
            if login_results is not None
            else self.db.list_login_events()
        )
        if user_id is not None:
            wanted = user_id.strip().lower()
            emails = [
                item
                for item in emails
                if pipeline.user_key(pipeline.as_email_event(item)) == wanted
            ]
            logins = [item for item in logins if pipeline.user_key(item) == wanted]
        return pipeline.assemble_timeline(emails, logins)

    def analytics(
        self, login_results: Iterable[Mapping[str, Any]] | None = None
    ) -> dict[str, Any]:
        if login_results is None:
            login_results = self.db.list_login_events()
        return compute_incident_analytics(list(login_results))

    def email_risk_summary(self) -> dict[str, int]:
        counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        for row in self.list_emails(limit=100000):
            level = row.get("risk_level")
            if level in counts:
                counts[level] += 1
        return counts

    def detection_performance(
        self,
        *,
        eval_report_path: str | Path | None = None,
        correlation_truth: Any = None,
        refresh_benchmark: bool = False,
    ) -> dict[str, Any]:
        """Return offline evaluation, correlation accuracy, and latency metrics."""
        if self._benchmark_latency is None or refresh_benchmark:
            self._benchmark_latency = measure_benchmark_latency(self)
        with self._latency_lock:
            live_snapshot = {k: list(v) for k, v in self._live_latencies_ms.items()}
        return build_detection_performance(
            self,
            eval_report_path=eval_report_path,
            correlation_truth=correlation_truth,
            benchmark_latency=self._benchmark_latency,
            live_latencies_ms=live_snapshot,
        )

    def close(self) -> None:
        self.db.close()
