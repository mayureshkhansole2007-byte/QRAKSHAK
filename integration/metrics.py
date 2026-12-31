"""Detection quality and processing latency metrics for QRakshak."""

from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Any, Iterable, Mapping

from module_b.url_analyzer import analyze_url as analyze_url_string
from module_c.correlation import check_correlation
from module_c.login_engine import analyze_login_events
from module_c.login_reader import load_login_logs

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVAL_REPORT_PATH = PROJECT_ROOT / "module_b" / "artifacts" / "eval_report.json"
DEFAULT_URL_FIXTURES_PATH = PROJECT_ROOT / "sample_data" / "module_b" / "url_fixtures.json"
DEFAULT_NORMAL_LOGINS_PATH = PROJECT_ROOT / "sample_data" / "module_c" / "normal_logins.csv"
DEFAULT_ANOMALY_LOGINS_PATH = PROJECT_ROOT / "sample_data" / "module_c" / "test_logins_anomalies.csv"


def _is_non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _unavailable_metric(
    key: str,
    name: str,
    category: str,
    explanation: str,
    source: str,
) -> dict[str, Any]:
    return {
        "key": key,
        "name": name,
        "category": category,
        "status": "unavailable",
        "value": None,
        "display_value": "Unavailable",
        "explanation": explanation,
        "source": source,
    }


def _available_metric(
    key: str,
    name: str,
    category: str,
    value: float,
    display_value: str,
    explanation: str,
    source: str,
) -> dict[str, Any]:
    return {
        "key": key,
        "name": name,
        "category": category,
        "status": "available",
        "value": round(value, 4),
        "display_value": display_value,
        "explanation": explanation,
        "source": source,
    }


def compute_classification_metrics_from_confusion(
    tn: int,
    fp: int,
    fn: int,
    tp: int,
) -> dict[str, float | None]:
    """Compute accuracy, precision, recall, F1-score, and FPR from confusion matrix counts."""
    if not all(_is_non_negative_int(v) for v in (tn, fp, fn, tp)):
        raise ValueError("Confusion matrix counts must be non-negative integers.")
    total = tn + fp + fn + tp
    if total <= 0:
        raise ValueError("Confusion matrix total must be positive.")

    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "fpr": round(fpr, 4) if fpr is not None else None,
    }


def load_offline_eval_metrics(
    eval_report_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load offline URL classifier metrics and verify them from the confusion matrix."""
    path = Path(eval_report_path) if eval_report_path is not None else DEFAULT_EVAL_REPORT_PATH
    source_label = "module_b/artifacts/eval_report.json"

    if not path.is_file():
        return {
            "status": "unavailable",
            "reason": f"Evaluation report not found at {path.name}.",
            "source": source_label,
            "confusion_matrix": None,
            "metrics": {},
        }

    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "unavailable",
            "reason": f"Could not parse evaluation report: {exc}.",
            "source": source_label,
            "confusion_matrix": None,
            "metrics": {},
        }

    metrics_block = report.get("metrics") if isinstance(report, Mapping) else None
    cm = metrics_block.get("confusion_matrix") if isinstance(metrics_block, Mapping) else None
    if not isinstance(cm, Mapping):
        return {
            "status": "unavailable",
            "reason": "Evaluation report is missing confusion_matrix counts.",
            "source": source_label,
            "confusion_matrix": None,
            "metrics": {},
        }

    try:
        tn, fp, fn, tp = cm.get("tn"), cm.get("fp"), cm.get("fn"), cm.get("tp")
        computed = compute_classification_metrics_from_confusion(tn, fp, fn, tp)
    except ValueError as exc:
        return {
            "status": "unavailable",
            "reason": f"Invalid confusion matrix in evaluation report: {exc}",
            "source": source_label,
            "confusion_matrix": None,
            "metrics": {},
        }

    split = report.get("split") if isinstance(report.get("split"), Mapping) else {}
    test_rows = split.get("test_rows")
    if _is_non_negative_int(test_rows) and test_rows > 0:
        source_detail = f"{source_label} ({test_rows:,} held-out test URLs)"
    else:
        source_detail = source_label

    return {
        "status": "available",
        "reason": None,
        "source": source_detail,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "metrics": {
            **computed,
            "roc_auc": metrics_block.get("roc_auc"),
            "pr_auc": metrics_block.get("pr_auc"),
            "test_rows": test_rows,
        },
    }


def evaluate_correlation_accuracy(
    ground_truth_cases: Iterable[Mapping[str, Any]] | str | Path | None = None,
) -> dict[str, Any]:
    """Compute cross-channel correlation accuracy from labelled ground-truth cases."""
    source_label = "No labelled correlation ground-truth dataset"
    if ground_truth_cases is None:
        return _unavailable_metric(
            key="correlation_accuracy",
            name="Cross-channel correlation accuracy",
            category="offline_evaluation",
            explanation=(
                "Unavailable: no labelled correlation ground-truth dataset is present "
                "(stored SQLite correlations are unlabelled)."
            ),
            source=source_label,
        )

    if isinstance(ground_truth_cases, (str, Path)):
        path = Path(ground_truth_cases)
        source_label = path.name
        if not path.is_file():
            return _unavailable_metric(
                key="correlation_accuracy",
                name="Cross-channel correlation accuracy",
                category="offline_evaluation",
                explanation=f"Unavailable: ground-truth file '{path.name}' not found.",
                source=source_label,
            )
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return _unavailable_metric(
                key="correlation_accuracy",
                name="Cross-channel correlation accuracy",
                category="offline_evaluation",
                explanation=f"Unavailable: could not parse correlation ground-truth data ({exc}).",
                source=source_label,
            )
        cases = raw.get("cases") if isinstance(raw, Mapping) else raw
    else:
        cases = list(ground_truth_cases)
        source_label = "Labelled correlation test cases"

    if not isinstance(cases, list) or not cases:
        return _unavailable_metric(
            key="correlation_accuracy",
            name="Cross-channel correlation accuracy",
            category="offline_evaluation",
            explanation="Unavailable: no labelled correlation test cases provided.",
            source=source_label,
        )

    correct = 0
    total = 0
    for case in cases:
        if not isinstance(case, Mapping):
            return _unavailable_metric(
                key="correlation_accuracy",
                name="Cross-channel correlation accuracy",
                category="offline_evaluation",
                explanation="Unavailable: ground-truth case entry is malformed.",
                source=source_label,
            )
        email_ev = case.get("email_event")
        login_ev = case.get("login_event")
        expected = case.get("expected_correlated")
        if not isinstance(email_ev, Mapping) or not isinstance(login_ev, Mapping) or not isinstance(expected, bool):
            return _unavailable_metric(
                key="correlation_accuracy",
                name="Cross-channel correlation accuracy",
                category="offline_evaluation",
                explanation="Unavailable: ground-truth cases must include email_event, login_event, and boolean expected_correlated.",
                source=source_label,
            )
        result = check_correlation(email_ev, login_ev)
        predicted = result.get("status") == "Possible cross-channel correlation"
        if predicted == expected:
            correct += 1
        total += 1

    accuracy = correct / total
    return _available_metric(
        key="correlation_accuracy",
        name="Cross-channel correlation accuracy",
        category="offline_evaluation",
        value=accuracy,
        display_value=f"{accuracy * 100:.1f}% ({correct}/{total})",
        explanation="Share of labelled email-login pairs correctly classified within the 72-hour correlation window.",
        source=source_label,
    )


def measure_benchmark_latency(
    service: Any,
    iterations: int = 5,
    url_fixtures_path: str | Path | None = None,
    normal_logins_path: str | Path | None = None,
    anomaly_logins_path: str | Path | None = None,
) -> dict[str, Any]:
    """Measure repeatable in-process alert-processing latency on bundled synthetic fixtures."""
    if iterations < 1:
        return {
            "status": "unavailable",
            "avg_latency_ms": None,
            "reason": "Benchmark iterations must be at least 1.",
            "measurement_method": "time.perf_counter() in-process benchmark",
            "source": "Bundled synthetic fixtures",
        }

    url_path = Path(url_fixtures_path) if url_fixtures_path is not None else DEFAULT_URL_FIXTURES_PATH
    norm_path = Path(normal_logins_path) if normal_logins_path is not None else DEFAULT_NORMAL_LOGINS_PATH
    anom_path = Path(anomaly_logins_path) if anomaly_logins_path is not None else DEFAULT_ANOMALY_LOGINS_PATH

    sample_url: str | None = None
    if url_path.is_file():
        try:
            fixtures = json.loads(url_path.read_text(encoding="utf-8"))
            if isinstance(fixtures, list):
                for item in fixtures:
                    if isinstance(item, Mapping) and item.get("url") and "expected_error" not in item:
                        sample_url = str(item["url"])
                        break
        except (OSError, json.JSONDecodeError):
            sample_url = None

    url_times_ms: list[float] = []
    if sample_url is not None:
        analyzer = getattr(service, "url_analyzer", None)
        run_url = analyzer.analyze if analyzer is not None else analyze_url_string
        # Warm call so lazy artifacts are loaded before timed iterations (without polluting live metrics).
        run_url(sample_url)
        for _ in range(iterations):
            t0 = perf_counter()
            run_url(sample_url)
            url_times_ms.append((perf_counter() - t0) * 1000.0)

    login_times_ms: list[float] = []
    if norm_path.is_file() and anom_path.is_file():
        history_df = load_login_logs(norm_path)
        events_df = load_login_logs(anom_path)
        for _ in range(iterations):
            t0 = perf_counter()
            analyze_login_events(events_df, history_df)
            login_times_ms.append((perf_counter() - t0) * 1000.0)

    all_samples = url_times_ms + login_times_ms
    if not all_samples:
        return {
            "status": "unavailable",
            "avg_latency_ms": None,
            "reason": "Bundled URL and login benchmark fixtures were not found.",
            "measurement_method": "time.perf_counter() in-process benchmark",
            "source": "Bundled synthetic fixtures",
        }

    url_avg = round(sum(url_times_ms) / len(url_times_ms), 2) if url_times_ms else None
    login_avg = round(sum(login_times_ms) / len(login_times_ms), 2) if login_times_ms else None
    combined_avg = round(sum(all_samples) / len(all_samples), 2)

    return {
        "status": "available",
        "avg_latency_ms": combined_avg,
        "url_avg_ms": url_avg,
        "login_batch_avg_ms": login_avg,
        "iterations": iterations,
        "reason": None,
        "measurement_method": (
            f"Repeatable in-process benchmark ({iterations} warm iterations per stage via time.perf_counter)"
        ),
        "source": "sample_data/module_b/url_fixtures.json & sample_data/module_c/*.csv",
    }


def build_detection_performance(
    service: Any,
    *,
    eval_report_path: str | Path | None = None,
    correlation_truth: Iterable[Mapping[str, Any]] | str | Path | None = None,
    benchmark_latency: Mapping[str, Any] | None = None,
    live_latencies_ms: Mapping[str, list[float]] | None = None,
) -> dict[str, Any]:
    """Assemble offline evaluation, correlation accuracy, and latency metrics."""
    offline = load_offline_eval_metrics(eval_report_path=eval_report_path)
    corr_metric = evaluate_correlation_accuracy(correlation_truth)
    bench = dict(benchmark_latency) if benchmark_latency is not None else measure_benchmark_latency(service)

    live_samples: list[float] = []
    if live_latencies_ms:
        for values in live_latencies_ms.values():
            live_samples.extend(values)
    live_latency = {
        "status": "available" if live_samples else "unavailable",
        "avg_latency_ms": round(sum(live_samples) / len(live_samples), 2) if live_samples else None,
        "sample_count": len(live_samples),
        "by_stage_ms": {
            stage: round(sum(vals) / len(vals), 2)
            for stage, vals in (live_latencies_ms or {}).items()
            if vals
        },
        "reason": None if live_samples else "No live scans or login analyses recorded in this server session yet.",
    }

    cards: list[dict[str, Any]] = []
    if offline["status"] == "available":
        m = offline["metrics"]
        src = offline["source"]
        specs = [
            ("accuracy", "Accuracy", m.get("accuracy"), "Share of all held-out URLs classified correctly (TP + TN) / Total."),
            ("precision", "Precision", m.get("precision"), "Share of URLs flagged as phishing that are truly phishing TP / (TP + FP)."),
            ("recall", "Recall", m.get("recall"), "Share of actual phishing URLs caught by the classifier TP / (TP + FN)."),
            ("f1", "F1-score", m.get("f1"), "Harmonic mean of precision and recall on the held-out URL test set."),
            ("fpr", "False-positive rate", m.get("fpr"), "Share of legitimate URLs mistakenly flagged as phishing FP / (FP + TN)."),
        ]
        for key, name, val, explanation in specs:
            if val is not None:
                cards.append(
                    _available_metric(
                        key=key,
                        name=name,
                        category="offline_evaluation",
                        value=val,
                        display_value=f"{val * 100:.2f}%",
                        explanation=explanation,
                        source=src,
                    )
                )
            else:
                cards.append(
                    _unavailable_metric(
                        key=key,
                        name=name,
                        category="offline_evaluation",
                        explanation="Unavailable: denominator in confusion matrix is zero.",
                        source=src,
                    )
                )
    else:
        reason = offline["reason"] or "Offline evaluation report unavailable."
        src = offline["source"]
        for key, name in (
            ("accuracy", "Accuracy"),
            ("precision", "Precision"),
            ("recall", "Recall"),
            ("f1", "F1-score"),
            ("fpr", "False-positive rate"),
        ):
            cards.append(
                _unavailable_metric(
                    key=key,
                    name=name,
                    category="offline_evaluation",
                    explanation=f"Unavailable: {reason}",
                    source=src,
                )
            )

    cards.append(corr_metric)

    if bench.get("status") == "available" and bench.get("avg_latency_ms") is not None:
        parts = []
        if bench.get("url_avg_ms") is not None:
            parts.append(f"URL check: {bench['url_avg_ms']} ms")
        if bench.get("login_batch_avg_ms") is not None:
            parts.append(f"14-event login batch: {bench['login_batch_avg_ms']} ms")
        detail = f" ({', '.join(parts)})" if parts else ""
        cards.append(
            _available_metric(
                key="avg_processing_latency_ms",
                name="Average alert-processing latency",
                category="benchmark_latency",
                value=float(bench["avg_latency_ms"]),
                display_value=f"{bench['avg_latency_ms']:.2f} ms",
                explanation=f"{bench['measurement_method']}{detail}.",
                source=bench["source"],
            )
        )
    else:
        cards.append(
            _unavailable_metric(
                key="avg_processing_latency_ms",
                name="Average alert-processing latency",
                category="benchmark_latency",
                explanation=f"Unavailable: {bench.get('reason') or 'Benchmark could not run.'}",
                source=bench.get("source") or "Bundled synthetic fixtures",
            )
        )

    return {
        "offline_evaluation": offline,
        "correlation_evaluation": corr_metric,
        "latency": {
            "benchmark": bench,
            "live": live_latency,
        },
        "metrics": cards,
    }
