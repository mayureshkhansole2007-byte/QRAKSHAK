"""Explainable rule-based detection of urgency and pressure language in email text."""

from __future__ import annotations

import re

_PHRASES = (
    "act immediately",
    "action required immediately",
    "immediate action required",
    "account will be suspended",
    "account suspension",
    "account will be closed",
    "account closure",
    "access will be restricted",
    "failure to comply",
    "within 24 hours",
    "within 48 hours",
    "before the deadline",
    "urgent verification required",
    "verify your account now",
    "verify immediately",
    "respond immediately",
    "verify your account",
    "security review today",
    "account access will be suspended today",
    "complete your verification immediately",
    "permanent account restrictions",
    "within 30 minutes",
)


def analyze_urgency(body_text: str | None, *, subject: str | None = None) -> dict[str, object]:
    """Score distinct known pressure phrases; this is a heuristic, not a classifier.

    ``subject`` is optional to preserve existing callers that provide only a body.
    A phrase is counted once across both fields, and a longer configured phrase wins
    when configured phrases overlap in the same text span.
    """
    text = " ".join(f"{subject or ''} . {body_text or ''}".split()).casefold()
    candidates: list[tuple[int, int, int, str]] = []
    for order, phrase in enumerate(_PHRASES):
        words = r"\s+".join(re.escape(word) for word in phrase.split())
        for match in re.finditer(r"(?<!\w)" + words + r"(?!\w)", text):
            candidates.append((match.start(), match.end(), order, phrase))

    present_phrases = {candidate[3] for candidate in candidates}
    shadowed_phrases = {
        phrase
        for phrase in present_phrases
        if any(phrase != other and phrase in other for other in present_phrases)
    }
    selected: list[tuple[int, int, int, str]] = []
    selected_phrases: set[str] = set()
    for candidate in sorted(candidates, key=lambda item: (-(item[1] - item[0]), item[0], item[2])):
        start, end, _, phrase = candidate
        if phrase in shadowed_phrases:
            continue
        if phrase in selected_phrases:
            continue
        if any(start < other_end and other_start < end for other_start, other_end, _, _ in selected):
            continue
        selected.append(candidate)
        selected_phrases.add(phrase)
    matched = [phrase for phrase in _PHRASES if phrase in selected_phrases]
    score = min(100, len(matched) * 20)
    severity = "none" if score == 0 else "low" if score <= 20 else "medium" if score <= 60 else "high"
    explanation = (
        "No configured urgency or pressure phrases were found."
        if not matched
        else f"Found {len(matched)} distinct urgency or pressure phrase(s); each contributes 20 points, capped at 100."
    )
    return {
        "score": score,
        "severity": severity,
        "matched_phrases": matched,
        "explanation": explanation,
        "analysis_type": "rule_based",
    }
