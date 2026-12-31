from module_a.urgency import analyze_urgency


def test_benign_email_has_no_urgency():
    result = analyze_urgency("The library event is scheduled for next week.")
    assert result["score"] == 0
    assert result["severity"] == "none"
    assert result["matched_phrases"] == []


def test_one_urgency_indicator():
    result = analyze_urgency("Please act immediately.")
    assert result["score"] == 20
    assert result["severity"] == "low"
    assert result["matched_phrases"] == ["act immediately"]


def test_multiple_urgency_indicators():
    result = analyze_urgency("Act immediately. Your account will be suspended within 24 hours.")
    assert result["score"] == 60
    assert result["severity"] == "medium"
    assert result["matched_phrases"] == [
        "act immediately", "account will be suspended", "within 24 hours"
    ]


def test_mixed_case_and_whitespace():
    result = analyze_urgency("URGENT   VERIFICATION REQUIRED")
    assert result["matched_phrases"] == ["urgent verification required"]


def test_empty_body():
    assert analyze_urgency(None)["score"] == 0
    assert analyze_urgency("")["matched_phrases"] == []


def test_repeated_phrase_is_counted_once():
    result = analyze_urgency("Act immediately! Please ACT IMMEDIATELY!")
    assert result["score"] == 20
    assert result["matched_phrases"] == ["act immediately"]


def test_subject_only_urgency_and_legacy_one_argument_call():
    result = analyze_urgency(None, subject="URGENT: Verify Your Account Using the QR Code")
    assert result["score"] == 20
    assert result["matched_phrases"] == ["verify your account"]
    assert analyze_urgency("Please act immediately.")["score"] == 20


def test_body_only_new_urgency_phrases_and_whitespace_normalization():
    result = analyze_urgency(
        "Security   review today. Account access will be suspended today. "
        "Complete your verification immediately. Permanent account restrictions. Within 30 minutes."
    )
    assert result["score"] == 100
    assert result["severity"] == "high"
    assert result["matched_phrases"] == [
        "security review today",
        "account access will be suspended today",
        "complete your verification immediately",
        "permanent account restrictions",
        "within 30 minutes",
    ]


def test_subject_and_body_duplicate_or_overlapping_phrases_count_once():
    result = analyze_urgency(
        "Please verify your account now. Verify your account. Verify your account now.",
        subject="Verify Your Account",
    )
    assert result["score"] == 20
    assert result["matched_phrases"] == ["verify your account now"]


def test_normal_email_remains_no_urgency():
    result = analyze_urgency(
        "Your account summary is ready. Please review it when convenient.",
        subject="Monthly account update",
    )
    assert result["score"] == 0
    assert result["severity"] == "none"


def test_standalone_urgent_word_does_not_score():
    result = analyze_urgency("URGENT", subject="Urgent")
    assert result["score"] == 0
    assert result["matched_phrases"] == []
