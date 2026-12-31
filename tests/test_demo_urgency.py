from pathlib import Path
from email.message import EmailMessage

from integration.pipeline import analyze_email
from module_a import process_email


FIXTURE = Path("module_a/samples/20_urgent_qr_demo.eml")
DEMO_URL = "http://account-security-check.example/verify?case=demo-01"


def test_dedicated_demo_email_extracts_pdf_qr_and_module_b_url():
    raw = FIXTURE.read_bytes()
    extracted = process_email(raw)
    assert extracted["sender"] == "Account Notice <notice@account-alert.example>"
    assert extracted["user_id"] == "asha@example.com"
    assert extracted["subject"] == "Immediate action required: verify access today"
    assert "Act immediately" in extracted["body_text"]
    assert any(f["file"] == "synthetic-access-notice.pdf" and f["type"] == "pdf" for f in extracted["files_checked"])
    assert extracted["qr_payloads"] == [DEMO_URL]
    assert extracted["extracted_urls"] == [DEMO_URL]

    analyzed = analyze_email(raw)
    assert analyzed["user_id"] == "asha@example.com"
    assert [item["url"] for item in analyzed["url_analyses"]] == [DEMO_URL]
    assert analyzed["url_analyses"][0]["risk_level"] in {"MEDIUM", "HIGH"}
    assert analyzed["urgency_analysis"]["analysis_type"] == "rule_based"


def test_integrated_email_response_keeps_urgency_evidence_in_event():
    result = analyze_email(FIXTURE.read_bytes())
    urgency = result["urgency_analysis"]
    assert urgency["score"] > 0
    assert urgency["matched_phrases"]
    assert result["email_event"]["evidence"]["urgency_analysis"] == urgency


def test_existing_urgent_demo_email_remains_at_100():
    result = analyze_email(FIXTURE.read_bytes())
    assert result["urgency_analysis"]["score"] == 100
    assert result["urgency_analysis"]["severity"] == "high"


def test_new_urgent_qr_email_scores_subject_and_body_without_qr_bonus():
    message = EmailMessage()
    message["From"] = "demo-sender@example.test"
    message["To"] = "asha@example.com"
    message["Subject"] = "URGENT: Verify Your Account Using the QR Code"
    message.set_content(
        "URGENT\nVerify Your Account\nSecurity review today\n"
        "Please scan the attached QR code\n"
    )
    message.add_attachment(
        b"synthetic image bytes", maintype="image", subtype="png",
        filename="account_verification_qr.png",
    )

    result = analyze_email(message.as_bytes())
    urgency = result["urgency_analysis"]
    assert urgency["score"] == 40
    assert urgency["severity"] == "medium"
    assert urgency["matched_phrases"] == ["verify your account", "security review today"]


def test_multipart_text_and_html_alternatives_do_not_double_count():
    message = EmailMessage()
    message["From"] = "demo-sender@example.test"
    message["To"] = "asha@example.com"
    message["Subject"] = "Account update"
    phrase = "Security review today. Please verify your account."
    message.set_content(phrase)
    message.add_alternative(f"<html><body><p>{phrase}</p></body></html>", subtype="html")

    result = analyze_email(message.as_bytes())
    assert result["email"]["body_text"] == phrase
    assert result["urgency_analysis"]["score"] == 40
    assert result["urgency_analysis"]["matched_phrases"] == [
        "verify your account", "security review today"
    ]


def _multipart_email(plain_text: str, html_text: str) -> bytes:
    message = EmailMessage()
    message["From"] = "demo-sender@example.test"
    message["To"] = "asha@example.com"
    message["Subject"] = "Monthly note"
    message.set_content(plain_text)
    message.add_alternative(
        f"<html><body><p>{html_text}</p></body></html>", subtype="html"
    )
    return message.as_bytes()


def test_html_only_urgency_is_analyzed_from_visible_text():
    result = analyze_email(
        _multipart_email(
            "Your account summary is ready.",
            "Verify your account now.",
        )
    )
    assert "Verify your account now." in result["email"]["body_text"]
    assert result["urgency_analysis"]["score"] == 20
    assert result["urgency_analysis"]["matched_phrases"] == ["verify your account now"]


def test_plain_text_only_urgency_remains_detected():
    result = analyze_email(
        _multipart_email(
            "Security review today.",
            "Your account summary is ready.",
        )
    )
    assert result["urgency_analysis"]["score"] == 20
    assert result["urgency_analysis"]["matched_phrases"] == ["security review today"]


def test_equivalent_plain_and_html_phrase_counts_once():
    result = analyze_email(
        _multipart_email("Security review today.", "Security review today.")
    )
    assert result["urgency_analysis"]["score"] == 20
    assert result["urgency_analysis"]["matched_phrases"] == ["security review today"]


def test_distinct_phrases_across_plain_and_html_are_both_counted():
    result = analyze_email(
        _multipart_email("Security review today.", "Verify your account now.")
    )
    assert result["urgency_analysis"]["score"] == 40
    assert result["urgency_analysis"]["matched_phrases"] == [
        "verify your account now", "security review today"
    ]


def test_normal_multipart_email_remains_unscored():
    result = analyze_email(
        _multipart_email(
            "Your monthly account summary is ready.",
            "Please review it when convenient.",
        )
    )
    assert result["urgency_analysis"]["score"] == 0
    assert result["urgency_analysis"]["severity"] == "none"
