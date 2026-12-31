"""QRakshak Module A: email, QR, UPI and attachment extraction."""

from .module_a import MAX_EMAIL_BYTES, MAX_PDF_PAGES, process_email, process_many
from .urgency import analyze_urgency

__all__ = ["MAX_EMAIL_BYTES", "MAX_PDF_PAGES", "process_email", "process_many", "analyze_urgency"]
