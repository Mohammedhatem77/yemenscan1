"""
Security Support Modules for YemScan ISAE (Phase 4 — Sections 14 & 15):
- Secure Logging & Safe Error Sanitization (`safe_logging.py`)
- Untrusted Content Trust Boundary & Prompt-Injection Defense Foundations (`untrusted_content.py`)
"""

from core.ai_analysis.security.safe_logging import (
    SafeAuditEvent,
    SafeLogFilter,
    build_safe_audit_event,
    safe_exception_summary,
    safe_validation_error_summary,
    sanitize_log_message,
)
from core.ai_analysis.security.untrusted_content import (
    ControlPlaneSnapshot,
    UntrustedContentGuard,
    UntrustedContentInspectionResult,
)

__all__ = [
    "SafeAuditEvent",
    "SafeLogFilter",
    "sanitize_log_message",
    "safe_validation_error_summary",
    "safe_exception_summary",
    "build_safe_audit_event",
    "ControlPlaneSnapshot",
    "UntrustedContentInspectionResult",
    "UntrustedContentGuard",
]
