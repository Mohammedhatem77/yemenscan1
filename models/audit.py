"""
Immutable Security & Operational Audit Log Model for YemenScan (IAM Phase 05).

Provides persistent, append-only `audit_logs` storage in PostgreSQL protected at both:
1. Database engine level: PostgreSQL BEFORE UPDATE / DELETE / TRUNCATE triggers raise
   an exception on any mutation or deletion attempt (`init_db.py`).
2. SQLAlchemy ORM level: `before_update` and `before_delete` mapper listeners reject
   in-process mutation or deletion attempts.

Strictly stores redacted security & administrative metadata ONLY — never passwords,
session IDs, CSRF tokens, API keys, raw scan target domains/URLs, or user scan findings.
"""

from sqlalchemy import Column, DateTime, Integer, String, event
from sqlalchemy.sql import func

from database import Base
from models.scan import JSON_TYPE


class AuditLog(Base):
    """Append-only persistent security, administrative, and operational audit trail."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), unique=True, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=func.now(), nullable=False, index=True)
    category = Column(String(40), nullable=False, index=True)
    event_type = Column(String(80), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="Info")
    actor_user_id = Column(Integer, nullable=True, index=True)
    actor_username = Column(String(120), nullable=True, index=True)
    actor_role = Column(String(40), nullable=True)
    target_type = Column(String(60), nullable=True)
    target_id = Column(String(120), nullable=True)
    component = Column(String(60), nullable=False, default="IAM")
    outcome = Column(String(20), nullable=False, index=True)
    summary = Column(String(500), nullable=False)
    ip_address = Column(String(64), nullable=True)
    details = Column(JSON_TYPE, nullable=True)

    def __repr__(self) -> str:
        return f"<AuditLog(event_id='{self.event_id}', event_type='{self.event_type}', outcome='{self.outcome}')>"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "timestamp": self.created_at.isoformat() if self.created_at else None,
            "category": self.category,
            "event_type": self.event_type,
            "severity": self.severity,
            "actor_user_id": self.actor_user_id,
            "actor": self.actor_username or "anonymous",
            "actor_role": self.actor_role,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "component": self.component,
            "outcome": self.outcome,
            "summary": self.summary,
            "ip_address": self.ip_address,
            "details": self.details or {},
        }


@event.listens_for(AuditLog, "before_update")
def _block_audit_log_update(mapper, connection, target):
    del mapper, connection, target
    raise PermissionError("audit_logs is append-only and immutable: UPDATE is prohibited.")


@event.listens_for(AuditLog, "before_delete")
def _block_audit_log_delete(mapper, connection, target):
    del mapper, connection, target
    raise PermissionError("audit_logs is append-only and immutable: DELETE is prohibited.")
