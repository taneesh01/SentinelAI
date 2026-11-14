"""
Phase 10 Audit Subsystem.
"""
from backend.app.audit.query import (
    AuditQuery,
    InvestigationAuditTrail,
)
from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEvent,
    AuditEventPayload,
    AuditEventType,
    SafeErrorMetadata,
)
from backend.app.audit.store import (
    DEFAULT_AUDIT_DB_PATH,
    AuditIdempotencyConflictError,
    AuditIntegrityError,
    AuditPersistenceError,
    AuditStore,
    ChainVerificationResult,
    create_audit_connection,
)

__all__ = [
    "AuditEvent",
    "AuditEventPayload",
    "AuditEventType",
    "AuditIdempotencyConflictError",
    "AuditIntegrityError",
    "AuditPersistenceError",
    "AuditQuery",
    "AuditRecorder",
    "AuditStore",
    "ChainVerificationResult",
    "DEFAULT_AUDIT_DB_PATH",
    "InvestigationAuditTrail",
    "SafeErrorMetadata",
    "create_audit_connection",
]
