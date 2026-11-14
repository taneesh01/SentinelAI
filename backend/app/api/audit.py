"""
Phase 11 Audit Trail & Verification API Endpoints.

Locked Contract v1.5 §8.2:
- GET /audit/trail/{id}: Retrieve chronological audit trail with consistent read snapshot.
- GET /audit/mismatches: Query all action verification mismatch events.
- GET /audit/verify: Run global hash chain verification.
- GET /audit/events/{id}: Retrieve individual audit event by ID.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.audit.query import AuditQuery, InvestigationAuditTrail
from backend.app.audit.schemas import AuditEvent
from backend.app.audit.store import (
    DEFAULT_AUDIT_DB_PATH,
    AuditIntegrityError,
    ChainVerificationResult,
)
from backend.app.auth.dependencies import require_permission
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("/trail/{investigation_id}", response_model=InvestigationAuditTrail)
async def get_audit_trail(
    investigation_id: str,
    current_user: UserRecord = Depends(require_permission(Permission.AUDIT_READ)),
) -> InvestigationAuditTrail:
    """Retrieve complete chronologically ordered audit trail for an investigation under consistent read snapshot."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    query = AuditQuery(db_path)
    try:
        return query.get_investigation_trail(investigation_id)
    except AuditIntegrityError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Audit chain integrity failure: {str(e)}",
        )


@router.get("/mismatches", response_model=list[AuditEvent])
async def get_mismatches(
    current_user: UserRecord = Depends(require_permission(Permission.AUDIT_READ)),
) -> list[AuditEvent]:
    """Retrieve all ACTION_VERIFICATION_MISMATCH events across investigations."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    query = AuditQuery(db_path)
    try:
        return query.get_verification_mismatches()
    except AuditIntegrityError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Audit chain integrity failure: {str(e)}",
        )


@router.get("/verify", response_model=ChainVerificationResult)
async def verify_chain(
    current_user: UserRecord = Depends(require_permission(Permission.AUDIT_READ)),
) -> ChainVerificationResult:
    """Execute global SHA-256 hash-chain verification across all audit records."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    query = AuditQuery(db_path)
    return query.verify_global_chain()


@router.get("/events", response_model=list[AuditEvent])
async def list_recent_events(
    limit: int = Query(default=20, ge=1, le=100, description="Max events to return"),
    current_user: UserRecord = Depends(require_permission(Permission.AUDIT_READ)),
) -> list[AuditEvent]:
    """Retrieve most recent audit events across investigations with hash chain verification."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    query = AuditQuery(db_path)
    try:
        return query.get_recent_events(limit=limit)
    except AuditIntegrityError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Audit chain integrity failure: {str(e)}",
        )


@router.get("/events/{event_id}", response_model=AuditEvent)
async def get_event(
    event_id: str,
    current_user: UserRecord = Depends(require_permission(Permission.AUDIT_READ)),
) -> AuditEvent:
    """Retrieve a single audit event by unique event_id."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    query = AuditQuery(db_path)
    try:
        event = query.get_event_by_id(event_id)
        if not event:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Audit event '{event_id}' not found.",
            )
        return event
    except AuditIntegrityError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Audit chain integrity failure: {str(e)}",
        )
