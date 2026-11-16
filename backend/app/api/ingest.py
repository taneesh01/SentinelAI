"""
Evidence Ingestion and Parsing API Endpoints for SentinelAI.

Contracts:
- POST /ingest/parse: Parse pasted text, URLs, or structured evidence and extract observables before dispatch.
- POST /ingest/upload: Multipart upload of evidence files (.eml, binaries, logs, PCAPs) with safe quarantine.
- POST /ingest/dispatch: Confirm and dispatch investigation, generating attributable audit records.
- GET /investigations/{id}/evidence: Retrieve evidence submission provenance for an investigation.
"""
from __future__ import annotations

import base64
import json
import uuid
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status as http_status,
)

from backend.app.api.investigations import (
    InvestigationTriggerRequest,
    _handle_investigation_trigger,
)
from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings
from backend.app.ingestion.evidence_store import (
    ensure_evidence_table,
    get_evidence_submissions_for_investigation,
    record_evidence_submission,
    verify_evidence_integrity,
    verify_evidence_ledger_anchor,
)
from backend.app.ingestion.normalizer import normalize_evidence_to_graph_payload
from backend.app.ingestion.parsers.brute_force import parse_brute_force_evidence
from backend.app.ingestion.parsers.phishing import parse_phishing_evidence
from backend.app.ingestion.parsers.port_scan import parse_port_scan_evidence
from backend.app.ingestion.parsers.ransomware import parse_ransomware_evidence
from backend.app.ingestion.schemas import (
    EvidenceParsingResult,
    EvidenceSubmissionRecord,
    IngestDispatchRequest,
    IngestParseRequest,
    IngestUploadRequest,
)

router = APIRouter(prefix="/ingest", tags=["Evidence Ingestion"])


@router.post("/parse", response_model=EvidenceParsingResult)
async def parse_evidence_text(
    payload: IngestParseRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> EvidenceParsingResult:
    """Parse text-based evidence (email, URLs, auth logs, or alerts) and extract observables."""
    cat = payload.category
    context = payload.context or {}

    if cat == "phishing":
        return parse_phishing_evidence(
            text=payload.evidence_text,
            urls=payload.urls,
            context=context,
        )
    elif cat == "ransomware":
        return parse_ransomware_evidence(
            note_text=payload.evidence_text,
            context=context,
            uploader=current_user.username,
        )
    elif cat == "brute_force":
        return parse_brute_force_evidence(
            log_text=payload.evidence_text,
            context=context,
        )
    elif cat == "port_scan":
        return parse_port_scan_evidence(
            alert_text=payload.evidence_text,
            context=context,
        )

    raise HTTPException(
        status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"Unknown incident category '{cat}'.",
    )


@router.post("/upload", response_model=EvidenceParsingResult)
async def upload_evidence_file(
    payload: IngestUploadRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> EvidenceParsingResult:
    """Upload and process evidence files with safe quarantine and zero host execution."""
    category = payload.category.lower().strip()
    valid_categories = {"phishing", "ransomware", "brute_force", "port_scan"}
    if category not in valid_categories:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid category '{category}'. Must be one of: {', '.join(sorted(valid_categories))}.",
        )

    context = payload.context or {}
    evidence_text = payload.evidence_text

    # Decode binary bytes or text
    file_bytes: bytes = b""
    if payload.file_content_base64:
        try:
            file_bytes = base64.b64decode(payload.file_content_base64)
        except Exception:
            raise HTTPException(
                status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid base64 encoding for file content.",
            )
    elif payload.file_text:
        file_bytes = payload.file_text.encode("utf-8")

    if not file_bytes and not evidence_text:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Either file content or evidence text must be provided.",
        )

    if len(file_bytes) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=http_status.HTTP_413_CONTENT_TOO_LARGE,
            detail="File size exceeds maximum allowed limit of 10 MB.",
        )

    filename = payload.filename or "uploaded_evidence"

    if category == "phishing":
        return parse_phishing_evidence(
            text=evidence_text,
            raw_bytes=file_bytes if file_bytes else None,
            filename=filename,
            context=context,
        )
    elif category == "ransomware":
        return parse_ransomware_evidence(
            file_bytes=file_bytes if file_bytes else None,
            filename=filename,
            note_text=evidence_text,
            context=context,
            uploader=current_user.username,
        )
    elif category == "brute_force":
        return parse_brute_force_evidence(
            log_text=evidence_text,
            csv_bytes=file_bytes if file_bytes else None,
            context=context,
        )
    elif category == "port_scan":
        is_pcap = any(filename.lower().endswith(ext) for ext in (".pcap", ".cap", ".pcapng"))
        return parse_port_scan_evidence(
            alert_text=evidence_text,
            pcap_bytes=file_bytes if is_pcap else None,
            json_or_csv_bytes=file_bytes if not is_pcap else None,
            context=context,
            filename=filename,
            uploader=current_user.username,
        )

    raise HTTPException(
        status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"Unhandled category '{category}'.",
    )


@router.post("/dispatch", status_code=http_status.HTTP_200_OK)
async def dispatch_evidence_investigation(
    payload: IngestDispatchRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> dict[str, Any]:
    """Confirm evidence, log attributable audit record, and dispatch autonomous investigation."""
    inv_id = payload.investigation_id or f"inv-{payload.category[:5]}-{uuid.uuid4().hex[:8]}"
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH

    # Normalize observables into raw_payload for existing SecOps graph engine
    normalized_raw_payload = normalize_evidence_to_graph_payload(
        category=payload.category,
        observables=payload.observables,
        context=payload.context,
    )

    # 1. Attributable internal evidence audit record
    conn = create_audit_connection(db_path)
    try:
        ensure_evidence_table(conn)
        quarantine_p = payload.context.get("quarantine_path")
        file_sha = (
            payload.context.get("file_sha256")
            or (payload.observables.file_hashes[0] if payload.observables.file_hashes else None)
        )
        if not file_sha and quarantine_p:
            base_fname = os.path.basename(quarantine_p)
            if base_fname.endswith(".quarantine"):
                candidate_hash = base_fname[:-len(".quarantine")]
                if len(candidate_hash) == 64 and all(c in "0123456789abcdefABCDEF" for c in candidate_hash):
                    file_sha = candidate_hash.lower()

        file_size = payload.context.get("file_size_bytes")
        ev_source = payload.evidence_source
        if quarantine_p and ev_source == "pasted_text":
            ev_source = "file_upload"

        sub_record = record_evidence_submission(
            conn=conn,
            investigation_id=inv_id,
            submitted_by=current_user.username,
            category=payload.category,
            evidence_source=ev_source,
            parsing_status="success",
            parser_version="ingestion_v1.0",
            observable_summary={
                "indicators": payload.observables.indicators,
                "urls_count": len(payload.observables.urls),
                "domains_count": len(payload.observables.domains),
                "ips_count": len(payload.observables.ipv4_addresses),
                "files_count": len(payload.observables.file_hashes),
            },
            context_metadata=payload.context,
            file_name=payload.context.get("filename"),
            file_sha256=file_sha,
            quarantine_path=quarantine_p,
            file_size_bytes=file_size,
        )
    finally:
        conn.close()

    # Bind cryptographic evidence hash and submission ID into engine payload
    normalized_raw_payload["evidence_submission_id"] = sub_record.submission_id
    if sub_record.evidence_hash:
        normalized_raw_payload["evidence_hash"] = sub_record.evidence_hash

    # 2. Trigger investigation through existing engine
    trigger_req = InvestigationTriggerRequest(
        event_type=payload.category,
        raw_payload=normalized_raw_payload,
        investigation_id=inv_id,
        is_test=payload.is_test,
    )

    result = await _handle_investigation_trigger(trigger_req, current_user)
    return result


# Investigation provenance query endpoint
investigations_evidence_router = APIRouter(tags=["Investigations"])


@investigations_evidence_router.get(
    "/investigations/{investigation_id}/evidence",
    response_model=list[EvidenceSubmissionRecord],
)
async def get_investigation_evidence(
    investigation_id: str,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> list[EvidenceSubmissionRecord]:
    """Retrieve immutable, attributable evidence submission records for an investigation."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        return get_evidence_submissions_for_investigation(conn, investigation_id)
    finally:
        conn.close()


@investigations_evidence_router.get(
    "/investigations/{investigation_id}/evidence/verify",
    response_model=dict[str, Any],
)
async def verify_investigation_evidence_chain(
    investigation_id: str,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> dict[str, Any]:
    """Verify cryptographic canonical hash commitments for an investigation's evidence submissions and audit anchor."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        return verify_evidence_ledger_anchor(
            conn,
            investigation_id=investigation_id,
            quarantine_dir=settings.quarantine_dir,
        )
    finally:
        conn.close()
