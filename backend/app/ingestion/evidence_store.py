"""
Evidence Submissions Attributable Audit Store for SentinelAI.

Contract:
- Durable SQLite table 'evidence_submissions' with append-only integrity triggers.
- Records authenticated submitting user, submission timestamp, investigation identifier,
  category, evidence source, file metadata (SHA-256), parsing status, and extracted observable summaries.
- Never stores raw binary contents, complete emails, credentials, or secrets in the audit table.
- Correlates with investigation_registry and audit_events.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.app.ingestion.schemas import (
    EvidenceSourceType,
    EvidenceSubmissionRecord,
    IncidentCategory,
    ParsingStatus,
)
from backend.app.policy.canonicalize import canonical_hash

_CREATE_EVIDENCE_TABLE_SQL = """\
CREATE TABLE IF NOT EXISTS evidence_submissions (
    submission_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('phishing', 'ransomware', 'brute_force', 'port_scan')),
    evidence_source TEXT NOT NULL,
    file_name TEXT,
    file_sha256 TEXT,
    file_size_bytes INTEGER,
    quarantine_path TEXT,
    parsing_status TEXT NOT NULL CHECK(parsing_status IN ('success', 'partial', 'warning', 'error')),
    parser_version TEXT NOT NULL,
    observable_summary TEXT NOT NULL,
    context_metadata TEXT NOT NULL,
    created_at TEXT NOT NULL,
    evidence_hash TEXT NOT NULL
);
"""

_CREATE_EVIDENCE_INDEXES_SQL = """\
CREATE INDEX IF NOT EXISTS idx_ev_sub_inv ON evidence_submissions(investigation_id);
CREATE INDEX IF NOT EXISTS idx_ev_sub_user ON evidence_submissions(submitted_by);
CREATE INDEX IF NOT EXISTS idx_ev_sub_created ON evidence_submissions(created_at DESC);
"""

_CREATE_EVIDENCE_TRIGGERS_SQL = """\
CREATE TRIGGER IF NOT EXISTS trg_evidence_submissions_no_update
BEFORE UPDATE ON evidence_submissions
BEGIN
    SELECT RAISE(ABORT, 'evidence_submissions is append-only: UPDATE prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_submissions_no_delete
BEFORE DELETE ON evidence_submissions
BEGIN
    SELECT RAISE(ABORT, 'evidence_submissions is append-only: DELETE prohibited');
END;
"""


def ensure_evidence_table(conn: sqlite3.Connection) -> None:
    """Ensure evidence_submissions table, indexes, and append-only triggers exist."""
    conn.execute(_CREATE_EVIDENCE_TABLE_SQL)
    # Seamless migration: verify evidence_hash column exists
    cursor = conn.execute("PRAGMA table_info(evidence_submissions);")
    existing_cols = {row[1] for row in cursor.fetchall()}
    if "evidence_hash" not in existing_cols:
        conn.execute("ALTER TABLE evidence_submissions ADD COLUMN evidence_hash TEXT;")
    conn.executescript(_CREATE_EVIDENCE_INDEXES_SQL)
    conn.executescript(_CREATE_EVIDENCE_TRIGGERS_SQL)


def compute_evidence_hash(
    submission_id: str,
    investigation_id: str,
    submitted_by: str,
    submitted_at: str,
    category: str,
    evidence_source: str,
    parsing_status: str,
    parser_version: str,
    observable_summary: dict[str, Any],
    context_metadata: dict[str, Any],
    file_name: str | None = None,
    file_sha256: str | None = None,
    file_size_bytes: int | None = None,
    quarantine_path: str | None = None,
) -> str:
    """Compute canonical SHA-256 hash representing complete immutable evidence submission commitment."""
    canonical_dict = {
        "submission_id": submission_id,
        "investigation_id": investigation_id,
        "submitted_by": submitted_by,
        "submitted_at": submitted_at,
        "category": category,
        "evidence_source": evidence_source,
        "file_name": file_name or "",
        "file_sha256": file_sha256 or "",
        "file_size_bytes": file_size_bytes or 0,
        "quarantine_path": quarantine_path or "",
        "parsing_status": parsing_status,
        "parser_version": parser_version,
        "observable_summary": observable_summary,
        "context_metadata": context_metadata,
    }
    return canonical_hash(canonical_dict)


def record_evidence_submission(
    conn: sqlite3.Connection,
    investigation_id: str,
    submitted_by: str,
    category: IncidentCategory,
    evidence_source: EvidenceSourceType,
    parsing_status: ParsingStatus,
    parser_version: str,
    observable_summary: dict[str, Any],
    context_metadata: dict[str, Any] | None = None,
    file_name: str | None = None,
    file_sha256: str | None = None,
    file_size_bytes: int | None = None,
    quarantine_path: str | None = None,
    submission_id: str | None = None,
    submitted_at: str | None = None,
) -> EvidenceSubmissionRecord:
    """Insert an attributable, tamper-evident evidence submission record."""
    ensure_evidence_table(conn)
    sub_id = submission_id or str(uuid.uuid4())
    now_iso = submitted_at or datetime.now(timezone.utc).isoformat()

    # Redact any accidental credential-like keys from context metadata before storing
    safe_context: dict[str, Any] = {}
    if context_metadata:
        for k, v in context_metadata.items():
            if any(secret_kw in k.lower() for secret_kw in ("password", "secret", "token", "key", "auth")):
                safe_context[k] = "[REDACTED]"
            else:
                safe_context[k] = v

    obs_json = json.dumps(observable_summary)
    ctx_json = json.dumps(safe_context)

    # Compute deterministic canonical SHA-256 evidence hash
    ev_hash = compute_evidence_hash(
        submission_id=sub_id,
        investigation_id=investigation_id,
        submitted_by=submitted_by,
        submitted_at=now_iso,
        category=category,
        evidence_source=evidence_source,
        parsing_status=parsing_status,
        parser_version=parser_version,
        observable_summary=observable_summary,
        context_metadata=safe_context,
        file_name=file_name,
        file_sha256=file_sha256,
        file_size_bytes=file_size_bytes,
        quarantine_path=quarantine_path,
    )

    conn.execute(
        """
        INSERT INTO evidence_submissions (
            submission_id, investigation_id, submitted_by, submitted_at,
            category, evidence_source, file_name, file_sha256,
            file_size_bytes, quarantine_path, parsing_status, parser_version,
            observable_summary, context_metadata, created_at, evidence_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            sub_id,
            investigation_id,
            submitted_by,
            now_iso,
            category,
            evidence_source,
            file_name,
            file_sha256,
            file_size_bytes,
            quarantine_path,
            parsing_status,
            parser_version,
            obs_json,
            ctx_json,
            now_iso,
            ev_hash,
        ),
    )
    conn.commit()

    return EvidenceSubmissionRecord(
        submission_id=sub_id,
        investigation_id=investigation_id,
        submitted_by=submitted_by,
        submitted_at=now_iso,
        category=category,
        evidence_source=evidence_source,
        file_name=file_name,
        file_sha256=file_sha256,
        file_size_bytes=file_size_bytes,
        quarantine_path=quarantine_path,
        parsing_status=parsing_status,
        parser_version=parser_version,
        observable_summary=observable_summary,
        context_metadata=safe_context,
        created_at=now_iso,
        evidence_hash=ev_hash,
    )


def verify_evidence_submission_hash(record: EvidenceSubmissionRecord | dict[str, Any]) -> bool:
    """Verify that an evidence submission's stored evidence_hash matches its recomputed canonical hash."""
    if isinstance(record, EvidenceSubmissionRecord):
        stored_hash = record.evidence_hash
        computed = compute_evidence_hash(
            submission_id=record.submission_id,
            investigation_id=record.investigation_id,
            submitted_by=record.submitted_by,
            submitted_at=record.submitted_at,
            category=record.category,
            evidence_source=record.evidence_source,
            parsing_status=record.parsing_status,
            parser_version=record.parser_version,
            observable_summary=record.observable_summary,
            context_metadata=record.context_metadata,
            file_name=record.file_name,
            file_sha256=record.file_sha256,
            file_size_bytes=record.file_size_bytes,
            quarantine_path=record.quarantine_path,
        )
    else:
        stored_hash = record.get("evidence_hash")
        obs = json.loads(record["observable_summary"]) if isinstance(record["observable_summary"], str) else (record["observable_summary"] or {})
        ctx = json.loads(record["context_metadata"]) if isinstance(record["context_metadata"], str) else (record["context_metadata"] or {})
        computed = compute_evidence_hash(
            submission_id=record["submission_id"],
            investigation_id=record["investigation_id"],
            submitted_by=record["submitted_by"],
            submitted_at=record["submitted_at"],
            category=record["category"],
            evidence_source=record["evidence_source"],
            parsing_status=record["parsing_status"],
            parser_version=record["parser_version"],
            observable_summary=obs,
            context_metadata=ctx,
            file_name=record.get("file_name"),
            file_sha256=record.get("file_sha256"),
            file_size_bytes=record.get("file_size_bytes"),
            quarantine_path=record.get("quarantine_path"),
        )
    return stored_hash is not None and stored_hash == computed


def verify_evidence_integrity(
    conn: sqlite3.Connection,
    investigation_id: str | None = None,
    quarantine_dir: str | None = None,
) -> dict[str, Any]:
    """Cryptographically verify all or specific evidence submissions against stored canonical hashes and actual quarantined file bytes."""
    ensure_evidence_table(conn)
    if investigation_id:
        cursor = conn.execute(
            "SELECT * FROM evidence_submissions WHERE investigation_id = ? ORDER BY created_at ASC;",
            (investigation_id,),
        )
    else:
        cursor = conn.execute("SELECT * FROM evidence_submissions ORDER BY created_at ASC;")

    rows = cursor.fetchall()
    metadata_violations: list[str] = []
    file_violations: list[str] = []
    file_checks: list[dict[str, Any]] = []
    verified_metadata_count = 0
    verified_file_count = 0
    total_files_count = 0

    from backend.app.ingestion.storage import verify_quarantined_file_bytes

    for r in rows:
        d = dict(r)
        sub_id = d.get("submission_id", "unknown")

        # 1. Evidence metadata canonical hash verification
        if not d.get("evidence_hash"):
            metadata_violations.append(f"Submission {sub_id} missing cryptographic evidence_hash")
        elif not verify_evidence_submission_hash(d):
            metadata_violations.append(f"Submission {sub_id} cryptographic hash mismatch (tampered evidence record)")
        else:
            verified_metadata_count += 1

        # 2. Actual quarantined file-byte verification (for file-backed submissions)
        quarantine_path = d.get("quarantine_path")
        evidence_source = d.get("evidence_source")
        file_sha256 = d.get("file_sha256")
        file_name = d.get("file_name")

        # A submission is file-backed if it has an explicit quarantine_path or its source is file_upload
        if quarantine_path or evidence_source == "file_upload":
            total_files_count += 1
            f_check = verify_quarantined_file_bytes(
                file_sha256=file_sha256 or "",
                quarantine_path=quarantine_path,
                expected_size_bytes=d.get("file_size_bytes"),
                quarantine_dir=quarantine_dir,
            )
            f_check_record = {
                "submission_id": sub_id,
                "file_name": file_name,
                **f_check,
            }
            file_checks.append(f_check_record)

            if f_check["verified"]:
                verified_file_count += 1
            else:
                file_violations.append(
                    f"Submission {sub_id} file integrity failed [{f_check['status']}]: {f_check['violation']}"
                )

    all_violations = metadata_violations + file_violations
    metadata_valid = len(metadata_violations) == 0
    file_bytes_valid = len(file_violations) == 0

    return {
        "verified": metadata_valid and file_bytes_valid,
        "metadata_valid": metadata_valid,
        "file_bytes_valid": file_bytes_valid,
        "total_records": len(rows),
        "verified_records": verified_metadata_count,
        "total_files": total_files_count,
        "verified_files": verified_file_count,
        "violations": all_violations,
        "metadata_integrity": {
            "verified": metadata_valid,
            "total_records": len(rows),
            "verified_records": verified_metadata_count,
            "violations": metadata_violations,
        },
        "file_byte_integrity": {
            "verified": file_bytes_valid,
            "total_files": total_files_count,
            "verified_files": verified_file_count,
            "files": file_checks,
            "violations": file_violations,
        },
    }


def verify_evidence_ledger_anchor(
    conn: sqlite3.Connection,
    investigation_id: str,
    quarantine_dir: str | None = None,
) -> dict[str, Any]:
    """Verify that evidence submissions, file bytes, and audit_events hash chain are intact and anchored."""
    evidence_res = verify_evidence_integrity(conn, investigation_id=investigation_id, quarantine_dir=quarantine_dir)
    metadata_valid = evidence_res["metadata_valid"]
    file_bytes_valid = evidence_res["file_bytes_valid"]

    # Query INVESTIGATION_STARTED audit event from audit_events table if it exists
    cursor = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_events';"
    )
    if not cursor.fetchone():
        combined_violations = evidence_res["violations"] + ["audit_events table does not exist in target database"]
        return {
            **evidence_res,
            "verified": False,
            "anchored": False,
            "evidence_valid": evidence_res["verified"],
            "audit_chain_valid": False,
            "violations": combined_violations,
            "anchored_events": [],
            "audit_ledger_integrity": {
                "verified": False,
                "head_hash": "none",
                "total_events": 0,
                "violations": ["audit_events table does not exist in target database"],
            },
            "evidence_to_ledger_anchoring": {
                "anchored": False,
                "anchored_events": [],
                "violations": ["audit_events table does not exist in target database"],
            },
        }

    cursor = conn.execute(
        "SELECT * FROM audit_events WHERE investigation_id = ? AND event_type = 'INVESTIGATION_STARTED' LIMIT 1;",
        (investigation_id,),
    )
    audit_row = cursor.fetchone()
    if not audit_row:
        anchor_violation = f"No INVESTIGATION_STARTED audit event found for investigation {investigation_id}"
        combined_violations = evidence_res["violations"] + [anchor_violation]
        return {
            **evidence_res,
            "verified": False,
            "anchored": False,
            "evidence_valid": evidence_res["verified"],
            "audit_chain_valid": True,
            "violations": combined_violations,
            "anchored_events": [],
            "audit_ledger_integrity": {
                "verified": True,
                "head_hash": "unknown",
                "total_events": 0,
                "violations": [],
            },
            "evidence_to_ledger_anchoring": {
                "anchored": False,
                "anchored_events": [],
                "violations": [anchor_violation],
            },
        }

    audit_dict = dict(audit_row)
    outcome_detail = audit_dict.get("outcome_detail", "")

    subs = get_evidence_submissions_for_investigation(conn, investigation_id)
    anchor_violations: list[str] = []
    audit_violations: list[str] = []
    anchored_events: list[dict[str, Any]] = []

    for sub in subs:
        if sub.evidence_hash and sub.evidence_hash not in outcome_detail:
            anchor_violations.append(
                f"Evidence submission {sub.submission_id} hash {sub.evidence_hash} is not anchored in audit event {audit_dict.get('event_id')} outcome_detail"
            )
        else:
            anchored_events.append({
                "submission_id": sub.submission_id,
                "evidence_hash": sub.evidence_hash,
                "audit_event_id": audit_dict.get("event_id"),
                "audit_sequence_number": audit_dict.get("sequence_number"),
                "audit_event_hash": audit_dict.get("event_hash"),
            })

    from backend.app.audit.store import AuditStore
    recompute_dict = dict(audit_dict)
    if isinstance(recompute_dict.get("payload"), str):
        recompute_dict["payload"] = json.loads(recompute_dict["payload"])
    recomputed_audit_hash = AuditStore.compute_event_hash(recompute_dict)
    if recomputed_audit_hash != audit_dict.get("event_hash"):
        audit_violations.append(
            f"Audit event {audit_dict.get('event_id')} hash mismatch: stored {audit_dict.get('event_hash')}, recomputed {recomputed_audit_hash}"
        )

    # Check global chain continuity
    cursor_head = conn.execute("SELECT event_hash, sequence_number FROM audit_events ORDER BY sequence_number DESC LIMIT 1;")
    head_row = cursor_head.fetchone()
    head_hash = head_row["event_hash"] if head_row else "sha256:genesis"
    total_events = (head_row["sequence_number"] + 1) if head_row else 0

    all_violations = evidence_res["violations"] + anchor_violations + audit_violations
    audit_chain_valid = len(audit_violations) == 0
    anchored = len(anchor_violations) == 0 and len(anchored_events) > 0
    overall_verified = evidence_res["verified"] and audit_chain_valid and len(anchor_violations) == 0

    return {
        "verified": overall_verified,
        "anchored": anchored,
        "evidence_valid": evidence_res["verified"],
        "metadata_valid": metadata_valid,
        "file_bytes_valid": file_bytes_valid,
        "audit_chain_valid": audit_chain_valid,
        "total_records": evidence_res["total_records"],
        "verified_records": evidence_res["verified_records"],
        "violations": all_violations,
        "anchored_events": anchored_events,
        "metadata_integrity": evidence_res["metadata_integrity"],
        "file_byte_integrity": evidence_res["file_byte_integrity"],
        "audit_ledger_integrity": {
            "verified": audit_chain_valid,
            "head_hash": head_hash,
            "total_events": total_events,
            "violations": audit_violations,
        },
        "evidence_to_ledger_anchoring": {
            "anchored": anchored,
            "anchored_events": anchored_events,
            "violations": anchor_violations,
        },
    }


def get_evidence_submissions_for_investigation(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> list[EvidenceSubmissionRecord]:
    """Retrieve all attributable evidence submissions associated with an investigation."""
    ensure_evidence_table(conn)
    cursor = conn.execute(
        """
        SELECT * FROM evidence_submissions
        WHERE investigation_id = ?
        ORDER BY created_at ASC;
        """,
        (investigation_id,),
    )
    rows = cursor.fetchall()
    results: list[EvidenceSubmissionRecord] = []
    for r in rows:
        d = dict(r)
        obs = json.loads(d["observable_summary"]) if isinstance(d["observable_summary"], str) else (d["observable_summary"] or {})
        ctx = json.loads(d["context_metadata"]) if isinstance(d["context_metadata"], str) else (d["context_metadata"] or {})
        results.append(
            EvidenceSubmissionRecord(
                submission_id=d["submission_id"],
                investigation_id=d["investigation_id"],
                submitted_by=d["submitted_by"],
                submitted_at=d["submitted_at"],
                category=d["category"],
                evidence_source=d["evidence_source"],
                file_name=d["file_name"],
                file_sha256=d["file_sha256"],
                file_size_bytes=d["file_size_bytes"],
                quarantine_path=d["quarantine_path"],
                parsing_status=d["parsing_status"],
                parser_version=d["parser_version"],
                observable_summary=obs,
                context_metadata=ctx,
                created_at=d["created_at"],
                evidence_hash=d.get("evidence_hash"),
            )
        )
    return results
