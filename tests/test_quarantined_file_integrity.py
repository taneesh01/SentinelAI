"""
Dedicated Verification Tests for Quarantined Evidence File Integrity.

Covers Priority 1:
1. Quarantined file resolution via server-generated identifier.
2. Safe verification inside configured quarantine directory.
3. Streaming SHA-256 byte recalculation without code execution.
4. Detection of byte modifications, truncation, and missing files.
5. Path traversal and symlink escape rejection.
6. Multi-dimensional verification response distinguishing:
   - Evidence metadata integrity
   - Evidence file-byte integrity
   - Cryptographic audit-ledger integrity
   - Evidence-to-ledger anchoring
7. Preservation of quarantine permissions (0o600) and historical database records.
"""
from __future__ import annotations

import base64
import hashlib
import os
import pytest
from fastapi.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_session, create_user, init_auth_db
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.ingestion.evidence_store import (
    ensure_evidence_table,
    get_evidence_submissions_for_investigation,
    record_evidence_submission,
    verify_evidence_integrity,
    verify_evidence_ledger_anchor,
)
from backend.app.ingestion.storage import (
    DEFAULT_QUARANTINE_DIR,
    quarantine_file,
    verify_quarantined_file_bytes,
)
from backend.app.main import create_app
from backend.app.registry.store import init_registry_db


@pytest.fixture
def file_test_env(tmp_path, monkeypatch):
    """Sets up an isolated SQLite database and isolated quarantine directory."""
    test_db = str(tmp_path / "test_file_audit.db")
    test_lock = str(tmp_path / ".test.lock")
    quarantine_dir = str(tmp_path / "quarantine")
    os.makedirs(quarantine_dir, exist_ok=True)

    from backend.app.core.config import get_settings
    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(settings, "checkpointer_backend", "memory")
    monkeypatch.setattr(settings, "quarantine_dir", quarantine_dir)
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.ingestion.storage.DEFAULT_QUARANTINE_DIR", quarantine_dir)

    ensure_consumption_table(test_db)
    init_auth_db(test_db)
    conn = create_audit_connection(test_db)
    init_registry_db(conn)
    ensure_evidence_table(conn)

    analyst = create_user(conn, "analyst_carol", "AnalystPass12345!", UserRole.SECURITY_ANALYST)
    token = create_session(conn, analyst.user_id, expire_seconds=3600)
    conn.commit()
    conn.close()

    app = create_app()
    client = TestClient(app)
    auth_headers = {"Authorization": f"Bearer {token}"}

    yield {
        "db": test_db,
        "client": client,
        "auth_headers": auth_headers,
        "quarantine_dir": quarantine_dir,
    }


def test_quarantined_file_byte_verification_lifecycle(file_test_env):
    """Verify that file byte verification accurately reports intact, modified, truncated, and missing files."""
    quarantine_dir = file_test_env["quarantine_dir"]
    sample_bytes = b"MZ\x90\x00\x03\x00\x00\x00RANSOMWARE_ENCRYPTOR_PAYLOAD_TEST_DATA"
    orig_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    # 1. Quarantine file safely
    q_record = quarantine_file(
        file_bytes=sample_bytes,
        original_filename="sample_payload.bin",
        uploader="analyst_carol",
        quarantine_dir=quarantine_dir,
    )
    quarantine_path = q_record["quarantine_path"]
    assert os.path.exists(quarantine_path)
    assert q_record["sha256"] == orig_sha256

    # Verify non-executable permissions: owner read/write (0o600)
    file_mode = oct(os.stat(quarantine_path).st_mode & 0o777)
    assert file_mode == "0o600"

    # 2. Verify intact file
    res_intact = verify_quarantined_file_bytes(
        file_sha256=orig_sha256,
        quarantine_path=quarantine_path,
        expected_size_bytes=len(sample_bytes),
        quarantine_dir=quarantine_dir,
    )
    assert res_intact["verified"] is True
    assert res_intact["status"] == "intact"
    assert res_intact["disk_sha256"] == orig_sha256
    assert res_intact["disk_size_bytes"] == len(sample_bytes)
    assert res_intact["violation"] is None

    # 3. Modify quarantined file bytes (tampering after ingestion with exact same byte length)
    tampered_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"X" * (len(sample_bytes) - 8)
    assert len(tampered_bytes) == len(sample_bytes)
    with open(quarantine_path, "wb") as f:
        f.write(tampered_bytes)

    res_modified = verify_quarantined_file_bytes(
        file_sha256=orig_sha256,
        quarantine_path=quarantine_path,
        expected_size_bytes=len(sample_bytes),
        quarantine_dir=quarantine_dir,
    )
    assert res_modified["verified"] is False
    assert res_modified["status"] == "modified"
    assert res_modified["disk_sha256"] != orig_sha256
    assert "Quarantined file bytes modified" in res_modified["violation"]

    # 4. Truncate file bytes
    with open(quarantine_path, "wb") as f:
        f.write(b"MZ\x90\x00TRUNCATED")

    res_truncated = verify_quarantined_file_bytes(
        file_sha256=orig_sha256,
        quarantine_path=quarantine_path,
        expected_size_bytes=len(sample_bytes),
        quarantine_dir=quarantine_dir,
    )
    assert res_truncated["verified"] is False
    assert res_truncated["status"] == "modified"
    assert "truncated or size mismatch" in res_truncated["violation"]

    # 5. Missing quarantined file
    os.remove(quarantine_path)
    res_missing = verify_quarantined_file_bytes(
        file_sha256=orig_sha256,
        quarantine_path=quarantine_path,
        expected_size_bytes=len(sample_bytes),
        quarantine_dir=quarantine_dir,
    )
    assert res_missing["verified"] is False
    assert res_missing["status"] == "missing"
    assert "missing on disk" in res_missing["violation"]


def test_quarantined_file_path_traversal_and_symlink_rejection(file_test_env):
    """Verify that path traversal and symlink escapes are strictly blocked."""
    quarantine_dir = file_test_env["quarantine_dir"]
    valid_sha256 = "a" * 64

    # 1. Path traversal attempt outside quarantine directory
    traversal_path = os.path.abspath(os.path.join(quarantine_dir, "..", "secret.bin"))
    res_traversal = verify_quarantined_file_bytes(
        file_sha256=valid_sha256,
        quarantine_path=traversal_path,
        quarantine_dir=quarantine_dir,
    )
    assert res_traversal["verified"] is False
    assert res_traversal["status"] == "invalid_reference"
    assert "Path traversal detected" in res_traversal["violation"]

    # 2. Manipulated filename not matching server-generated canonical identifier
    fake_name_path = os.path.join(quarantine_dir, "fake_sample.exe")
    res_bad_name = verify_quarantined_file_bytes(
        file_sha256=valid_sha256,
        quarantine_path=fake_name_path,
        quarantine_dir=quarantine_dir,
    )
    assert res_bad_name["verified"] is False
    assert res_bad_name["status"] == "invalid_reference"
    assert "does not match canonical identifier" in res_bad_name["violation"]

    # 3. Symlink escape attempt
    outside_file = os.path.abspath(os.path.join(quarantine_dir, "..", "outside_target.txt"))
    with open(outside_file, "w") as f:
        f.write("sensitive system file")

    symlink_path = os.path.join(quarantine_dir, f"{valid_sha256}.quarantine")
    try:
        os.symlink(outside_file, symlink_path)
        res_symlink = verify_quarantined_file_bytes(
            file_sha256=valid_sha256,
            quarantine_path=symlink_path,
            quarantine_dir=quarantine_dir,
        )
        assert res_symlink["verified"] is False
        assert res_symlink["status"] == "invalid_reference"
        assert "symlink escape" in res_symlink["violation"].lower()
    finally:
        if os.path.islink(symlink_path):
            os.unlink(symlink_path)
        if os.path.exists(outside_file):
            os.remove(outside_file)


def test_end_to_end_investigation_file_integrity_and_tamper_isolation(file_test_env):
    """Verify that HTTP API /investigations/{id}/evidence/verify distinguishes metadata vs file-byte vs ledger integrity."""
    client = file_test_env["client"]
    headers = file_test_env["auth_headers"]
    db_path = file_test_env["db"]
    quarantine_dir = file_test_env["quarantine_dir"]

    # 1. Upload sample via /ingest/upload
    raw_sample = b"MZ\x90\x00DEMO_MALWARE_BYTE_STREAM_12345"
    sample_sha256 = hashlib.sha256(raw_sample).hexdigest()
    b64_content = base64.b64encode(raw_sample).decode("ascii")

    upload_resp = client.post(
        "/ingest/upload",
        json={
            "category": "ransomware",
            "filename": "trojan_dropper.exe",
            "file_content_base64": b64_content,
            "evidence_text": "Detected suspicious encrypted file and ransom note on server.",
        },
        headers=headers,
    )
    assert upload_resp.status_code == 200
    upload_data = upload_resp.json()
    assert sample_sha256 in upload_data["observables"]["file_hashes"]
    assert upload_data["normalized_payload"]["quarantine_record"]["quarantine_path"] is not None
    quarantine_path = upload_data["normalized_payload"]["quarantine_record"]["quarantine_path"]

    # 2. Dispatch investigation with file evidence
    inv_id = "inv-file-integrity-01"
    disp_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "ransomware",
            "investigation_id": inv_id,
            "observables": upload_data["observables"],
            "evidence_source": "file_upload",
            "context": {
                "filename": "trojan_dropper.exe",
                "quarantine_path": quarantine_path,
                "file_size_bytes": len(raw_sample),
            },
            "is_test": False,
        },
        headers=headers,
    )
    assert disp_resp.status_code == 200

    # 3. Initial verification: ALL 4 dimensions must be valid
    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()

    assert v_data["verified"] is True
    assert v_data["metadata_valid"] is True
    assert v_data["file_bytes_valid"] is True
    assert v_data["audit_chain_valid"] is True
    assert v_data["anchored"] is True
    assert len(v_data["violations"]) == 0

    # Inspect distinct dimensional breakdown
    assert v_data["metadata_integrity"]["verified"] is True
    assert v_data["file_byte_integrity"]["verified"] is True
    assert v_data["file_byte_integrity"]["total_files"] == 1
    assert v_data["file_byte_integrity"]["verified_files"] == 1
    assert v_data["file_byte_integrity"]["files"][0]["status"] == "intact"
    assert v_data["file_byte_integrity"]["files"][0]["disk_sha256"] == sample_sha256
    assert v_data["audit_ledger_integrity"]["verified"] is True
    assert v_data["evidence_to_ledger_anchoring"]["anchored"] is True

    # 4. Tamper with quarantined file on disk (corrupt bytes)
    with open(quarantine_path, "wb") as f:
        f.write(b"CORRUPTED_TAMPERED_BYTES_REPLACED_AFTER_DISPATCH")

    # 5. Re-run verification: file-byte failure MUST be isolated
    verify_resp_tampered = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp_tampered.status_code == 200
    vt_data = verify_resp_tampered.json()

    # The overall verification MUST be False
    assert vt_data["verified"] is False
    # Metadata integrity MUST still be True (isolated)
    assert vt_data["metadata_valid"] is True
    assert vt_data["metadata_integrity"]["verified"] is True
    # File byte integrity MUST be False
    assert vt_data["file_bytes_valid"] is False
    assert vt_data["file_byte_integrity"]["verified"] is False
    assert vt_data["file_byte_integrity"]["files"][0]["status"] == "modified"
    assert vt_data["file_byte_integrity"]["files"][0]["disk_sha256"] != sample_sha256
    # Audit chain itself is still valid
    assert vt_data["audit_chain_valid"] is True

    # 6. Verify original database and historical audit records remain untouched
    conn = create_audit_connection(db_path)
    try:
        subs = get_evidence_submissions_for_investigation(conn, inv_id)
        assert len(subs) == 1
        assert subs[0].file_sha256 == sample_sha256
        assert subs[0].quarantine_path == quarantine_path
    finally:
        conn.close()
