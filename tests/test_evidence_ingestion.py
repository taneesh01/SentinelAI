"""
Comprehensive Verification Tests for SentinelAI Evidence-Based Incident Ingestion.

Covers:
1. Phishing evidence parser (email text, headers, defanged links, .eml parsing, .msg transparent handling).
2. Ransomware evidence parser (safe file quarantine 0o600, SHA-256, static entropy, ransom note wallets & .onion, host boundary).
3. Brute force evidence parser (syslog, sshd, auth.log, CSV/JSON SIEM exports, compromise detection).
4. Port scan evidence parser (firewall logs, iptables, safe PCAP binary header reading, scan pattern classification, defensive notice).
5. Attributable audit recording and append-only tamper-evidence in evidence_submissions.
6. Test and demo data separation (is_test=1 vs is_test=0, workspace filtering, summary stats).
7. End-to-end HTTP API workflows (/ingest/parse, /ingest/upload, /ingest/dispatch, /investigations/{id}/evidence).
"""
from __future__ import annotations

import os
import struct
import tempfile
import pytest
from fastapi.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_user, init_auth_db
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.ingestion.evidence_store import (
    compute_evidence_hash,
    ensure_evidence_table,
    get_evidence_submissions_for_investigation,
    record_evidence_submission,
    verify_evidence_integrity,
    verify_evidence_ledger_anchor,
    verify_evidence_submission_hash,
)
from backend.app.ingestion.parsers.brute_force import parse_brute_force_evidence
from backend.app.ingestion.parsers.phishing import (
    defang_url,
    parse_eml_bytes,
    parse_phishing_evidence,
    undefang,
)
from backend.app.ingestion.parsers.port_scan import (
    parse_pcap_headers,
    parse_port_scan_evidence,
)
from backend.app.ingestion.parsers.ransomware import (
    parse_ransom_note,
    parse_ransomware_evidence,
)
from backend.app.ingestion.storage import (
    calculate_entropy,
    detect_file_type,
    extract_printable_strings,
    quarantine_file,
)
from backend.app.main import create_app
from backend.app.registry.store import (
    init_registry_db,
    is_test_investigation_id,
    query_investigations,
    query_summary_stats,
    record_investigation_start,
)


# ── FIXTURES ───────────────────────────────────────────────────────────


@pytest.fixture
def test_env(tmp_path, monkeypatch):
    """Sets up an isolated SQLite database and test directory."""
    test_db = str(tmp_path / "test_ingest.db")
    test_lock = str(tmp_path / ".test.lock")
    quarantine_dir = str(tmp_path / "quarantine")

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

    from backend.app.auth.store import create_session
    analyst = create_user(conn, "analyst", "AnalystPass12345!", UserRole.SECURITY_ANALYST)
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


# ── 1. PHISHING EVIDENCE TESTS ─────────────────────────────────────────


def test_phishing_text_parsing():
    """Verify parsing of pasted email text, header preservation, and link defanging."""
    email_text = """From: security-alert@external-fake-warning.invalid
To: victim@company.local
Subject: URGENT: Reset Payroll Credentials
Date: Mon, 15 Nov 2026 10:00:00 +0000
Authentication-Results: mx.company.local; dkim=fail header.i=@external-fake-warning.invalid

Dear Employee,
Your account was accessed from an unrecognized IP 198.51.100.25.
Please visit http://login-verify-account.invalid/auth to prevent suspension.
Also check backup portal at https://portal[.]secure-login[.]org/verify.
"""
    result = parse_phishing_evidence(text=email_text)
    assert result.category == "phishing"
    assert result.status == "success"

    # Verify link defanging: links are NEVER stored in actionable clickable format
    assert any("hxxp" in u for u in result.observables.urls)
    assert any("[.]" in u for u in result.observables.urls)

    # Verify extracted domains
    assert "login-verify-account.invalid" in result.observables.domains
    assert "portal.secure-login.org" in result.observables.domains
    assert "external-fake-warning.invalid" in result.observables.domains

    # Verify sender and recipient
    assert any("security-alert@external-fake-warning.invalid" in s for s in result.observables.email_senders)
    assert any("victim@company.local" in r for r in result.observables.email_recipients)
    assert any("Payroll" in sub for sub in result.observables.email_subjects)

    # Verify IP extraction
    assert "198.51.100.25" in result.observables.ipv4_addresses

    # Verify guidance flags DKIM failure
    assert any("DKIM" in g and "FAILED" in g for g in result.guidance)
    assert any("Suspicious URLs are defanged" in l for l in result.limitations)


def test_phishing_eml_attachment_parsing():
    """Verify standard RFC 822 .eml byte parsing with attachments and safe SHA-256 calculation."""
    eml_content = (
        b"From: billing@invoice-scam.invalid\r\n"
        b"To: finance@corp.local\r\n"
        b"Subject: Overdue Invoice INV-9901\r\n"
        b"Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n"
        b"\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: text/plain; charset=\"utf-8\"\r\n"
        b"\r\n"
        b"Please find attached your invoice for review.\r\n"
        b"\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: application/octet-stream; name=\"invoice.exe\"\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.exe\"\r\n"
        b"\r\n"
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xfffakepayload\r\n"
        b"--BOUNDARY--\r\n"
    )

    result = parse_phishing_evidence(raw_bytes=eml_content, filename="test_email.eml")
    assert result.status == "success"
    assert len(result.observables.attachments) == 1
    att = result.observables.attachments[0]
    assert att.filename == "invoice.exe"
    assert att.is_suspicious is True
    assert len(att.sha256) == 64
    assert att.sha256 in result.observables.file_hashes


def test_phishing_msg_transparent_notice():
    """Verify Microsoft Outlook .msg binary file produces honest, transparent notice."""
    msg_magic = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100 + b"http://phish-site.invalid"
    result = parse_phishing_evidence(raw_bytes=msg_magic, filename="urgent.msg")
    assert any("Microsoft Outlook .msg format detected" in w for w in result.warnings)
    # Extracts basic observables without faking native OLE parsing
    assert "phish-site.invalid" in result.observables.domains


# ── 2. RANSOMWARE EVIDENCE TESTS ───────────────────────────────────────


def test_ransomware_safe_file_quarantine_and_analysis(tmp_path):
    """Verify safe file quarantine (0o600 permissions, SHA-256, entropy, zero host execution)."""
    fake_pe = b"MZ" + b"\x00" * 100 + b"powershell.exe -enc vssadmin.exe delete shadows"
    q_dir = str(tmp_path / "quarantine")

    record = quarantine_file(
        file_bytes=fake_pe,
        original_filename="wannacry_sample.exe",
        uploader="analyst_test",
        quarantine_dir=q_dir,
    )
    assert record["sha256"] is not None
    assert record["quarantined_by"] == "analyst_test"
    assert os.path.exists(record["quarantine_path"])

    # Verify permissions: must NOT be executable (0o600: read/write owner only)
    file_mode = os.stat(record["quarantine_path"]).st_mode & 0o777
    assert file_mode == 0o600

    # Verify static analysis properties
    static_info = record["static_analysis"]
    assert "Windows Portable Executable" in static_info["file_type"]
    assert static_info["is_executable"] is True
    assert any("vssadmin" in s for s in static_info["extracted_strings_sample"])


def test_ransomware_file_size_limit():
    """Verify strict rejection of files exceeding 10 MB."""
    too_large = b"A" * (10 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="exceeds the maximum allowed limit"):
        quarantine_file(file_bytes=too_large, original_filename="huge.bin", uploader="test")


def test_ransomware_note_wallet_and_onion_extraction():
    """Verify extraction of Bitcoin, Monero, Ethereum, and Tor .onion negotiation portals."""
    note = """
YOUR NETWORK HAS BEEN ENCRYPTED BY MEDUSA RANSOMWARE.
Send 2.5 BTC to: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
Or send 15 XMR to: 44AFFq5AxmN3GJbbbDeqKdGuGeTrCaswVu6zfG4mDW97J2W16Jm3kdPuvS2ADdHAEHh62tCGQZvd2M52xh8eb4nSUQjGoCG
Pay within 48 hours. Decryption portal: http://medusaxz4j7348924823904832948239482.onion
Contact us: decrypt-support@onionmail.org
"""
    obs = parse_ransom_note(note)
    assert any("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" in w for w in obs["crypto_wallets"])
    assert any("44AFFq5AxmN3GJbbbDeqKdGuGeTrCaswVu6zfG4mDW97J2W16Jm3kdPuvS2ADdHAEHh62tCGQZvd2M52xh8eb4nSUQjGoCG" in w for w in obs["crypto_wallets"])
    assert any("medusaxz4j7348924823904832948239482.onion" in u for u in obs["onion_urls"])
    assert "decrypt-support@onionmail.org" in obs["contact_emails"]


# ── 3. BRUTE FORCE EVIDENCE TESTS ──────────────────────────────────────


def test_brute_force_syslog_and_compromise_detection():
    """Verify syslog SSH brute force parsing, velocity calculation, and compromise detection."""
    log_text = """
Nov 15 08:00:01 server sshd[1201]: Failed password for invalid user admin from 198.51.100.88 port 48212 ssh2
Nov 15 08:00:03 server sshd[1205]: Failed password for invalid user root from 198.51.100.88 port 48214 ssh2
Nov 15 08:00:05 server sshd[1209]: Failed password for invalid user test from 198.51.100.88 port 48216 ssh2
Nov 15 08:00:07 server sshd[1212]: Failed password for deploy from 198.51.100.88 port 48218 ssh2
Nov 15 08:00:10 server sshd[1220]: Accepted password for deploy from 198.51.100.88 port 48220 ssh2
"""
    result = parse_brute_force_evidence(log_text=log_text)
    assert result.category == "brute_force"
    assert result.status == "success"
    assert "198.51.100.88" in result.observables.ipv4_addresses
    assert "deploy" in result.observables.targeted_accounts
    assert "root" in result.observables.targeted_accounts
    assert result.counts["failed_attempts"] == 4
    assert result.counts["successful_logins"] == 1

    # Crucial detection: compromise suspected when failures are followed by success
    assert any("POTENTIAL COMPROMISE" in w for w in result.warnings)


def test_brute_force_csv_export_parsing():
    """Verify structured CSV SIEM log export parsing."""
    csv_data = (
        "Timestamp,Source_IP,Target_Username,Status,Service\n"
        "2026-11-15T09:00:00Z,203.0.113.10,cfo,failed,rdp\n"
        "2026-11-15T09:00:02Z,203.0.113.10,cfo,failed,rdp\n"
        "2026-11-15T09:00:05Z,203.0.113.10,cfo,failed,rdp\n"
    ).encode("utf-8")

    result = parse_brute_force_evidence(csv_bytes=csv_data)
    assert result.status == "success"
    assert "203.0.113.10" in result.observables.ipv4_addresses
    assert "cfo" in result.observables.targeted_accounts
    assert result.counts["failed_attempts"] == 3


# ── 4. PORT SCAN EVIDENCE TESTS ────────────────────────────────────────


def test_port_scan_firewall_alert_parsing():
    """Verify parsing of iptables / firewall alerts and service mapping."""
    alerts = """
Nov 15 09:12:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=51022 DPT=22
Nov 15 09:12:02 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=51024 DPT=80
Nov 15 09:12:03 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=51026 DPT=443
Nov 15 09:12:04 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.0.15 PROTO=TCP SPT=51028 DPT=3389
"""
    result = parse_port_scan_evidence(alert_text=alerts)
    assert result.category == "port_scan"
    assert result.status == "success"
    assert "203.0.113.45" in result.observables.ipv4_addresses
    assert 22 in result.observables.targeted_ports
    assert 80 in result.observables.targeted_ports
    assert 443 in result.observables.targeted_ports
    assert 3389 in result.observables.targeted_ports

    # Verify defensive boundaries
    assert any("Defensive Telemetry Ingestion" in l for l in result.limitations)
    assert any("Active probing or port scanning" in l for l in result.limitations)


def test_port_scan_safe_pcap_binary_parsing():
    """Verify safe pure-Python binary PCAP header parsing without payload execution."""
    # Build minimal valid PCAP byte stream
    # Global header (24 bytes): magic=0xa1b2c3d4, v_maj=2, v_min=4, zone=0, sig=0, snap=65535, net=1 (Ethernet)
    global_hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

    # Packet header (16 bytes)
    # Ethernet header (14 bytes) + IPv4 header (20 bytes) + TCP header (20 bytes) = 54 bytes
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"  # EtherType 0x0800 IPv4
    # IPv4 header: ver/ihl=0x45, tos=0, len=40, id=1, flags=0, ttl=64, proto=6 (TCP), csum=0, src=198.51.100.5, dst=10.0.0.2
    src_bytes = bytes([198, 51, 100, 5])
    dst_bytes = bytes([10, 0, 0, 2])
    ip_hdr = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00" + src_bytes + dst_bytes
    # TCP header: sport=50000, dport=445 (SMB), seq=1, ack=0, offset=0x50, flags=0x02 (SYN), win=1024, csum=0, urg=0
    tcp_hdr = struct.pack(">HHIIBBHHH", 50000, 445, 1, 0, 0x50, 0x02, 1024, 0, 0)

    pkt_data = eth_hdr + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1600000000, 0, len(pkt_data), len(pkt_data))

    pcap_bytes = global_hdr + pkt_hdr + pkt_data

    srcs, dsts, ports, proto_desc, count = parse_pcap_headers(pcap_bytes)
    assert count == 1
    assert "198.51.100.5" in srcs
    assert "10.0.0.2" in dsts
    assert 445 in ports


# ── 5. ATTRIBUTABLE EVIDENCE AUDIT & APPEND-ONLY STORAGE TESTS ─────────


def test_evidence_audit_record_and_append_only(test_env):
    """Verify internal attributable audit logging in evidence_submissions and append-only trigger rejection."""
    db_path = test_env["db"]
    conn = create_audit_connection(db_path)

    record = record_evidence_submission(
        conn=conn,
        investigation_id="inv-test-audit-01",
        submitted_by="analyst_bob",
        category="phishing",
        evidence_source="pasted_text",
        parsing_status="success",
        parser_version="phishing_v1.0",
        observable_summary={"domains": ["phish.invalid"], "urls": ["http://phish.invalid/login"]},
        context_metadata={"submitter_note": "Found in executive mailbox", "password": "supersecretpassword"},
        file_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )

    assert record.submission_id is not None
    assert record.submitted_by == "analyst_bob"
    # Verify sensitive fields in context are redacted
    assert record.context_metadata["password"] == "[REDACTED]"

    # Verify retrieval
    items = get_evidence_submissions_for_investigation(conn, "inv-test-audit-01")
    assert len(items) == 1
    assert items[0].submitted_by == "analyst_bob"

    # Verify append-only enforcement: UPDATE and DELETE MUST be aborted by trigger
    with pytest.raises(Exception, match="evidence_submissions is append-only: UPDATE prohibited"):
        conn.execute("UPDATE evidence_submissions SET submitted_by = 'hacker' WHERE submission_id = ?;", (record.submission_id,))

    with pytest.raises(Exception, match="evidence_submissions is append-only: DELETE prohibited"):
        conn.execute("DELETE FROM evidence_submissions WHERE submission_id = ?;", (record.submission_id,))

    # Verify cryptographic canonical evidence hash
    assert record.evidence_hash is not None
    assert record.evidence_hash.startswith("sha256:")
    assert len(record.evidence_hash) == 71
    assert verify_evidence_submission_hash(record) is True

    # Verify global evidence integrity
    status = verify_evidence_integrity(conn, "inv-test-audit-01")
    assert status["verified"] is True
    assert status["verified_records"] == 1
    assert len(status["violations"]) == 0

    conn.close()


def test_evidence_cryptographic_tamper_detection(test_env):
    """Verify cryptographic immutability: out-of-band record tampering is detected."""
    db_path = test_env["db"]
    conn = create_audit_connection(db_path)

    record = record_evidence_submission(
        conn=conn,
        investigation_id="inv-tamper-check-01",
        submitted_by="operator_alice",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="ingestion_v1.0",
        observable_summary={"file_hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]},
        file_name="encrypted_sample.bin",
        file_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )

    assert record.evidence_hash is not None
    assert verify_evidence_submission_hash(record) is True

    # Drop trigger temporarily to simulate out-of-band offline tampering of the raw SQLite file
    conn.execute("DROP TRIGGER IF EXISTS trg_evidence_submissions_no_update;")
    conn.execute(
        "UPDATE evidence_submissions SET submitted_by = 'rogue_attacker' WHERE submission_id = ?;",
        (record.submission_id,),
    )
    conn.commit()

    # Re-read tampered record
    tampered_row = conn.execute(
        "SELECT * FROM evidence_submissions WHERE submission_id = ?;", (record.submission_id,)
    ).fetchone()

    # Cryptographic verification MUST detect the mismatch
    assert verify_evidence_submission_hash(dict(tampered_row)) is False

    integrity_report = verify_evidence_integrity(conn, "inv-tamper-check-01")
    assert integrity_report["verified"] is False
    assert any("tampered evidence record" in v for v in integrity_report["violations"])

    conn.close()


# ── 6. TEST & DEMO DATA SEPARATION TESTS ───────────────────────────────


def test_test_data_separation_and_provenance(test_env):
    """Verify is_test separation: test records are isolated from normal operational workspace queries."""
    db_path = test_env["db"]
    conn = create_audit_connection(db_path)

    # 1. Verify pattern recognition helper
    assert is_test_investigation_id("test-unknown-1") is True
    assert is_test_investigation_id("test-email-1") is True
    assert is_test_investigation_id("test-url-1") is True
    assert is_test_investigation_id("demo-phishing-20261115-01") is True
    assert is_test_investigation_id("inv-proc-demo-9901") is True
    assert is_test_investigation_id("inv-real-incident-2026") is False

    # 2. Insert test investigation and operational investigation
    record_investigation_start(
        conn=conn,
        investigation_id="test-demo-01",
        event_type="phishing",
        status="completed",
        is_test=True,
    )
    record_investigation_start(
        conn=conn,
        investigation_id="prod-incident-01",
        event_type="ransomware",
        status="completed",
        is_test=False,
    )
    conn.commit()

    # 3. Query operational only (default for SOC workspace)
    total_op, items_op = query_investigations(conn, is_test=False)
    assert total_op == 1
    assert items_op[0].investigation_id == "prod-incident-01"
    assert items_op[0].is_test is False

    # 4. Query test only (for developer inspection)
    total_test, items_test = query_investigations(conn, is_test=True)
    assert total_test == 1
    assert items_test[0].investigation_id == "test-demo-01"
    assert items_test[0].is_test is True

    # 5. Query all
    total_all, items_all = query_investigations(conn, include_test=True)
    assert total_all == 2

    # 6. Verify stats isolation
    stats_op = query_summary_stats(conn, is_test=False)
    assert stats_op.total_investigations == 1
    assert stats_op.total_test_investigations == 1

    conn.close()


# ── 7. HTTP API END-TO-END WORKFLOW TESTS ──────────────────────────────


def test_api_ingest_parse_and_dispatch(test_env):
    """Verify complete HTTP API workflow: parse evidence -> preview observables -> dispatch -> audit trail."""
    client = test_env["client"]
    headers = test_env["auth_headers"]

    # 1. Call POST /ingest/parse
    parse_payload = {
        "category": "phishing",
        "evidence_text": "Phishing attack from attacker@phish-domain.invalid linking to http://malicious-login.invalid/verify",
        "urls": ["https://backup-phish.invalid/auth"],
    }
    parse_resp = client.post("/ingest/parse", json=parse_payload, headers=headers)
    assert parse_resp.status_code == 200
    parse_data = parse_resp.json()
    assert parse_data["category"] == "phishing"
    assert "malicious-login.invalid" in parse_data["observables"]["domains"]
    assert len(parse_data["observables"]["urls"]) >= 2
    assert len(parse_data["guidance"]) >= 1

    # 2. Call POST /ingest/dispatch to run real investigation engine
    dispatch_payload = {
        "category": "phishing",
        "investigation_id": "inv-evidence-live-01",
        "observables": parse_data["observables"],
        "context": {"submitter": "analyst"},
        "is_test": False,
    }
    disp_resp = client.post("/ingest/dispatch", json=dispatch_payload, headers=headers)
    assert disp_resp.status_code == 200
    disp_data = disp_resp.json()
    assert disp_data["investigation_id"] == "inv-evidence-live-01"
    assert disp_data["status"] in ("pending_approval", "completed")

    # 3. Verify attributable evidence submission record was durably stored
    ev_resp = client.get("/investigations/inv-evidence-live-01/evidence", headers=headers)
    assert ev_resp.status_code == 200
    ev_list = ev_resp.json()
    assert len(ev_list) == 1
    assert ev_list[0]["investigation_id"] == "inv-evidence-live-01"
    assert ev_list[0]["submitted_by"] == "analyst"
    assert ev_list[0]["category"] == "phishing"
    assert ev_list[0]["evidence_hash"] is not None
    assert ev_list[0]["evidence_hash"].startswith("sha256:")

    # 4. Verify cryptographic verification endpoint
    verify_resp = client.get("/investigations/inv-evidence-live-01/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    verify_data = verify_resp.json()
    assert verify_data["verified"] is True
    assert verify_data["verified_records"] == 1
    assert len(verify_data["violations"]) == 0


def test_api_ingest_upload_all_categories(test_env):
    """Verify /ingest/upload endpoint with base64 encoded files for all 4 categories."""
    import base64
    client = test_env["client"]
    headers = test_env["auth_headers"]

    # 1. Phishing (.eml)
    eml_bytes = (
        b"From: ceo@phish-corp.invalid\r\n"
        b"To: accountant@company.local\r\n"
        b"Subject: Urgent Wire Transfer\r\n"
        b"\r\n"
        b"Please review transfer details at http://wire-transfer-scam.invalid/login\r\n"
    )
    eml_b64 = base64.b64encode(eml_bytes).decode("ascii")
    resp_phish = client.post(
        "/ingest/upload",
        json={
            "category": "phishing",
            "filename": "wire.eml",
            "file_content_base64": eml_b64,
        },
        headers=headers,
    )
    assert resp_phish.status_code == 200
    assert "wire-transfer-scam.invalid" in resp_phish.json()["observables"]["domains"]

    # 2. Ransomware (sample binary)
    fake_exe = b"MZ\x90\x00" + b"\x00" * 200 + b"bitcoin bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    exe_b64 = base64.b64encode(fake_exe).decode("ascii")
    resp_rw = client.post(
        "/ingest/upload",
        json={
            "category": "ransomware",
            "filename": "payload.exe",
            "file_content_base64": exe_b64,
            "evidence_text": "Workstation workstation-fin-02 locked.",
        },
        headers=headers,
    )
    assert resp_rw.status_code == 200
    rw_data = resp_rw.json()
    assert len(rw_data["observables"]["file_hashes"]) >= 1
    assert rw_data["static_analysis"]["is_executable"] is True

    # 3. Brute force (CSV text)
    csv_text = "timestamp,source_ip,target_username,status\n2026-11-15T12:00:00Z,198.51.100.99,admin,failed\n"
    resp_bf = client.post(
        "/ingest/upload",
        json={
            "category": "brute_force",
            "filename": "auth.csv",
            "file_text": csv_text,
        },
        headers=headers,
    )
    assert resp_bf.status_code == 200
    assert "198.51.100.99" in resp_bf.json()["observables"]["ipv4_addresses"]

    # 4. Port scan (PCAP)
    global_hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_hdr = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\xc6\x33\x64\x2d\x0a\x00\x00\x0f"
    tcp_hdr = struct.pack(">HHIIBBHHH", 49152, 8080, 1, 0, 0x50, 0x02, 1024, 0, 0)
    pkt_data = eth_hdr + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1600000000, 0, len(pkt_data), len(pkt_data))
    pcap_bytes = global_hdr + pkt_hdr + pkt_data

    resp_ps = client.post(
        "/ingest/upload",
        json={
            "category": "port_scan",
            "filename": "scan.pcap",
            "file_content_base64": base64.b64encode(pcap_bytes).decode("ascii"),
        },
        headers=headers,
    )
    assert resp_ps.status_code == 200
    assert 8080 in resp_ps.json()["observables"]["targeted_ports"]


def test_supervisor_routes_all_four_categories(test_env):
    """Verify supervisor routes specialists for phishing, ransomware, brute_force, and port_scan."""
    from backend.app.graph.nodes.supervisor import supervisor_node

    for cat, expected_specialist in [
        ("phishing", "phishing_analyst"),
        ("ransomware", "threat_intel"),
        ("brute_force", "attack_surface"),
        ("port_scan", "attack_surface"),
    ]:
        state = {
            "investigation_id": f"test-route-{cat}",
            "event_type": cat,
            "raw_payload": {"test": "payload"},
        }
        res = supervisor_node(state)
        triage = res["triage"]
        assert triage.event_type == cat
        assert expected_specialist in triage.selected_specialists


def test_evidence_ledger_anchoring_and_tamper_detection(test_env):
    """Demonstrate end-to-end cryptographic anchoring of evidence into audit_events and multi-layer tamper detection."""
    client = test_env["client"]
    headers = test_env["auth_headers"]
    db_path = test_env["db"]

    # 1. Dispatch an evidence-based investigation
    inv_id = "inv-anchor-proof-01"
    dispatch_payload = {
        "category": "ransomware",
        "investigation_id": inv_id,
        "observables": {
            "indicators": ["198.51.100.44"],
            "urls": [],
            "domains": [],
            "ipv4_addresses": ["198.51.100.44"],
            "file_hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
        },
        "context": {"submitter": "analyst", "endpoint": "corp-dc-01"},
        "is_test": False,
    }
    disp_resp = client.post("/ingest/dispatch", json=dispatch_payload, headers=headers)
    assert disp_resp.status_code == 200

    conn = create_audit_connection(db_path)
    try:
        # 2. Inspect evidence submission commitment in evidence_submissions
        ev_subs = get_evidence_submissions_for_investigation(conn, inv_id)
        assert len(ev_subs) == 1
        sub = ev_subs[0]
        assert sub.evidence_hash.startswith("sha256:")

        # 3. Inspect audit_events to prove evidence commitment is anchored in INVESTIGATION_STARTED
        cursor = conn.execute(
            "SELECT * FROM audit_events WHERE investigation_id = ? AND event_type = 'INVESTIGATION_STARTED';",
            (inv_id,),
        )
        audit_row = cursor.fetchone()
        assert audit_row is not None
        outcome_detail = audit_row["outcome_detail"]
        assert sub.submission_id in outcome_detail
        assert sub.evidence_hash in outcome_detail

        # 4. Prove anchor verification succeeds
        anchor_res = verify_evidence_ledger_anchor(conn, inv_id)
        assert anchor_res["verified"] is True
        assert anchor_res["anchored"] is True
        assert anchor_res["evidence_valid"] is True
        assert anchor_res["audit_chain_valid"] is True
        assert len(anchor_res["violations"]) == 0
        assert len(anchor_res["anchored_events"]) == 1
        assert anchor_res["anchored_events"][0]["evidence_hash"] == sub.evidence_hash

        # 5. Tamper Test A: Modify evidence metadata (simulating offline SQLite update)
        # Drop trigger to simulate offline database tampering
        conn.execute("DROP TRIGGER IF EXISTS trg_evidence_submissions_no_update;")
        conn.execute(
            "UPDATE evidence_submissions SET file_name = 'tampered_filename.bin' WHERE submission_id = ?;",
            (sub.submission_id,),
        )
        conn.commit()

        # Independent verification must detect the modification to metadata
        tampered_meta_res = verify_evidence_ledger_anchor(conn, inv_id)
        assert tampered_meta_res["verified"] is False
        assert tampered_meta_res["evidence_valid"] is False
        assert any("tampered evidence record" in v for v in tampered_meta_res["violations"])

        # 6. Tamper Test B: Adversary recomputes evidence_hash to match the tampered metadata,
        # but cannot update the immutable audit chain without breaking the ledger.
        new_computed_hash = compute_evidence_hash(
            submission_id=sub.submission_id,
            investigation_id=sub.investigation_id,
            submitted_by=sub.submitted_by,
            submitted_at=sub.submitted_at,
            category=sub.category,
            evidence_source=sub.evidence_source,
            parsing_status=sub.parsing_status,
            parser_version=sub.parser_version,
            observable_summary=sub.observable_summary,
            context_metadata=sub.context_metadata,
            file_name="tampered_filename.bin",
            file_sha256=sub.file_sha256,
            file_size_bytes=sub.file_size_bytes,
            quarantine_path=sub.quarantine_path,
        )
        conn.execute("DROP TRIGGER IF EXISTS trg_evidence_submissions_no_update;")
        conn.execute(
            "UPDATE evidence_submissions SET evidence_hash = ? WHERE submission_id = ?;",
            (new_computed_hash, sub.submission_id),
        )
        conn.commit()

        # The evidence record's internal hash now matches, BUT the ledger anchor detects that
        # the audit event committed to a different hash!
        tampered_hash_res = verify_evidence_ledger_anchor(conn, inv_id)
        assert tampered_hash_res["verified"] is False
        assert tampered_hash_res["anchored"] is False
        assert any("is not anchored in audit event" in v for v in tampered_hash_res["violations"])

        # 7. Tamper Test C: Adversary tampers with the audit event itself
        # Drop audit update trigger and alter outcome_detail to fake the new hash
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
        conn.execute(
            "UPDATE audit_events SET outcome_detail = 'Tampered outcome detail' WHERE investigation_id = ? AND event_type = 'INVESTIGATION_STARTED';",
            (inv_id,),
        )
        conn.commit()

        # Recomputed hash of audit event must fail against stored event_hash
        tampered_audit_res = verify_evidence_ledger_anchor(conn, inv_id)
        assert tampered_audit_res["verified"] is False
        assert tampered_audit_res["audit_chain_valid"] is False
        assert any("Audit event" in v and "hash mismatch" in v for v in tampered_audit_res["violations"])
    finally:
        conn.close()


def test_phishing_combined_evidence_source_and_observable_counts():
    """Verify phishing parser marks email text + separate URLs as 'combined' and counts only true observables."""
    email_text = """From: attacker@evil.example
To: target@victim.example
Subject: Important Notification

Please review the attached alert from internal IT.
"""
    separate_urls = ["https://malicious-login.example/auth"]

    result = parse_phishing_evidence(
        text=email_text,
        urls=separate_urls,
    )

    # Must be 'combined' because analyst pasted email AND separately supplied URLs
    assert result.evidence_source == "combined"
    assert result.category == "phishing"

    # Verify observable extraction
    assert len(result.observables.urls) == 1
    assert "hxxps://malicious-login[.]example/auth" in result.observables.urls
    assert "malicious-login.example" in result.observables.domains

    # Critical invariant: counts dictionary must reflect extracted observables only, NOT email headers
    assert "headers" not in result.counts
    assert result.counts.get("urls") == 1
    assert result.counts.get("domains") == 2  # malicious-login.example and evil.example (from sender)
    assert result.counts.get("attachments") == 0
    # Total extracted observable count accurately equals sum of observable categories
    total_observables = sum(result.counts.values())
    expected_observables = (
        len(result.observables.urls)
        + len(result.observables.domains)
        + len(result.observables.ipv4_addresses)
        + len(result.observables.attachments)
    )
    assert total_observables == expected_observables


def test_dispatch_with_canonical_evidence_sources(test_env):
    """Verify backend accepts all 5 canonical evidence_source values and rejects invalid aliases."""
    client = test_env["client"]
    headers = test_env["auth_headers"]

    canonical_sources = ["pasted_text", "file_upload", "log_export", "manual_telemetry", "combined"]

    for src in canonical_sources:
        payload = {
            "category": "phishing",
            "investigation_id": f"inv-test-{src[:8]}",
            "observables": {
                "indicators": ["phish.test"],
                "urls": ["hxxps://phish[.]test/login"],
                "domains": ["phish.test"],
                "ipv4_addresses": [],
                "file_hashes": [],
            },
            "context": {},
            "evidence_source": src,
            "is_test": True,
        }
        resp = client.post("/ingest/dispatch", json=payload, headers=headers)
        assert resp.status_code == 200, f"Expected 200 for canonical source {src}, got {resp.status_code}: {resp.text}"

    # Invalid alias 'manual_intake' must be strictly rejected with 422
    invalid_payload = {
        "category": "phishing",
        "investigation_id": "inv-test-invalid",
        "observables": {"indicators": [], "urls": [], "domains": [], "ipv4_addresses": [], "file_hashes": []},
        "context": {},
        "evidence_source": "manual_intake",
        "is_test": True,
    }
    resp = client.post("/ingest/dispatch", json=invalid_payload, headers=headers)
    assert resp.status_code == 422
    assert "evidence_source" in resp.text



