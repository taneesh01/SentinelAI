#!/usr/bin/env python3
"""
SentinelAI Phase 12 Slice 3: Multi-OS-Process Restart Demonstration Script.

Proves real OS-level process restart:
- Process A starts with PID_A.
- Investigation triggered and halted at approval gate.
- Direct SQLite checkpoint and registry inspection.
- Process A terminates via SIGTERM. Confirmed dead.
- Process B starts with PID_B (PID_B != PID_A) on same SQLite database.
- State restored and verified over HTTP.
- Approved by authorized human approver.
- Single-execution terminal completion, audit chain verification, and replay defense.
"""
from __future__ import annotations

import http.server
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import httpx

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_user, init_auth_db
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.registry.store import init_registry_db

DEMO_PORT = 8765
OLLAMA_MOCK_PORT = 11439

PLANNED_ACTIONS_MOCK = [
    {
        "action_type": "notify_analyst",
        "target_namespace": "ROLE",
        "targets": ["soc_analyst"],
        "indicator_type": None,
        "rationale": "Notify SOC team of critical incident requiring manual investigation",
        "priority": "medium",
    },
]


class MockOllamaHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/api/chat":
            content_length = int(self.headers.get("Content-Length", 0))
            _ = self.rfile.read(content_length)

            resp_payload = {
                "message": {
                    "role": "assistant",
                    "content": json.dumps({
                        "investigation_id": "demo-inv",
                        "actions": PLANNED_ACTIONS_MOCK,
                    }),
                },
                "done": True,
            }
            body = json.dumps(resp_payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Silence HTTP logs
        return


def start_mock_ollama():
    server = http.server.HTTPServer(("127.0.0.1", OLLAMA_MOCK_PORT), MockOllamaHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def wait_for_server_healthy(port: int, timeout: float = 10.0) -> bool:
    start_time = time.time()
    url = f"http://127.0.0.1:{port}/health"
    while time.time() - start_time < timeout:
        try:
            resp = httpx.get(url, timeout=1.0)
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def is_process_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def run_demonstration():
    print("=" * 80)
    print("SENTINELAI 1.0 — REAL OS-PROCESS RESTART DEMONSTRATION")
    print("=" * 80)

    # 1. Start mock Ollama service
    ollama_server = start_mock_ollama()
    print(f"[INIT] Mock Ollama service listening on http://127.0.0.1:{OLLAMA_MOCK_PORT}")

    # 2. Setup persistent directory and SQLite database
    tmp_dir = tempfile.mkdtemp(prefix="sentinelai_proc_demo_")
    test_db = os.path.join(tmp_dir, "sentinelai_production.db")
    test_lock = os.path.join(tmp_dir, ".sentinelai_server.lock")

    print(f"[INIT] Demonstration directory: {tmp_dir}")
    print(f"[INIT] Persistent SQLite database: {test_db}")
    print(f"[INIT] Advisory OS lock path: {test_lock}")

    # Initialize tables and seed users
    ensure_consumption_table(test_db)
    init_auth_db(test_db)
    conn = create_audit_connection(test_db)
    init_registry_db(conn)

    create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    create_user(conn, "analyst", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    create_user(conn, "approver", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    conn.commit()
    conn.close()
    print("[INIT] Database initialized and accounts seeded (admin, analyst, approver).")

    # Common environment variables for FastAPI child processes
    env = os.environ.copy()
    env["audit_db_path"] = test_db
    env["AUDIT_DB_PATH"] = test_db
    env["server_lock_path"] = test_lock
    env["SERVER_LOCK_PATH"] = test_lock
    env["checkpointer_backend"] = "sqlite"
    env["CHECKPOINTER_BACKEND"] = "sqlite"
    env["ollama_base_url"] = f"http://127.0.0.1:{OLLAMA_MOCK_PORT}"
    env["OLLAMA_BASE_URL"] = f"http://127.0.0.1:{OLLAMA_MOCK_PORT}"
    env["shutdown_timeout_seconds"] = "3.0"
    env["SHUTDOWN_TIMEOUT_SECONDS"] = "3.0"
    env["PYTHONPATH"] = "."

    investigation_id = "inv-proc-demo-9901"
    trigger_payload = {
        "event_type": "phishing",
        "investigation_id": investigation_id,
        "raw_payload": {
            "source": "soc_firewall",
            "url": "https://secure-login-portal-phish.invalid/auth",
            "target": "cfo@company.local",
        },
    }

    # Check port availability
    try:
        r = httpx.get(f"http://127.0.0.1:{DEMO_PORT}/health", timeout=0.5)
        raise RuntimeError(f"Port {DEMO_PORT} is already in use by another process! Aborting.")
    except Exception:
        pass

    # =========================================================================
    # STAGE 1: LAUNCH PROCESS A
    # =========================================================================
    print("\n" + "-" * 80)
    print("STAGE 1: LAUNCHING FASTAPI PROCESS A")
    print("-" * 80)

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "backend.app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(DEMO_PORT),
        "--log-level",
        "warning",
    ]

    proc_a = subprocess.Popen(cmd, env=env)
    pid_a = proc_a.pid
    print(f"[PROCESS A] Spawned with OS PID: {pid_a}")

    assert wait_for_server_healthy(DEMO_PORT), "Process A failed to report healthy within 10s"
    print(f"[PROCESS A] Health check HTTP 200 OK at http://127.0.0.1:{DEMO_PORT}/health")

    client = httpx.Client(base_url=f"http://127.0.0.1:{DEMO_PORT}", timeout=10.0)

    # Authenticate Analyst
    login_resp = client.post("/auth/login", json={"username": "analyst", "password": "AnalystPassword12345!"})
    assert login_resp.status_code == 200
    analyst_token = login_resp.json()["access_token"]
    print(f"[PROCESS A] Authenticated 'analyst' (Bearer token acquired)")

    # Authenticate Approver
    login_resp2 = client.post("/auth/login", json={"username": "approver", "password": "ApproverPassword12345!"})
    assert login_resp2.status_code == 200
    approver_token = login_resp2.json()["access_token"]
    print(f"[PROCESS A] Authenticated 'approver' (Bearer token acquired)")

    # Trigger investigation
    print(f"[PROCESS A] Triggering investigation '{investigation_id}'...")
    trig_resp = client.post(
        "/investigations",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json=trigger_payload,
    )
    print(f"[PROCESS A] Trigger response status: {trig_resp.status_code}")
    trig_data = trig_resp.json()
    print(f"[PROCESS A] Trigger response data: {trig_data}")
    print(f"[PROCESS A] Status: {trig_data['status']}, Next: {trig_data['next']}")
    assert trig_data["status"] == "pending_approval"
    assert "approval_gate" in trig_data["next"]

    # Check pending approvals queue
    pend_resp = client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
    assert pend_resp.status_code == 200
    pend_data = pend_resp.json()
    assert pend_data["total"] == 1
    review_item = pend_data["items"][0]
    plan_id = review_item["plan_id"]
    content_hash = review_item["content_hash"]
    print(f"[PROCESS A] Verified pending approval item: Plan ID={plan_id}, Hash={content_hash[:20]}...")

    # Direct SQLite inspection while Process A is running
    db_conn = sqlite3.connect(test_db)
    db_cur = db_conn.cursor()
    db_cur.execute(
        "SELECT status, plan_id, content_hash FROM investigation_registry WHERE investigation_id = ?",
        (investigation_id,),
    )
    reg_row = db_cur.fetchone()
    print(f"[DATABASE VERIFICATION] SQLite registry row: status='{reg_row[0]}', plan_id='{reg_row[1]}'")
    assert reg_row[0] == "pending_approval"
    assert reg_row[1] == plan_id

    db_cur.execute("SELECT COUNT(*) FROM checkpoints WHERE thread_id = ?", (investigation_id,))
    ckpt_count = db_cur.fetchone()[0]
    print(f"[DATABASE VERIFICATION] SQLite checkpoints count for thread: {ckpt_count}")
    assert ckpt_count > 0
    db_conn.close()

    # =========================================================================
    # STAGE 2: SHUT DOWN PROCESS A & VERIFY COMPLETE TERMINATION
    # =========================================================================
    print("\n" + "-" * 80)
    print(f"STAGE 2: TERMINATING PROCESS A (PID {pid_a})")
    print("-" * 80)

    print(f"[PROCESS A] Sending SIGTERM to PID {pid_a}...")
    proc_a.send_signal(signal.SIGTERM)
    proc_a.wait(timeout=10.0)
    print(f"[PROCESS A] Process exited with code: {proc_a.returncode}")

    # Confirm process PID no longer exists in OS
    time.sleep(0.5)
    assert not is_process_running(pid_a), f"Process A (PID {pid_a}) is still alive!"
    print(f"[PROCESS A] Confirmed dead: OS PID {pid_a} is not running.")

    # Confirm port is released
    port_released = False
    for _ in range(20):
        try:
            httpx.get(f"http://127.0.0.1:{DEMO_PORT}/health", timeout=0.5)
        except Exception:
            port_released = True
            break
        time.sleep(0.2)
    assert port_released, f"Port {DEMO_PORT} was not released after Process A shutdown"
    print(f"[PROCESS A] Port {DEMO_PORT} released.")

    # =========================================================================
    # STAGE 3: LAUNCH PROCESS B ON SAME DATABASE
    # =========================================================================
    print("\n" + "-" * 80)
    print("STAGE 3: LAUNCHING FRESH FASTAPI PROCESS B ON SAME DATABASE")
    print("-" * 80)

    proc_b = subprocess.Popen(cmd, env=env)
    pid_b = proc_b.pid
    print(f"[PROCESS B] Spawned with OS PID: {pid_b}")
    assert pid_b != pid_a, f"CRITICAL: Process B PID ({pid_b}) matches Process A PID ({pid_a})!"
    print(f"[PROCESS B] Verified distinct OS process (PID_A={pid_a} != PID_B={pid_b})")

    assert wait_for_server_healthy(DEMO_PORT), "Process B failed to report healthy within 10s"
    print(f"[PROCESS B] Health check HTTP 200 OK at http://127.0.0.1:{DEMO_PORT}/health")

    # Re-authenticate on Process B
    login_b = client.post("/auth/login", json={"username": "approver", "password": "ApproverPassword12345!"})
    assert login_b.status_code == 200
    approver_token_b = login_b.json()["access_token"]
    print(f"[PROCESS B] Authenticated 'approver' on Process B")

    # Verify state restoration on Process B
    print(f"[PROCESS B] Querying restored investigation state...")
    restored_stats = client.get("/stats/summary", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    print(f"[PROCESS B] Restored stats: Total={restored_stats['total_investigations']}, Pending={restored_stats['pending_approvals']}")
    assert restored_stats["total_investigations"] == 1
    assert restored_stats["pending_approvals"] == 1

    restored_inv = client.get(f"/investigations/{investigation_id}", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    print(f"[PROCESS B] Restored investigation: Status='{restored_inv['status']}', Next={restored_inv['next']}")
    assert restored_inv["status"] == "pending_approval"
    assert "approval_gate" in restored_inv["next"]

    restored_pending = client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    assert restored_pending["total"] == 1
    assert restored_pending["items"][0]["plan_id"] == plan_id
    assert restored_pending["items"][0]["content_hash"] == content_hash
    print(f"[PROCESS B] Restored pending approvals review item matches pre-shutdown state perfectly.")

    # =========================================================================
    # STAGE 4: HUMAN APPROVAL & RESUMPTION ON PROCESS B
    # =========================================================================
    print("\n" + "-" * 80)
    print("STAGE 4: SUBMITTING APPROVAL DECISION ON PROCESS B")
    print("-" * 80)

    decision_body = {
        "decision": "APPROVED",
        "plan_id": plan_id,
        "content_hash": content_hash,
        "reviewer_comment": "Approved on Process B after verified cross-process restart.",
    }
    appr_resp = client.post(
        f"/investigations/{investigation_id}/approve",
        headers={"Authorization": f"Bearer {approver_token_b}"},
        json=decision_body,
    )
    print(f"[PROCESS B] Approval response status: {appr_resp.status_code}")
    appr_data = appr_resp.json()
    print(f"[PROCESS B] Decision: {appr_data['decision']}, Status: {appr_data['status']}")
    assert appr_resp.status_code == 200
    assert appr_data["status"] == "COMPLETED"

    # Verify terminal status in registry
    final_inv = client.get(f"/investigations/{investigation_id}", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    print(f"[PROCESS B] Final investigation status: '{final_inv['status']}', Next={final_inv['next']}")
    assert final_inv["status"] == "completed"
    assert final_inv["next"] == []

    # Verify queue cleared
    empty_pending = client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    assert empty_pending["total"] == 0
    print(f"[PROCESS B] Pending approval queue is empty ({empty_pending['total']} items).")

    # =========================================================================
    # STAGE 5: CRYPTOGRAPHIC AUDIT & SINGLE EXECUTION GUARANTEES
    # =========================================================================
    print("\n" + "-" * 80)
    print("STAGE 5: VERIFYING AUDIT LEDGER, CONSUMPTION & SINGLE EXECUTION")
    print("-" * 80)

    # 1. Double-approval rejection
    dup_resp = client.post(
        f"/investigations/{investigation_id}/approve",
        headers={"Authorization": f"Bearer {approver_token_b}"},
        json=decision_body,
    )
    print(f"[PROCESS B] Duplicate approval attempt status: {dup_resp.status_code}")
    print(f"[PROCESS B] Duplicate rejection detail: {dup_resp.json()['detail']}")
    assert dup_resp.status_code in (400, 409)

    # 2. Cryptographic audit verification
    audit_verify = client.get("/audit/verify", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    print(f"[PROCESS B] Audit verify result: verified={audit_verify['verified']}, total_events={audit_verify['total_events']}, head={audit_verify['head_hash'][:24]}...")
    assert audit_verify["verified"] is True
    assert audit_verify["violations"] == []

    # 3. Chronological trail across Process A and Process B
    trail = client.get(f"/audit/trail/{investigation_id}", headers={"Authorization": f"Bearer {approver_token_b}"}).json()
    print(f"[PROCESS B] Audit trail for {investigation_id} ({trail['event_count']} events):")
    for ev in trail["events"]:
        print(f"  #{ev['sequence_number']:03d} | {ev['timestamp']} | {ev['event_type']:<24} | {ev['outcome']:<8} | {ev['actor']}")

    # 4. Check consumption record in SQLite
    db_conn = sqlite3.connect(test_db)
    cur = db_conn.cursor()
    cur.execute("SELECT approval_id, investigation_id, plan_id, consumed_by FROM approval_consumption")
    cons_rows = cur.fetchall()
    print(f"[DATABASE VERIFICATION] Approval consumption records: {cons_rows}")
    assert len(cons_rows) > 0
    assert cons_rows[0][1] == investigation_id
    assert cons_rows[0][2] == plan_id
    assert cons_rows[0][3] == "execution_engine"
    db_conn.close()

    # =========================================================================
    # STAGE 6: SHUT DOWN PROCESS B CLEANLY
    # =========================================================================
    print("\n" + "-" * 80)
    print(f"STAGE 6: TERMINATING PROCESS B (PID {pid_b})")
    print("-" * 80)

    proc_b.send_signal(signal.SIGTERM)
    proc_b.wait(timeout=10.0)
    assert not is_process_running(pid_b)
    print(f"[PROCESS B] Exited cleanly with code {proc_b.returncode}. OS PID {pid_b} confirmed dead.")

    print("\n" + "=" * 80)
    print(f"DEMONSTRATION COMPLETE: REAL PROCESS RESTART (PID {pid_a} -> PID {pid_b}) PROVEN!")
    print("=" * 80)


if __name__ == "__main__":
    run_demonstration()
