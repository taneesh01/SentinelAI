"""
Phase 11 SQLite User, Session, and Claim Persistence Store.

Locked Contract v1.5 §2.3, §4, §5, §6:
- Single-database storage sharing approval_consumption.db.
- WAL mode initialization and verification.
- Crash-atomic bootstrap administrator generation with file security validation.
- User management with sole administrator protection and atomic session revocation.
- One-way SHA-256 session token hashing.
- Grounded startup reconciliation protocol inspecting Phase 10 audit store.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import stat
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.app.audit.query import AuditQuery
from backend.app.audit.schemas import AuditEventType, ExecutionCompletedPayload
from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.password import (
    hash_password,
    validate_password,
    verify_password,
)
from backend.app.auth.schemas import UserRecord, UserResponse, UserRole
from backend.app.auth.username import normalize_and_validate_username
from backend.app.core.config import get_settings

# ── DDL Definitions (§9.1) ───────────────────────────────────────────

_CREATE_USERS_TABLE = """\
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    username_normalized TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('administrator', 'security_analyst', 'security_approver', 'auditor')),
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
"""

_CREATE_SESSIONS_TABLE = """\
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
"""

_CREATE_SESSIONS_INDEXES = """\
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
"""

_CREATE_INVESTIGATION_APPROVALS_TABLE = """\
CREATE TABLE IF NOT EXISTS investigation_approvals (
    investigation_id TEXT PRIMARY KEY,
    approval_id TEXT UNIQUE,
    plan_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('APPROVED', 'REJECTED')),
    approver_username TEXT NOT NULL,
    reviewer_comment TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('CLAIMED', 'RESUMED', 'COMPLETED', 'REJECTED', 'FAILED', 'INDETERMINATE', 'INTERRUPTED_CHECKPOINT_LOST')),
    claimed_at TEXT NOT NULL,
    resumed_at TEXT,
    completed_at TEXT,
    outcome_summary TEXT
);
"""

_CREATE_APPROVALS_INDEXES = """\
CREATE INDEX IF NOT EXISTS idx_inv_approvals_status ON investigation_approvals(status);
CREATE INDEX IF NOT EXISTS idx_inv_approvals_approval_id ON investigation_approvals(approval_id);
"""


def init_auth_db(db_path: str = DEFAULT_AUDIT_DB_PATH) -> None:
    """Initialize Phase 11 tables and verify WAL mode in the shared SQLite database."""
    conn = create_audit_connection(db_path)
    try:
        # WAL mode initialization and verification (§2.3)
        cursor = conn.execute("PRAGMA journal_mode = WAL;")
        mode_row = cursor.fetchone()
        if not mode_row or str(mode_row[0]).lower() != "wal":
            # In in-memory databases, WAL might be ignored; for files verify WAL
            if db_path != ":memory:":
                raise RuntimeError(f"WAL initialization failed: got journal_mode={mode_row[0] if mode_row else 'None'}")

        conn.execute(_CREATE_USERS_TABLE)
        conn.execute(_CREATE_SESSIONS_TABLE)
        conn.executescript(_CREATE_SESSIONS_INDEXES)
        conn.execute(_CREATE_INVESTIGATION_APPROVALS_TABLE)
        conn.executescript(_CREATE_APPROVALS_INDEXES)
        conn.commit()
    finally:
        conn.close()


# ── Bootstrap Administrator Logic (§4.4) ──────────────────────────────


def bootstrap_admin(
    db_path: str = DEFAULT_AUDIT_DB_PATH,
    secret_path: str | None = None,
    app_env: str | None = None,
    initial_password: str | None = None,
) -> None:
    """Ensure an administrator account exists upon application startup.

    Implements crash-atomic secret generation, symlink rejection, restrictive permissions,
    and single-transaction SQLite creation. Idempotent if users already exist.
    """
    settings = get_settings()
    env = app_env or settings.app_env
    sec_path = secret_path or settings.bootstrap_secret_path
    init_pwd = initial_password if initial_password is not None else settings.initial_admin_password

    conn = create_audit_connection(db_path)
    try:
        # 1. Idempotence check: do any users already exist?
        cursor = conn.execute("SELECT count(*) FROM users;")
        count = cursor.fetchone()[0]
        if count > 0:
            return

        admin_password: str

        # 2. Determine password
        if init_pwd:
            admin_password = validate_password(init_pwd, "admin")
        elif env.lower() == "production":
            raise RuntimeError(
                "Security startup failure: INITIAL_ADMIN_PASSWORD must be configured in production."
            )
        else:
            # Development mode: auto-generation with crash-atomic secret file
            abs_secret_path = os.path.abspath(sec_path)
            if os.path.exists(abs_secret_path):
                # Validate pre-existing secret file (§4.4)
                if os.path.islink(abs_secret_path):
                    raise RuntimeError("Security violation: .bootstrap_admin_secret cannot be a symlink.")
                if not os.path.isfile(abs_secret_path):
                    raise RuntimeError("Security violation: .bootstrap_admin_secret is not a regular file.")

                file_stat = os.stat(abs_secret_path)
                file_mode = stat.S_IMODE(file_stat.st_mode)
                if file_mode != 0o600:
                    raise RuntimeError(f"Security violation: .bootstrap_admin_secret permissions {oct(file_mode)} != 0600.")
                if hasattr(os, "getuid") and file_stat.st_uid != os.getuid():
                    raise RuntimeError("Security violation: .bootstrap_admin_secret is not owned by current user.")

                with open(abs_secret_path, "r", encoding="utf-8") as f:
                    token = f.read().strip()
                if len(token) != 43:
                    raise RuntimeError("Security violation: .bootstrap_admin_secret token length != 43.")
                admin_password = token
            else:
                # Generate new 43-character token and write crash-atomically
                raw_token = secrets.token_urlsafe(32)  # exactly 43 Base64URL chars
                temp_path = f"{abs_secret_path}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
                fd = os.open(
                    temp_path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.write(raw_token)
                        f.flush()
                        os.fsync(f.fileno())

                    # Atomic link/replace
                    try:
                        os.link(temp_path, abs_secret_path)
                        os.unlink(temp_path)
                    except (AttributeError, OSError):
                        os.replace(temp_path, abs_secret_path)
                except Exception:
                    if os.path.exists(temp_path):
                        os.unlink(temp_path)
                    raise

                admin_password = raw_token

        # 3. Create administrator in SQLite under BEGIN IMMEDIATE
        now_str = datetime.now(timezone.utc).isoformat()
        pwd_hash = hash_password(admin_password)
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO users (user_id, username, username_normalized, role, password_hash, is_active, created_at)
                VALUES (?, 'admin', 'admin', 'administrator', ?, 1, ?);
                """,
                (str(uuid.uuid4()), pwd_hash, now_str),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()  # Concurrent startup already inserted admin
    finally:
        conn.close()


# ── User Management Store APIs (§4, §8.2, §8.3) ───────────────────────


def create_user(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    role: UserRole,
) -> UserResponse:
    """Provision a new user account with validated credentials."""
    norm_username = normalize_and_validate_username(username)
    valid_pwd = validate_password(password, norm_username)
    pwd_hash = hash_password(valid_pwd)
    now_str = datetime.now(timezone.utc).isoformat()
    user_id = str(uuid.uuid4())

    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO users (user_id, username, username_normalized, role, password_hash, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?);
        """,
        (user_id, username.strip(), norm_username, role.value, pwd_hash, now_str),
    )
    return UserResponse(
        user_id=user_id,
        username=username.strip(),
        role=role,
        is_active=True,
        created_at=now_str,
    )


def get_user_by_normalized_username(
    conn: sqlite3.Connection,
    norm_username: str,
) -> UserRecord | None:
    """Query user by normalized username."""
    cursor = conn.execute(
        "SELECT * FROM users WHERE username_normalized = ?;",
        (norm_username,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    d = dict(row)
    return UserRecord(
        user_id=d["user_id"],
        username=d["username"],
        username_normalized=d["username_normalized"],
        role=UserRole(d["role"]),
        password_hash=d["password_hash"],
        is_active=bool(d["is_active"]),
        created_at=d["created_at"],
    )


def get_user_by_id(
    conn: sqlite3.Connection,
    user_id: str,
) -> UserRecord | None:
    """Query user by unique ID."""
    cursor = conn.execute(
        "SELECT * FROM users WHERE user_id = ?;",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    d = dict(row)
    return UserRecord(
        user_id=d["user_id"],
        username=d["username"],
        username_normalized=d["username_normalized"],
        role=UserRole(d["role"]),
        password_hash=d["password_hash"],
        is_active=bool(d["is_active"]),
        created_at=d["created_at"],
    )


def list_users(conn: sqlite3.Connection) -> list[UserResponse]:
    """List all users without password hashes."""
    cursor = conn.execute("SELECT user_id, username, role, is_active, created_at FROM users ORDER BY created_at ASC;")
    rows = cursor.fetchall()
    return [
        UserResponse(
            user_id=r["user_id"],
            username=r["username"],
            role=UserRole(r["role"]),
            is_active=bool(r["is_active"]),
            created_at=r["created_at"],
        )
        for r in rows
    ]


def update_user(
    conn: sqlite3.Connection,
    target_user_id: str,
    new_role: UserRole | None = None,
    new_is_active: bool | None = None,
) -> UserResponse:
    """Update user role and/or active status, enforcing sole administrator protection.

    Atomically updates user and revokes all active sessions in the same transaction.
    """
    user = get_user_by_id(conn, target_user_id)
    if not user:
        raise KeyError(f"User {target_user_id} not found.")

    # Sole administrator protection (§8.3)
    if user.role == UserRole.ADMINISTRATOR and user.is_active:
        will_demote = new_role is not None and new_role != UserRole.ADMINISTRATOR
        will_deactivate = new_is_active is False
        if will_demote or will_deactivate:
            cursor = conn.execute(
                "SELECT count(*) FROM users WHERE role = 'administrator' AND is_active = 1;"
            )
            active_admin_count = cursor.fetchone()[0]
            if active_admin_count <= 1:
                raise ValueError("CANNOT_DEMOTE_SOLE_ADMINISTRATOR: Cannot demote or deactivate the sole active administrator.")

    updates: list[str] = []
    params: list[Any] = []

    final_role = user.role
    final_active = user.is_active

    if new_role is not None:
        updates.append("role = ?")
        params.append(new_role.value)
        final_role = new_role

    if new_is_active is not None:
        updates.append("is_active = ?")
        params.append(1 if new_is_active else 0)
        final_active = new_is_active

    if updates:
        params.append(target_user_id)
        conn.execute(
            f"UPDATE users SET {', '.join(updates)} WHERE user_id = ?;",
            params,
        )
        # Atomic session revocation for updated user
        now_str = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL;",
            (now_str, target_user_id),
        )

    return UserResponse(
        user_id=user.user_id,
        username=user.username,
        role=final_role,
        is_active=final_active,
        created_at=user.created_at,
    )


def reset_password(
    conn: sqlite3.Connection,
    target_user_id: str,
    new_password: str,
) -> None:
    """Administrator reset of user password with atomic session invalidation."""
    user = get_user_by_id(conn, target_user_id)
    if not user:
        raise KeyError(f"User {target_user_id} not found.")

    valid_pwd = validate_password(new_password, user.username_normalized)
    new_hash = hash_password(valid_pwd)
    now_str = datetime.now(timezone.utc).isoformat()

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE user_id = ?;",
        (new_hash, target_user_id),
    )
    conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL;",
        (now_str, target_user_id),
    )


# ── Session Management Store APIs (§5) ────────────────────────────────


def hash_token(raw_token: str) -> str:
    """Compute one-way SHA-256 hash of plaintext Bearer token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(
    conn: sqlite3.Connection,
    user_id: str,
    expire_seconds: int = 3600,
) -> str:
    """Create a new opaque Bearer session and store its SHA-256 hash.

    Returns the plaintext token once to be delivered to caller.
    """
    raw_token = f"sat_{secrets.token_urlsafe(32)}"
    tok_hash = hash_token(raw_token)
    now = datetime.now(timezone.utc)
    now_str = now.isoformat()
    expires_str = datetime.fromtimestamp(now.timestamp() + expire_seconds, tz=timezone.utc).isoformat()
    session_id = str(uuid.uuid4())

    conn.execute(
        """
        INSERT INTO sessions (session_id, user_id, token_hash, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?);
        """,
        (session_id, user_id, tok_hash, expires_str, now_str),
    )
    return raw_token


def get_user_by_token(
    conn: sqlite3.Connection,
    raw_token: str,
) -> UserRecord | None:
    """Authenticate a Bearer token and retrieve the associated active user."""
    tok_hash = hash_token(raw_token)
    now_str = datetime.now(timezone.utc).isoformat()

    cursor = conn.execute(
        """
        SELECT u.* FROM sessions s
        JOIN users u ON s.user_id = u.user_id
        WHERE s.token_hash = ?
          AND s.expires_at > ?
          AND s.revoked_at IS NULL
          AND u.is_active = 1;
        """,
        (tok_hash, now_str),
    )
    row = cursor.fetchone()
    if not row:
        return None
    d = dict(row)
    return UserRecord(
        user_id=d["user_id"],
        username=d["username"],
        username_normalized=d["username_normalized"],
        role=UserRole(d["role"]),
        password_hash=d["password_hash"],
        is_active=bool(d["is_active"]),
        created_at=d["created_at"],
    )


def revoke_session(
    conn: sqlite3.Connection,
    raw_token: str,
) -> bool:
    """Revoke a session token immediately."""
    tok_hash = hash_token(raw_token)
    now_str = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL;",
        (now_str, tok_hash),
    )
    return cursor.rowcount > 0


def change_password_and_rotate_session(
    conn: sqlite3.Connection,
    user_id: str,
    current_password: str,
    new_password: str,
    expire_seconds: int = 3600,
) -> str:
    """Validate current password, update to new password, revoke all old sessions, and issue replacement token."""
    user = get_user_by_id(conn, user_id)
    if not user:
        raise KeyError(f"User {user_id} not found.")

    if not verify_password(current_password, user.password_hash):
        raise ValueError("Current password verification failed.")

    valid_new_pwd = validate_password(new_password, user.username_normalized)
    new_hash = hash_password(valid_new_pwd)
    now_str = datetime.now(timezone.utc).isoformat()

    # Update password and revoke all existing sessions in same tx
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE user_id = ?;",
        (new_hash, user_id),
    )
    conn.execute(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL;",
        (now_str, user_id),
    )
    # Issue replacement token in same transaction
    return create_session(conn, user_id, expire_seconds)


# ── Startup Reconciliation Sweep (§6.3, §6.4) ─────────────────────────


def _safe_update_registry_status(
    conn: sqlite3.Connection,
    inv_id: str,
    status: str,
    summary: str,
    now_str: str,
) -> None:
    has_reg = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigation_registry';"
    ).fetchone()
    if has_reg:
        conn.execute(
            """
            UPDATE investigation_registry
            SET status = ?, completed_at = ?, outcome_summary = ?, updated_at = ?
            WHERE investigation_id = ?;
            """,
            (status, now_str, summary, now_str, inv_id),
        )


def reconcile_startup_claims(db_path: str = DEFAULT_AUDIT_DB_PATH) -> int:
    """Deterministic startup reconciliation sweep resolving incomplete claims from previous runs.

    Runs inside lifespan startup before API accepts traffic.
    Returns count of reconciled investigations.
    """
    audit_query = AuditQuery(db_path)
    chain_check = audit_query.verify_global_chain()

    conn = create_audit_connection(db_path)
    reconciled_count = 0
    try:
        conn.execute("BEGIN IMMEDIATE;")
        cursor = conn.execute(
            "SELECT * FROM investigation_approvals WHERE status IN ('CLAIMED', 'RESUMED');"
        )
        unresolved_rows = cursor.fetchall()
        if not unresolved_rows:
            conn.commit()
            return 0

        # If audit chain is broken, all pending claims become INDETERMINATE
        if not chain_check.verified:
            now_str = datetime.now(timezone.utc).isoformat()
            for row in unresolved_rows:
                conn.execute(
                    """
                    UPDATE investigation_approvals
                    SET status = 'INDETERMINATE', completed_at = ?, outcome_summary = 'AUDIT_CHAIN_INTEGRITY_FAILURE'
                    WHERE investigation_id = ?;
                    """,
                    (now_str, row["investigation_id"]),
                )
                _safe_update_registry_status(
                    conn, row["investigation_id"], "indeterminate", "AUDIT_CHAIN_INTEGRITY_FAILURE", now_str
                )
                reconciled_count += 1
            conn.commit()
            return reconciled_count

        now_str = datetime.now(timezone.utc).isoformat()
        for r in unresolved_rows:
            inv_id = r["investigation_id"]
            plan_id = r["plan_id"]

            # Query Phase 10 approval_consumption
            c_cursor = conn.execute(
                "SELECT approval_id FROM approval_consumption WHERE investigation_id = ? AND plan_id = ?;",
                (inv_id, plan_id),
            )
            consumptions = c_cursor.fetchall()

            # Multiple consumptions conflict -> fail-closed INDETERMINATE
            if len(consumptions) > 1:
                conn.execute(
                    """
                    UPDATE investigation_approvals
                    SET status = 'INDETERMINATE', completed_at = ?, outcome_summary = 'MULTIPLE_CONSUMPTIONS_DETECTED'
                    WHERE investigation_id = ?;
                    """,
                    (now_str, inv_id),
                )
                _safe_update_registry_status(
                    conn, inv_id, "indeterminate", "MULTIPLE_CONSUMPTIONS_DETECTED", now_str
                )
                reconciled_count += 1
                continue

            # Query investigation trail
            trail = audit_query.get_investigation_trail(inv_id)
            events = trail.events

            # Case A: EXECUTION_COMPLETED found
            completed_event = next((e for e in events if e.event_type == AuditEventType.EXECUTION_COMPLETED), None)
            if completed_event:
                payload = completed_event.payload
                summary = f"decision={getattr(payload, 'decision', 'UNKNOWN')}, verified={getattr(payload, 'verified_count', 0)}/{getattr(payload, 'total_actions', 0)}"
                conn.execute(
                    """
                    UPDATE investigation_approvals
                    SET status = 'COMPLETED', approval_id = ?, completed_at = ?, outcome_summary = ?
                    WHERE investigation_id = ?;
                    """,
                    (completed_event.approval_id, now_str, summary, inv_id),
                )
                _safe_update_registry_status(
                    conn, inv_id, "completed", summary, now_str
                )
                reconciled_count += 1
                continue

            # Case B: APPROVAL_REJECTED found
            rejected_event = next((e for e in events if e.event_type == AuditEventType.APPROVAL_REJECTED), None)
            if rejected_event:
                conn.execute(
                    """
                    UPDATE investigation_approvals
                    SET status = 'REJECTED', approval_id = ?, completed_at = ?, outcome_summary = 'REJECTED_BY_APPROVER'
                    WHERE investigation_id = ?;
                    """,
                    (rejected_event.approval_id, now_str, inv_id),
                )
                _safe_update_registry_status(
                    conn, inv_id, "rejected", "REJECTED_BY_APPROVER", now_str
                )
                reconciled_count += 1
                continue

            # Case C: approval_consumption exists (consumed post-resume crash)
            if len(consumptions) == 1:
                auth_id = consumptions[0][0]
                # Check for dispatch events
                started_events = [e for e in events if e.event_type == AuditEventType.ACTION_DISPATCH_STARTED]
                if not started_events:
                    summary = "CONSUMED_PRE_DISPATCH_INTERRUPTED"
                else:
                    verified_count = sum(1 for e in events if e.event_type == AuditEventType.ACTION_VERIFIED)
                    summary = f"INTERRUPTED_POST_CONSUMPTION: verified_actions={verified_count}, started_actions={len(started_events)}"

                conn.execute(
                    """
                    UPDATE investigation_approvals
                    SET status = 'INDETERMINATE', approval_id = ?, completed_at = ?, outcome_summary = ?
                    WHERE investigation_id = ?;
                    """,
                    (auth_id, now_str, summary, inv_id),
                )
                _safe_update_registry_status(
                    conn, inv_id, "indeterminate", summary, now_str
                )
                reconciled_count += 1
                continue

            # Case D: No consumption row and no terminal audit event
            # In dev mode, MemorySaver was wiped on process restart
            approval_granted_event = next((e for e in events if e.event_type == AuditEventType.APPROVAL_GRANTED), None)
            stamped_id = approval_granted_event.approval_id if approval_granted_event else None

            conn.execute(
                """
                UPDATE investigation_approvals
                SET status = 'INTERRUPTED_CHECKPOINT_LOST', approval_id = ?, completed_at = ?, outcome_summary = 'CHECKPOINT_LOST_ON_PROCESS_EXIT'
                WHERE investigation_id = ?;
                """,
                (stamped_id, now_str, inv_id),
            )
            _safe_update_registry_status(
                conn, inv_id, "indeterminate", "CHECKPOINT_LOST_ON_PROCESS_EXIT", now_str
            )
            reconciled_count += 1

        conn.commit()
        return reconciled_count
    finally:
        conn.close()
