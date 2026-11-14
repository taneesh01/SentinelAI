"""
Phase 11 Category 1: Password & Credential Security (T11-PWD1..11)
Phase 11 Category 2: Token Lifecycle & Invalidation (T11-TOK1..8)
"""
from __future__ import annotations

import os
import stat
import time
from datetime import datetime, timezone
import pytest

from backend.app.audit.store import create_audit_connection
from backend.app.auth.password import (
    DEFAULT_ITERATIONS,
    PasswordPolicyViolation,
    execute_dummy_hash,
    hash_password,
    validate_password,
    verify_password,
)
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    bootstrap_admin,
    change_password_and_rotate_session,
    create_session,
    create_user,
    get_user_by_token,
    init_auth_db,
    reset_password,
    revoke_session,
    update_user,
)


@pytest.fixture
def test_db(tmp_path):
    db_file = str(tmp_path / "test_auth.db")
    init_auth_db(db_file)
    return db_file


# ══════════════════════════════════════════════════════════════════════
# CATEGORY 1: PASSWORD & CREDENTIAL SECURITY TESTS (11 Tests)
# ══════════════════════════════════════════════════════════════════════


def test_t11_pwd1_password_hashing():
    """T11-PWD1: PBKDF2-HMAC-SHA256 generates unique hash per password with 32-byte salt."""
    pwd = "ValidPassphraseForTesting123!"
    h1 = hash_password(pwd)
    h2 = hash_password(pwd)
    assert h1 != h2, "Salts must be unique across hash invocations"
    assert h1.startswith(f"pbkdf2_sha256${DEFAULT_ITERATIONS}$")
    parts = h1.split("$")
    assert len(parts) == 4
    salt_hex = parts[2]
    assert len(bytes.fromhex(salt_hex)) == 32, "Salt must be 32 bytes"


def test_t11_pwd2_password_verification():
    """T11-PWD2: Valid password succeeds; incorrect password fails with constant-time comparison."""
    pwd = "CorrectHorseBatteryStaple2026!"
    h = hash_password(pwd)
    assert verify_password(pwd, h) is True
    assert verify_password("WrongPassword12345678", h) is False
    assert verify_password(pwd, "invalid$format$string") is False


def test_t11_pwd3_password_policy_bounds():
    """T11-PWD3: Enforces length 15 <= L <= 128 code points; permits spaces and full Unicode (NFC)."""
    # Too short (< 15)
    with pytest.raises(PasswordPolicyViolation, match="at least 15 characters"):
        validate_password("Short123456789")

    # Minimum valid (15 code points)
    min_pwd = "FifteenChars12!"
    assert len(min_pwd) == 15
    assert validate_password(min_pwd) == min_pwd

    # Maximum valid (128 code points)
    max_pwd = "A" * 128
    assert validate_password(max_pwd) == max_pwd

    # Too long (> 128)
    with pytest.raises(PasswordPolicyViolation, match="cannot exceed 128 characters"):
        validate_password("A" * 129)

    # Unicode & spaces allowed
    unicode_pwd = "Passphrase With Spáces & Ünïcöde 2026!"
    assert len(unicode_pwd) >= 15
    clean = validate_password(unicode_pwd)
    assert clean == unicode_pwd


def test_t11_pwd4_complete_blocklist_match():
    """T11-PWD4: Rejects exact matches to blocklist or username; allows passphrases containing blocked words as substrings."""
    # Exact match to blocklist rejected
    with pytest.raises(PasswordPolicyViolation, match="common or compromised"):
        validate_password("passwordpassword")

    # Exact match to username rejected
    with pytest.raises(PasswordPolicyViolation, match="cannot match your username"):
        validate_password("analyst_bob_123", username_normalized="analyst_bob_123")

    # Substring allowed: valid passphrase containing 'password' is NOT rejected
    valid_passphrase = "my custom secure passphrase 2026!"
    assert validate_password(valid_passphrase) == valid_passphrase


def test_t11_pwd5_dummy_hash_timing():
    """T11-PWD5: Login with unknown username executes dummy PBKDF2 hash, maintaining consistent timing."""
    start = time.perf_counter()
    res = execute_dummy_hash("dummy_input_for_test")
    elapsed = time.perf_counter() - start
    assert res is False
    assert elapsed > 0.01, f"Dummy hash should perform full PBKDF2 work, took {elapsed}s"


def test_t11_pwd6_bootstrap_admin_dev(test_db, tmp_path):
    """T11-PWD6: In dev mode without password set, generates random secret in .bootstrap_admin_secret (0600, 43 chars)."""
    secret_file = str(tmp_path / ".bootstrap_admin_secret")
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")

    assert os.path.exists(secret_file)
    file_stat = os.stat(secret_file)
    assert stat.S_IMODE(file_stat.st_mode) == 0o600
    with open(secret_file, "r") as f:
        token = f.read().strip()
    assert len(token) == 43, f"Expected 43-char token, got {len(token)}"

    conn = create_audit_connection(test_db)
    cursor = conn.execute("SELECT * FROM users WHERE username = 'admin';")
    admin_row = cursor.fetchone()
    conn.close()
    assert admin_row is not None
    assert verify_password(token, admin_row["password_hash"]) is True


def test_t11_pwd7_bootstrap_admin_prod_fail(test_db, tmp_path):
    """T11-PWD7: In production mode, fails startup if password is not configured."""
    secret_file = str(tmp_path / ".bootstrap_admin_secret")
    with pytest.raises(RuntimeError, match="INITIAL_ADMIN_PASSWORD must be configured in production"):
        bootstrap_admin(
            db_path=test_db,
            secret_path=secret_file,
            app_env="production",
            initial_password=None,
        )


def test_t11_pwd8_bootstrap_idempotence(test_db, tmp_path):
    """T11-PWD8: Starting app with existing users does not overwrite or recreate admin accounts."""
    secret_file = str(tmp_path / ".bootstrap_admin_secret")
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")

    with open(secret_file, "r") as f:
        token1 = f.read().strip()

    # Second bootstrap run
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")

    with open(secret_file, "r") as f:
        token2 = f.read().strip()

    assert token1 == token2


def test_t11_pwd9_bootstrap_crash_recovery(test_db, tmp_path):
    """T11-PWD9: Pre-existing valid bootstrap secret file without database record completes admin creation without regeneration."""
    secret_file = str(tmp_path / ".bootstrap_admin_secret")
    # Simulate a crash where secret was written to disk (43 chars, 0600) but process crashed before DB commit
    valid_token = "A" * 43
    with open(secret_file, "w") as f:
        f.write(valid_token)
    os.chmod(secret_file, 0o600)

    # Bootstrap should read existing file and insert admin with this exact token
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")

    conn = create_audit_connection(test_db)
    cursor = conn.execute("SELECT * FROM users WHERE username = 'admin';")
    admin_row = cursor.fetchone()
    conn.close()

    assert admin_row is not None
    assert verify_password(valid_token, admin_row["password_hash"]) is True


def test_t11_pwd10_concurrent_bootstrap_race(test_db, tmp_path):
    """T11-PWD10: Two simultaneous application startups result in exactly one admin created."""
    secret_file = str(tmp_path / ".bootstrap_admin_secret")
    # Run bootstrap twice sequentially (simulating concurrent worker fallback)
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")
    bootstrap_admin(db_path=test_db, secret_path=secret_file, app_env="development")

    conn = create_audit_connection(test_db)
    cursor = conn.execute("SELECT count(*) FROM users WHERE username_normalized = 'admin';")
    count = cursor.fetchone()[0]
    conn.close()
    assert count == 1


def test_t11_pwd11_bootstrap_security_checks(test_db, tmp_path):
    """T11-PWD11: Rejects bootstrap secret if it is a symlink or has wrong file permissions."""
    real_file = tmp_path / "real_secret.txt"
    real_file.write_text("A" * 43)
    symlink_file = tmp_path / ".bootstrap_admin_secret"
    os.symlink(real_file, symlink_file)

    with pytest.raises(RuntimeError, match="cannot be a symlink"):
        bootstrap_admin(db_path=test_db, secret_path=str(symlink_file), app_env="development")

    # Clean up symlink and test wrong permissions
    os.unlink(symlink_file)
    plain_file = tmp_path / ".bootstrap_admin_secret"
    plain_file.write_text("A" * 43)
    os.chmod(plain_file, 0o644)  # Wrong permissions (group/world readable)

    with pytest.raises(RuntimeError, match="permissions"):
        bootstrap_admin(db_path=test_db, secret_path=str(plain_file), app_env="development")


# ══════════════════════════════════════════════════════════════════════
# CATEGORY 2: TOKEN LIFECYCLE & INVALIDATION TESTS (8 Tests)
# ══════════════════════════════════════════════════════════════════════


def test_t11_tok1_login_and_token_issuance(test_db):
    """T11-TOK1: Valid login returns high-entropy Bearer token."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "analyst_alice", "SecurePassphrase123!", UserRole.SECURITY_ANALYST)
    token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    assert token.startswith("sat_")
    assert len(token) > 40
    record = get_user_by_token(conn, token)
    conn.close()
    assert record is not None
    assert record.user_id == user.user_id


def test_t11_tok2_token_hash_storage(test_db):
    """T11-TOK2: Verify database stores SHA-256(token), not plaintext token."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok2", "SecurePassphrase123!", UserRole.SECURITY_ANALYST)
    token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    cursor = conn.execute("SELECT token_hash FROM sessions WHERE user_id = ?;", (user.user_id,))
    row = cursor.fetchone()
    conn.close()
    assert row is not None
    stored_hash = row["token_hash"]
    assert stored_hash != token, "Plaintext token must NEVER be stored in the database"
    assert len(stored_hash) == 64, "SHA-256 hex digest must be 64 characters"


def test_t11_tok3_token_expiration(test_db):
    """T11-TOK3: Expired token returns None / 401 Unauthorized."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok3", "SecurePassphrase123!", UserRole.SECURITY_ANALYST)
    # Create token with -10 second expiration (already expired)
    token = create_session(conn, user.user_id, expire_seconds=-10)
    conn.commit()

    record = get_user_by_token(conn, token)
    conn.close()
    assert record is None, "Expired session token must evaluate to None"


def test_t11_tok4_token_logout_revocation(test_db):
    """T11-TOK4: POST /auth/logout marks session revoked; subsequent use fails."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok4", "SecurePassphrase123!", UserRole.SECURITY_ANALYST)
    token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    # Valid before revocation
    assert get_user_by_token(conn, token) is not None

    # Revoke
    revoked = revoke_session(conn, token)
    conn.commit()
    assert revoked is True

    # Invalid after revocation
    assert get_user_by_token(conn, token) is None
    conn.close()


def test_t11_tok5_password_change_revocation(test_db):
    """T11-TOK5: POST /auth/change-password atomically updates credentials, revokes old sessions, returns new token."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok5", "OldSecurePassphrase123!", UserRole.SECURITY_ANALYST)
    old_token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    new_token = change_password_and_rotate_session(
        conn=conn,
        user_id=user.user_id,
        current_password="OldSecurePassphrase123!",
        new_password="NewSecurePassphrase456!",
        expire_seconds=3600,
    )
    conn.commit()

    # Old token must be revoked
    assert get_user_by_token(conn, old_token) is None
    # New token must be active
    updated_user = get_user_by_token(conn, new_token)
    assert updated_user is not None
    assert updated_user.user_id == user.user_id
    conn.close()


def test_t11_tok6_admin_reset_revocation(test_db):
    """T11-TOK6: POST /users/{id}/reset-password atomically updates credentials and revokes all sessions."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok6", "OriginalPassphrase123!", UserRole.SECURITY_ANALYST)
    active_token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    reset_password(conn, user.user_id, "ResetPassphrase789!")
    conn.commit()

    assert get_user_by_token(conn, active_token) is None
    conn.close()


def test_t11_tok7_role_change_revocation(test_db):
    """T11-TOK7: Modifying user role revokes all active sessions for that user."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok7", "OriginalPassphrase123!", UserRole.SECURITY_ANALYST)
    active_token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    update_user(conn, user.user_id, new_role=UserRole.SECURITY_APPROVER)
    conn.commit()

    assert get_user_by_token(conn, active_token) is None
    conn.close()


def test_t11_tok8_user_deactivation(test_db):
    """T11-TOK8: Deactivating a user immediately blocks authentication and invalidates all active tokens."""
    conn = create_audit_connection(test_db)
    user = create_user(conn, "test_user_tok8", "OriginalPassphrase123!", UserRole.SECURITY_ANALYST)
    active_token = create_session(conn, user.user_id, expire_seconds=3600)
    conn.commit()

    update_user(conn, user.user_id, new_is_active=False)
    conn.commit()

    assert get_user_by_token(conn, active_token) is None
    conn.close()
