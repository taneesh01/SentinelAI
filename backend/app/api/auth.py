"""
Phase 11 Authentication API Endpoints.

Locked Contract v1.5 §4, §5, §8:
- POST /auth/login: Rate-limited authentication issuing opaque Bearer tokens.
- POST /auth/logout: Session revocation.
- POST /auth/change-password: Self-service password rotation with atomic replacement token.
- GET /auth/me: Current user profile and effective permissions.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import (
    bearer_scheme,
    get_current_user,
)
from backend.app.auth.password import execute_dummy_hash, verify_password
from backend.app.auth.rate_limiter import enforce_login_rate_limits
from backend.app.auth.schemas import (
    ROLE_PERMISSIONS,
    CurrentUserProfile,
    LoginRequest,
    PasswordChangeRequest,
    PasswordChangeResponse,
    TokenResponse,
    UserRecord,
    UserResponse,
)
from backend.app.auth.store import (
    change_password_and_rotate_session,
    create_session,
    get_user_by_normalized_username,
    revoke_session,
)
from backend.app.auth.username import normalize_and_validate_username
from backend.app.core.config import get_settings

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
async def login(request: Request, payload: LoginRequest) -> TokenResponse:
    """Authenticate user with credentials and issue a 1-hour Bearer session token."""
    # 1. Enforce dual-key rate limits (§7.3)
    enforce_login_rate_limits(request, payload.username)

    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        try:
            norm_username = normalize_and_validate_username(payload.username)
        except ValueError:
            execute_dummy_hash()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        user = get_user_by_normalized_username(conn, norm_username)
        if user is None:
            # Mitigation for user enumeration via timing discrepancies (§4.2)
            execute_dummy_hash()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        if not user.is_active or not verify_password(payload.password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        conn.execute("BEGIN IMMEDIATE;")
        token = create_session(conn, user.user_id, expire_seconds=settings.session_expire_seconds)
        conn.commit()

        return TokenResponse(
            access_token=token,
            token_type="bearer",
            expires_in=settings.session_expire_seconds,
            user=UserResponse(
                user_id=user.user_id,
                username=user.username,
                role=user.role,
                is_active=user.is_active,
                created_at=user.created_at,
            ),
        )
    finally:
        conn.close()


@router.post("/logout")
async def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    current_user: UserRecord = Depends(get_current_user),
) -> dict[str, str]:
    """Revoke current Bearer session token immediately."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer token.",
        )

    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        revoke_session(conn, credentials.credentials)
        conn.commit()
        return {"message": "Logged out successfully"}
    finally:
        conn.close()


@router.post("/change-password", response_model=PasswordChangeResponse)
async def change_password(
    payload: PasswordChangeRequest,
    current_user: UserRecord = Depends(get_current_user),
) -> PasswordChangeResponse:
    """Self-service password update with atomic session revocation and replacement token issuance."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            new_token = change_password_and_rotate_session(
                conn=conn,
                user_id=current_user.user_id,
                current_password=payload.current_password,
                new_password=payload.new_password,
                expire_seconds=settings.session_expire_seconds,
            )
            conn.commit()
        except ValueError as ve:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(ve),
            )
        except Exception:
            conn.rollback()
            raise

        return PasswordChangeResponse(
            access_token=new_token,
            token_type="bearer",
            expires_in=settings.session_expire_seconds,
        )
    finally:
        conn.close()


@router.get("/me", response_model=CurrentUserProfile)
async def get_me(current_user: UserRecord = Depends(get_current_user)) -> CurrentUserProfile:
    """Retrieve profile and permissions for the currently authenticated operator."""
    perms = [p.value for p in ROLE_PERMISSIONS.get(current_user.role, set())]
    return CurrentUserProfile(
        user_id=current_user.user_id,
        username=current_user.username,
        role=current_user.role,
        permissions=perms,
        is_active=current_user.is_active,
    )
