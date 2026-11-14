"""
Phase 11 FastAPI Authentication and RBAC Dependencies.

Locked Contract v1.5 §3, §5, §10:
- get_current_user: Extract Bearer token, hash SHA-256, verify session and user.
- require_permission: Deterministic deny-by-default permission checks.
- require_role: Role membership checks.
"""
from __future__ import annotations

from typing import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.schemas import (
    ROLE_PERMISSIONS,
    Permission,
    UserRecord,
    UserRole,
)
from backend.app.auth.store import get_user_by_token
from backend.app.core.config import get_settings

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> UserRecord:
    """FastAPI security dependency verifying Bearer session token.

    Raises:
        HTTPException(401): If token is missing, invalid, expired, or revoked.
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing or invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = credentials.credentials
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH

    conn = create_audit_connection(db_path)
    try:
        user = get_user_by_token(conn, raw_token)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication failed: session token is invalid, expired, or revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user
    finally:
        conn.close()


def require_permission(permission: Permission) -> Callable[[UserRecord], UserRecord]:
    """Dependency factory enforcing mandatory permission check under deny-by-default RBAC."""

    def _permission_dependency(user: UserRecord = Depends(get_current_user)) -> UserRecord:
        allowed_permissions = ROLE_PERMISSIONS.get(user.role, set())
        if permission not in allowed_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: user lacks required permission '{permission.value}'.",
            )
        return user

    return _permission_dependency


def require_role(role: UserRole) -> Callable[[UserRecord], UserRecord]:
    """Dependency factory enforcing exact role membership."""

    def _role_dependency(user: UserRecord = Depends(get_current_user)) -> UserRecord:
        if user.role != role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: role '{role.value}' is required for this operation.",
            )
        return user

    return _role_dependency
