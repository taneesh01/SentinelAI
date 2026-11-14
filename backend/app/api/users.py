"""
Phase 11 User Administration API Endpoints.

Locked Contract v1.5 §4, §8.2, §8.3:
- POST /users: Provision new user account (Admin only).
- GET /users: List all users without password hashes (Admin only).
- PATCH /users/{id}: Update user role or active status with sole admin protection (Admin only).
- POST /users/{id}/reset-password: Administrator password reset (Admin only).
"""
from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.schemas import (
    Permission,
    PasswordResetRequest,
    UserCreateRequest,
    UserRecord,
    UserResponse,
    UserUpdateRequest,
)
from backend.app.auth.store import (
    create_user,
    list_users,
    reset_password,
    update_user,
)
from backend.app.core.config import get_settings

router = APIRouter(prefix="/users", tags=["User Administration"])


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user_endpoint(
    payload: UserCreateRequest,
    admin_user: UserRecord = Depends(require_permission(Permission.USERS_MANAGE)),
) -> UserResponse:
    """Administrator endpoint to provision a new user account."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            resp = create_user(
                conn=conn,
                username=payload.username,
                password=payload.password,
                role=payload.role,
            )
            conn.commit()
            return resp
        except sqlite3.IntegrityError:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"User with username '{payload.username}' already exists.",
            )
        except ValueError as ve:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(ve),
            )
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()


@router.get("", response_model=list[UserResponse])
async def list_users_endpoint(
    admin_user: UserRecord = Depends(require_permission(Permission.USERS_MANAGE)),
) -> list[UserResponse]:
    """Administrator endpoint to list all provisioned users strictly excluding password hashes."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        return list_users(conn)
    finally:
        conn.close()


@router.patch("/{user_id}", response_model=UserResponse)
async def patch_user_endpoint(
    user_id: str,
    payload: UserUpdateRequest,
    admin_user: UserRecord = Depends(require_permission(Permission.USERS_MANAGE)),
) -> UserResponse:
    """Administrator endpoint to modify user role or active status, with sole admin protection."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            updated = update_user(
                conn=conn,
                target_user_id=user_id,
                new_role=payload.role,
                new_is_active=payload.is_active,
            )
            conn.commit()
            return updated
        except KeyError:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User with ID '{user_id}' not found.",
            )
        except ValueError as ve:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(ve),
            )
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()


@router.post("/{user_id}/reset-password")
async def reset_password_endpoint(
    user_id: str,
    payload: PasswordResetRequest,
    admin_user: UserRecord = Depends(require_permission(Permission.USERS_MANAGE)),
) -> dict[str, str]:
    """Administrator endpoint to reset a user's password and revoke active sessions."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            reset_password(
                conn=conn,
                target_user_id=user_id,
                new_password=payload.new_password,
            )
            conn.commit()
            return {"message": "Password reset successfully"}
        except KeyError:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User with ID '{user_id}' not found.",
            )
        except ValueError as ve:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(ve),
            )
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
