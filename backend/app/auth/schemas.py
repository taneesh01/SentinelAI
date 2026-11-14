"""
Phase 11 Authentication & RBAC Schemas.

Locked Contract v1.5 §3, §4, §5, §8:
- Four roles: Administrator, Security Analyst, Security Approver, Auditor.
- Deterministic permission mapping with deny-by-default semantics.
- Pydantic V2 models for authentication requests, tokens, and user profiles.
"""
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class UserRole(str, Enum):
    ADMINISTRATOR = "administrator"
    SECURITY_ANALYST = "security_analyst"
    SECURITY_APPROVER = "security_approver"
    AUDITOR = "auditor"


class Permission(str, Enum):
    INVESTIGATIONS_CREATE = "investigations:create"
    INVESTIGATIONS_READ = "investigations:read"
    APPROVALS_DECIDE = "approvals:decide"
    AUDIT_READ = "audit:read"
    USERS_MANAGE = "users:manage"


ROLE_PERMISSIONS: dict[UserRole, set[Permission]] = {
    UserRole.ADMINISTRATOR: {
        Permission.INVESTIGATIONS_CREATE,
        Permission.INVESTIGATIONS_READ,
        Permission.APPROVALS_DECIDE,
        Permission.AUDIT_READ,
        Permission.USERS_MANAGE,
    },
    UserRole.SECURITY_ANALYST: {
        Permission.INVESTIGATIONS_CREATE,
        Permission.INVESTIGATIONS_READ,
        Permission.AUDIT_READ,
    },
    UserRole.SECURITY_APPROVER: {
        Permission.INVESTIGATIONS_READ,
        Permission.APPROVALS_DECIDE,
        Permission.AUDIT_READ,
    },
    UserRole.AUDITOR: {
        Permission.INVESTIGATIONS_READ,
        Permission.AUDIT_READ,
    },
}


class UserRecord(BaseModel):
    """Internal user record representation with hashed password."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str
    username: str
    username_normalized: str
    role: UserRole
    password_hash: str
    is_active: bool
    created_at: str


class UserResponse(BaseModel):
    """Sanitized user representation strictly excluding password hash."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str
    username: str
    role: UserRole
    is_active: bool
    created_at: str


class UserCreateRequest(BaseModel):
    """Administrator request to provision a new user account."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=15, max_length=128)
    role: UserRole


class UserUpdateRequest(BaseModel):
    """Administrator request to modify role or active status of a user."""

    model_config = ConfigDict(extra="forbid")

    role: UserRole | None = None
    is_active: bool | None = None


class LoginRequest(BaseModel):
    """User authentication credentials."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    """Bearer session token issued upon successful login."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = 3600
    user: UserResponse


class PasswordChangeRequest(BaseModel):
    """Authenticated self-service password update request."""

    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=15, max_length=128)


class PasswordChangeResponse(BaseModel):
    """Response returned upon password rotation with replacement token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message: str = "Password changed successfully"
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = 3600


class PasswordResetRequest(BaseModel):
    """Administrator password reset request."""

    model_config = ConfigDict(extra="forbid")

    new_password: str = Field(min_length=15, max_length=128)


class CurrentUserProfile(BaseModel):
    """Current authenticated user profile and effective permissions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str
    username: str
    role: UserRole
    permissions: list[str]
    is_active: bool
