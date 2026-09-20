"""
Policy and inventory schemas for Phase 7 deterministic validation.

Contract v3.1 §9 (Inventory), §11 (PolicyConfig).

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AssetRecord(BaseModel):
    """A single asset in the inventory snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str
    hostname: str
    asset_type: Literal["server", "workstation", "network_device", "cloud_instance"]
    status: Literal["active", "inactive", "decommissioned"]
    is_critical_infrastructure: bool
    associated_indicators: list[str] = Field(default_factory=list)


class AssetInventorySnapshot(BaseModel):
    """Deterministic snapshot of asset inventory for validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    snapshot_id: str
    snapshot_timestamp: str  # ISO 8601 UTC
    assets: dict[str, AssetRecord]  # keyed by asset_id
    content_hash: str  # sha256:... of canonical snapshot


class PolicyConfig(BaseModel):
    """Deterministic policy configuration for the response validator.

    Contract v3.1 §11:
    - Versioned and integrity-protected via content_hash
    - Outside planner control, outside RAG control
    - May restrict the risk matrix; MUST NOT expand it
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str
    content_hash: str  # sha256:... integrity pin
    allow_endpoint_isolation: bool = False  # default-deny
    allow_credential_reset: bool = True
    allow_indicator_block: bool = True
    max_actions_per_plan: int = 10
    max_targets_per_action: int = 25
    max_total_entities: int = 50
    protected_indicators: list[str] = Field(default_factory=list)
    risk_overrides: dict[str, list[str]] = Field(default_factory=dict)
