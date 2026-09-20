"""
Phase 7 action vocabulary, impact classes, and risk-proportional matrix.

Contract v3.1 §3 (Closed Action Vocabulary), §4 (Risk-Proportional Action Matrix).

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

from typing import Literal

# ── Closed enums ──────────────────────────────────────────────────────

ActionType = Literal[
    "no_action_recommended",
    "monitor_indicator",
    "enrich_investigation",
    "notify_analyst",
    "open_ticket",
    "tag_asset",
    "recommend_credential_reset",
    "recommend_indicator_block",
    "recommend_endpoint_isolation",
]

ACTION_TYPES: frozenset[str] = frozenset({
    "no_action_recommended",
    "monitor_indicator",
    "enrich_investigation",
    "notify_analyst",
    "open_ticket",
    "tag_asset",
    "recommend_credential_reset",
    "recommend_indicator_block",
    "recommend_endpoint_isolation",
})

ActionClass = Literal[
    "REVERSIBLE_LOW",
    "REVERSIBLE_MEDIUM",
    "DISRUPTIVE_REVERSIBLE",
    "IRREVERSIBLE",
]

TargetNamespace = Literal["ASSET", "INDICATOR", "ROLE", "NONE"]

IndicatorType = Literal["IPV4", "IPV6", "CIDR", "FQDN", "SHA256", "MD5", "URL"]

NotificationRole = Literal["soc_analyst", "incident_responder", "security_lead"]

NOTIFICATION_ROLES: frozenset[str] = frozenset({
    "soc_analyst",
    "incident_responder",
    "security_lead",
})

# ── Action → Impact Class mapping ────────────────────────────────────

ACTION_CLASS_MAP: dict[str, str] = {
    "no_action_recommended": "REVERSIBLE_LOW",
    "monitor_indicator": "REVERSIBLE_LOW",
    "enrich_investigation": "REVERSIBLE_LOW",
    "notify_analyst": "REVERSIBLE_LOW",
    "open_ticket": "REVERSIBLE_LOW",
    "tag_asset": "REVERSIBLE_MEDIUM",
    "recommend_credential_reset": "DISRUPTIVE_REVERSIBLE",
    "recommend_indicator_block": "DISRUPTIVE_REVERSIBLE",
    "recommend_endpoint_isolation": "DISRUPTIVE_REVERSIBLE",
}

# ── Action → Target Namespace mapping ────────────────────────────────

ACTION_NAMESPACE_MAP: dict[str, str] = {
    "no_action_recommended": "NONE",
    "monitor_indicator": "INDICATOR",
    "enrich_investigation": "NONE",
    "notify_analyst": "ROLE",
    "open_ticket": "NONE",
    "tag_asset": "ASSET",
    "recommend_credential_reset": "ASSET",
    "recommend_indicator_block": "INDICATOR",
    "recommend_endpoint_isolation": "ASSET",
}

# ── Consequential actions (DISRUPTIVE_REVERSIBLE) ────────────────────

CONSEQUENTIAL_ACTIONS: frozenset[str] = frozenset({
    "recommend_credential_reset",
    "recommend_indicator_block",
    "recommend_endpoint_isolation",
})

# ── Sole-action types ────────────────────────────────────────────────

SOLE_ACTION_TYPES: frozenset[str] = frozenset({
    "no_action_recommended",
    "enrich_investigation",
})

# ── Risk-Proportional Action Matrix ──────────────────────────────────
# Contract v3.1 §4: Literal and exhaustive.
# True = permitted at that risk level, False = blocked.

RISK_ACTION_MATRIX: dict[str, dict[str, bool]] = {
    "no_action_recommended":         {"low": True,  "medium": True,  "high": True,  "critical": True},
    "monitor_indicator":             {"low": True,  "medium": True,  "high": True,  "critical": True},
    "enrich_investigation":          {"low": True,  "medium": True,  "high": True,  "critical": True},
    "notify_analyst":                {"low": True,  "medium": True,  "high": True,  "critical": True},
    "open_ticket":                   {"low": True,  "medium": True,  "high": True,  "critical": True},
    "tag_asset":                     {"low": True,  "medium": True,  "high": True,  "critical": True},
    "recommend_credential_reset":    {"low": False, "medium": True,  "high": True,  "critical": True},
    "recommend_indicator_block":     {"low": False, "medium": True,  "high": True,  "critical": True},
    "recommend_endpoint_isolation":  {"low": False, "medium": False, "high": False, "critical": True},
}

# ── TTL (seconds) per risk level ─────────────────────────────────────
# Contract v3.1 §15

TTL_SECONDS: dict[str, int] = {
    "low": 14400,       # 4 hours
    "medium": 14400,    # 4 hours
    "high": 3600,       # 1 hour
    "critical": 1800,   # 30 minutes
}
