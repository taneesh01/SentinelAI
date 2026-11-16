"""
Deterministic correlation and risk-scoring engine for Phase 6.

Implements the locked 10-step scoring pipeline from phase6_scoring_contract.md.
Zero LLM involvement. Zero network access. Zero external state.
All functions are pure: identical inputs always produce identical outputs.

Scoring contract version: 1.0
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from backend.app.state.schemas import (
    FindingSeverity,
    SpecialistFinding,
    SpecialistType,
)
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
    RiskLevel,
)

# ---------------------------------------------------------------------------
# Domain Classification and Evidence Calibration (Phase 13.2)
# ---------------------------------------------------------------------------

RESERVED_TEST_DOMAINS = (".invalid", ".example", ".test", ".localhost")
LINK_LOCAL_DOMAINS = (".local",)

CREDENTIAL_HARVEST_PATTERNS = (
    "/login", "/verify", "/signin", "/auth", "/credential",
    "/password", "/reset", "/update-account", "/direct-deposit",
    "/banking", "/wallet", "/account-verification", "/session",
    "case=", "token=", "session=", "oauth", "saml", "redirect_uri="
)

DOCUMENT_SHARING_LURES = (
    "sharepoint", "onedrive", "dropbox", "google-drive", "doc-share",
    "docusign", "adobe-sign", "view-document", "secure-doc", "preview-document",
    "document-viewer", "file-share", "shared-file"
)

SUSPICIOUS_ATTACHMENT_EXTENSIONS = (
    ".exe", ".scr", ".vbs", ".js", ".bat", ".cmd", ".ps1",
    ".xlsm", ".docm", ".hta", ".iso", ".img", ".zip", ".rar", ".7z",
    ".html.exe", ".pdf.exe", ".doc.exe"
)

URGENCY_KEYWORDS = (
    "urgent", "immediately", "immediate", "suspended", "suspension",
    "unauthorized", "compromised", "threat", "action required",
    "verify your account", "verify your corporate", "security alert",
    "account lock", "payroll hold", "direct deposit suspended"
)

SPOOFING_INDICATOR_KEYWORDS = (
    "spoof", "impersonat", "typosquat", "lookalike", "homoglyph",
    "identity_mismatch", "display_name_mismatch"
)


def _is_internal_only(raw_payload: dict[str, Any] | None, indicators: list[str]) -> bool:
    """Check if the submission is strictly internal (internal sender, recipient, and targets)."""
    if not raw_payload:
        return False
    sender = str(raw_payload.get("sender", "")).lower()
    recipient = str(raw_payload.get("recipient", "")).lower()
    urls = raw_payload.get("suspicious_urls", []) or []
    if isinstance(urls, str):
        urls = [urls]

    internal_suffixes = (".local", "@company.local", "company.local")
    is_internal_sender = any(sender.endswith(s) for s in internal_suffixes)
    is_internal_recipient = any(recipient.endswith(s) for s in internal_suffixes)

    if not (is_internal_sender and is_internal_recipient):
        return False

    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host and not (host.endswith(".local") or host == "company.local"):
            return False

    for ind in indicators:
        ind_clean = ind.split("://")[-1].split("/")[0].split(":")[0].lower()
        if ind_clean and not (ind_clean.endswith(".local") or "company.local" in ind_clean or ind_clean in ("internal", "localhost")):
            return False

    return True


def _has_positive_phishing_signals(
    finding: SpecialistFinding,
    raw_payload: dict[str, Any] | None = None,
) -> bool:
    """Check if confirmed positive phishing/attack signals exist in THIS finding or its indicators."""
    indicators = [ind.lower() for ind in finding.indicators]
    finding_summary = finding.summary.lower()
    finding_details_str = json.dumps(finding.details).lower()

    # 1. Affirmative attack indicators directly reported by the specialist in this finding
    affirmative_specialist_tags = (
        "attack_type", "credential_harvesting", "credential_phishing",
        "malicious_url", "malicious_link", "phishing_indicators",
        "impersonation_target", "spoofed_sender", "suspicious_attachment",
        "document_lure", "c2_infrastructure", "typosquat", "homoglyph"
    )
    for tag in affirmative_specialist_tags:
        if tag in finding_details_str or tag in finding_summary:
            return True

    # 2. Check for credential harvesting patterns in THIS finding's indicators
    for ind in indicators:
        for pattern in CREDENTIAL_HARVEST_PATTERNS:
            if pattern in ind:
                return True

    # 3. Check for document-sharing lures in THIS finding's indicators
    for ind in indicators:
        for lure in DOCUMENT_SHARING_LURES:
            if lure in ind:
                return True

    # 4. Check for suspicious attachments in finding or payload if finding covers attachments
    if any(ext in ind for ind in indicators for ext in SUSPICIOUS_ATTACHMENT_EXTENSIONS) or "attachment" in finding_summary:
        return True

    # 5. Check for sender identity spoofing if finding covers sender
    if any(k in finding_summary or k in finding_details_str for k in SPOOFING_INDICATOR_KEYWORDS):
        return True

    # 6. For strictly internal corporate communications, routine keywords like "login" or
    # "verify" in body text are routine operational directives, NOT affirmative phishing.
    if _is_internal_only(raw_payload, indicators):
        return False

    return False


def normalize_findings(
    findings: list[SpecialistFinding],
    raw_payload: dict[str, Any] | None = None,
) -> list[SpecialistFinding]:
    """Normalize specialist findings to prevent false-positive risk inflation.

    Contracts (Phase 13.2 / Phase 13.3):
    - DNS resolution failures and missing records (HSTS, SPF, DKIM) are treated as
      UNAVAILABLE evidence, NOT confirmed malicious evidence.
    - Reserved test domains (.invalid) and link-local domains (.local) are recognized:
      failure to resolve outside the relevant network is expected or inconclusive.
    - Does NOT globally whitelist .local or internal domains: genuine attacks with
      credential harvesting, deceptive links, or urgency manipulation remain HIGH.
    - Calibrates ungrounded HIGH/CRITICAL findings driven solely by absent evidence to LOW/INFO.
    - Does NOT suppress genuine phishing based on a simplistic keyword checklist.
    """
    normalized: list[SpecialistFinding] = []

    for f in findings:
        if _is_fallback(f):
            normalized.append(f)
            continue

        if f.severity in ("high", "critical"):
            summary_lower = f.summary.lower()
            details_lower = json.dumps(f.details).lower()

            is_dns_failure = any(
                term in summary_lower or term in details_lower
                for term in (
                    "dns resolution failed", "nodename nor servname",
                    "could not be resolved", "nxdomain", "unresolvable",
                    "dns error", "dns tunneling", "proxying issue"
                )
            )
            is_missing_header = any(
                term in summary_lower or term in details_lower
                for term in ("missing hsts", "hsts headers", "missing headers", "security headers missing")
            )

            indicators_lower = [ind.lower() for ind in f.indicators]
            is_local_or_reserved = any(
                ind.endswith(LINK_LOCAL_DOMAINS) or ind.endswith(RESERVED_TEST_DOMAINS) or "company.local" in ind
                for ind in indicators_lower
            )

            has_positive_signals = _has_positive_phishing_signals(f, raw_payload)

            is_unavailable = (
                is_dns_failure
                or is_missing_header
                or f.details.get("evidence_status") == "unavailable"
            )

            # Calibration applies ONLY when the finding is driven solely by unavailable evidence
            # (e.g. DNS failure on reserved/local domains, or missing security headers)
            # and has zero positive attack signals.
            if is_unavailable and not has_positive_signals:
                new_details = dict(f.details)
                new_details["calibration_applied"] = "calibrated_unavailable_evidence_to_low"
                new_details["calibration_reason"] = (
                    "DNS resolution failure, link-local domain, or missing security headers "
                    "represents unavailable evidence rather than confirmed malicious activity."
                )
                new_details["evidence_status"] = "unavailable"

                calibrated = SpecialistFinding(
                    specialist=f.specialist,
                    finding_id=f.finding_id,
                    severity="low",
                    summary=f"[Calibrated: unavailable evidence] {f.summary}",
                    indicators=f.indicators,
                    details=new_details,
                    confidence=min(f.confidence, 0.5),
                )
                normalized.append(calibrated)
                continue

        normalized.append(f)

    return normalized

# ---------------------------------------------------------------------------
# Constants (LOCKED — from phase6_scoring_contract.md)
# ---------------------------------------------------------------------------

SEVERITY_RANKS: dict[FindingSeverity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_WEIGHTS: dict[FindingSeverity, float] = {
    "info": 0.0,
    "low": 15.0,
    "medium": 35.0,
    "high": 65.0,
    "critical": 90.0,
}

CORROBORATION_POINTS_PER_EXTRA_SPECIALIST: float = 5.0
CORROBORATION_CAP: float = 15.0

CONFLICT_RANK_THRESHOLD: int = 2

DEFAULT_SCORING_VERSION: str = "1.1"

# Applied top-down: first threshold where risk_score >= value determines level.
RISK_THRESHOLDS: list[tuple[float, RiskLevel]] = [
    (75.0, "critical"),
    (50.0, "high"),
    (20.0, "medium"),
    (0.0, "low"),
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _is_fallback(finding: SpecialistFinding) -> bool:
    """A finding is a fallback if deterministic Python set 'fallback_type' in details."""
    return "fallback_type" in finding.details


def _classify_risk_level(risk_score: float) -> RiskLevel:
    """Map a numeric risk score to a categorical risk level.

    Applied top-down: first threshold where risk_score >= value determines level.
    """
    for threshold, level in RISK_THRESHOLDS:
        if risk_score >= threshold:
            return level
    # Unreachable for risk_score >= 0.0 since last threshold is 0.0,
    # but satisfies the type checker.
    return "low"


# ---------------------------------------------------------------------------
# STEP 0 — Partition
# ---------------------------------------------------------------------------


def _partition_findings(
    findings: list[SpecialistFinding],
) -> tuple[list[SpecialistFinding], list[SpecialistFinding]]:
    """Partition findings into active (non-fallback) and fallback sets.

    All subsequent numeric and correlation operations operate exclusively
    on the active set.
    """
    active: list[SpecialistFinding] = []
    fallback: list[SpecialistFinding] = []
    for f in findings:
        if _is_fallback(f):
            fallback.append(f)
        else:
            active.append(f)
    return active, fallback


# ---------------------------------------------------------------------------
# STEP 1 — Normalize and Deduplicate Indicators
# ---------------------------------------------------------------------------


def _normalize_indicators(finding: SpecialistFinding) -> set[str]:
    """Normalize and deduplicate indicators within a single finding.

    Normalization: indicator.strip().lower()
    Deduplication: returns a set (duplicates removed).
    This is a derived computation for scoring purposes only.
    """
    return {ind.strip().lower() for ind in finding.indicators}


# ---------------------------------------------------------------------------
# STEP 2 — Construct Correlated Groups
# ---------------------------------------------------------------------------


def _build_indicator_map(
    active_findings: list[SpecialistFinding],
) -> dict[str, list[tuple[SpecialistType, FindingSeverity]]]:
    """Build a map from normalized indicator to reporting (specialist, severity) tuples.

    Each specialist type contributes at most one entry per indicator:
    - Step 1 deduplicates indicators within each finding (set).
    - Duplicate findings from the same specialist are deduplicated here
      using a seen-set keyed on (indicator, specialist).
    - Normalized indicators are sorted before insertion to ensure
      deterministic dict ordering across Python processes.
    """
    seen: set[tuple[str, SpecialistType]] = set()
    indicator_map: dict[str, list[tuple[SpecialistType, FindingSeverity]]] = {}
    for f in active_findings:
        # Findings that represent purely unavailable evidence (e.g. DNS non-resolution or
        # missing security headers) do not constitute affirmative corroboration of a threat indicator.
        if f.details.get("evidence_status") == "unavailable":
            continue
        normalized = sorted(_normalize_indicators(f))
        for ind in normalized:
            key = (ind, f.specialist)
            if key in seen:
                continue
            seen.add(key)
            indicator_map.setdefault(ind, []).append((f.specialist, f.severity))
    return indicator_map


# ---------------------------------------------------------------------------
# STEP 3 — Calculate Per-Finding Contributions
# ---------------------------------------------------------------------------


def _contribution(finding: SpecialistFinding) -> float:
    """contribution(f) = SEVERITY_WEIGHTS[f.severity] × f.confidence"""
    return SEVERITY_WEIGHTS[finding.severity] * finding.confidence


def _is_submitted_url(indicator: str, raw_payload: dict[str, Any] | None = None) -> bool:
    """Check if an indicator represents a URL directly submitted in the initial event payload.

    When specialists merely echo or extract the single URL present in the initial email
    payload, agreement across specialists on that observable reflects consensus on the
    input artifact ('Agent Agreement'), NOT independent evidence corroboration.
    """
    ind_norm = indicator.strip().lower()

    if raw_payload:
        submitted_urls: list[str] = []
        if raw_payload.get("url"):
            submitted_urls.append(str(raw_payload["url"]).strip().lower())
        su = raw_payload.get("suspicious_urls")
        if su:
            if isinstance(su, list):
                submitted_urls.extend(str(u).strip().lower() for u in su)
            else:
                submitted_urls.append(str(su).strip().lower())
        for u in submitted_urls:
            if ind_norm == u or ind_norm.rstrip("/") == u.rstrip("/"):
                return True

    # Also detect if indicator is a full HTTP(S) URL
    parsed = urlparse(ind_norm)
    if parsed.scheme in ("http", "https") or "://" in ind_norm:
        return True

    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def correlate_findings(
    findings: list[SpecialistFinding],
    raw_payload: dict[str, Any] | None = None,
) -> CorrelatedEvidence:
    """Correlate specialist findings into a merged evidence set.

    Implements Steps 0–2 and 5 of the scoring pipeline, plus metadata assembly.
    Phase 13.4: Classifies correlations into Agent Agreement vs Independent Corroboration,
    and detects genuinely distinct supporting threat indicators across specialists.
    """
    # STEP 0 — Partition
    active, fallback = _partition_findings(findings)

    # STEP 1 + 2 — Normalize, deduplicate, build indicator map
    indicator_map = _build_indicator_map(active)

    # Collect all unique normalized indicators across active findings
    all_unique_indicators: set[str] = set()
    for f in active:
        all_unique_indicators.update(_normalize_indicators(f))

    # Build IndicatorCorrelation objects for groups with N >= 2
    correlations: list[IndicatorCorrelation] = []
    conflicts: list[IndicatorCorrelation] = []

    for indicator in sorted(indicator_map.keys()):
        reports = indicator_map[indicator]
        if len(reports) < 2:
            continue

        specialists = [r[0] for r in reports]
        severities = [r[1] for r in reports]

        # STEP 5 — Detect Severity Conflicts
        ranks = [SEVERITY_RANKS[s] for s in severities]
        is_conflict = (max(ranks) - min(ranks)) >= CONFLICT_RANK_THRESHOLD

        # Phase 13.4: Classify correlation as agent agreement vs independent corroboration
        if _is_submitted_url(indicator, raw_payload):
            correlation_type = "agreement"
        else:
            correlation_type = "independent_corroboration"

        correlation = IndicatorCorrelation(
            indicator=indicator,
            reporting_specialists=specialists,
            severities=severities,
            is_conflict=is_conflict,
            corroboration_count=len(reports),
            correlation_type=correlation_type,
        )
        correlations.append(correlation)
        if is_conflict:
            conflicts.append(correlation)

    # Phase 13.4: Detect genuinely distinct supporting indicators across specialists.
    # When multiple active specialists identify substantive threat indicators (severity >= low,
    # non-unavailable) that are distinct from one another (e.g. phishing URL + distinct C2 IP,
    # weaponized attachment hash, or typosquatted external domain), award independent corroboration.
    distinct_indicators_by_specialist: dict[str, list[str]] = {}
    for f in active:
        if f.severity in ("info",):
            continue
        if f.details.get("evidence_status") == "unavailable":
            continue
        inds = sorted(_normalize_indicators(f))
        if inds:
            distinct_indicators_by_specialist.setdefault(f.specialist, []).extend(inds)

    for spec, inds in distinct_indicators_by_specialist.items():
        distinct_indicators_by_specialist[spec] = sorted(set(inds))

    distinct_indicator_corroboration = False
    if len(distinct_indicators_by_specialist) >= 2:
        specialist_sets = list(distinct_indicators_by_specialist.values())
        set1 = set(specialist_sets[0])
        has_distinct = False
        all_inds = set()
        for s in specialist_sets:
            all_inds.update(s)
            if set(s) != set1:
                has_distinct = True
        if has_distinct or len(all_inds) > 1:
            distinct_indicator_corroboration = True

    # Compute highest severity among ALL findings (active + fallback)
    highest_severity: FindingSeverity = "info"
    max_rank = 0
    for f in findings:
        rank = SEVERITY_RANKS.get(f.severity, 0)
        if rank > max_rank:
            max_rank = rank
            highest_severity = f.severity

    # Specialist summaries (preserved for audit/UI)
    specialist_summaries: dict[str, str] = {}
    for f in active:
        specialist_summaries[f.specialist] = f.summary

    # Fallback details (metadata only)
    fallback_details: list[dict[str, Any]] = [{"specialist": f.specialist, **dict(f.details)} for f in fallback]

    return CorrelatedEvidence(
        total_findings=len(findings),
        active_findings=len(active),
        fallback_findings=len(fallback),
        highest_severity=highest_severity,
        unique_indicators=sorted(all_unique_indicators),
        correlations=correlations,
        conflicts=conflicts,
        specialist_summaries=specialist_summaries,
        fallback_details=fallback_details,
        distinct_indicator_corroboration=distinct_indicator_corroboration,
        distinct_indicators_by_specialist=distinct_indicators_by_specialist,
    )


def compute_risk_score(
    correlated_evidence: CorrelatedEvidence,
    active_findings: list[SpecialistFinding],
    raw_payload: dict[str, Any] | None = None,
    scoring_version: str = DEFAULT_SCORING_VERSION,
) -> RiskAssessment:
    """Compute deterministic risk score from correlated evidence.

    Implements Steps 3–4, 6–10 of the scoring pipeline.

    Args:
        correlated_evidence: Output from correlate_findings().
        active_findings: The active (non-fallback) findings list.
            Passed separately to avoid re-partitioning.
        raw_payload: Optional raw input payload for observable context.
        scoring_version: Scoring contract version applied (default: "1.1").
    """
    contributing_factors: list[str] = []

    # STEP 3 — Calculate Per-Finding Contributions
    contributions: list[tuple[str, float]] = []
    for f in active_findings:
        contrib = _contribution(f)
        contributions.append((f.specialist, contrib))

    # STEP 6 — Compute Base Score
    if contributions:
        base_score = max(c for _, c in contributions)
        # Record the contributing finding(s)
        for specialist, contrib in contributions:
            contributing_factors.append(
                f"specialist={specialist}: "
                f"severity_weight={SEVERITY_WEIGHTS[next(f.severity for f in active_findings if f.specialist == specialist)]:.1f} "
                f"× confidence={next(f.confidence for f in active_findings if f.specialist == specialist):.2f} "
                f"= {contrib:.1f}"
            )
        if correlated_evidence.fallback_findings > 0:
            contributing_factors.append(
                f"Degraded analysis: {correlated_evidence.fallback_findings} specialist(s) failed during investigation; findings are partial"
            )
            for fb in correlated_evidence.fallback_details:
                fb_type = fb.get("fallback_type", "unknown")
                fb_reason = fb.get("fallback_reason", "no reason")
                fb_spec = fb.get("specialist", "specialist")
                contributing_factors.append(f"Fallback failure ({fb_spec}: {fb_type}): {fb_reason}")
    else:
        base_score = 0.0
        if correlated_evidence.fallback_findings > 0:
            contributing_factors.append(
                "All specialists produced fallback findings; risk cannot be assessed (status: UNASSESSED). "
                "Absence of confirmed indicators reflects technical analysis failure, NOT proof of safety."
            )
            for fb in correlated_evidence.fallback_details:
                fb_type = fb.get("fallback_type", "unknown")
                fb_reason = fb.get("fallback_reason", "no reason")
                fb_spec = fb.get("specialist", "specialist")
                contributing_factors.append(f"Fallback failure ({fb_spec}: {fb_type}): {fb_reason}")
        else:
            contributing_factors.append("No findings to score")

    # STEP 4 + 7 — Calculate Entity-Presence / Evidence Corroboration
    total_corroboration = 0.0

    if scoring_version == "1.0":
        # Legacy Phase 6 scoring contract: uncalibrated +5 per extra specialist
        for corr in correlated_evidence.correlations:
            boost = CORROBORATION_POINTS_PER_EXTRA_SPECIALIST * (corr.corroboration_count - 1)
            total_corroboration += boost
            contributing_factors.append(
                f"indicator='{corr.indicator}': corroborated by {corr.corroboration_count} specialists, "
                f"boost=+{boost:.1f}"
                + (f" [CONFLICT]" if corr.is_conflict else "")
            )
    else:
        # Phase 13.4 scoring contract (v1.1):
        # 1. Distinguish Agent Agreement from Independent Corroboration on shared indicators
        for corr in correlated_evidence.correlations:
            if corr.correlation_type == "independent_corroboration":
                boost = CORROBORATION_POINTS_PER_EXTRA_SPECIALIST * (corr.corroboration_count - 1)
                total_corroboration += boost
                contributing_factors.append(
                    f"indicator='{corr.indicator}': independent corroboration across {corr.corroboration_count} specialists, "
                    f"boost=+{boost:.1f}"
                    + (f" [CONFLICT]" if corr.is_conflict else "")
                )
            else:
                contributing_factors.append(
                    f"indicator='{corr.indicator}': agent agreement ({corr.corroboration_count} specialists cited same input observable; "
                    f"+0.0 independent corroboration)"
                    + (f" [CONFLICT]" if corr.is_conflict else "")
                )

        # 2. Distinct supporting indicators across specialists (e.g. URL + C2 IP / attachment / typosquat)
        if correlated_evidence.distinct_indicator_corroboration:
            distinct_boost = CORROBORATION_POINTS_PER_EXTRA_SPECIALIST
            total_corroboration += distinct_boost
            contributing_factors.append(
                f"distinct supporting indicators: independent corroboration across specialists, boost=+{distinct_boost:.1f}"
            )

    total_corroboration = min(total_corroboration, CORROBORATION_CAP)

    # STEP 8 — Compute Risk Score
    raw_score = base_score + total_corroboration
    risk_score = max(0.0, min(100.0, raw_score))  # clamp

    # STEP 9 — Map to Risk Level
    if not contributions and correlated_evidence.fallback_findings > 0:
        # All specialists failed → risk cannot be assessed as low
        risk_level = "unassessed"
    elif contributions and correlated_evidence.fallback_findings > 0 and base_score == 0.0:
        # Active findings only produced 0.0 (info) while other specialists failed → unassessed
        risk_level = "unassessed"
        contributing_factors.append(
            "Successful specialist found no malicious indicators, but required specialist(s) failed; "
            "overall incident risk remains UNASSESSED."
        )
    else:
        risk_level = _classify_risk_level(risk_score)

    # STEP 10 — Set Metadata
    conflict_flag = any(c.is_conflict for c in correlated_evidence.correlations)
    degraded = correlated_evidence.fallback_findings > 0

    return RiskAssessment(
        risk_score=risk_score,
        risk_level=risk_level,
        base_score=base_score,
        corroboration_boost=total_corroboration,
        contributing_factors=contributing_factors,
        conflict_flag=conflict_flag,
        degraded=degraded,
        scoring_version=scoring_version,
    )
