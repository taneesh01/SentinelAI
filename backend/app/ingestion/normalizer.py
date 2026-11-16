"""
Evidence Normalization Adapter for SentinelAI SecOps Investigation Graph.

Converts human-friendly evidence submission results into the exact, strongly-typed
SecOpsInvestigationState payload expected by SentinelAI's investigation workflow.
"""
from __future__ import annotations

from typing import Any

from backend.app.ingestion.schemas import (
    EvidenceParsingResult,
    ExtractedObservables,
    IncidentCategory,
)


def normalize_evidence_to_graph_payload(
    category: IncidentCategory,
    observables: ExtractedObservables,
    context: dict[str, Any] | None = None,
    quarantined_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Map extracted observables and context into the normalized raw_payload dictionary."""
    context = context or {}
    quarantined_files = quarantined_files or []

    if category == "phishing":
        urls = [u.replace("hxxp", "http").replace("[.]", ".") for u in observables.urls]
        primary_url = urls[0] if urls else (context.get("url") or None)
        primary_sender = observables.email_senders[0] if observables.email_senders else (context.get("sender") or None)
        primary_recipient = observables.email_recipients[0] if observables.email_recipients else (context.get("recipient") or None)
        primary_subject = observables.email_subjects[0] if observables.email_subjects else (context.get("subject") or None)

        return {
            "source": "evidence_intake",
            "category": "phishing",
            "url": primary_url,
            "sender": primary_sender,
            "recipient": primary_recipient,
            "subject": primary_subject,
            "urls": urls,
            "domains": observables.domains,
            "ips": observables.ipv4_addresses,
            "attachments": [a.model_dump() for a in observables.attachments],
            "indicators": observables.indicators,
        }

    elif category == "ransomware":
        host = context.get("host") or (observables.affected_hosts[0] if observables.affected_hosts else "workstation-01")
        user = context.get("user") or (observables.targeted_accounts[0] if observables.targeted_accounts else "user")
        process = context.get("process") or "suspicious_process.exe"
        ext = context.get("encrypted_extension") or ".locked"
        ransom_note = context.get("ransom_note") or ""

        return {
            "source": "evidence_intake",
            "category": "ransomware",
            "host": host,
            "user": user,
            "process": process,
            "encrypted_extension": ext,
            "ransom_note": ransom_note,
            "file_hashes": observables.file_hashes,
            "crypto_wallets": observables.crypto_addresses,
            "onion_urls": observables.onion_addresses,
            "quarantined_files": quarantined_files,
            "indicators": observables.indicators,
        }

    elif category == "brute_force":
        primary_ip = observables.ipv4_addresses[0] if observables.ipv4_addresses else (context.get("source_ip") or "198.51.100.88")
        primary_user = observables.targeted_accounts[0] if observables.targeted_accounts else (context.get("target_username") or "root")
        target_host = context.get("target_ip") or "10.0.4.15"
        service = observables.services[0] if observables.services else (context.get("target_service") or "ssh")
        failed_count = context.get("failed_attempts") or max(len(observables.targeted_accounts) * 10, 100)

        return {
            "source": "evidence_intake",
            "category": "brute_force",
            "target_service": service,
            "target_ip": target_host,
            "source_ip": primary_ip,
            "failed_attempts": failed_count,
            "target_username": primary_user,
            "source_ips": observables.ipv4_addresses,
            "targeted_accounts": observables.targeted_accounts,
            "indicators": observables.indicators,
        }

    elif category == "port_scan":
        primary_src = observables.ipv4_addresses[0] if observables.ipv4_addresses else (context.get("source_ip") or "203.0.113.45")
        target_subnet = context.get("target_subnet") or "10.0.0.0/24"
        ports = observables.targeted_ports or context.get("scanned_ports") or [22, 80, 443, 8080]
        protocol = context.get("protocol") or "TCP"

        return {
            "source": "evidence_intake",
            "category": "port_scan",
            "source_ip": primary_src,
            "target_subnet": target_subnet,
            "scanned_ports": ports,
            "protocol": protocol,
            "indicators": observables.indicators,
        }

    return {
        "source": "evidence_intake",
        "category": str(category),
        "context": context,
        "indicators": observables.indicators,
    }
