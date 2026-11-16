"""
Ransomware Evidence Parser for SentinelAI.

Extracts:
- Malicious file static analysis: safe quarantine, SHA-256, MD5, file entropy, PE/ELF/Mach-O identification
- Ransom note observables: Bitcoin, Monero, Ethereum wallet addresses, Tor (.onion) negotiation URLs, contact emails
- Endpoint context: affected hostnames, affected usernames, encrypted extensions, suspicious processes
- Explicit limitation notice: dynamic malware detonation is disabled for host safety
"""
from __future__ import annotations

import re
from typing import Any

from backend.app.ingestion.schemas import (
    EvidenceParsingResult,
    ExtractedObservables,
    StaticAnalysisSummary,
)
from backend.app.ingestion.storage import (
    analyze_file_bytes_statically,
    quarantine_file,
)

# Regex patterns for ransomware observables
BITCOIN_REGEX = re.compile(
    r"""\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"""
)
MONERO_REGEX = re.compile(
    r"""\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"""
)
ETHEREUM_REGEX = re.compile(
    r"""\b0x[a-fA-F0-9]{40}\b"""
)
ONION_REGEX = re.compile(
    r"""\b[a-z0-9]{16,56}\.onion\b""",
    re.IGNORECASE,
)
EMAIL_REGEX = re.compile(
    r"""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"""
)
ENCRYPTED_EXT_REGEX = re.compile(
    r"""(?i)\.(?:locked|crypto|encrypt|enc|crypted|lockbit|blackcat|alphv|mallox|phobos|makop|medusa|rhysida|akira|blacksuit)\b"""
)
SUSPICIOUS_CMD_REGEX = re.compile(
    r"""(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|bcdedit(?:\.exe)?\s+/set|wbadmin(?:\.exe)?\s+delete|powershell(?:\.exe)?\s+-(?:enc|encodedcommand)|wevtutil(?:\.exe)?\s+cl)"""
)


def parse_ransom_note(note_text: str) -> dict[str, Any]:
    """Extract financial and communication observables from ransom note text."""
    btc_wallets = list(set(BITCOIN_REGEX.findall(note_text)))
    xmr_wallets = list(set(MONERO_REGEX.findall(note_text)))
    eth_wallets = list(set(ETHEREUM_REGEX.findall(note_text)))
    onion_sites = list(set(ONION_REGEX.findall(note_text)))
    emails = list(set(EMAIL_REGEX.findall(note_text)))

    all_wallets = []
    if btc_wallets:
        all_wallets.extend([f"BTC:{w}" for w in btc_wallets])
    if xmr_wallets:
        all_wallets.extend([f"XMR:{w}" for w in xmr_wallets])
    if eth_wallets:
        all_wallets.extend([f"ETH:{w}" for w in eth_wallets])

    # Check for deadline or price keywords
    has_deadline = any(kw in note_text.lower() for kw in ("deadline", "hours", "days", "timer", "countdown"))
    has_ransom_demand = any(kw in note_text.lower() for kw in ("usd", "bitcoin", "pay", "decrypt", "restore", "price"))

    return {
        "crypto_wallets": all_wallets,
        "onion_urls": [f"http://{site}" for site in onion_sites],
        "contact_emails": emails,
        "has_deadline": has_deadline,
        "has_ransom_demand": has_ransom_demand,
    }


def parse_ransomware_evidence(
    file_bytes: bytes | None = None,
    filename: str | None = None,
    note_text: str | None = None,
    log_text: str | None = None,
    context: dict[str, Any] | None = None,
    uploader: str = "security_analyst",
) -> EvidenceParsingResult:
    """Unified evidence parser for ransomware incidents."""
    context = context or {}
    guidance: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = [
        "Host Protection Boundary: Dynamic sandbox execution is disabled. Uploaded binaries are never executed.",
        "Static-only analysis performs cryptographic hashing, byte entropy analysis, and string extraction in memory.",
    ]

    evidence_source = "combined" if (file_bytes and note_text) else ("file_upload" if file_bytes else "pasted_text")
    quarantined_record: dict[str, Any] | None = None
    static_summary: StaticAnalysisSummary | None = None
    file_hashes: list[str] = []

    # 1. Process suspected malicious file upload if provided
    if file_bytes:
        try:
            quarantined_record = quarantine_file(
                file_bytes=file_bytes,
                original_filename=filename or "sample.bin",
                uploader=uploader,
            )
            sha256 = quarantined_record["sha256"]
            md5 = quarantined_record["md5"]
            file_hashes.append(sha256)
            file_hashes.append(md5)

            static_summary = analyze_file_bytes_statically(file_bytes, filename or "")

            guidance.append(
                f"File '{filename}' ({len(file_bytes)} bytes) quarantined safely as {sha256[:16]}... "
                f"Detected type: {static_summary.file_type}. Entropy: {static_summary.entropy} / 8.0."
            )
            if static_summary.is_packed_or_encrypted:
                guidance.append(
                    "High Shannon entropy detected (> 7.1), strongly indicating binary packing, encryption, or compression."
                )
        except Exception as e:
            warnings.append(f"File quarantine failed: {str(e)}")

    # 2. Process ransom note text if provided
    combined_notes = (note_text or "")
    if context.get("ransom_note"):
        combined_notes += "\n" + str(context["ransom_note"])

    note_obs = parse_ransom_note(combined_notes) if combined_notes else {}
    crypto_addrs = note_obs.get("crypto_wallets", [])
    onion_urls = note_obs.get("onion_urls", [])
    contact_emails = note_obs.get("contact_emails", [])

    if crypto_addrs:
        guidance.append(f"Extracted {len(crypto_addrs)} cryptocurrency payment wallet address(es) from ransom note.")
    if onion_urls:
        guidance.append(f"Extracted {len(onion_urls)} Tor .onion negotiation site URL(s).")

    # 3. Process endpoint logs and context
    combined_logs = (log_text or "")
    suspicious_commands: list[str] = []
    if combined_logs:
        for match in SUSPICIOUS_CMD_REGEX.finditer(combined_logs):
            suspicious_commands.append(match.group(0))

    if suspicious_commands:
        guidance.append(
            f"Endpoint log contains {len(suspicious_commands)} known ransomware inhibition commands (e.g. shadow copy deletion)."
        )

    # Context identifiers
    host = context.get("host") or context.get("hostname")
    user = context.get("user") or context.get("username")
    process = context.get("process")
    ext = context.get("encrypted_extension")

    affected_hosts = [str(host)] if host else []
    targeted_accounts = [str(user)] if user else []

    # Check for extension patterns in note or logs
    if not ext and combined_notes:
        found_ext = ENCRYPTED_EXT_REGEX.findall(combined_notes)
        if found_ext:
            ext = found_ext[0]

    # Consolidated indicators
    indicators: list[str] = []
    indicators.extend(file_hashes)
    if host:
        indicators.append(str(host))
    indicators.extend(crypto_addrs)
    indicators.extend(onion_urls)
    indicators.extend(contact_emails)

    observables = ExtractedObservables(
        file_hashes=file_hashes,
        crypto_addresses=crypto_addrs,
        onion_addresses=onion_urls,
        email_senders=contact_emails,
        affected_hosts=affected_hosts,
        targeted_accounts=targeted_accounts,
        indicators=list(set(indicators)),
    )

    counts = {
        "file_hashes": len(file_hashes),
        "crypto_wallets": len(crypto_addrs),
        "onion_urls": len(onion_urls),
        "affected_hosts": len(affected_hosts),
    }

    if not file_hashes and not crypto_addrs and not affected_hosts:
        warnings.append("No file sample, cryptocurrency address, or affected host identifier was submitted.")

    # Format normalized payload for investigation engine
    normalized_payload: dict[str, Any] = {
        "source": "ransomware_intake",
        "category": "ransomware",
        "host": host or (affected_hosts[0] if affected_hosts else "unknown-endpoint"),
        "user": user or "unknown-user",
        "process": process or (quarantined_record.get("original_filename") if quarantined_record else "unknown_process"),
        "encrypted_extension": ext or ".locked",
        "ransom_note": combined_notes[:500] if combined_notes else "",
        "file_hashes": file_hashes,
        "crypto_wallets": crypto_addrs,
        "onion_urls": onion_urls,
        "quarantine_record": quarantined_record,
    }

    status = "success" if (file_hashes or crypto_addrs or affected_hosts) else "warning"
    summary_text = (
        f"Ransomware evidence parsed: {len(file_hashes)} hash(es) computed, {len(crypto_addrs)} crypto wallet(s), "
        f"{len(onion_urls)} negotiation portal(s), targeting host '{host or 'unknown'}'.' "
    )

    return EvidenceParsingResult(
        status=status,
        category="ransomware",
        evidence_source=evidence_source,
        parser_version="ransomware_parser_v1.0",
        summary=summary_text,
        observables=observables,
        counts=counts,
        guidance=guidance,
        warnings=warnings,
        limitations=limitations,
        static_analysis=static_summary,
        normalized_payload=normalized_payload,
    )
