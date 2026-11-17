"""
Phishing Evidence Parser for SentinelAI.

Extracts:
- Headers: From, To, Cc, Subject, Date, Message-ID, Return-Path, Received, Authentication-Results (SPF/DKIM)
- Body: Plaintext and HTML text
- Observables: Defanged URLs, domains, IPv4, IPv6, email addresses, attachment metadata (with SHA-256)
- Defangs links for safe display (never automatically opened)
- Robust support for .eml files via standard library email package
- Transparent handling of .msg files
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import html
import re
import urllib.parse
from typing import Any

from backend.app.ingestion.schemas import (
    AttachmentMetadata,
    EvidenceParsingResult,
    ExtractedHeader,
    ExtractedObservables,
)
from backend.app.ingestion.storage import quarantine_file

# Regex patterns for observables
URL_REGEX = re.compile(
    r"""(?i)\b((?:https?|hxxps?|ftp)://[^\s<>"'{}|\\^`]+)""",
    re.IGNORECASE,
)
DEFANGED_DOMAIN_REGEX = re.compile(
    r"""\b([a-zA-Z0-9][-a-zA-Z0-9]*\[\.\][a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,})\b"""
)
IPV4_REGEX = re.compile(
    r"""\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\[\.\]|\.)){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"""
)
IPV6_REGEX = re.compile(
    r"""\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"""
)
EMAIL_REGEX = re.compile(
    r"""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"""
)


def undefang(text: str) -> str:
    """Normalize defanged indicators (e.g. hxxp -> http, [.] -> .)."""
    s = text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxps", "https", s, flags=re.IGNORECASE)
    return s


def defang_url(url: str) -> str:
    """Defang URL so it cannot be clicked accidentally in UI or logs."""
    s = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    return s.replace(".", "[.]", 1) if "[.]" not in s else s


def extract_domain_from_url(url: str) -> str | None:
    """Extract domain or FQDN from a normalized URL."""
    try:
        norm = undefang(url)
        if not norm.startswith(("http://", "https://", "ftp://")):
            norm = "http://" + norm
        parsed = urllib.parse.urlparse(norm)
        host = parsed.hostname
        if host:
            return host.lower()
    except Exception:
        pass
    return None


def strip_html_tags(html_content: str) -> str:
    """Strip HTML tags while preserving text."""
    clean = re.sub(r"<style[^>]*>.*?</style>", " ", html_content, flags=re.DOTALL | re.IGNORECASE)
    clean = re.sub(r"<script[^>]*>.*?</script>", " ", clean, flags=re.DOTALL | re.IGNORECASE)
    clean = re.sub(r"<[^>]+>", " ", clean)
    clean = html.unescape(clean)
    return re.sub(r"\s+", " ", clean).strip()


def parse_raw_email_text(raw_text: str) -> tuple[dict[str, str], str, list[str]]:
    """Parse raw email message text with standard email headers and body."""
    headers: dict[str, str] = {}
    lines = raw_text.splitlines()
    body_lines: list[str] = []
    in_headers = True

    header_key = None
    for line in lines:
        if in_headers:
            if not line.strip():
                in_headers = False
                continue
            if line.startswith((" ", "\t")) and header_key:
                headers[header_key] += " " + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                header_key = k.strip().title()
                headers[header_key] = v.strip()
            else:
                in_headers = False
                body_lines.append(line)
        else:
            body_lines.append(line)

    body = "\n".join(body_lines).strip()
    return headers, body, body_lines


def parse_eml_bytes(data: bytes) -> tuple[dict[str, str], str, list[AttachmentMetadata]]:
    """Parse .eml email file using standard library email module with default policy."""
    msg = email.message_from_bytes(data, policy=email.policy.default)
    headers: dict[str, str] = {}
    for k, v in msg.items():
        headers[k.title()] = str(v)

    body_parts: list[str] = []
    attachments: list[AttachmentMetadata] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = part.get_content_disposition()
            filename = part.get_filename()
            content_type = part.get_content_type()

            if filename or content_disposition == "attachment":
                # Process attachment evidence safely without execution
                payload_bytes = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload_bytes).hexdigest()
                md5 = hashlib.md5(payload_bytes).hexdigest()
                is_suspicious = any(
                    filename.lower().endswith(ext)
                    for ext in (".exe", ".dll", ".scr", ".iso", ".vbs", ".js", ".hta", ".bat", ".ps1", ".zip", ".xlsm", ".docm")
                ) if filename else False

                attachments.append(
                    AttachmentMetadata(
                        filename=filename or "unnamed_attachment",
                        content_type=content_type,
                        size_bytes=len(payload_bytes),
                        sha256=sha256,
                        md5=md5,
                        is_suspicious=is_suspicious,
                        notes="Executable or script extension flagged" if is_suspicious else None,
                    )
                )
            elif content_type == "text/plain":
                part_text = part.get_content()
                if isinstance(part_text, str):
                    body_parts.append(part_text)
            elif content_type == "text/html":
                part_html = part.get_content()
                if isinstance(part_html, str):
                    body_parts.append(strip_html_tags(part_html))
    else:
        content = msg.get_content()
        if isinstance(content, str):
            if msg.get_content_type() == "text/html":
                body_parts.append(strip_html_tags(content))
            else:
                body_parts.append(content)

    body_text = "\n".join(body_parts).strip()
    return headers, body_text, attachments


def parse_phishing_evidence(
    text: str | None = None,
    raw_bytes: bytes | None = None,
    filename: str | None = None,
    urls: list[str] | None = None,
    context: dict[str, Any] | None = None,
    uploader: str = "system",
    quarantine_dir: str | None = None,
) -> EvidenceParsingResult:
    """Unified parser for phishing incident evidence."""
    context = context or {}
    guidance: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = [
        "Defensive link analysis only. Suspicious URLs are defanged and never opened automatically.",
    ]

    headers_dict: dict[str, str] = {}
    body_text: str = ""
    attachments: list[AttachmentMetadata] = []
    quarantined_record: dict[str, Any] | None = None

    # Fallback to context urls if urls not explicitly passed
    if not urls and context.get("urls"):
        if isinstance(context["urls"], list):
            urls = [str(u).strip() for u in context["urls"] if str(u).strip()]
    if not urls and context.get("url"):
        urls = [str(context["url"]).strip()]

    has_text = bool(text and text.strip())
    has_raw_bytes = bool(raw_bytes and len(raw_bytes) > 0)
    has_urls = bool(urls and len(urls) > 0)

    if (has_text and has_urls) or (has_raw_bytes and (has_text or has_urls)):
        evidence_source = "combined"
    elif has_raw_bytes:
        evidence_source = "file_upload"
    else:
        evidence_source = "pasted_text"

    # Safely quarantine raw uploaded evidence bytes (.eml / .msg) without host execution
    if has_raw_bytes and raw_bytes is not None:
        try:
            quarantined_record = quarantine_file(
                file_bytes=raw_bytes,
                original_filename=filename or "uploaded_email.eml",
                uploader=uploader,
                quarantine_dir=quarantine_dir,
            )
            guidance.append(
                f"Uploaded evidence file '{filename or 'uploaded_email.eml'}' ({len(raw_bytes)} bytes) "
                f"quarantined safely as {quarantined_record['sha256'][:16]}... for cryptographic byte verification."
            )
        except Exception as e:
            warnings.append(f"Email file quarantine warning: {str(e)}")

    # Check for Outlook .msg format
    if raw_bytes and len(raw_bytes) >= 8 and raw_bytes[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        warnings.append(
            "Microsoft Outlook .msg format detected. For maximum header fidelity, export as standard .eml "
            "or paste message text directly. Basic observable extraction attempted on raw text."
        )
        # Extract ASCII strings from MSG as fallback
        printable = re.findall(rb"[\x20-\x7e]{4,}", raw_bytes)
        body_text = " ".join(m.decode("ascii", errors="ignore") for m in printable)
    elif raw_bytes:
        try:
            headers_dict, body_text, attachments = parse_eml_bytes(raw_bytes)
        except Exception as e:
            warnings.append(f"Standard EML parser encountered issue ({e}); parsing as raw text.")
            text = raw_bytes.decode("utf-8", errors="ignore")

    if text and not body_text:
        headers_dict, body_text, _ = parse_raw_email_text(text)
        if not headers_dict and ("http://" in text or "https://" in text):
            body_text = text

    # Incorporate user-submitted URL list if provided
    combined_text = body_text + "\n" + (text or "")
    if urls:
        combined_text += "\n" + "\n".join(urls)

    # Extract observables
    found_urls_raw = URL_REGEX.findall(combined_text)
    if urls:
        found_urls_raw.extend(urls)

    normalized_urls: list[str] = []
    extracted_domains: set[str] = set()
    for u in found_urls_raw:
        clean_u = u.strip().rstrip(".,;)>")
        norm_u = undefang(clean_u)
        if norm_u not in normalized_urls:
            normalized_urls.append(norm_u)
        d = extract_domain_from_url(norm_u)
        if d:
            extracted_domains.add(d)

    # Check for standalone defanged domains in text
    for dm in DEFANGED_DOMAIN_REGEX.findall(combined_text):
        extracted_domains.add(undefang(dm).lower())

    # Extract IPs
    ipv4_list: set[str] = set()
    for ip in IPV4_REGEX.findall(combined_text):
        ipv4_list.add(undefang(ip))

    ipv6_list: set[str] = set(IPV6_REGEX.findall(combined_text))

    # Extract emails
    email_addresses: set[str] = set(EMAIL_REGEX.findall(combined_text))

    senders: list[str] = []
    recipients: list[str] = []
    subjects: list[str] = []

    if "From" in headers_dict:
        senders.append(headers_dict["From"])
        for em in EMAIL_REGEX.findall(headers_dict["From"]):
            email_addresses.add(em)
            if "@" in em:
                extracted_domains.add(em.split("@")[1].lower())

    if "To" in headers_dict:
        recipients.append(headers_dict["To"])
        for em in EMAIL_REGEX.findall(headers_dict["To"]):
            email_addresses.add(em)

    if "Subject" in headers_dict:
        subjects.append(headers_dict["Subject"])

    # Include context overrides if specified by analyst
    if context.get("sender"):
        senders.append(context["sender"])
    if context.get("recipient"):
        recipients.append(context["recipient"])
    if context.get("subject"):
        subjects.append(context["subject"])
    if context.get("url"):
        normalized_urls.append(undefang(context["url"]))
        d = extract_domain_from_url(context["url"])
        if d:
            extracted_domains.add(d)

    # Deduplicate lists
    defanged_urls = [defang_url(u) for u in sorted(set(normalized_urls))]
    unique_domains = sorted(extracted_domains)
    unique_ipv4 = sorted(ipv4_list)
    unique_ipv6 = sorted(ipv6_list)

    # Format headers list
    headers_list = [
        ExtractedHeader(name=k, value=v[:500])
        for k, v in headers_dict.items()
    ]

    # File hashes: quarantined uploaded .eml SHA-256 first (when file-backed), followed by attachment SHA-256s
    attachment_hashes = [a.sha256 for a in attachments if a.sha256]
    file_hashes: list[str] = []
    if quarantined_record and quarantined_record.get("sha256"):
        file_hashes.append(quarantined_record["sha256"])
    for ah in attachment_hashes:
        if ah not in file_hashes:
            file_hashes.append(ah)

    # Consolidated indicators for downstream graph specialists
    indicators: list[str] = []
    indicators.extend(normalized_urls[:10])
    indicators.extend(unique_domains[:10])
    indicators.extend(unique_ipv4[:10])
    indicators.extend(attachment_hashes[:5])

    observables = ExtractedObservables(
        urls=defanged_urls,
        domains=unique_domains,
        ipv4_addresses=unique_ipv4,
        ipv6_addresses=unique_ipv6,
        email_senders=list(set(senders)),
        email_recipients=list(set(recipients)),
        email_subjects=list(set(subjects)),
        file_hashes=file_hashes,
        headers=headers_list,
        attachments=attachments,
        indicators=list(set(indicators)),
    )

    counts = {
        "urls": len(defanged_urls),
        "domains": len(unique_domains),
        "ipv4": len(unique_ipv4),
        "attachments": len(attachments),
    }

    # Generate helpful SOC analyst guidance
    if defanged_urls:
        guidance.append(
            f"Extracted {len(defanged_urls)} suspicious URL(s) and {len(unique_domains)} unique domain(s). "
            f"Threat Intel and Phishing specialists will analyze lexical structure and domain reputation."
        )
    else:
        guidance.append(
            "No URLs identified in the message body. If suspicious links are present, pasting them explicitly improves threat intelligence coverage."
        )

    if headers_dict:
        auth_res = headers_dict.get("Authentication-Results", "")
        if "dkim=pass" in auth_res.lower():
            guidance.append("DKIM authentication signature confirmed PASS in headers.")
        elif "dkim=fail" in auth_res.lower():
            guidance.append("WARNING: DKIM signature verification FAILED in headers.")
    else:
        guidance.append(
            "Tip: Submitting complete email headers (e.g. via .eml upload) enables SPF, DKIM, and DMARC verification."
        )

    if attachments:
        guidance.append(
            f"Extracted {len(attachments)} attachment(s). SHA-256 calculated in memory without host execution."
        )

    # Build normalized payload for the investigation engine
    primary_url = normalized_urls[0] if normalized_urls else None
    primary_sender = senders[0] if senders else None
    primary_recipient = recipients[0] if recipients else None
    primary_subject = subjects[0] if subjects else None

    normalized_payload: dict[str, Any] = {
        "source": "phishing_intake",
        "category": "phishing",
        "url": primary_url,
        "sender": primary_sender,
        "recipient": primary_recipient,
        "subject": primary_subject,
        "extracted_urls": normalized_urls,
        "extracted_domains": unique_domains,
        "extracted_ips": unique_ipv4,
        "attachments": [a.model_dump() for a in attachments],
        "headers_summary": {k: v[:200] for k, v in list(headers_dict.items())[:10]},
        "evidence_preview": (body_text[:1000] + ("..." if len(body_text) > 1000 else "")) if body_text else "",
    }
    if quarantined_record:
        normalized_payload["quarantine_record"] = quarantined_record
        normalized_payload["quarantine_path"] = quarantined_record.get("quarantine_path")
        normalized_payload["file_sha256"] = quarantined_record.get("sha256")
        normalized_payload["file_size_bytes"] = quarantined_record.get("size_bytes")

    status = "success" if (defanged_urls or unique_domains or senders or attachments) else "warning"
    if status == "warning":
        warnings.append("Minimal observables extracted from input. Add sender, URLs, or full email text.")

    summary_text = (
        f"Phishing analysis extracted {len(defanged_urls)} URL(s), {len(unique_domains)} domain(s), "
        f"{len(unique_ipv4)} IP(s), and {len(attachments)} attachment(s)."
    )

    return EvidenceParsingResult(
        status=status,
        category="phishing",
        evidence_source=evidence_source,
        parser_version="phishing_parser_v1.0",
        summary=summary_text,
        observables=observables,
        counts=counts,
        guidance=guidance,
        warnings=warnings,
        limitations=limitations,
        normalized_payload=normalized_payload,
    )
