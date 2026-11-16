"""
Pydantic schemas and data contracts for SentinelAI Evidence-Based Incident Ingestion.

Supports 4 incident categories:
1. Phishing
2. Ransomware
3. Brute Force
4. Port Scan
"""
from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field

IncidentCategory = Literal[
    "phishing",
    "ransomware",
    "brute_force",
    "port_scan",
]

EvidenceSourceType = Literal[
    "pasted_text",
    "file_upload",
    "log_export",
    "manual_telemetry",
    "combined",
]

ParsingStatus = Literal[
    "success",
    "partial",
    "warning",
    "error",
]


class ExtractedHeader(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    value: str


class AttachmentMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str
    content_type: str = "application/octet-stream"
    size_bytes: int = Field(ge=0)
    sha256: str
    md5: str | None = None
    is_suspicious: bool = False
    notes: str | None = None


class StaticAnalysisSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file_type: str = "unknown"
    entropy: float = Field(default=0.0, ge=0.0, le=8.0)
    magic_bytes: str = ""
    is_executable: bool = False
    is_packed_or_encrypted: bool = False
    extracted_strings_sample: list[str] = Field(default_factory=list)
    limitation_notice: str = (
        "Static analysis and cryptographic hashing completed safely. "
        "Dynamic malware execution is disabled in this environment for host safety."
    )


class ExtractedObservables(BaseModel):
    """Normalized observables extracted by category parsers."""

    model_config = ConfigDict(extra="forbid")

    urls: list[str] = Field(default_factory=list, description="Defanged or raw URLs identified")
    domains: list[str] = Field(default_factory=list, description="Extracted unique domains and FQDNs")
    ipv4_addresses: list[str] = Field(default_factory=list, description="Extracted IPv4 addresses")
    ipv6_addresses: list[str] = Field(default_factory=list, description="Extracted IPv6 addresses")
    email_senders: list[str] = Field(default_factory=list, description="Sender email addresses")
    email_recipients: list[str] = Field(default_factory=list, description="Recipient email addresses")
    email_subjects: list[str] = Field(default_factory=list, description="Identified email subjects")
    file_hashes: list[str] = Field(default_factory=list, description="SHA-256 / MD5 hashes of evidence or attachments")
    targeted_accounts: list[str] = Field(default_factory=list, description="Targeted usernames or account names")
    affected_hosts: list[str] = Field(default_factory=list, description="Affected hostnames or systems")
    targeted_ports: list[int] = Field(default_factory=list, description="Scanned or attacked ports")
    services: list[str] = Field(default_factory=list, description="Affected services (ssh, rdp, http, etc.)")
    crypto_addresses: list[str] = Field(default_factory=list, description="Cryptocurrency wallet addresses (BTC/XMR/ETH)")
    onion_addresses: list[str] = Field(default_factory=list, description="Tor .onion links extracted from notes")
    headers: list[ExtractedHeader] = Field(default_factory=list, description="Preserved email or protocol headers")
    attachments: list[AttachmentMetadata] = Field(default_factory=list, description="Extracted attachment evidence")
    timestamps: list[str] = Field(default_factory=list, description="Observed event timestamps")
    indicators: list[str] = Field(default_factory=list, description="Consolidated indicators for graph analysis")


class EvidenceParsingResult(BaseModel):
    """Result of parsing and analyzing submitted evidence."""

    model_config = ConfigDict(extra="forbid")

    status: ParsingStatus
    category: IncidentCategory
    evidence_source: EvidenceSourceType
    parser_version: str = "ingestion_v1.0"
    summary: str = Field(description="Human-readable summary of parsing results")
    observables: ExtractedObservables
    counts: dict[str, int] = Field(default_factory=dict, description="Counts of extracted entities by type")
    guidance: list[str] = Field(default_factory=list, description="Guidance explaining extracted data and improvements")
    warnings: list[str] = Field(default_factory=list, description="Parsing warnings or missing critical fields")
    limitations: list[str] = Field(default_factory=list, description="Security and operational boundaries communicated")
    static_analysis: StaticAnalysisSummary | None = None
    normalized_payload: dict[str, Any] = Field(default_factory=dict, description="Payload formatted for the SecOps engine")


class IngestParseRequest(BaseModel):
    """Request payload to parse pasted or structured evidence before dispatch."""

    model_config = ConfigDict(extra="forbid")

    category: IncidentCategory
    evidence_text: str | None = Field(default=None, max_length=65536, description="Pasted email, log, or alert text")
    urls: list[str] | None = Field(default=None, description="One or more suspicious URLs")
    context: dict[str, Any] = Field(default_factory=dict, description="Optional analyst context fields")


class IngestUploadRequest(BaseModel):
    """Request payload to upload and analyze an evidence file."""

    model_config = ConfigDict(extra="forbid")

    category: IncidentCategory
    filename: str = Field(min_length=1, max_length=256)
    file_content_base64: str | None = Field(default=None, description="Base64 encoded binary file content")
    file_text: str | None = Field(default=None, description="Raw text file content")
    evidence_text: str | None = Field(default=None, description="Optional supporting text, ransom note, or alerts")
    context: dict[str, Any] = Field(default_factory=dict, description="Optional context fields")


class IngestDispatchRequest(BaseModel):
    """Request payload to confirm and dispatch an investigation from parsed evidence."""

    model_config = ConfigDict(extra="forbid")

    category: IncidentCategory
    investigation_id: str | None = Field(default=None, max_length=64, description="Custom investigation identifier")
    observables: ExtractedObservables
    context: dict[str, Any] = Field(default_factory=dict)
    quarantine_file_ids: list[str] = Field(default_factory=list, description="IDs/hashes of previously uploaded quarantined files")
    evidence_source: EvidenceSourceType = "pasted_text"
    is_test: bool = Field(default=False, description="Flag indicating test/demo data")


class EvidenceSubmissionRecord(BaseModel):
    """Attributable audit projection for an evidence submission."""

    model_config = ConfigDict(extra="forbid")

    submission_id: str
    investigation_id: str
    submitted_by: str
    submitted_at: str
    category: IncidentCategory
    evidence_source: EvidenceSourceType
    file_name: str | None = None
    file_sha256: str | None = None
    file_size_bytes: int | None = None
    quarantine_path: str | None = None
    parsing_status: ParsingStatus
    parser_version: str
    evidence_hash: str | None = None
    observable_summary: dict[str, Any]
    context_metadata: dict[str, Any]
    created_at: str
