"""
Safe Evidence Storage and Quarantined File Management for SentinelAI.

Guarantees:
- Safe file quarantine: stored with non-executable permissions (0o600).
- Strict file size limit (10 MB).
- Cryptographic hash computation (SHA-256, MD5) without running executable code.
- Static-only analysis (magic bytes, entropy calculation, printable strings).
- Zero host execution: uploaded files are never invoked, loaded into shell, or executed.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.app.ingestion.schemas import StaticAnalysisSummary

DEFAULT_QUARANTINE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "data", "evidence_store", "quarantine")
)
MAX_FILE_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB limit


def get_effective_quarantine_dir(override: str | None = None) -> str:
    """Resolve effective quarantine directory with precedence: override -> Settings -> DEFAULT_QUARANTINE_DIR."""
    if override:
        return os.path.abspath(override)
    try:
        from backend.app.core.config import get_settings
        settings = get_settings()
        if settings.quarantine_dir:
            return os.path.abspath(settings.quarantine_dir)
    except Exception:
        pass
    return DEFAULT_QUARANTINE_DIR


def calculate_entropy(data: bytes) -> float:
    """Compute Shannon entropy of a byte stream (0.0 to 8.0)."""
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_file_type(data: bytes, filename: str = "") -> tuple[str, str, bool]:
    """Detect file category, magic byte signature, and executable status.

    Returns:
        (file_type_description, magic_hex, is_executable)
    """
    if len(data) >= 2 and data[:2] == b"MZ":
        return "Windows Portable Executable (PE/DLL/EXE)", data[:2].hex(), True
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "Linux Executable (ELF)", data[:4].hex(), True
    if len(data) >= 4 and data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macOS Mach-O Binary", data[:4].hex(), True
    if len(data) >= 4 and data[:4] == b"\xca\xfe\xba\xbe":
        return "Java Classfile or Mach-O Universal", data[:4].hex(), True
    if len(data) >= 4 and data[:4] == b"PK\x03\x04":
        return "ZIP Archive / OpenXML Document", data[:4].hex(), False
    if len(data) >= 4 and data[:4] == b"%PDF":
        return "PDF Document", data[:4].hex(), False
    if len(data) >= 2 and data[:2] == b"#!":
        return "Unix Shell Script", data[:2].hex(), True

    # Check extension heuristics for scripts
    ext = os.path.splitext(filename.lower())[1]
    if ext in (".ps1", ".bat", ".cmd", ".vbs", ".sh", ".py", ".js", ".hta"):
        return f"Script File ({ext})", "", True
    if ext in (".eml", ".msg"):
        return "Email Message File", "", False
    if ext in (".pcap", ".cap", ".pcapng"):
        return "Network Packet Capture", "", False
    if ext in (".log", ".txt", ".csv", ".json"):
        return "Log or Text Export", "", False

    return "Binary Data / Unknown Format", data[:4].hex() if len(data) >= 4 else "", False


def extract_printable_strings(data: bytes, min_length: int = 5, max_strings: int = 30) -> list[str]:
    """Extract sample printable ASCII strings from byte content without execution."""
    pattern = rb"[\x20-\x7e]{" + str(min_length).encode("ascii") + rb",}"
    matches = re.findall(pattern, data[:500000])  # Sample first 500 KB
    extracted: list[str] = []
    seen: set[str] = set()

    # Prioritize strings with suspicious indicators
    suspicious_keywords = ("http", "www", "powershell", "cmd.exe", "vssadmin", "bitcoin", "ransom", "decrypt", "onion", ".exe", "shadowcopy")

    sorted_matches = sorted(
        matches,
        key=lambda m: any(k.encode() in m.lower() for k in suspicious_keywords),
        reverse=True,
    )

    for m in sorted_matches:
        try:
            s = m.decode("ascii", errors="ignore").strip()
            if s and s not in seen and len(s) <= 120:
                seen.add(s)
                extracted.append(s)
                if len(extracted) >= max_strings:
                    break
        except Exception:
            pass

    return extracted


def analyze_file_bytes_statically(data: bytes, filename: str = "") -> StaticAnalysisSummary:
    """Perform deterministic static analysis without code execution."""
    file_type, magic_hex, is_exec = detect_file_type(data, filename)
    entropy = calculate_entropy(data)
    is_packed = entropy > 7.1 and len(data) > 1024
    sample_strings = extract_printable_strings(data, min_length=5, max_strings=20)

    return StaticAnalysisSummary(
        file_type=file_type,
        entropy=entropy,
        magic_bytes=magic_hex,
        is_executable=is_exec,
        is_packed_or_encrypted=is_packed,
        extracted_strings_sample=sample_strings,
    )


def quarantine_file(
    file_bytes: bytes,
    original_filename: str,
    uploader: str,
    quarantine_dir: str | None = None,
) -> dict[str, Any]:
    """Store submitted file in non-executable quarantined storage and compute hashes.

    Raises:
        ValueError if file size exceeds MAX_FILE_SIZE_BYTES or file is empty.
    """
    if not file_bytes:
        raise ValueError("Cannot quarantine an empty file (0 bytes).")

    if len(file_bytes) > MAX_FILE_SIZE_BYTES:
        raise ValueError(
            f"File size ({len(file_bytes)} bytes) exceeds the maximum allowed limit of {MAX_FILE_SIZE_BYTES} bytes (10 MB)."
        )

    # Sanitize filename
    safe_filename = os.path.basename(original_filename).replace(" ", "_")
    safe_filename = "".join(c for c in safe_filename if c.isalnum() or c in (".", "_", "-"))[:100] or "unnamed_sample"

    # Compute hashes
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    md5 = hashlib.md5(file_bytes).hexdigest()

    # Determine destination directory
    dest_dir = get_effective_quarantine_dir(quarantine_dir)
    os.makedirs(dest_dir, exist_ok=True)

    quarantine_filename = f"{sha256}.quarantine"
    quarantine_path = os.path.join(dest_dir, quarantine_filename)
    meta_path = os.path.join(dest_dir, f"{sha256}.meta.json")

    # Write file safely with non-executable permissions (0o600: read/write owner only)
    # Uses atomic temp file replacement to prevent race conditions during concurrent uploads
    tmp_quarantine_path = os.path.join(dest_dir, f"{sha256}.{uuid.uuid4().hex}.tmp")
    with open(tmp_quarantine_path, "wb") as f:
        f.write(file_bytes)
    try:
        os.chmod(tmp_quarantine_path, 0o600)
    except Exception:
        pass
    os.replace(tmp_quarantine_path, quarantine_path)

    now_iso = datetime.now(timezone.utc).isoformat()
    static_summary = analyze_file_bytes_statically(file_bytes, safe_filename)

    meta_record = {
        "sha256": sha256,
        "md5": md5,
        "original_filename": safe_filename,
        "file_size_bytes": len(file_bytes),
        "quarantine_path": quarantine_path,
        "quarantined_by": uploader,
        "quarantined_at": now_iso,
        "static_analysis": static_summary.model_dump(),
    }

    tmp_meta_path = os.path.join(dest_dir, f"{sha256}.{uuid.uuid4().hex}.meta.tmp")
    with open(tmp_meta_path, "w", encoding="utf-8") as f:
        json.dump(meta_record, f, indent=2)
    os.replace(tmp_meta_path, meta_path)

    return meta_record


def verify_quarantined_file_bytes(
    file_sha256: str,
    quarantine_path: str | None = None,
    expected_size_bytes: int | None = None,
    quarantine_dir: str | None = None,
) -> dict[str, Any]:
    """Safely verify the cryptographic integrity of actual quarantined file bytes on disk.

    Guarantees:
    - Path traversal and symlink escape prevention.
    - Zero host execution.
    - Streaming chunked hashing (no full-memory loading for large files).
    - Read-only: never overwrites or alters disk evidence.
    - Preserves existing file permissions.

    Returns dict with keys:
        status: 'intact' | 'modified' | 'missing' | 'invalid_reference' | 'corrupted'
        verified: bool (True only if intact)
        file_sha256: str
        disk_sha256: str | None
        file_size_bytes: int | None
        disk_size_bytes: int | None
        quarantine_path: str
        violation: str | None
    """
    effective_base = os.path.realpath(get_effective_quarantine_dir(quarantine_dir))

    # 1. Resolve storage identifier
    clean_hash = file_sha256.lower().removeprefix("sha256:").strip()
    if not clean_hash or not all(c in "0123456789abcdef" for c in clean_hash) or len(clean_hash) != 64:
        return {
            "status": "invalid_reference",
            "verified": False,
            "file_sha256": file_sha256,
            "disk_sha256": None,
            "file_size_bytes": expected_size_bytes,
            "disk_size_bytes": None,
            "quarantine_path": quarantine_path or "",
            "violation": f"Invalid server-generated storage identifier / SHA-256 format: '{file_sha256}'",
        }

    canonical_filename = f"{clean_hash}.quarantine"
    canonical_target = os.path.join(effective_base, canonical_filename)

    # 2. Inspect quarantine_path for path traversal, symlinks, or tampering
    if quarantine_path:
        # Check if quarantine_path is a symbolic link
        if os.path.islink(quarantine_path):
            return {
                "status": "invalid_reference",
                "verified": False,
                "file_sha256": clean_hash,
                "disk_sha256": None,
                "file_size_bytes": expected_size_bytes,
                "disk_size_bytes": None,
                "quarantine_path": quarantine_path,
                "violation": f"Storage reference is a symbolic link (symlink escape blocked): '{quarantine_path}'",
            }

        resolved_target = os.path.realpath(quarantine_path)
        # Check path containment strictly inside effective_base
        try:
            common = os.path.commonpath([effective_base, resolved_target])
            if common != effective_base:
                return {
                    "status": "invalid_reference",
                    "verified": False,
                    "file_sha256": clean_hash,
                    "disk_sha256": None,
                    "file_size_bytes": expected_size_bytes,
                    "disk_size_bytes": None,
                    "quarantine_path": quarantine_path,
                    "violation": f"Path traversal detected: storage reference '{quarantine_path}' resolves outside quarantine directory '{effective_base}'",
                }
        except ValueError:
            return {
                "status": "invalid_reference",
                "verified": False,
                "file_sha256": clean_hash,
                "disk_sha256": None,
                "file_size_bytes": expected_size_bytes,
                "disk_size_bytes": None,
                "quarantine_path": quarantine_path,
                "violation": f"Invalid cross-drive or manipulated storage reference: '{quarantine_path}'",
            }

        # Check that resolved filename strictly matches server-generated identifier
        if os.path.basename(resolved_target) != canonical_filename:
            return {
                "status": "invalid_reference",
                "verified": False,
                "file_sha256": clean_hash,
                "disk_sha256": None,
                "file_size_bytes": expected_size_bytes,
                "disk_size_bytes": None,
                "quarantine_path": quarantine_path,
                "violation": f"Manipulated storage reference: filename '{os.path.basename(resolved_target)}' does not match canonical identifier '{canonical_filename}'",
            }
        target_path = resolved_target
    else:
        target_path = canonical_target

    # 3. Check existence on disk
    if not os.path.exists(target_path) or not os.path.isfile(target_path):
        return {
            "status": "missing",
            "verified": False,
            "file_sha256": clean_hash,
            "disk_sha256": None,
            "file_size_bytes": expected_size_bytes,
            "disk_size_bytes": None,
            "quarantine_path": target_path,
            "violation": f"Quarantined evidence file missing on disk: '{target_path}'",
        }

    # 4. Read bytes using streaming hash calculation (64 KB chunks)
    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        with open(target_path, "rb") as f:
            while chunk := f.read(65536):
                total_bytes += len(chunk)
                hasher.update(chunk)
    except Exception as read_err:
        return {
            "status": "corrupted",
            "verified": False,
            "file_sha256": clean_hash,
            "disk_sha256": None,
            "file_size_bytes": expected_size_bytes,
            "disk_size_bytes": None,
            "quarantine_path": target_path,
            "violation": f"Failed to read quarantined file bytes: {str(read_err)}",
        }

    disk_sha256 = hasher.hexdigest()

    # 5. Compare size and hash
    if expected_size_bytes is not None and total_bytes != expected_size_bytes:
        return {
            "status": "modified",
            "verified": False,
            "file_sha256": clean_hash,
            "disk_sha256": disk_sha256,
            "file_size_bytes": expected_size_bytes,
            "disk_size_bytes": total_bytes,
            "quarantine_path": target_path,
            "violation": f"Quarantined file truncated or size mismatch: expected {expected_size_bytes} bytes, found {total_bytes} bytes on disk (disk SHA-256: {disk_sha256})",
        }

    if disk_sha256 != clean_hash:
        return {
            "status": "modified",
            "verified": False,
            "file_sha256": clean_hash,
            "disk_sha256": disk_sha256,
            "file_size_bytes": expected_size_bytes,
            "disk_size_bytes": total_bytes,
            "quarantine_path": target_path,
            "violation": f"Quarantined file bytes modified: recorded SHA-256 '{clean_hash}', recomputed on disk '{disk_sha256}'",
        }

    return {
        "status": "intact",
        "verified": True,
        "file_sha256": clean_hash,
        "disk_sha256": disk_sha256,
        "file_size_bytes": expected_size_bytes,
        "disk_size_bytes": total_bytes,
        "quarantine_path": target_path,
        "violation": None,
    }
