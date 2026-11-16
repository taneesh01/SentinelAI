"""
Port Scan Evidence Parser for SentinelAI.

Contract:
- Strictly defensive analysis of observed incoming scanning activity and telemetry.
- NEVER launches active network probes, ping sweeps, or port scans against any target.
- Supports firewall alerts (iptables, UFW, pf), Zeek/Suricata logs, CSV/JSON flows,
  safe pure-Python PCAP binary packet header parsing, and manual telemetry input.
- Extracts scanned destination ports, source and target IP/subnet, scan patterns, and timestamps.
"""
from __future__ import annotations

import csv
import io
import json
import re
import struct
from typing import Any

from backend.app.ingestion.schemas import (
    EvidenceParsingResult,
    ExtractedObservables,
)
from backend.app.ingestion.storage import quarantine_file

# Common regex patterns for firewall and IDS alerts
IPTABLES_REGEX = re.compile(
    r"""SRC=(?P<src>[0-9a-fA-F.:]+)\s+DST=(?P<dst>[0-9a-fA-F.:]+).*?PROTO=(?P<proto>\w+).*?DPT=(?P<dpt>\d+)""",
    re.IGNORECASE,
)
SNORT_ALERT_REGEX = re.compile(
    r"""(?P<src>[0-9a-fA-F.:]+):(?P<spt>\d+)\s*->\s*(?P<dst>[0-9a-fA-F.:]+):(?P<dpt>\d+)""",
    re.IGNORECASE,
)
GENERIC_ALERT_REGEX = re.compile(
    r"""(?:scan|probe|blocked|dropped|flow).*?(?:from|src)\s+(?P<src>[0-9a-fA-F.:]+).*?(?:to|dst)\s+(?P<dst>[0-9a-fA-F.:]+).*?(?:port|dpt)\s+(?P<dpt>\d+)""",
    re.IGNORECASE,
)
IPV4_REGEX = re.compile(
    r"""\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"""
)
PORT_LIST_REGEX = re.compile(
    r"""\b(?:port|ports|dpt)\s*[:=]?\s*([0-9,\s\-]+)""",
    re.IGNORECASE,
)

# Well-known services map
WELL_KNOWN_SERVICES: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}


def parse_pcap_headers(data: bytes, max_packets: int = 5000) -> tuple[list[str], list[str], list[int], str, int]:
    """Pure-Python safe binary PCAP header parser.

    Reads Ethernet + IPv4 + TCP/UDP headers safely without executing any payload.
    Returns:
        (source_ips, dest_ips, dest_ports, detected_proto, packet_count)
    """
    if len(data) < 24:
        raise ValueError("PCAP data is too small to contain a valid global header.")

    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"  # Written little-endian (e.g. x86/ARM)
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"  # Written big-endian (e.g. network order)
    elif magic == b"\x0a\x0d\x0d\x0a":
        # PCAP-NG format — parse basic blocks
        return [], [], [], "PCAP-NG", 0
    else:
        raise ValueError(f"Unrecognized PCAP file magic bytes: {magic.hex()}")

    # Global header format: magic(4), v_maj(2), v_min(2), thiszone(4), sigfigs(4), snaplen(4), network(4)
    network_type = struct.unpack(endian + "I", data[20:24])[0]
    # Link type 1 = LINKTYPE_ETHERNET
    if network_type != 1:
        # Unsupported linktype, return safe empty
        return [], [], [], f"Linktype-{network_type}", 0

    offset = 24
    packet_count = 0
    src_ips: set[str] = set()
    dst_ips: set[str] = set()
    dst_ports: set[int] = set()
    syn_count = 0

    while offset + 16 <= len(data) and packet_count < max_packets:
        packet_count += 1
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset+16])
        offset += 16

        pkt_data = data[offset:offset+incl_len]
        offset += incl_len

        # Parse Ethernet header (14 bytes)
        if len(pkt_data) < 14:
            continue
        eth_type = struct.unpack(">H", pkt_data[12:14])[0]

        # IPv4
        if eth_type == 0x0800 and len(pkt_data) >= 34:
            ip_header = pkt_data[14:]
            ihl = (ip_header[0] & 0x0F) * 4
            protocol = ip_header[9]

            src_ip_bytes = ip_header[12:16]
            dst_ip_bytes = ip_header[16:20]
            src_ip = ".".join(str(b) for b in src_ip_bytes)
            dst_ip = ".".join(str(b) for b in dst_ip_bytes)

            src_ips.add(src_ip)
            dst_ips.add(dst_ip)

            transport_data = ip_header[ihl:]
            if protocol == 6 and len(transport_data) >= 20:  # TCP
                dst_port = struct.unpack(">H", transport_data[2:4])[0]
                flags = transport_data[13]
                if flags & 0x02:  # SYN flag set
                    syn_count += 1
                dst_ports.add(dst_port)
            elif protocol == 17 and len(transport_data) >= 8:  # UDP
                dst_port = struct.unpack(">H", transport_data[2:4])[0]
                dst_ports.add(dst_port)

    proto_desc = "TCP-SYN-Scan" if (syn_count > 5 and syn_count >= packet_count * 0.5) else "TCP/UDP"
    return sorted(src_ips), sorted(dst_ips), sorted(dst_ports), proto_desc, packet_count


def parse_port_scan_evidence(
    alert_text: str | None = None,
    pcap_bytes: bytes | None = None,
    json_or_csv_bytes: bytes | None = None,
    context: dict[str, Any] | None = None,
    filename: str | None = None,
    uploader: str = "security_analyst",
) -> EvidenceParsingResult:
    """Unified evidence parser for observed network port scanning telemetry."""
    context = context or {}
    guidance: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = [
        "Defensive Telemetry Ingestion: Analyzes observed alerts and packet headers only.",
        "Active Scanning Boundary: Active probing or port scanning of internal/external targets is strictly forbidden.",
    ]

    source_ips: set[str] = set()
    target_ips: set[str] = set()
    scanned_ports: set[int] = set()
    detected_protocols: set[str] = set()
    timestamps: list[str] = []
    total_events = 0
    quarantined_record: dict[str, Any] | None = None

    has_alert_text = bool(alert_text and alert_text.strip())
    has_pcap = bool(pcap_bytes and len(pcap_bytes) > 0)
    has_log_file = bool(json_or_csv_bytes and len(json_or_csv_bytes) > 0)
    has_manual = bool(
        context.get("source_ip")
        or context.get("target_subnet")
        or context.get("target_ip")
        or context.get("scanned_ports")
    )

    if (has_pcap or has_log_file) and (has_alert_text or has_manual):
        evidence_source = "combined"
    elif has_alert_text and has_manual:
        evidence_source = "combined"
    elif has_manual and not has_alert_text and not has_pcap and not has_log_file:
        evidence_source = "manual_telemetry"
    elif has_log_file or has_alert_text:
        evidence_source = "log_export"
    elif has_pcap:
        evidence_source = "file_upload"
    else:
        evidence_source = "manual_telemetry"

    # 1. Process PCAP bytes if uploaded
    if pcap_bytes:
        try:
            quarantined_record = quarantine_file(
                file_bytes=pcap_bytes,
                original_filename=filename or "capture.pcap",
                uploader=uploader,
            )
        except Exception as e:
            warnings.append(f"PCAP quarantine warning: {str(e)}")

        try:
            s_ips, d_ips, d_ports, proto_desc, count = parse_pcap_headers(pcap_bytes)
            source_ips.update(s_ips)
            target_ips.update(d_ips)
            scanned_ports.update(d_ports)
            detected_protocols.add(proto_desc)
            total_events += count

            guidance.append(
                f"Parsed PCAP evidence: {count} packets processed safely without payload execution. "
                f"Extracted {len(s_ips)} source(s), {len(d_ips)} target(s), and {len(d_ports)} port(s)."
            )
            if "SYN" in proto_desc:
                guidance.append("Stealth TCP SYN scan pattern detected in PCAP packet headers.")
        except Exception as e:
            warnings.append(f"PCAP parsing error: {str(e)}")

    # 2. Process JSON or CSV telemetry if uploaded
    if json_or_csv_bytes:
        try:
            quarantined_record = quarantine_file(
                file_bytes=json_or_csv_bytes,
                original_filename=filename or "telemetry.log",
                uploader=uploader,
            )
        except Exception as e:
            warnings.append(f"Telemetry quarantine warning: {str(e)}")

        try:
            decoded = json_or_csv_bytes.decode("utf-8", errors="ignore")
            if decoded.strip().startswith("{") or decoded.strip().startswith("["):
                # JSON or Zeek/Suricata JSON log
                data = json.loads(decoded)
                items = data if isinstance(data, list) else [data]
                for item in items:
                    total_events += 1
                    s = item.get("src_ip") or item.get("id.orig_h") or item.get("source_ip")
                    d = item.get("dest_ip") or item.get("id.resp_h") or item.get("target_ip")
                    p = item.get("dest_port") or item.get("id.resp_p") or item.get("port")
                    pr = item.get("proto") or item.get("protocol")

                    if s: source_ips.add(s)
                    if d: target_ips.add(d)
                    if p:
                        try: scanned_ports.add(int(p))
                        except ValueError: pass
                    if pr: detected_protocols.add(str(pr))
            else:
                # CSV
                reader = csv.DictReader(io.StringIO(decoded))
                for row in reader:
                    total_events += 1
                    norm = {k.strip().lower(): v.strip() for k, v in row.items() if k}
                    s = norm.get("source_ip") or norm.get("src") or norm.get("src_ip")
                    d = norm.get("dest_ip") or norm.get("dst") or norm.get("target_ip")
                    p = norm.get("dest_port") or norm.get("port") or norm.get("dpt")
                    pr = norm.get("proto") or norm.get("protocol")

                    if s: source_ips.add(s)
                    if d: target_ips.add(d)
                    if p:
                        try: scanned_ports.add(int(p))
                        except ValueError: pass
                    if pr: detected_protocols.add(str(pr))
        except Exception:
            warnings.append("Could not parse file as structured JSON/CSV telemetry.")

    # 3. Process alert text via regex
    raw_text = alert_text or ""
    if raw_text:
        lines = raw_text.splitlines()
        for line in lines:
            total_events += 1
            ip_iptables = IPTABLES_REGEX.search(line)
            if ip_iptables:
                source_ips.add(ip_iptables.group("src"))
                target_ips.add(ip_iptables.group("dst"))
                detected_protocols.add(ip_iptables.group("proto").upper())
                try: scanned_ports.add(int(ip_iptables.group("dpt")))
                except ValueError: pass
                continue

            snort_m = SNORT_ALERT_REGEX.search(line)
            if snort_m:
                source_ips.add(snort_m.group("src"))
                target_ips.add(snort_m.group("dst"))
                try: scanned_ports.add(int(snort_m.group("dpt")))
                except ValueError: pass
                continue

            gen_m = GENERIC_ALERT_REGEX.search(line)
            if gen_m:
                source_ips.add(gen_m.group("src"))
                target_ips.add(gen_m.group("dst"))
                try: scanned_ports.add(int(gen_m.group("dpt")))
                except ValueError: pass
                continue

            # Check for general port list patterns e.g. "ports: 22, 80, 443"
            port_m = PORT_LIST_REGEX.search(line)
            if port_m:
                raw_ports = port_m.group(1).split(",")
                for pt in raw_ports:
                    try: scanned_ports.add(int(pt.strip()))
                    except ValueError: pass

            # Collect IPs from lines mentioning firewall blocks
            if any(k in line.lower() for k in ("block", "drop", "reject", "scan")):
                for ip in IPV4_REGEX.findall(line):
                    source_ips.add(ip)

    # 4. Context overrides
    if context.get("source_ip"):
        source_ips.add(str(context["source_ip"]))
    if context.get("target_subnet") or context.get("target_ip"):
        target_ips.add(str(context.get("target_subnet") or context.get("target_ip")))
    if context.get("scanned_ports"):
        c_ports = context["scanned_ports"]
        if isinstance(c_ports, list):
            for cp in c_ports:
                try: scanned_ports.add(int(cp))
                except ValueError: pass
        elif isinstance(c_ports, (int, str)):
            try: scanned_ports.add(int(c_ports))
            except ValueError: pass
    if context.get("protocol"):
        detected_protocols.add(str(context["protocol"]).upper())

    sorted_sources = sorted(source_ips)
    sorted_targets = sorted(target_ips)
    sorted_ports = sorted(scanned_ports)
    protocols_list = sorted(detected_protocols) or ["TCP"]

    # Classify scan pattern
    scan_pattern = "Vertical Port Scan"
    if len(sorted_targets) > 3 and len(sorted_ports) <= 3:
        scan_pattern = "Horizontal Subnet Sweep"
    elif len(sorted_ports) > 10:
        scan_pattern = "Intensive Vertical Port Scan"
    elif len(sorted_ports) > 0 and all(p in WELL_KNOWN_SERVICES for p in sorted_ports):
        scan_pattern = "Strobe Scan (Targeting Well-Known Infrastructure Services)"

    primary_src = sorted_sources[0] if sorted_sources else "203.0.113.45"
    primary_tgt = sorted_targets[0] if sorted_targets else "10.0.0.0/24"

    # Identify well-known targeted services
    targeted_service_names = [
        f"{p}/{WELL_KNOWN_SERVICES[p]}" for p in sorted_ports if p in WELL_KNOWN_SERVICES
    ]

    if sorted_sources:
        guidance.append(
            f"Observed network scanning pattern: {scan_pattern} from source IP {primary_src}. "
            f"Target: {primary_tgt} across {len(sorted_ports)} port(s)."
        )

    if targeted_service_names:
        guidance.append(
            f"High-value services probed: {', '.join(targeted_service_names[:6])}."
        )

    # Consolidated indicators
    indicators: list[str] = []
    indicators.extend(sorted_sources[:10])
    if primary_tgt and not primary_tgt.endswith("/24"):
        indicators.append(primary_tgt)

    file_hashes: list[str] = []
    if quarantined_record and quarantined_record.get("sha256"):
        file_hashes.append(quarantined_record["sha256"])

    observables = ExtractedObservables(
        ipv4_addresses=sorted_sources,
        targeted_ports=sorted_ports,
        file_hashes=file_hashes,
        services=[WELL_KNOWN_SERVICES.get(p, f"port-{p}") for p in sorted_ports[:10]],
        indicators=list(set(indicators)),
    )

    counts = {
        "source_ips": len(sorted_sources),
        "target_ips": len(sorted_targets),
        "scanned_ports": len(sorted_ports),
        "events": total_events,
    }

    normalized_payload: dict[str, Any] = {
        "source": "port_scan_intake",
        "category": "port_scan",
        "source_ip": primary_src,
        "target_subnet": primary_tgt,
        "scanned_ports": sorted_ports[:50],
        "protocol": protocols_list[0] if protocols_list else "TCP",
        "scan_pattern": scan_pattern,
        "event_count": max(total_events, len(sorted_ports)),
        "targeted_services": targeted_service_names[:10],
    }

    if quarantined_record:
        normalized_payload["quarantine_record"] = quarantined_record
        normalized_payload["quarantine_path"] = quarantined_record.get("quarantine_path")

    status = "success" if (sorted_sources or sorted_ports) else "warning"
    if status == "warning":
        warnings.append("No source IP addresses or scanned destination ports detected in telemetry.")

    summary_text = (
        f"Network scan analysis identified {scan_pattern}: {len(sorted_ports)} port(s) probed "
        f"from source {primary_src} against {primary_tgt}."
    )

    return EvidenceParsingResult(
        status=status,
        category="port_scan",
        evidence_source=evidence_source,
        parser_version="port_scan_parser_v1.0",
        summary=summary_text,
        observables=observables,
        counts=counts,
        guidance=guidance,
        warnings=warnings,
        limitations=limitations,
        normalized_payload=normalized_payload,
    )
