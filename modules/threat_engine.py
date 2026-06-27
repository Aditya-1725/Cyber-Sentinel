"""
Threat Detection Engine
-----------------------
Evaluates collected telemetry against SOC-style detection rules.
Deduplication: a threat for a given rule_name is only emitted once
per evaluation batch, and save_threats() skips DB inserts that already
exist with the same rule_name + evidence fingerprint from the last 24 h.
"""

from datetime import datetime, timedelta


# ── Public API ──────────────────────────────────────────────────────────────

def evaluate_threats(context):
    """
    Run deterministic detection rules and return deduplicated threats.
    Each rule fires at most once per evaluate_threats() call.
    """
    threats = []
    seen_rules = set()

    def _add(threat_list):
        for t in threat_list:
            key = t["rule_name"]
            if key not in seen_rules:
                seen_rules.add(key)
                threats.append(t)

    _add(_detect_port_scan(context.get("recent_port_scans", [])))
    _add(_detect_excessive_icmp(context.get("recent_packets", [])))
    _add(_detect_excessive_failed_logins(context.get("recent_log_findings", [])))
    _add(_detect_file_tampering(context.get("recent_integrity_events", [])))

    return threats


def deduplicate_threats(new_threats, existing_fingerprints):
    """
    Filter new_threats, removing any whose fingerprint already exists.
    existing_fingerprints: set of (rule_name, evidence) tuples.
    """
    result = []
    for t in new_threats:
        fp = (t["rule_name"], t["evidence"])
        if fp not in existing_fingerprints:
            result.append(t)
    return result


# ── Detection Rules ─────────────────────────────────────────────────────────

def _detect_port_scan(port_scans):
    """Flag scans that covered ≥100 ports and found ≥10 open ones."""
    for scan in port_scans:
        if scan["total_ports"] >= 100 and scan["open_port_count"] >= 10:
            return [
                {
                    "rule_name": "Port Scan Detected",
                    "severity": "Medium",
                    "source_module": "Port Scanner",
                    "description": "A large port sweep produced multiple open services.",
                    "evidence": (
                        f"{scan['target_ip']} ports "
                        f"{scan['start_port']}-{scan['end_port']} — "
                        f"{scan['open_port_count']} open ports."
                    ),
                }
            ]
    return []


def _detect_excessive_icmp(packet_counts):
    """Flag ICMP volumes that may indicate a ping sweep or DoS probe."""
    for row in packet_counts:
        if row["protocol"] == "ICMP" and row["count"] >= 20:
            return [
                {
                    "rule_name": "Excessive ICMP Traffic",
                    "severity": "Medium",
                    "source_module": "Packet Sniffer",
                    "description": "High ICMP volume — possible ping sweep or probing behaviour.",
                    "evidence": f"{row['count']} ICMP packets in the last 24 hours.",
                }
            ]
    return []


def _detect_excessive_failed_logins(log_findings):
    """Raise Brute Force (≥10) or Excessive Failed Logins (≥5)."""
    total = sum(
        row["count"]
        for row in log_findings
        if row["category"] in ("Failed Login", "Authentication Failure")
    )

    if total >= 10:
        return [
            {
                "rule_name": "Brute Force Attack",
                "severity": "High",
                "source_module": "Log Analyzer",
                "description": "Authentication failure volume matches brute-force behaviour.",
                "evidence": f"{total} failed login events — exceeded brute-force threshold (10).",
            }
        ]

    if total >= 5:
        return [
            {
                "rule_name": "Excessive Failed Logins",
                "severity": "High",
                "source_module": "Log Analyzer",
                "description": "Multiple authentication failures detected in analysed logs.",
                "evidence": f"{total} failed authentication events found.",
            }
        ]

    return []


def _detect_file_tampering(integrity_events):
    """Flag any modified or deleted files from the integrity monitor."""
    modified = sum(r["count"] for r in integrity_events if r["event_type"] == "Modified File")
    deleted  = sum(r["count"] for r in integrity_events if r["event_type"] == "Deleted File")

    if modified or deleted:
        return [
            {
                "rule_name": "File Tampering",
                "severity": "High",
                "source_module": "Integrity Monitor",
                "description": "Protected files were modified or deleted.",
                "evidence": f"{modified} modified and {deleted} deleted files detected.",
            }
        ]

    return []
