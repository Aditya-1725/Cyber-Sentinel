"""
Packet Sniffer Module
---------------------
Captures live IP packet metadata using Scapy.
Requires elevated privileges (root/Administrator) on most operating systems.
"""

from datetime import datetime


PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
    132: "SCTP",
}


def list_interfaces():
    """
    Return available network interfaces using psutil.
    Falls back to an empty list if psutil is unavailable.
    """
    try:
        import psutil
        return list(psutil.net_if_stats().keys())
    except Exception:
        return []


def validate_capture_request(packet_count, timeout_seconds, interface=None):
    """
    Validate and normalise form input before capture begins.
    Returns (capture_params_dict, errors_list).
    """
    errors = []
    interface = (interface or "").strip() or None

    try:
        packet_count = int(packet_count)
    except (TypeError, ValueError):
        errors.append("Packet count must be a whole number.")
        packet_count = None

    try:
        timeout_seconds = int(timeout_seconds)
    except (TypeError, ValueError):
        errors.append("Timeout must be a whole number.")
        timeout_seconds = None

    if packet_count is not None and not 1 <= packet_count <= 500:
        errors.append("Packet count must be between 1 and 500.")

    if timeout_seconds is not None and not 1 <= timeout_seconds <= 120:
        errors.append("Timeout must be between 1 and 120 seconds.")

    if errors:
        return None, errors

    return {
        "packet_count": packet_count,
        "timeout_seconds": timeout_seconds,
        "interface": interface,
    }, []


def capture_packets(packet_count=10, timeout_seconds=10, interface=None):
    """
    Capture IP packets using Scapy and return normalised packet metadata.

    Raises:
        RuntimeError  – Scapy not installed or no packets captured.
        PermissionError – OS denied raw socket access.
    """
    try:
        from scapy.all import IP, sniff
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Run: pip install scapy"
        ) from exc

    kwargs = {
        "count": packet_count,
        "timeout": timeout_seconds,
        "store": True,
    }
    if interface:
        kwargs["iface"] = interface

    packets = sniff(**kwargs)

    normalized_packets = []
    for packet in packets:
        if IP not in packet:
            continue

        ip_layer = packet[IP]
        proto_num = ip_layer.proto
        normalized_packets.append(
            {
                "source_ip": ip_layer.src,
                "destination_ip": ip_layer.dst,
                "protocol": PROTOCOL_MAP.get(proto_num, f"IP-{proto_num}"),
                "packet_length": len(packet),
                "captured_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            }
        )

    return normalized_packets
