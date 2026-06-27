import ipaddress
import socket
import time
from dataclasses import dataclass
from typing import Iterable


MAX_PORT_RANGE = 1024
SOCKET_TIMEOUT_SECONDS = 0.35

COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    123: "NTP",
    135: "MS RPC",
    137: "NetBIOS Name",
    138: "NetBIOS Datagram",
    139: "NetBIOS Session",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "Microsoft SQL Server",
    1521: "Oracle DB",
    1723: "PPTP",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Proxy",
    8443: "HTTPS Alternate",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


@dataclass(frozen=True)
class ScanRequest:
    target_ip: str
    start_port: int
    end_port: int


def validate_scan_request(target_ip: str, start_port: str, end_port: str) -> tuple[ScanRequest | None, list[str]]:
    """
    Validate raw form input before any socket connection is attempted.
    """
    errors: list[str] = []
    target_ip = (target_ip or "").strip()

    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        errors.append("Enter a valid IPv4 or IPv6 address.")

    try:
        parsed_start_port = int(start_port)
        parsed_end_port = int(end_port)
    except (TypeError, ValueError):
        errors.append("Start and end ports must be numbers.")
        return None, errors

    if not _is_valid_port(parsed_start_port) or not _is_valid_port(parsed_end_port):
        errors.append("Ports must be between 1 and 65535.")

    if parsed_start_port > parsed_end_port:
        errors.append("Start port must be less than or equal to end port.")

    if parsed_end_port - parsed_start_port + 1 > MAX_PORT_RANGE:
        errors.append(f"Scan range is limited to {MAX_PORT_RANGE} ports per request.")

    if errors:
        return None, errors

    return ScanRequest(target_ip, parsed_start_port, parsed_end_port), []


def scan_ports(scan_request: ScanRequest) -> dict:
    """
    Perform a TCP connect scan using Python's socket library.
    """
    started_at = time.perf_counter()
    open_ports = []

    for port in _port_range(scan_request.start_port, scan_request.end_port):
        if _is_port_open(scan_request.target_ip, port):
            open_ports.append(
                {
                    "port": port,
                    "service": detect_service(port),
                    "status": "Open",
                }
            )

    duration = round(time.perf_counter() - started_at, 3)
    total_ports = scan_request.end_port - scan_request.start_port + 1

    return {
        "target_ip": scan_request.target_ip,
        "start_port": scan_request.start_port,
        "end_port": scan_request.end_port,
        "total_ports": total_ports,
        "open_ports": open_ports,
        "open_port_count": len(open_ports),
        "duration_seconds": duration,
    }


def detect_service(port: int) -> str:
    """
    Return a human-friendly service label for a port.
    """
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


def _is_valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def _port_range(start_port: int, end_port: int) -> Iterable[int]:
    return range(start_port, end_port + 1)


def _is_port_open(target_ip: str, port: int) -> bool:
    address_family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET

    try:
        with socket.socket(address_family, socket.SOCK_STREAM) as scanner_socket:
            scanner_socket.settimeout(SOCKET_TIMEOUT_SECONDS)
            return scanner_socket.connect_ex((target_ip, port)) == 0
    except OSError:
        return False
