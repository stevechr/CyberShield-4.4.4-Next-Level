"""Bounded UDP service discovery with protocol-specific probes.

UDP has no handshake, so a reply is proof that a service is open, while
silence only means "open or filtered". ICMP port-unreachable surfaces as an
OSError and is reported as closed. One datagram is sent per port.
"""
from __future__ import annotations

import socket
import struct

UDP_SERVICES = {53: "DNS", 69: "TFTP", 123: "NTP", 161: "SNMP", 1900: "SSDP", 5353: "mDNS"}
DEFAULT_UDP_PORTS = (53, 123, 161, 1900, 5353)
MAX_TIMEOUT = 3.0


def _ber(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def _snmp_get() -> bytes:
    oid = bytes([0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00])  # 1.3.6.1.2.1.1.1.0
    varbind = _ber(0x30, _ber(0x06, oid) + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber(0x02, b"\x00\x00\x00\x01") + _ber(0x02, b"\x00")
               + _ber(0x02, b"\x00") + _ber(0x30, varbind))
    return _ber(0x30, _ber(0x02, b"\x00") + _ber(0x04, b"public") + pdu)


def _dns_query(name: str = "example.com") -> bytes:
    qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def probe_payload(port: int) -> bytes | None:
    if port == 53:
        return _dns_query()
    if port == 123:
        return b"\x1b" + b"\x00" * 47  # NTPv3 client request
    if port == 161:
        return _snmp_get()
    if port == 1900:
        return (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')
    if port == 5353:
        return _dns_query("_services._dns-sd._udp.local")
    if port == 69:
        return b"\x00\x01cybershield-probe\x00octet\x00"
    return None


def _valid_response(port: int, data: bytes) -> bool:
    if port == 53:
        return len(data) >= 12 and data[:2] == b"\x12\x34"
    if port == 123:
        return len(data) >= 48
    if port == 161:
        return data[:1] == b"\x30"
    if port == 1900:
        return b"HTTP/" in data[:32]
    if port == 5353:
        return len(data) >= 12
    if port == 69:
        return len(data) >= 4 and data[:2] in (b"\x00\x03", b"\x00\x05")
    return bool(data)


def probe_udp(ip: str, port: int, timeout: float = 0.5, sock_factory=None) -> dict:
    """Send one protocol probe and classify the reply."""
    payload = probe_payload(port)
    if payload is None:
        return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
                "state": "untested", "reason": "no_probe"}
    timeout = max(0.1, min(float(timeout), MAX_TIMEOUT))
    factory = sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock = factory()
    try:
        sock.settimeout(timeout)
        sock.sendto(payload, (ip, port))
        data, _ = sock.recvfrom(4096)
    except socket.timeout:
        return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
                "state": "open_or_filtered", "reason": "timeout"}
    except ConnectionResetError:
        return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
                "state": "closed", "reason": "icmp_unreachable"}
    except OSError as exc:
        return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
                "state": "error", "reason": type(exc).__name__}
    finally:
        sock.close()
    if not _valid_response(port, data):
        return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
                "state": "open", "response_bytes": len(data), "validated": False}
    return {"port": port, "service": UDP_SERVICES.get(port, "unknown"),
            "state": "open", "response_bytes": len(data), "validated": True}


def discover_udp_services(ip: str, ports: tuple[int, ...] | list[int] = DEFAULT_UDP_PORTS,
                          timeout: float = 0.5) -> dict:
    rows = [probe_udp(ip, int(port), timeout) for port in list(ports)[:8]]
    return {"probed": rows,
            "open": [row for row in rows if row["state"] == "open"],
            "note": "Silence means open or filtered; only a reply proves an open service."}
