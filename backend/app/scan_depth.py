"""Depth profiles for the safe, read-only scan engines.

A profile is plain data: how many ports, requests, subdomains and intelligence
lookups one run may spend. ``thorough`` raises every limit so the scan can take
its time and check as much as it safely can. ``serverless`` (the hosted web
deployment) keeps a lower ceiling than the desktop app because the hosting
function has its own wall-clock limit; the desktop app has none.

Profiles never add intrusive behaviour. They only widen the existing
read-only checks: more ports, more pages, more passive sources, more lookups.
"""
from __future__ import annotations

import os

# The top TCP services by frequency, in the style of a default Nmap top-100
# list. Every entry is only ever connected to, never sent an exploit.
TOP_TCP_PORTS: tuple[int, ...] = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
    5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
    8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 17185, 27017,
)

_PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCBind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "Submission", 631: "IPP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1723: "PPTP", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5060: "SIP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 9100: "Print", 27017: "MongoDB",
}

# Service ports whose exposure is worth a high-severity finding.
RISKY_PORTS = frozenset({21, 23, 445, 1433, 2049, 3306, 3389, 5432, 5900, 6379, 27017})

STANDARD: dict = {
    "mode": "standard",
    "tcp_ports": ((21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"),
                  (53, "DNS"), (80, "HTTP"), (110, "POP3"), (143, "IMAP"),
                  (443, "HTTPS"), (445, "SMB"), (1433, "MSSQL"), (3306, "MySQL"),
                  (3389, "RDP"), (5432, "PostgreSQL"), (6379, "Redis"),
                  (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"), (27017, "MongoDB")),
    "port_timeout": 0.7,
    "port_workers": 1,
    "udp_timeout": 0.4,
    "vuln_products": 1,
    "vuln_min_cvss": 7.0,
    "subdomains": 30,
    "surface_workers": 8,
    "surface_timeout": 1.5,
    "passive_limit": 120,
    "include_ct": False,
    "takeover_checks": 8,
    "axfr_nameservers": 2,
    "active_pages": 4,
    "active_params": 2,
    "active_requests": 60,
    "active_templates": 6,
    "active_discovery_paths": 20,
    "cms_requests": 5,
    "extra_sensitive_paths": False,
}

_THOROUGH_COMMON: dict = {
    "mode": "thorough",
    "tcp_ports": tuple((port, _PORT_SERVICES.get(port, "TCP")) for port in TOP_TCP_PORTS),
    "port_timeout": 0.5,
    "port_workers": 32,
    "include_ct": True,
    "extra_sensitive_paths": True,
}

THOROUGH_DESKTOP: dict = {
    **STANDARD, **_THOROUGH_COMMON,
    "udp_timeout": 0.8,
    "vuln_products": 8,
    "vuln_min_cvss": 4.0,
    "subdomains": 300,
    "surface_workers": 16,
    "surface_timeout": 2.5,
    "passive_limit": 600,
    "takeover_checks": 50,
    "axfr_nameservers": 6,
    "active_pages": 20,
    "active_params": 8,
    "active_requests": 600,
    "active_templates": 24,
    "active_discovery_paths": 200,
    "cms_requests": 12,
}

THOROUGH_SERVERLESS: dict = {
    **STANDARD, **_THOROUGH_COMMON,
    "udp_timeout": 0.5,
    "vuln_products": 3,
    "vuln_min_cvss": 6.0,
    "subdomains": 100,
    "surface_workers": 12,
    "surface_timeout": 1.5,
    "passive_limit": 300,
    "takeover_checks": 30,
    "axfr_nameservers": 4,
    "active_pages": 8,
    "active_params": 4,
    "active_requests": 180,
    "active_templates": 12,
    "active_discovery_paths": 60,
    "cms_requests": 8,
}


def is_serverless() -> bool:
    """True on the hosted web deployment, which has a wall-clock limit."""
    return bool(os.environ.get("VERCEL"))


def profile(thorough: bool = False, serverless: bool | None = None) -> dict:
    """Return the limits for one run. Unknown inputs fall back to standard."""
    if not thorough:
        return dict(STANDARD)
    if serverless is None:
        serverless = is_serverless()
    return dict(THOROUGH_SERVERLESS if serverless else THOROUGH_DESKTOP)
