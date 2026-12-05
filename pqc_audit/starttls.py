"""Recognise services that upgrade to TLS in-band (STARTTLS), and crypto services we can
inventory but not handshake-test (RDP, IKE, OpenVPN, WireGuard, QUIC).

Protocol names match `openssl s_client -starttls <proto>`.
"""
from __future__ import annotations

import socket
from typing import Dict, Optional, Tuple

SMTP_PORTS = (25, 465, 587, 2525)
MYSQL_CLIENT_SSL = 0x0800

# server speaks first: (command that lists capabilities, marker meaning STARTTLS is offered)
CAPABILITY_PROBES: Dict[str, Tuple[bytes, bytes]] = {
    "smtp": (b"EHLO pqc-audit.invalid\r\n", b"STARTTLS"),
    "imap": (b"a1 CAPABILITY\r\n", b"STARTTLS"),
    "pop3": (b"CAPA\r\n", b"STLS"),
    "ftp": (b"FEAT\r\n", b"AUTH TLS"),
}

# client speaks first, so there is no banner to recognise: fall back to the port
CLIENT_FIRST_PORTS: Dict[int, str] = {389: "ldap", 5432: "postgres", 5222: "xmpp", 5269: "xmpp-server"}

# nmap service name -> s_client STARTTLS protocol
NMAP_STARTTLS: Dict[str, str] = {
    "smtp": "smtp", "submission": "smtp", "ftp": "ftp", "pop3": "pop3", "imap": "imap", "ldap": "ldap",
    "postgresql": "postgres", "mysql": "mysql", "xmpp-client": "xmpp", "jabber": "xmpp",
    "xmpp-server": "xmpp-server", "nntp": "nntp", "sieve": "sieve", "lmtp": "lmtp", "irc": "irc",
}

# (protocol label, transport or "*", ports, nmap service names, what to do instead)
UNTESTED = (
    ("RDP", "tcp", (3389,), ("ms-wbt-server", "rdp"),
     "TLS/CredSSP inside X.224 is not tested here; check the RDP security layer and certificate "
     "(nmap --script rdp-enum-encryption) and the host's TLS settings"),
    ("IPsec", "udp", (500, 4500), ("isakmp", "ipsec-nat-t", "nat-t-ike"),
     "IKE responder; check proposals with ike-scan or run 'collect' on the host (groups 22-24 must go, "
     "ML-KEM groups 35-37 where supported)"),
    ("OpenVPN", "*", (1194,), ("openvpn",),
     "check tls-version-min, tls-groups and data-ciphers in the server config"),
    ("WireGuard", "udp", (51820,), ("wireguard",),
     "Curve25519 only; per-peer preshared keys add quantum resistance. Run 'collect' on the host"),
    ("QUIC", "udp", (443,), ("https", "quic", "http3"),
     "TLS 1.3 over UDP; the TCP/443 scan usually reflects the same stack, but confirm the QUIC library"),
)
UNTESTED_NOTES: Dict[str, str] = {label: note for label, _, _, _, note in UNTESTED}


def banner_protocol(first: bytes, port: int) -> Optional[str]:
    """Guess the STARTTLS-capable protocol from a server-first greeting."""
    if first.startswith(b"* OK"):
        return "imap"
    if first.startswith(b"+OK"):
        return "pop3"
    if first.startswith(b"220"):
        return "ftp" if b"FTP" in first.upper() else "smtp"
    if mysql_offers_tls(first) is not None:
        return "mysql"
    return None


def mysql_offers_tls(greeting: bytes) -> Optional[bool]:
    """Parse a MySQL/MariaDB handshake v10. None = not a MySQL greeting."""
    if len(greeting) < 5 or greeting[3] != 0 or greeting[4] != 0x0A:
        return None
    length = int.from_bytes(greeting[:3], "little")
    end = greeting.find(b"\0", 5)
    if not 0 < length < 4096 or end < 0:
        return None
    caps = end + 1 + 4 + 8 + 1          # version NUL, thread id, auth data part 1, filler
    if len(greeting) < caps + 2:
        return None
    return bool(int.from_bytes(greeting[caps:caps + 2], "little") & MYSQL_CLIENT_SSL)


def offers_starttls(sock: socket.socket, proto: str, first: bytes, limit: int = 8192) -> bool:
    """Ask the server for its capabilities on the open connection (socket timeout applies)."""
    if proto == "mysql":
        return bool(mysql_offers_tls(first))
    command, marker = CAPABILITY_PROBES[proto]
    if marker in first.upper():                 # IMAP often lists CAPABILITY in the greeting
        return True
    sock.sendall(command)
    buf = b""
    while marker not in buf.upper() and len(buf) < limit:
        try:
            chunk = sock.recv(2048)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    return marker in buf.upper()


def from_nmap(service: str) -> Optional[str]:
    """nmap service name -> STARTTLS protocol, if that service upgrades in-band."""
    return NMAP_STARTTLS.get(service.lower())


def untested(transport: str, port: int, service: str = "") -> Optional[str]:
    """Label of a crypto service we inventory without a handshake, matched by nmap name or port."""
    name = service.lower()
    for label, proto, ports, names, _ in UNTESTED:
        if proto not in ("*", transport):
            continue
        if (name and name in names) or port in ports:
            return label
    return None
