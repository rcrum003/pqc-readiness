"""Subnet / IP-range discovery of TLS and SSH services (feeds guidance steps 1 and 2).

For each host:port it makes ONE TCP connection and identifies the service:
  * server speaks first with "SSH-"  -> SSH; the KEXINIT is read on the same socket
  * server is silent                 -> send a probe ClientHello; a TLS record back -> TLS
  * SMTP/IMAP/POP3/FTP/MySQL greeting -> ask for capabilities; STARTTLS offered -> TLS (in-band),
                                        otherwise "plaintext"
  * client-first STARTTLS ports (LDAP 389, Postgres 5432, XMPP) and nmap service names -> TLS via STARTTLS
  * RDP / IKE / OpenVPN / WireGuard / QUIC -> "untested": inventoried, not handshake-tested
  * anything else                    -> "other"

Connection starts are rate-limited (`rate` per second) so a sweep does not look
like an attack to IPS / fail2ban. Only scan networks you are authorized to test.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from . import starttls
from .ssh_probe import KexInit, read_kexinit
from .tls_wire import build_client_hello, is_tls_response

DEFAULT_PORTS = (22, 443)
DEFAULT_MAX_HOSTS = 1024
DEFAULT_RATE = 20.0          # new connections per second
DEFAULT_WORKERS = 64
SNIFF_SECONDS = 2.0          # how long to wait for a server-first banner (SSH)
MAX_CONNECT_PROBES = 20000   # hosts x ports above this: use --nmap

SSH, TLS, OTHER, PLAINTEXT, UNTESTED = "ssh", "tls", "other", "plaintext", "untested"

# Ports where encryption is common: direct TLS, SSH, STARTTLS, and inventory-only services.
CRYPTO_PORTS = (
    21, 22, 25, 110, 143, 389, 443, 465, 563, 587, 636, 853, 989, 990, 992, 993, 995, 1194, 2083, 2087,
    2222, 2376, 2379, 2380, 3269, 3306, 3389, 4443, 5061, 5222, 5269, 5432, 5671, 5986, 6443, 6514, 6697,
    8006, 8443, 8883, 9443, 10250,
)
PORT_PRESETS = {"crypto": CRYPTO_PORTS, "all": tuple(range(1, 65536))}


@dataclass(frozen=True)
class Service:
    host: str
    port: int
    protocol: str                    # ssh / tls / plaintext / untested / other
    banner: str = ""                 # for "untested": the protocol label (RDP, IPsec, ...)
    kexinit: Optional[KexInit] = None
    error: str = ""
    starttls: Optional[str] = None   # s_client -starttls protocol (TLS) or the plaintext protocol
    sni: Optional[str] = None
    transport: str = "tcp"


@dataclass(frozen=True)
class Endpoint:
    """An open port to identify, optionally with what nmap thinks it is."""
    host: str
    port: int
    transport: str = "tcp"
    hint: str = ""                   # nmap service name
    sni: Optional[str] = None        # hostname the user scanned (nmap "user" hostname)


# --- target expansion ---------------------------------------------------------
def is_range(spec: str) -> bool:
    """True for CIDR ('10.0.0.0/24') and IP ranges ('10.0.0.1-50', '10.0.0.1-10.0.0.9')."""
    spec = spec.strip()
    if "/" in spec:
        try:
            ipaddress.ip_network(spec, strict=False)
            return True
        except ValueError:
            return False
    if "-" in spec:
        try:
            ipaddress.ip_address(spec.split("-", 1)[0])
            return True
        except ValueError:
            return False  # a hostname such as connect-dev.example.com
    return False


def _range_bounds(spec: str) -> Tuple[ipaddress._BaseAddress, ipaddress._BaseAddress]:
    left, right = (part.strip() for part in spec.split("-", 1))
    start = ipaddress.ip_address(left)
    if right.isdigit() and start.version == 4:              # 10.0.0.1-50 (last octet)
        end = ipaddress.ip_address(".".join(left.split(".")[:3] + [right]))
    else:
        end = ipaddress.ip_address(right)
    if start.version != end.version:
        raise ValueError("range mixes IPv4 and IPv6: %s" % spec)
    if int(end) < int(start):
        raise ValueError("range end before start: %s" % spec)
    return start, end


def count_hosts(spec: str) -> int:
    spec = spec.strip()
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        return max(net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0), 1)
    if is_range(spec):
        start, end = _range_bounds(spec)
        return int(end) - int(start) + 1
    return 1


def expand(spec: str) -> List[str]:
    """Expand one CIDR, range, IP or hostname into host strings (no network access)."""
    spec = spec.strip()
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        hosts = list(net.hosts()) or [net.network_address]   # /32 and /128 have no .hosts() on 3.8
        return [str(h) for h in hosts]
    if is_range(spec):
        start, end = _range_bounds(spec)
        return [str(ipaddress.ip_address(i)) for i in range(int(start), int(end) + 1)]
    if not spec or spec.startswith("-"):
        raise ValueError("invalid target: %r" % spec)
    return [spec]


def expand_all(specs: Iterable[str], exclude: Iterable[str] = (), max_hosts: int = DEFAULT_MAX_HOSTS) -> List[str]:
    specs = [s for s in specs if s.strip()]
    total = sum(count_hosts(s) for s in specs)
    if total > max_hosts:
        raise ValueError("%d addresses requested, above --max-hosts %d (raise it deliberately)"
                         % (total, max_hosts))
    skip: Set[str] = {h for e in exclude for h in expand(e)}
    out: List[str] = []
    for spec in specs:
        for h in expand(spec):
            if h not in skip:
                skip.add(h)          # also de-duplicates overlapping ranges
                out.append(h)
    return out


def parse_ports(text: str) -> List[int]:
    """'22,443,8443-8445' -> [22, 443, 8443, 8444, 8445]. Presets: 'crypto', 'all'."""
    ports: List[int] = []
    seen: Set[int] = set()
    for part in (p.strip() for p in text.split(",") if p.strip()):
        if part.lower() in PORT_PRESETS:
            chunk: Sequence[int] = PORT_PRESETS[part.lower()]
        else:
            lo, _, hi = part.partition("-")
            first, last = int(lo), int(hi or lo)
            if not (0 < first <= last < 65536):
                raise ValueError("invalid port or port range: %s" % part)
            chunk = range(first, last + 1)
        for p in chunk:
            if p not in seen:
                seen.add(p)
                ports.append(p)
    if not ports:
        raise ValueError("no ports given")
    return ports


def compress_ports(ports: Iterable[int]) -> str:
    """[22, 443, 444, 445] -> '22,443-445' (nmap -p syntax)."""
    out: List[str] = []
    ordered = sorted(set(ports))
    i = 0
    while i < len(ordered):
        j = i
        while j + 1 < len(ordered) and ordered[j + 1] == ordered[j] + 1:
            j += 1
        out.append(str(ordered[i]) if i == j else "%d-%d" % (ordered[i], ordered[j]))
        i = j + 1
    return ",".join(out)


# --- probing ------------------------------------------------------------------
class RateLimiter:
    """Thread-safe: at most `rate` acquisitions per second, evenly spaced."""

    def __init__(self, rate: float) -> None:
        self._interval = 1.0 / rate if rate > 0 else 0.0
        self._next = time.monotonic()
        self._lock = threading.Lock()

    def wait(self) -> None:
        if not self._interval:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self._interval
        delay = slot - now
        if delay > 0:
            time.sleep(delay)


def identify(host: str, port: int, timeout: float = 5.0, sniff: float = SNIFF_SECONDS,
             sni: Optional[str] = None) -> Optional[Service]:
    """Connect once and classify the service. None = closed / filtered / unreachable."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    with sock:
        sock.settimeout(sniff)
        try:
            first = sock.recv(512)
        except socket.timeout:
            first = b""
        except OSError as exc:
            return Service(host, port, OTHER, error=str(exc))
        if b"SSH-" in first[:256]:
            sock.settimeout(timeout)
            return _finish_ssh(sock, host, port, first)
        if first:
            return _server_first(sock, host, port, first)
        sock.settimeout(timeout)
        return _try_tls(sock, host, port, sni)


def _text(data: bytes) -> str:
    return data[:60].decode("ascii", "replace").strip()


def _finish_ssh(sock: socket.socket, host: str, port: int, first: bytes) -> Service:
    try:
        banner, kex = read_kexinit(sock, first)
        return Service(host, port, SSH, banner=banner, kexinit=kex)
    except (OSError, ValueError, ConnectionError) as exc:
        line = first.split(b"\n", 1)[0].decode("ascii", "replace").strip()
        return Service(host, port, SSH, banner=line, error="KEXINIT not read: %s" % exc)


def _server_first(sock: socket.socket, host: str, port: int, first: bytes) -> Service:
    """A greeting arrived: SMTP/IMAP/POP3/FTP/MySQL may offer STARTTLS on this connection."""
    banner = "MySQL greeting" if starttls.mysql_offers_tls(first) is not None else _text(first)
    proto = starttls.banner_protocol(first, port)
    if proto is None:
        return Service(host, port, OTHER, banner=banner)
    try:
        offered = starttls.offers_starttls(sock, proto, first)
    except OSError as exc:
        return Service(host, port, OTHER, banner=banner, error="%s capability check failed: %s" % (proto, exc))
    if offered:
        return Service(host, port, TLS, banner=banner, starttls=proto)
    return Service(host, port, PLAINTEXT, banner=banner, starttls=proto, error="%s without STARTTLS" % proto)


def _try_tls(sock: socket.socket, host: str, port: int, sni: Optional[str] = None) -> Service:
    try:
        sock.sendall(build_client_hello(sni or (None if _is_ip(host) else host)))
        reply = sock.recv(64)
    except OSError as exc:
        return _port_fallback(Service(host, port, OTHER, sni=sni, error="silent, no TLS reply: %s" % exc))
    if is_tls_response(reply):
        return Service(host, port, TLS, sni=sni)
    return _port_fallback(Service(host, port, OTHER, banner=_text(reply), sni=sni))


def _port_fallback(svc: Service) -> Service:
    """Silent, non-TLS services on well-known ports: client-first STARTTLS or inventory-only."""
    proto = starttls.CLIENT_FIRST_PORTS.get(svc.port)
    if proto:
        return replace(svc, protocol=TLS, starttls=proto, error="")
    label = starttls.untested(svc.transport, svc.port)
    if label:
        return replace(svc, protocol=UNTESTED, banner=label, error="")
    return svc


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_endpoint(ep: Endpoint, timeout: float = 3.0, sniff: float = SNIFF_SECONDS) -> Optional[Service]:
    """Identify one endpoint; nmap's service name settles what a single probe cannot."""
    label = starttls.untested(ep.transport, ep.port, ep.hint)
    if ep.transport != "tcp":       # UDP (from nmap XML): inventory only
        return Service(ep.host, ep.port, UNTESTED, banner=label, transport=ep.transport) if label else None
    svc = identify(ep.host, ep.port, timeout=timeout, sniff=sniff, sni=ep.sni)
    if svc is None:
        return Service(ep.host, ep.port, OTHER, error="nmap reported open; connect failed") if ep.hint else None
    if ep.sni and svc.sni is None:
        svc = replace(svc, sni=ep.sni)
    if svc.protocol != OTHER or not ep.hint:
        return svc
    hinted = starttls.from_nmap(ep.hint)
    if hinted:
        return replace(svc, protocol=TLS, starttls=hinted, error="")
    if label:
        return replace(svc, protocol=UNTESTED, banner=label, error="")
    return svc


def probe_endpoints(endpoints: Sequence[Endpoint], rate: float = DEFAULT_RATE, workers: int = DEFAULT_WORKERS,
                    timeout: float = 3.0) -> List[Service]:
    """Probe each endpoint (rate-limited); return the open services in input order."""
    limiter = RateLimiter(rate)

    def one(ep: Endpoint) -> Optional[Service]:
        if ep.transport == "tcp":
            limiter.wait()
        return probe_endpoint(ep, timeout=timeout)

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(endpoints) or 1))) as pool:
        results = list(pool.map(one, endpoints))
    return [s for s in results if s is not None]


def discover(hosts: Sequence[str], ports: Sequence[int], rate: float = DEFAULT_RATE,
             workers: int = DEFAULT_WORKERS, timeout: float = 3.0) -> List[Service]:
    """Probe every host x port; return the open services in input order."""
    if len(hosts) * len(ports) > MAX_CONNECT_PROBES:
        raise ValueError("%d host x port probes is too many for connect discovery; add --nmap "
                         "(or narrow the ports/range)" % (len(hosts) * len(ports)))
    return probe_endpoints([Endpoint(h, p) for h in hosts for p in ports], rate, workers, timeout)
