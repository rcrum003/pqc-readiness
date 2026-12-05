"""Use nmap for fast port discovery, then hand each open port to discovery.probe_endpoint.

nmap only finds what is open (and guesses the service); every TCP port is still confirmed
with one connection of our own before scanning. UDP ports (IKE, WireGuard, QUIC) come only
from an imported XML file (`nmap -sU` needs root) and are inventoried, not handshake-tested.
"""
from __future__ import annotations

import shlex
import xml.etree.ElementTree as ET
from typing import List, Optional, Sequence

from . import shell
from .discovery import Endpoint, compress_ports

NMAP_TIMEOUT = 6 * 3600.0
# Options we set ourselves (-o* output, -i* input, -p ports, --resume); overriding them would
# break parsing or bypass --exclude / --max-hosts.
RESERVED_SHORT = "oip"


def parse_nmap_xml(text: str) -> List[Endpoint]:
    """Open ports from `nmap -oX` output, with nmap's service name as a hint."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("not nmap XML: %s" % exc) from exc
    if root.tag != "nmaprun":
        raise ValueError("not nmap XML: root element is <%s>" % root.tag)
    out: List[Endpoint] = []
    for host in root.iter("host"):
        addr = _address(host)
        if not addr:
            continue
        sni = _user_hostname(host)
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            name = svc.get("name", "") if svc is not None else ""
            out.append(Endpoint(host=addr, port=int(port.get("portid", "0")),
                                transport=port.get("protocol", "tcp"), hint=name, sni=sni))
    return [e for e in out if 0 < e.port < 65536]


def _address(host: ET.Element) -> Optional[str]:
    for kind in ("ipv4", "ipv6"):
        for a in host.iter("address"):
            if a.get("addrtype") == kind:
                return a.get("addr")
    return None


def _user_hostname(host: ET.Element) -> Optional[str]:
    """The name the user typed (type="user") is the right SNI; PTR names usually are not."""
    for h in host.iter("hostname"):
        if h.get("type") == "user":
            return h.get("name")
    return None


def read_nmap_xml(path: str) -> List[Endpoint]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_nmap_xml(fh.read())


def split_args(extra: str) -> List[str]:
    args = shlex.split(extra or "")
    bad = [a for a in args if a == "--resume" or (len(a) > 1 and a[0] == "-" and a[1] in RESERVED_SHORT)]
    if bad:
        raise ValueError("--nmap-args may not set %s (pqc-audit sets targets, ports and output)" % ", ".join(bad))
    return args


def nmap_command(ports: Sequence[int], extra: Sequence[str] = ()) -> List[str]:
    """Targets are fed on stdin (-iL -) so expanded/excluded host lists are passed exactly."""
    return ["nmap", "-n", "--open", "-p", compress_ports(ports), *extra, "-oX", "-", "-iL", "-"]


def run_nmap(hosts: Sequence[str], ports: Sequence[int], extra: Sequence[str] = (),
             timeout: float = NMAP_TIMEOUT) -> List[Endpoint]:
    if not shell.have("nmap"):
        raise RuntimeError("nmap not found; install it (brew/apt install nmap) or drop --nmap")
    res = shell.run(nmap_command(ports, extra), timeout=timeout, stdin="\n".join(hosts) + "\n")
    if res.returncode == shell.RC_TIMEOUT:
        raise RuntimeError("nmap timed out after %ds" % timeout)
    if not res.ok:
        raise RuntimeError("nmap failed (rc %d): %s" % (res.returncode, res.stderr.strip()[:500]))
    return parse_nmap_xml(res.stdout)
