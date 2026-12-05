"""On-host collector: run locally (ideally with sudo) on each server."""
from __future__ import annotations

import logging
import os
import socket
from typing import Callable, Dict, List, Optional, Tuple

from ..models import Finding, ScanResult
from .software import collect_software
from .sshd import collect_sshd
from .trust import collect_certificates, collect_keyrings
from .vpn import collect_ipsec, collect_wireguard
from .webservers import collect_webservers

log = logging.getLogger(__name__)

Collector = Callable[[str, str], Tuple[List[Finding], Dict, List[str]]]

COLLECTORS: Tuple[Tuple[str, Collector], ...] = (
    ("sshd", collect_sshd),
    ("webservers", collect_webservers),
    ("ipsec", collect_ipsec),
    ("wireguard", collect_wireguard),
    ("keyrings", collect_keyrings),
    ("certificates", collect_certificates),
)


def default_hostname() -> str:
    fqdn = socket.getfqdn()
    if not fqdn or fqdn.endswith(".arpa") or fqdn in ("localhost", "localhost.localdomain"):
        return socket.gethostname()
    return fqdn


def collect_host(host: Optional[str] = None, root: str = "/", skip: Tuple[str, ...] = ()) -> ScanResult:
    name = host or default_hostname()
    findings: List[Finding] = []
    errors: List[str] = []
    raw: Dict = {"privileged": hasattr(os, "geteuid") and os.geteuid() == 0}
    for key, fn in COLLECTORS:
        if key in skip:
            continue
        try:
            f, r, e = fn(name, root)
        except Exception as exc:  # one broken collector must not sink the rest
            log.exception("collector %s failed", key)
            errors.append("%s collector failed: %s" % (key, exc))
            continue
        findings.extend(f)
        raw[key] = r
        errors.extend(e)
    products = collect_software(name, root)
    if not raw["privileged"]:
        errors.append("collector not run as root: sshd -T, other users' keys and /etc/wireguard may be missing")
    return ScanResult(kind="host-collect", findings=tuple(findings), products=tuple(products),
                      raw={name: raw}, errors=tuple(errors))
