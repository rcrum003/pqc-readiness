"""Sweep subnets / IP ranges: discover TLS and SSH services, then scan each one.

Discovery is either our own rate-limited connect probe, or nmap (`--nmap` runs it,
`--nmap-xml` imports a previous run) followed by one confirming connection per open port.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from . import starttls
from .discovery import (DEFAULT_MAX_HOSTS, DEFAULT_PORTS, DEFAULT_RATE, DEFAULT_WORKERS, PLAINTEXT, SSH, TLS,
                        UNTESTED, Endpoint, Service, discover, expand, expand_all, probe_endpoints)
from .models import KEY_ESTABLISHMENT, PROTOCOL_VERSION, Finding, ScanResult, merge_results
from .nmap import read_nmap_xml, run_nmap
from .policy import Status
from .ssh_probe import ssh_result
from .tls_probe import Target, scan_target

log = logging.getLogger(__name__)
SOURCE = "sweep"


@dataclass(frozen=True)
class SweepOptions:
    ports: Sequence[int] = DEFAULT_PORTS
    exclude: Sequence[str] = ()
    max_hosts: int = DEFAULT_MAX_HOSTS
    rate: float = DEFAULT_RATE
    workers: int = DEFAULT_WORKERS
    timeout: float = 3.0
    tls_parallel: int = 4
    tls_workers: int = 8
    tls_timeout: float = 10.0
    quick: bool = False
    host_keys: bool = False
    only: Optional[str] = None       # restrict scanning to "tls" or "ssh"
    nmap: bool = False               # find open ports with nmap first
    nmap_args: Sequence[str] = ()


def _service_row(s: Service) -> Dict[str, object]:
    return {"host": s.host, "port": s.port, "transport": s.transport, "protocol": s.protocol,
            "starttls": s.starttls, "banner": s.banner, "error": s.error}


def _ssh_results(services: Sequence[Service], opts: SweepOptions) -> List[ScanResult]:
    out = []
    for s in services:
        if s.kexinit is None:
            out.append(ScanResult(kind="ssh-scan", errors=("%s:%d: %s" % (s.host, s.port, s.error),)))
        else:  # KEXINIT came from the discovery connection: no second SSH connection
            out.append(ssh_result(s.host, s.port, s.banner, s.kexinit, opts.host_keys, opts.tls_timeout))
    return out


def _tls_results(services: Sequence[Service], opts: SweepOptions) -> List[ScanResult]:
    targets = [Target(s.host, s.port, sni=s.sni, starttls=s.starttls) for s in services]
    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=max(1, opts.tls_parallel)) as pool:
        return list(pool.map(lambda t: scan_target(t, opts.tls_workers, opts.tls_timeout, opts.quick), targets))


def _inventory_findings(services: Sequence[Service]) -> List[Finding]:
    """Services found but not handshake-tested, and plaintext services that never offer TLS."""
    out = []
    for s in services:
        component = "%s:%d" % (s.transport, s.port)
        if s.protocol == UNTESTED:
            out.append(Finding(s.host, component, s.banner, KEY_ESTABLISHMENT,
                               "%s endpoint (not handshake-tested)" % s.banner, Status.UNKNOWN,
                               starttls.UNTESTED_NOTES.get(s.banner, ""), SOURCE))
        elif s.protocol == PLAINTEXT:
            out.append(Finding(s.host, component, (s.starttls or "").upper(), PROTOCOL_VERSION,
                               "plaintext (no STARTTLS offered)", Status.NOT_APPROVED,
                               "greeting: %s; credentials and data cross the network unencrypted" % s.banner,
                               SOURCE))
    return out


def scan_services(services: Sequence[Service], opts: SweepOptions, discovery: Dict[str, object]) -> ScanResult:
    ssh = [s for s in services if s.protocol == SSH and opts.only in (None, SSH)]
    tls = [s for s in services if s.protocol == TLS and opts.only in (None, TLS)]
    inventory = _inventory_findings(services) if opts.only is None else []
    results = _ssh_results(ssh, opts) + _tls_results(tls, opts)
    merged = merge_results(SOURCE, results)
    raw = dict(merged.raw)
    raw["discovery"] = {**discovery, "services": [_service_row(s) for s in services]}
    return ScanResult(kind=SOURCE, findings=tuple(inventory) + tuple(merged.findings), products=merged.products,
                      raw=raw, errors=merged.errors)


def sweep(specs: Sequence[str], opts: SweepOptions = SweepOptions()) -> ScanResult:
    hosts = expand_all(specs, opts.exclude, opts.max_hosts)
    meta: Dict[str, object] = {"specs": list(specs), "hosts_probed": len(hosts), "ports": list(opts.ports)}
    if opts.nmap:
        log.info("nmap: %d host(s) x %d port(s)", len(hosts), len(opts.ports))
        found = run_nmap(hosts, opts.ports, opts.nmap_args)
        meta.update(method="nmap", nmap_open_ports=len(found))
        if len(opts.ports) > 1000:
            meta["ports"] = "%d ports" % len(opts.ports)
        services = probe_endpoints(found, opts.rate, opts.workers, opts.timeout)
    else:
        log.info("probing %d host(s) x %d port(s) at %.0f conn/s", len(hosts), len(opts.ports), opts.rate)
        meta["method"] = "connect"
        services = discover(hosts, opts.ports, opts.rate, opts.workers, opts.timeout)
    return scan_services(services, opts, meta)


def sweep_nmap_xml(paths: Sequence[str], opts: SweepOptions = SweepOptions()) -> ScanResult:
    """Import open ports from saved `nmap -oX` files; --exclude still applies."""
    skip = {h for e in opts.exclude for h in expand(e)}
    found: List[Endpoint] = [e for path in paths for e in read_nmap_xml(path) if e.host not in skip]
    meta: Dict[str, object] = {"nmap_xml": list(paths), "method": "nmap-xml", "nmap_open_ports": len(found),
                               "hosts_probed": len({e.host for e in found}),
                               "ports": sorted({e.port for e in found})}
    services = probe_endpoints(found, opts.rate, opts.workers, opts.timeout)
    return scan_services(services, opts, meta)
