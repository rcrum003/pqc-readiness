"""Active TLS endpoint scanner (guidance step 2) built on `openssl s_client`.

For each endpoint it enumerates protocol versions, TLS 1.3 key-exchange groups
(including ML-KEM and hybrids), TLS 1.3 suites, TLS 1.2 ciphers and groups, and
analyzes the served certificate chain. What can be tested is bounded by the
local OpenSSL build: use OpenSSL >= 3.5 for ML-KEM groups.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple

from . import shell
from .certs import analyze_chain, split_pem_chain
from .models import CIPHER, KEY_ESTABLISHMENT, PROTOCOL_VERSION, Finding, ScanResult
from .policy import (QUANTUM_RESISTANT, Status, classify_dh_bits, classify_group,
                     classify_tls_cipher, classify_tls_version, tls12_key_exchange)

log = logging.getLogger(__name__)

SOURCE = "tls-scan"
DEFAULT_PORT = 443
LEGACY_SECLEVEL = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"
TLS13_SUITES = (
    "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256",
)
TLS12_EC_GROUPS = ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448")
QUICK_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "DHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES256-SHA", "ECDHE-RSA-AES128-SHA", "DHE-RSA-AES128-GCM-SHA256",
    "AES256-GCM-SHA384", "AES128-GCM-SHA256", "AES256-SHA", "AES128-SHA",
    "DES-CBC3-SHA", "RC4-SHA", "NULL-SHA",
)
VERSIONS = (("TLSv1", "-tls1"), ("TLSv1.1", "-tls1_1"), ("TLSv1.2", "-tls1_2"), ("TLSv1.3", "-tls1_3"))
CLIENT_ERROR_MARKERS = (
    "Call to SSL_CONF_cmd", "no protocols available", "no ciphers available",
    "unknown option", "Error setting cipher", "No such file", "command not found",
)


@dataclass(frozen=True)
class Target:
    host: str
    port: int = DEFAULT_PORT
    sni: Optional[str] = None
    starttls: Optional[str] = None

    @property
    def label(self) -> str:
        return "%s:%d" % (self.host, self.port)

    @property
    def connect(self) -> str:
        return "[%s]:%d" % (self.host, self.port) if ":" in self.host else self.label


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_target(spec: str, default_port: int = DEFAULT_PORT) -> Target:
    """Parse 'host[:port] [sni=name] [starttls=smtp]' (IPv6 as '[addr]:port')."""
    parts = spec.split()
    if not parts:
        raise ValueError("empty target")
    hostport, opts = parts[0], parts[1:]
    hostport = re.sub(r"^[a-z]+://", "", hostport).rstrip("/")
    m6 = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", hostport)
    if m6:
        host, port = m6.group(1), int(m6.group(2) or default_port)
    elif hostport.count(":") == 1:
        host, port_s = hostport.split(":")
        port = int(port_s)
    else:
        host, port = hostport, default_port
    if not host or not (0 < port < 65536):
        raise ValueError("invalid target: %r" % spec)
    if host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9.\-_:]+", host):
        raise ValueError("invalid host: %r" % host)
    kv = dict(o.split("=", 1) for o in opts if "=" in o)
    sni = kv.get("sni") or (None if _is_ip(host) else host)
    starttls = kv.get("starttls")
    if starttls and not re.fullmatch(r"[a-z0-9\-]+", starttls):
        raise ValueError("invalid starttls protocol: %r" % starttls)
    return Target(host=host, port=port, sni=sni, starttls=starttls)


@dataclass(frozen=True)
class Probe:
    ok: bool
    reachable: bool
    client_error: bool
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    group: Optional[str] = None
    temp_key: Optional[str] = None
    temp_key_bits: Optional[int] = None
    output: str = ""


def parse_s_client(output: str, returncode: int = 0) -> Probe:
    client_error = returncode == shell.RC_NOT_FOUND or any(m in output for m in CLIENT_ERROR_MARKERS)
    reachable = "CONNECTED(" in output
    m = re.search(r"New, (\S+), Cipher is (\S+)", output)
    protocol = cipher = None
    if m and m.group(2) != "(NONE)":
        protocol, cipher = m.group(1), m.group(2)
    group = None
    g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", output)
    if g:
        group = g.group(1)
    temp_key = temp_bits = None
    t = re.search(r"(?:Server|Peer) Temp Key:\s*([^\n]+)", output)
    if t:
        parts = [p.strip() for p in t.group(1).split(",")]
        bits = re.search(r"(\d+) bits", t.group(1))
        temp_bits = int(bits.group(1)) if bits else None
        if parts[0] in ("ECDH",) and len(parts) > 1:
            temp_key = parts[1]
        else:
            temp_key = parts[0]
        group = group or (temp_key if temp_key not in ("DH",) else None)
    return Probe(ok=bool(cipher), reachable=reachable, client_error=client_error and not cipher,
                 protocol=protocol, cipher=cipher, group=group, temp_key=temp_key,
                 temp_key_bits=temp_bits, output=output)


def run_probe(target: Target, args: Sequence[str], timeout: float, showcerts: bool = False) -> Probe:
    cmd = ["openssl", "s_client", "-connect", target.connect]
    cmd += ["-servername", target.sni] if target.sni else ["-noservername"]
    if target.starttls:
        cmd += ["-starttls", target.starttls]
    if showcerts:
        cmd.append("-showcerts")
    cmd += list(args)
    res = shell.run(cmd, timeout=timeout, stdin="")
    return parse_s_client(res.output, res.returncode)


@lru_cache(maxsize=1)
def local_groups() -> Tuple[str, ...]:
    res = shell.run(["openssl", "list", "-tls-groups"])
    if not res.ok:
        return ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448",
                "ffdhe2048", "ffdhe3072", "ffdhe4096")
    return tuple(g for g in res.stdout.strip().split(":") if g and "SM2" not in g)


@lru_cache(maxsize=1)
def local_tls12_ciphers() -> Tuple[str, ...]:
    res = shell.run(["openssl", "ciphers", "-s", "-tls1_2", LEGACY_SECLEVEL])
    names = res.stdout.strip().split(":") if res.ok else []
    return tuple(n for n in names if n and not n.startswith("TLS_"))


def local_openssl_version() -> str:
    res = shell.run(["openssl", "version"])
    return res.stdout.strip() if res.ok else "unknown"


class _Scan:
    """One endpoint scan. Collects probe results then derives findings."""

    def __init__(self, target: Target, pool: ThreadPoolExecutor, timeout: float, quick: bool):
        self.t = target
        self.pool = pool
        self.timeout = timeout
        self.quick = quick

    def _many(self, jobs: Dict[str, List[str]]) -> Dict[str, Probe]:
        futures = {k: self.pool.submit(run_probe, self.t, a, self.timeout) for k, a in jobs.items()}
        return {k: f.result() for k, f in futures.items()}

    def run(self) -> Tuple[List[Finding], Dict, List[str]]:
        all_groups = ":".join(local_groups())
        version_jobs = {}
        for name, flag in VERSIONS:
            extra = ["-groups", all_groups] if name == "TLSv1.3" else ["-cipher", LEGACY_SECLEVEL]
            version_jobs[name] = [flag] + extra
        versions = self._many(version_jobs)
        if not any(p.reachable for p in versions.values()):
            return [], {"reachable": False}, ["%s: unreachable or not speaking TLS" % self.t.label]

        accepted = [v for v, p in versions.items() if p.ok]
        untestable = [v for v, p in versions.items() if p.client_error]
        raw: Dict = {"reachable": True, "versions": accepted, "untestable_versions": untestable,
                     "local_openssl": local_openssl_version()}
        findings = [self._f(PROTOCOL_VERSION, v, classify_tls_version(v), "accepted") for v in accepted]

        if "TLSv1.3" in accepted:
            findings += self._tls13(raw)
        else:
            findings.append(self._f(PROTOCOL_VERSION, "TLSv1.3 not enabled", Status.NOT_APPROVED,
                                    "guidance step 2: move TLS services to TLS 1.3"))
        if "TLSv1.2" in accepted:
            findings += self._tls12(raw)
        findings += self._cert_chain(raw)
        findings += self._kex_gap(findings, raw)
        return findings, raw, []

    def _f(self, usage: str, alg: str, status: Status, detail: str = "") -> Finding:
        return Finding(self.t.host, "tls:%d" % self.t.port, "TLS", usage, alg, status, detail, SOURCE)

    def _tls13(self, raw: Dict) -> List[Finding]:
        group_jobs = {g: ["-tls1_3", "-groups", g] for g in local_groups()}
        suite_jobs = {s: ["-tls1_3", "-ciphersuites", s] for s in TLS13_SUITES}
        groups = self._many(group_jobs)
        suites = self._many(suite_jobs)
        ok_groups = [g for g, p in groups.items() if p.ok]
        ok_suites = [s for s, p in suites.items() if p.ok]
        raw["tls13_groups"] = ok_groups
        raw["tls13_suites"] = ok_suites
        out = [self._f(KEY_ESTABLISHMENT, g, classify_group(g), "TLS 1.3 group accepted") for g in ok_groups]
        out += [self._f(CIPHER, s, classify_tls_cipher(s), "TLS 1.3 suite accepted") for s in ok_suites]
        return out

    def _tls12(self, raw: Dict) -> List[Finding]:
        local = set(local_tls12_ciphers())
        candidates = [c for c in (QUICK_TLS12_CIPHERS if self.quick else sorted(local)) if c in local]
        probes = self._many({c: ["-tls1_2", "-cipher", c + ":@SECLEVEL=0"] for c in candidates})
        ok = {c: p for c, p in probes.items() if p.ok}
        raw["tls12_ciphers"] = sorted(ok)
        raw["tls12_untestable"] = sorted(c for c in QUICK_TLS12_CIPHERS if c not in local)
        out = [self._f(CIPHER, c, classify_tls_cipher(c), "TLS 1.2 cipher accepted") for c in sorted(ok)]
        kx = {tls12_key_exchange(c) for c in ok}
        for c, p in ok.items():
            if tls12_key_exchange(c) == "DHE" and p.temp_key_bits:
                out.append(self._f(KEY_ESTABLISHMENT, "DHE-%d" % p.temp_key_bits,
                                   classify_dh_bits(p.temp_key_bits), "TLS 1.2 finite-field DH"))
                break
        if "RSA" in kx:
            out.append(self._f(KEY_ESTABLISHMENT, "RSA key transport", Status.NOT_APPROVED,
                               "TLS 1.2 static-RSA suites accepted (no forward secrecy)"))
        if "ECDHE" in kx:
            probes = self._many({g: ["-tls1_2", "-cipher", "ECDHE:@SECLEVEL=0", "-groups", g]
                                 for g in TLS12_EC_GROUPS if g in local_groups()})
            ok_groups = [g for g, p in probes.items() if p.ok]
            raw["tls12_groups"] = ok_groups
            out += [self._f(KEY_ESTABLISHMENT, g, classify_group(g), "TLS 1.2 ECDHE group accepted")
                    for g in ok_groups]
        return out

    def _cert_chain(self, raw: Dict) -> List[Finding]:
        probe = run_probe(self.t, [], self.timeout, showcerts=True)
        pems = split_pem_chain(probe.output)
        raw["default_negotiation"] = {"protocol": probe.protocol, "cipher": probe.cipher,
                                      "group": probe.group}
        raw["chain_length"] = len(pems)
        return analyze_chain(pems, self.t.host, "tls:%d" % self.t.port, SOURCE)

    def _kex_gap(self, findings: List[Finding], raw: Dict) -> List[Finding]:
        kex = [f for f in findings if f.usage == KEY_ESTABLISHMENT]
        pq = [f for f in kex if f.status in QUANTUM_RESISTANT]
        raw["pqc_key_exchange"] = [f.algorithm for f in pq]
        if pq:
            return []
        best = Status.CNSA1 if any(f.status == Status.CNSA1 for f in kex) else Status.NOT_APPROVED
        return [self._f(KEY_ESTABLISHMENT, "no ML-KEM key exchange", best,
                        "no post-quantum group accepted; enable SecP384r1MLKEM1024 / MLKEM1024 "
                        "(OpenSSL >= 3.5) where clients support it")]


def scan_target(target: Target, workers: int = 8, timeout: float = 10.0, quick: bool = False) -> ScanResult:
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        findings, raw, errors = _Scan(target, pool, timeout, quick).run()
    return ScanResult(kind=SOURCE, findings=tuple(findings), raw={target.label: raw}, errors=tuple(errors))
