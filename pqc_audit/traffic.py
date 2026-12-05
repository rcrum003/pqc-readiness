"""Passive detection of weak / legacy cryptography in live traffic (guidance step 6).

Inputs:
  * pcap / pcapng captures (e.g. from tcpdump on a span port or the host itself)
  * Zeek ssl.log / ssh.log (TSV or JSON) for continuous monitoring

Output is aggregated per server endpoint and algorithm, with session counts and
sample clients, so it can drive remediation and verify that changes took effect.
"""
from __future__ import annotations

import gzip
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .certs import inspect_pem
from .models import CERTIFICATE, CIPHER, KEY_ESTABLISHMENT, MAC, PROTOCOL_VERSION, SIGNATURE, Finding, ScanResult
from .pcap import reassemble
from .policy import (QUANTUM_RESISTANT, SSH_PSEUDO_ALGS, Status, classify_dh_bits, classify_group,
                     classify_ssh_cipher, classify_ssh_hostkey, classify_ssh_kex, classify_ssh_mac,
                     classify_tls_cipher, classify_tls_version, tls12_key_exchange)
from .ssh_probe import parse_kexinit, split_ssh_stream
from .tls_wire import PARSE_ERRORS, handshake_messages, looks_like_tls, parse_client_hello, parse_server_flight

SOURCE = "traffic"
log = logging.getLogger(__name__)
SAMPLE_CLIENTS = 5


@dataclass(frozen=True)
class Observation:
    server: str
    port: int
    client: str
    protocol: str
    usage: str
    algorithm: str
    status: Status
    detail: str = ""


class Aggregator:
    """Roll observations up to (server, port, protocol, usage, algorithm)."""

    def __init__(self) -> None:
        self._counts: Dict[Tuple, int] = defaultdict(int)
        self._clients: Dict[Tuple, Set[str]] = defaultdict(set)
        self._meta: Dict[Tuple, Tuple[Status, str]] = {}

    def add(self, obs: Observation) -> None:
        key = (obs.server, obs.port, obs.protocol, obs.usage, obs.algorithm)
        self._counts[key] += 1
        if len(self._clients[key]) < SAMPLE_CLIENTS:
            self._clients[key].add(obs.client)
        self._meta.setdefault(key, (obs.status, obs.detail))

    def findings(self) -> List[Finding]:
        out = []
        for key in sorted(self._counts):
            server, port, protocol, usage, alg = key
            status, detail = self._meta[key]
            clients = ", ".join(sorted(self._clients[key]))
            text = "%d session(s) observed; clients e.g. %s%s" % (
                self._counts[key], clients, ("; " + detail) if detail else "")
            out.append(Finding(server, "traffic:%d" % port, protocol, usage, alg, status, text, SOURCE))
        return out


# --- TLS --------------------------------------------------------------------
def tls_observations(server: str, port: int, client: str, c2s: bytes, s2c: bytes) -> List[Observation]:
    out: List[Observation] = []

    def ob(usage: str, alg: str, st: Status, detail: str = "") -> None:
        out.append(Observation(server, port, client, "TLS", usage, alg, st, detail))

    if looks_like_tls(c2s):
        hellos = [b for t, b in handshake_messages(c2s) if t == 1]
        try:
            ch = parse_client_hello(hellos[0]) if hellos else None
        except PARSE_ERRORS:
            ch = None
        if ch is not None:
            if ch.groups and not any(classify_group(g) in QUANTUM_RESISTANT for g in ch.groups):
                out.append(Observation(client, port, server, "TLS", KEY_ESTABLISHMENT,
                                       "client offers no PQC group", Status.NOT_APPROVED,
                                       "client-side; offered %s" % ",".join(ch.groups[:6])))
    if not looks_like_tls(s2c):
        return out
    try:
        sh = parse_server_flight(handshake_messages(s2c))
    except PARSE_ERRORS:
        return out
    if sh is None:
        return out
    ob(PROTOCOL_VERSION, sh.version, classify_tls_version(sh.version))
    ob(CIPHER, sh.cipher, classify_tls_cipher(sh.cipher))
    if sh.group:
        ob(KEY_ESTABLISHMENT, sh.group, classify_group(sh.group), "negotiated")
    elif sh.dh_bits:
        ob(KEY_ESTABLISHMENT, "DHE-%d" % sh.dh_bits, classify_dh_bits(sh.dh_bits), "negotiated")
    elif tls12_key_exchange(sh.cipher) == "RSA":
        ob(KEY_ESTABLISHMENT, "RSA key transport", Status.NOT_APPROVED, "no forward secrecy")
    if sh.leaf_pem:
        info = inspect_pem(sh.leaf_pem)
        if info is not None:
            ob(CERTIFICATE, info.key_label, info.key_status, "server cert %s" % info.subject)
            ob(SIGNATURE, info.sig_alg, info.sig_status, "server cert %s" % info.subject)
    return out


# --- SSH --------------------------------------------------------------------
def _negotiate(client: Iterable[str], server: Iterable[str]) -> Optional[str]:
    server_set = set(server)
    return next((a for a in client if a in server_set and a not in SSH_PSEUDO_ALGS), None)


def ssh_observations(server: str, port: int, client: str, c2s: bytes, s2c: bytes) -> List[Observation]:
    _cb, cpay = split_ssh_stream(c2s)
    _sb, spay = split_ssh_stream(s2c)
    if cpay is None or spay is None:
        return []
    try:
        ck, sk = parse_kexinit(cpay), parse_kexinit(spay)
    except ValueError:
        return []
    out: List[Observation] = []
    picks = (
        (KEY_ESTABLISHMENT, _negotiate(ck.kex, sk.kex), classify_ssh_kex),
        (SIGNATURE, _negotiate(ck.hostkey, sk.hostkey), classify_ssh_hostkey),
        (CIPHER, _negotiate(ck.enc_c2s, sk.enc_c2s), classify_ssh_cipher),
    )
    for usage, alg, fn in picks:
        if alg:
            out.append(Observation(server, port, client, "SSH", usage, alg, fn(alg), "negotiated"))
    cipher = picks[2][1] or ""
    if cipher and not (cipher.endswith("gcm@openssh.com") or cipher.startswith("chacha20")):
        mac = _negotiate(ck.mac_c2s, sk.mac_c2s)
        if mac:
            out.append(Observation(server, port, client, "SSH", MAC, mac, classify_ssh_mac(mac), "negotiated"))
    return out


# --- pcap driver ------------------------------------------------------------
def _server_side(key: Tuple[str, int, str, int, int], bare_syn: Dict) -> bool:
    """True if `key` is the server->client direction."""
    src, sport, dst, dport, gen = key
    reverse = (dst, dport, src, sport, gen)
    if bare_syn.get(reverse):
        return True
    if bare_syn.get(key):
        return False
    return sport < dport


def analyze_pcap(path: str, agg: Aggregator) -> int:
    streams, bare_syn = reassemble(path)
    sessions = 0
    for key, s2c in streams.items():
        if not _server_side(key, bare_syn):
            continue
        server, sport, client, cport, gen = key
        c2s = streams.get((client, cport, server, sport, gen), b"")
        if looks_like_tls(s2c) or looks_like_tls(c2s):
            obs = tls_observations(server, sport, client, c2s, s2c)
        elif s2c.startswith(b"SSH-") or c2s.startswith(b"SSH-"):
            obs = ssh_observations(server, sport, client, c2s, s2c)
        else:
            continue
        sessions += 1
        for o in obs:
            agg.add(o)
    return sessions


# --- Zeek -------------------------------------------------------------------
def _open_text(path: str):
    with open(path, "rb") as fh:
        gz = fh.read(2) == b"\x1f\x8b"
    if gz:
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def iter_zeek(path: str) -> Iterable[Dict[str, str]]:
    fields: List[str] = []
    sep = "\t"
    with _open_text(path) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                try:
                    yield {k: str(v) for k, v in json.loads(line).items()}
                except ValueError:
                    continue
            elif line.startswith("#separator"):
                parts = line.split(" ", 1)
                sep = parts[1].encode().decode("unicode_escape") if len(parts) == 2 and parts[1] else "\t"
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            elif not line.startswith("#") and fields:
                yield dict(zip(fields, line.split(sep)))


def _zeek_version(v: str) -> str:
    mapping = {"TLSv10": "TLSv1", "TLSv11": "TLSv1.1", "TLSv12": "TLSv1.2", "TLSv13": "TLSv1.3",
               "SSLv3": "SSLv3"}
    return mapping.get(v, v)


def zeek_observations(rec: Dict[str, str]) -> List[Observation]:
    server, client = rec.get("id.resp_h", "?"), rec.get("id.orig_h", "?")
    try:
        port = int(rec.get("id.resp_p", "0"))
    except ValueError:
        port = 0
    out: List[Observation] = []

    def ob(proto: str, usage: str, alg: Optional[str], fn) -> None:
        if alg and alg not in ("-", "(empty)"):
            out.append(Observation(server, port, client, proto, usage, alg, fn(alg), "zeek"))

    if "cipher" in rec and ("version" in rec and rec.get("version", "").startswith(("TLS", "SSL"))):
        ob("TLS", PROTOCOL_VERSION, _zeek_version(rec.get("version", "")), classify_tls_version)
        ob("TLS", CIPHER, rec.get("cipher"), classify_tls_cipher)
        ob("TLS", KEY_ESTABLISHMENT, rec.get("curve"), classify_group)
    elif "kex_alg" in rec:
        ob("SSH", KEY_ESTABLISHMENT, rec.get("kex_alg"), classify_ssh_kex)
        ob("SSH", SIGNATURE, rec.get("host_key_alg"), classify_ssh_hostkey)
        ob("SSH", CIPHER, rec.get("cipher_alg"), classify_ssh_cipher)
        mac = rec.get("mac_alg")
        if mac and "gcm" not in rec.get("cipher_alg", "") and "chacha" not in rec.get("cipher_alg", ""):
            ob("SSH", MAC, mac, classify_ssh_mac)
    return out


def analyze_zeek(path: str, agg: Aggregator) -> int:
    count = 0
    for rec in iter_zeek(path):
        obs = zeek_observations(rec)
        if obs:
            count += 1
        for o in obs:
            agg.add(o)
    return count


def is_pcap(path: str) -> bool:
    with open(path, "rb") as fh:
        head = fh.read(4)
    return head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
                    b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


def detect(paths: Iterable[str], include_approved: bool = False) -> ScanResult:
    agg = Aggregator()
    raw: Dict[str, Dict] = {}
    errors: List[str] = []
    for path in paths:
        try:
            n = analyze_pcap(path, agg) if is_pcap(path) else analyze_zeek(path, agg)
            raw[path] = {"sessions": n}
            if n == 0:
                errors.append("%s: no TLS/SSH handshakes or Zeek ssl/ssh records found" % path)
        except (OSError, ValueError, EOFError) as exc:
            errors.append("%s: %s" % (path, exc))
        except Exception as exc:  # never lose other files' results to one bad input
            log.exception("detect failed on %s", path)
            errors.append("%s: unexpected parse failure: %r" % (path, exc))
    findings = agg.findings()
    if not include_approved:
        findings = [f for f in findings if f.status != Status.CNSA2]
    return ScanResult(kind=SOURCE, findings=tuple(findings), raw=raw, errors=tuple(errors))
