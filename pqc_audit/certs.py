"""X.509 certificate analysis via the openssl CLI (works with OpenSSL 1.1 - 4.x)."""
from __future__ import annotations

import datetime as _dt
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from . import shell
from .models import CERTIFICATE, SIGNATURE, Finding
from .policy import Status, classify_public_key, classify_signature_alg

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)
CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der", ".cert")
EXPIRY_WARN_DAYS = 30


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    key_alg: str
    key_bits: Optional[int]
    curve: Optional[str]
    sig_alg: str
    not_after: str
    is_ca: bool

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    @property
    def key_label(self) -> str:
        if self.key_alg == "rsa":
            return "RSA-%s" % (self.key_bits or "?")
        if self.key_alg == "ec":
            return "ECDSA %s" % (self.curve or "%s-bit" % self.key_bits)
        if self.key_alg == "dsa":
            return "DSA-%s" % (self.key_bits or "?")
        return self.key_alg.upper()

    @property
    def key_status(self) -> Status:
        return classify_public_key(self.key_alg, self.key_bits, self.curve)

    @property
    def sig_status(self) -> Status:
        return classify_signature_alg(self.sig_alg)

    def days_left(self, now: Optional[_dt.datetime] = None) -> Optional[int]:
        parsed = parse_openssl_date(self.not_after)
        if parsed is None:
            return None
        now = now or _dt.datetime.now(_dt.timezone.utc)
        return (parsed - now).days


def parse_openssl_date(value: str) -> Optional[_dt.datetime]:
    text = " ".join(value.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return _dt.datetime.strptime(text, fmt).replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    return None


_KEY_ALG_MAP = {
    "rsaencryption": "rsa", "rsassapss": "rsa", "rsassa-pss": "rsa",
    "id-ecpublickey": "ec", "dsaencryption": "dsa", "dsa": "dsa",
    "ed25519": "ed25519", "ed448": "ed448",
}


def _first(pattern: str, text: str) -> Optional[str]:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else None


def parse_x509_text(text: str) -> CertInfo:
    """Parse `openssl x509 -noout -text` output."""
    raw_alg = _first(r"Public Key Algorithm:\s*(\S+)", text) or "unknown"
    key_alg = _KEY_ALG_MAP.get(raw_alg.lower(), raw_alg.lower())
    bits_str = _first(r"Public-Key:\s*\((\d+) bit", text)
    curve = _first(r"NIST CURVE:\s*(\S+)", text) or _first(r"ASN1 OID:\s*(\S+)", text)
    return CertInfo(
        subject=_first(r"^\s*Subject:\s*(.*)$", text) or "",
        issuer=_first(r"^\s*Issuer:\s*(.*)$", text) or "",
        key_alg=key_alg,
        key_bits=int(bits_str) if bits_str else None,
        curve=curve,
        sig_alg=_first(r"Signature Algorithm:\s*(\S+)", text) or "unknown",
        not_after=_first(r"Not After\s*:\s*(.*)$", text) or "",
        is_ca=bool(re.search(r"CA:TRUE", text)),
    )


def split_pem_chain(text: str) -> List[str]:
    return PEM_RE.findall(text)


def inspect_pem(pem: str) -> Optional[CertInfo]:
    res = shell.run(["openssl", "x509", "-noout", "-text"], stdin=pem)
    if not res.ok:
        return None
    return parse_x509_text(res.stdout)


def read_cert_file(path: str) -> Tuple[List[str], Optional[str]]:
    """Return (pem_blocks, error). DER files are converted with openssl."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return [], "%s: %s" % (path, exc.strerror)
    text = data.decode("utf-8", errors="ignore")
    blocks = split_pem_chain(text)
    if blocks:
        return blocks, None
    if "PRIVATE KEY" in text:
        return [], None  # never touch private keys
    res = shell.run(["openssl", "x509", "-inform", "DER", "-outform", "PEM", "-in", path])
    if res.ok and "BEGIN CERTIFICATE" in res.stdout:
        return split_pem_chain(res.stdout), None
    return [], None


def cert_findings(info: CertInfo, host: str, component: str, source: str,
                  position: str = "") -> List[Finding]:
    role = "CA" if info.is_ca else "end-entity"
    if position:
        role = "%s %s" % (position, role)
    days = info.days_left()
    expiry = ""
    if days is not None:
        expiry = "; EXPIRED" if days < 0 else ("; expires in %dd" % days if days < EXPIRY_WARN_DAYS else "")
    detail = "%s subject=%s issuer=%s notAfter=%s%s" % (
        role, info.subject, info.issuer, info.not_after, expiry)
    return [
        Finding(host, component, "PKI", CERTIFICATE, info.key_label, info.key_status, detail, source),
        Finding(host, component, "PKI", SIGNATURE, info.sig_alg, info.sig_status, detail, source),
    ]


def analyze_chain(pems: Sequence[str], host: str, component: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, pem in enumerate(pems):
        info = inspect_pem(pem)
        if info is None:
            continue
        position = "leaf" if idx == 0 else "chain[%d]" % idx
        findings.extend(cert_findings(info, host, component, source, position))
    return findings


def analyze_file(path: str, host: str, source: str) -> Tuple[List[Finding], List[str]]:
    pems, err = read_cert_file(path)
    if err:
        return [], [err]
    return analyze_chain(pems, host, "cert:%s" % path, source), []


def iter_cert_files(paths: Iterable[str]) -> Iterable[str]:
    for path in paths:
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for name in sorted(files):
                    if name.lower().endswith(CERT_SUFFIXES):
                        yield os.path.join(root, name)
        elif os.path.isfile(path):
            yield path


def summarize_trust_store(bundle_path: str, host: str, source: str) -> Tuple[List[Finding], List[str]]:
    """Roll a CA bundle up into one finding per root key type (step 3: roots of trust)."""
    pems, err = read_cert_file(bundle_path)
    if err:
        return [], [err]
    infos = [i for i in (inspect_pem(p) for p in pems) if i is not None]
    counts = Counter((i.key_label, i.key_status) for i in infos)
    sig_counts = Counter(i.sig_alg for i in infos)
    component = "truststore:%s" % bundle_path
    findings = [
        Finding(host, component, "PKI", CERTIFICATE, "%s roots" % label, status,
                "%d trusted root(s) of %d in bundle" % (count, len(infos)), source)
        for (label, status), count in sorted(counts.items())
    ]
    pq_roots = sum(1 for i in infos if i.key_status in (Status.CNSA2, Status.PQ_TRANSITIONAL))
    if infos and pq_roots == 0:
        sig_summary = ", ".join("%s x%d" % kv for kv in sig_counts.most_common(3))
        findings.append(Finding(
            host, component, "PKI", CERTIFICATE, "no PQC roots present", Status.NOT_APPROVED,
            "trust store has no ML-DSA roots yet (top signature algs: %s)" % sig_summary, source))
    return findings, []
