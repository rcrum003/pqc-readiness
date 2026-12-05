"""IPsec (strongSwan / Libreswan) proposals and WireGuard tunnels."""
from __future__ import annotations

import glob
import os
import re
from typing import Dict, List, Tuple

from ..models import CIPHER, KEY_ESTABLISHMENT, MAC, Finding
from ..policy import Status, classify_ike_token

SOURCE = "host-collect"
IPSEC_GLOBS = (
    "/etc/swanctl/swanctl.conf", "/etc/swanctl/conf.d/*.conf", "/etc/strongswan/swanctl/swanctl.conf",
    "/etc/strongswan/swanctl/conf.d/*.conf", "/etc/ipsec.conf", "/etc/ipsec.d/*.conf",
    "/etc/strongswan/ipsec.conf",
)
_PROPOSAL_RE = re.compile(
    r"(?:^|[\s{;])(proposals|esp_proposals|ah_proposals|ike|esp|phase2alg)\s*=\s*([^}\n]+)")
_USAGE = {"dh": KEY_ESTABLISHMENT, "encr": CIPHER, "integ": MAC}


def parse_proposals(text: str) -> List[Tuple[str, str]]:
    """Return [(keyword, proposal_string)] from swanctl/ipsec.conf text."""
    out = []
    for line in text.splitlines():
        line = re.sub(r"#.*$", "", line)
        for m in _PROPOSAL_RE.finditer(line):
            out.append((m.group(1), m.group(2).strip().strip("\"'")))
    return out


def proposal_findings(host: str, path: str, keyword: str, value: str) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for proposal in re.split(r"[,\s]+", value):
        if proposal.lower() == "default":
            findings.append(Finding(host, "ipsec:%s" % path, "IPsec", KEY_ESTABLISHMENT,
                                    "default proposals", Status.NOT_APPROVED,
                                    "%s=default includes non-CNSA groups (x25519/ecp256/modp2048)" % keyword,
                                    SOURCE))
            continue
        for token in re.split(r"[-;+]", proposal):
            parsed = classify_ike_token(token)
            if parsed is None:
                continue
            kind, name, status = parsed
            key = (kind, name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(host, "ipsec:%s" % path, "IPsec", _USAGE[kind], name, status,
                                    "%s = %s" % (keyword, value), SOURCE))
    return findings


def collect_ipsec(host: str, root: str = "/") -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    files = sorted({p for g in IPSEC_GLOBS for p in glob.glob(base + g)})
    findings: List[Finding] = []
    errors: List[str] = []
    configured = 0
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append("%s: %s (run collector with sudo)" % (path, exc.strerror))
            continue
        for keyword, value in parse_proposals(text):
            configured += 1
            findings.extend(proposal_findings(host, path, keyword, value))
        has_conn = re.search(r"^\s*(conn\s+\S+|connections\s*\{)", text, re.MULTILINE)
        if has_conn and not parse_proposals(text):
            findings.append(Finding(host, "ipsec:%s" % path, "IPsec", KEY_ESTABLISHMENT,
                                    "default proposals", Status.NOT_APPROVED,
                                    "connections defined without explicit proposals", SOURCE))
    return findings, {"ipsec_files": files, "proposal_lines": configured}, errors


def parse_wireguard(text: str) -> Tuple[int, int]:
    """Return (peer_count, peers_with_preshared_key). Never returns key material."""
    peers = 0
    psk = 0
    in_peer = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower() == "[peer]":
            peers += 1
            in_peer = True
        elif stripped.startswith("["):
            in_peer = False
        elif in_peer and re.match(r"(?i)presharedkey\s*=", stripped):
            psk += 1
    return peers, psk


def collect_wireguard(host: str, root: str = "/") -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    files = sorted(glob.glob(base + "/etc/wireguard/*.conf"))
    findings: List[Finding] = []
    errors: List[str] = []
    if os.path.isdir(base + "/etc/wireguard") and not files and not os.access(base + "/etc/wireguard", os.R_OK):
        errors.append("/etc/wireguard not readable (run collector with sudo)")
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                peers, psk = parse_wireguard(fh.read())
        except OSError as exc:
            errors.append("%s: %s" % (path, exc.strerror))
            continue
        all_psk = peers > 0 and psk == peers
        status = Status.PQ_TRANSITIONAL if all_psk else Status.NOT_APPROVED
        detail = "%d/%d peers use PresharedKey%s" % (
            psk, peers, " (symmetric PQ hardening)" if all_psk else "; add PSKs or move to a PQC VPN")
        findings.append(Finding(host, "wireguard:%s" % path, "WireGuard", KEY_ESTABLISHMENT,
                                "Curve25519 (Noise IK)", status, detail, SOURCE))
        findings.append(Finding(host, "wireguard:%s" % path, "WireGuard", CIPHER,
                                "ChaCha20-Poly1305", Status.NOT_APPROVED, "fixed by protocol", SOURCE))
    return findings, {"wireguard_files": files}, errors
