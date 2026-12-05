"""Active SSH scanner: reads the server's KEXINIT (no authentication attempted).

Pure-stdlib: connects, exchanges identification strings, parses the server's
SSH_MSG_KEXINIT name-lists, then disconnects. Host-key sizes are read with
ssh-keyscan + ssh-keygen when available.
"""
from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from . import shell
from .models import CIPHER, KEY_ESTABLISHMENT, MAC, SIGNATURE, Finding, Product, ScanResult
from .policy import (QUANTUM_RESISTANT, SSH_PSEUDO_ALGS, Status, classify_public_key,
                     classify_ssh_cipher, classify_ssh_hostkey, classify_ssh_kex, classify_ssh_mac)

SOURCE = "ssh-scan"
CLIENT_BANNER = b"SSH-2.0-pqc_audit_1.0\r\n"
MSG_KEXINIT = 20
MAX_PACKET = 256 * 1024
KEXINIT_FIELDS = (
    "kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
    "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c",
)


@dataclass(frozen=True)
class KexInit:
    kex: Tuple[str, ...]
    hostkey: Tuple[str, ...]
    enc_c2s: Tuple[str, ...]
    enc_s2c: Tuple[str, ...]
    mac_c2s: Tuple[str, ...]
    mac_s2c: Tuple[str, ...]


def parse_kexinit(payload: bytes) -> KexInit:
    """Parse an SSH_MSG_KEXINIT payload (starting with the message byte)."""
    if not payload or payload[0] != MSG_KEXINIT:
        raise ValueError("not a KEXINIT message")
    offset = 17  # msg byte + 16-byte cookie
    lists: Dict[str, Tuple[str, ...]] = {}
    for name in KEXINIT_FIELDS:
        if offset + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (length,) = struct.unpack(">I", payload[offset:offset + 4])
        offset += 4
        value = payload[offset:offset + length].decode("ascii", errors="replace")
        offset += length
        lists[name] = tuple(x for x in value.split(",") if x)
    return KexInit(**{k: lists[k] for k in ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c")})


def split_ssh_stream(data: bytes) -> Tuple[Optional[str], Optional[bytes]]:
    """From raw bytes of one direction, return (banner, first binary packet payload)."""
    banner = None
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        if end < 0:
            return banner, None
        line = data[pos:end].rstrip(b"\r").decode("ascii", errors="replace")
        pos = end + 1
        if line.startswith("SSH-"):
            banner = line
            break
    if banner is None or pos + 5 > len(data):
        return banner, None
    (pkt_len,) = struct.unpack(">I", data[pos:pos + 4])
    if pkt_len > MAX_PACKET or pos + 4 + pkt_len > len(data):
        return banner, None
    pad = data[pos + 4]
    payload = data[pos + 5:pos + 4 + pkt_len - pad]
    return banner, payload


def read_kexinit(sock: socket.socket, buf: bytes = b"") -> Tuple[str, KexInit]:
    """Finish an SSH handshake read on an open socket; `buf` is anything already received."""
    while b"SSH-" not in buf or not buf.split(b"SSH-", 1)[1].count(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed before SSH banner")
        buf += chunk
        if len(buf) > 64 * 1024:
            raise ValueError("no SSH banner in first 64KB")
    sock.sendall(CLIENT_BANNER)
    while True:
        banner, payload = split_ssh_stream(buf)
        if payload is not None:
            return banner or "", parse_kexinit(payload)
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed before KEXINIT")
        buf += chunk
        if len(buf) > MAX_PACKET:
            raise ValueError("KEXINIT too large")


def fetch_kexinit(host: str, port: int = 22, timeout: float = 10.0) -> Tuple[str, KexInit]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        return read_kexinit(sock)


def openssh_version(banner: str) -> Optional[Tuple[int, int]]:
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
    return (int(m.group(1)), int(m.group(2))) if m else None


def openssh_product(host: str, banner: str) -> Optional[Product]:
    ver = openssh_version(banner)
    software = banner.split("-", 2)[-1] if banner.count("-") >= 2 else banner
    if ver is None:
        return Product(host, "SSH server", software, None, "non-OpenSSH; check vendor PQC roadmap")
    if ver >= (9, 9):
        return Product(host, "OpenSSH", software, True, "mlkem768x25519-sha256 available (>= 9.9)")
    if ver >= (8, 5):
        return Product(host, "OpenSSH", software, True,
                       "only sntrup761x25519 PQ KEX (>= 8.5); upgrade to >= 9.9 for ML-KEM")
    return Product(host, "OpenSSH", software, False, "no PQ key exchange; upgrade to OpenSSH >= 9.9")


def kexinit_findings(host: str, port: int, kex: KexInit, source: str = SOURCE,
                     component: Optional[str] = None) -> List[Finding]:
    comp = component or "ssh:%d" % port

    def mk(usage: str, names: Sequence[str], fn, detail: str) -> List[Finding]:
        return [Finding(host, comp, "SSH", usage, n, fn(n), detail, source)
                for n in names if n not in SSH_PSEUDO_ALGS]

    findings = mk(KEY_ESTABLISHMENT, kex.kex, classify_ssh_kex, "offered KEX")
    findings += mk(SIGNATURE, kex.hostkey, classify_ssh_hostkey, "offered host-key algorithm")
    ciphers = sorted(set(kex.enc_c2s) | set(kex.enc_s2c))
    findings += mk(CIPHER, ciphers, classify_ssh_cipher, "offered cipher")
    if not all(c.endswith("gcm@openssh.com") or c.startswith("chacha20") for c in ciphers):
        macs = sorted(set(kex.mac_c2s) | set(kex.mac_s2c))
        findings += mk(MAC, macs, classify_ssh_mac, "offered MAC")
    if not any(f.status in QUANTUM_RESISTANT for f in findings if f.usage == KEY_ESTABLISHMENT):
        findings.append(Finding(host, comp, "SSH", KEY_ESTABLISHMENT, "no PQ key exchange",
                                Status.NOT_APPROVED,
                                "enable mlkem768x25519-sha256 (OpenSSH >= 9.9)", source))
    return findings


_KEYGEN_RE = re.compile(r"^(\d+)\s+\S+\s+.*\((\w[\w-]*)\)\s*$")


def parse_keygen_fingerprints(text: str) -> List[Tuple[int, str, str]]:
    """Parse `ssh-keygen -lf` output -> [(bits, type, comment)]."""
    out = []
    for line in text.splitlines():
        m = _KEYGEN_RE.match(line.strip())
        if not m:
            continue
        parts = line.split(None, 2)
        comment = re.sub(r"\s*\(\w[\w-]*\)\s*$", "", parts[2]) if len(parts) > 2 else ""
        out.append((int(m.group(1)), m.group(2).upper(), comment))
    return out


def classify_ssh_key(bits: int, key_type: str) -> Tuple[str, Status]:
    t = key_type.upper()
    if t == "RSA":
        return "RSA-%d" % bits, classify_public_key("rsa", bits)
    if t in ("ECDSA", "ECDSA-SK"):
        curve = {256: "P-256", 384: "P-384", 521: "P-521"}.get(bits, "%d-bit" % bits)
        st = classify_public_key("ec", bits, curve if bits in (256, 384, 521) else None)
        return "ECDSA %s%s" % (curve, " (FIDO)" if t.endswith("SK") else ""), st
    if t in ("ED25519", "ED25519-SK"):
        return t, Status.NOT_APPROVED
    if t == "DSA":
        return "DSA-%d" % bits, Status.DEPRECATED
    return "%s-%d" % (t, bits), Status.UNKNOWN


def host_key_findings(host: str, port: int, timeout: float) -> List[Finding]:
    if not (shell.have("ssh-keyscan") and shell.have("ssh-keygen")):
        return []
    scan = shell.run(["ssh-keyscan", "-T", str(int(timeout)), "-p", str(port),
                      "-t", "rsa,ecdsa,ed25519", "--", host], timeout=timeout + 5)
    keys = "\n".join(ln for ln in scan.stdout.splitlines() if ln and not ln.startswith("#"))
    if not keys:
        return []
    fp = shell.run(["ssh-keygen", "-lf", "-"], stdin=keys + "\n")
    findings = []
    for bits, key_type, _comment in parse_keygen_fingerprints(fp.stdout):
        label, status = classify_ssh_key(bits, key_type)
        findings.append(Finding(host, "ssh:%d" % port, "SSH", SIGNATURE, "host key %s" % label,
                                status, "server host key", SOURCE))
    return findings


def scan_ssh(host: str, port: int = 22, timeout: float = 10.0, host_keys: bool = False) -> ScanResult:
    """Read the server KEXINIT over ONE unauthenticated connection.

    host_keys=True adds ssh-keyscan (up to 3 more pre-auth connections) to get key
    sizes. Hosts running fail2ban in aggressive mode may ban the scanner for that;
    on servers you manage, `collect` reads host keys locally instead.
    """
    label = "%s:%d" % (host, port)
    try:
        banner, kex = fetch_kexinit(host, port, timeout)
    except (OSError, ValueError, ConnectionError) as exc:
        return ScanResult(kind=SOURCE, errors=("%s: %s" % (label, exc),), raw={label: {"reachable": False}})
    return ssh_result(host, port, banner, kex, host_keys, timeout)


def ssh_result(host: str, port: int, banner: str, kex: KexInit, host_keys: bool = False,
               timeout: float = 10.0) -> ScanResult:
    """Build findings/products for one SSH endpoint from an already-read KEXINIT."""
    label = "%s:%d" % (host, port)
    findings = kexinit_findings(host, port, kex)
    if host_keys:
        findings += host_key_findings(host, port, timeout)
    product = openssh_product(host, banner)
    raw = {label: {"reachable": True, "banner": banner, "kex": list(kex.kex),
                   "hostkey": list(kex.hostkey), "ciphers": sorted(set(kex.enc_s2c)),
                   "macs": sorted(set(kex.mac_s2c))}}
    return ScanResult(kind=SOURCE, findings=tuple(findings),
                      products=(product,) if product else (), raw=raw)
