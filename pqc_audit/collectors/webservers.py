"""TLS configuration in nginx / Apache httpd / HAProxy (guidance steps 2 and 5).

Reads the config files rather than the live socket, so it catches settings on
vhosts the network scan never reaches and flags library defaults left in place.
"""
from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Set, Tuple

from .. import shell
from ..certs import analyze_file, iter_cert_files
from ..models import CIPHER, KEY_ESTABLISHMENT, PROTOCOL_VERSION, Finding
from ..policy import Status, classify_group, classify_tls_cipher, classify_tls_version

SOURCE = "host-collect"
ALL_VERSIONS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
MAX_FILES = 2000


@dataclass(frozen=True)
class Directive:
    server: str    # nginx / apache / haproxy
    path: str
    kind: str      # protocols | ciphers | ciphersuites | groups | cert
    value: str


def _strip_comment(line: str) -> str:
    return re.sub(r"(^|\s)#.*$", "", line)


def _read_lines(path: str) -> List[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [_strip_comment(line) for line in fh.read().splitlines()]
    except OSError:
        return []


_INCLUDE_RE = re.compile(r"^\s*(?:include|Include|IncludeOptional)\s+\"?([^;\"]+?)\"?\s*;?\s*$")
# Main config file per server, and the directory relative includes resolve against.
ENTRY_POINTS = {
    "nginx": (("/etc/nginx/nginx.conf", "/etc/nginx"), ("/usr/local/etc/nginx/nginx.conf", "/usr/local/etc/nginx")),
    "apache": (("/etc/apache2/apache2.conf", "/etc/apache2"), ("/etc/httpd/conf/httpd.conf", "/etc/httpd"),
               ("/etc/apache2/httpd.conf", "/usr")),
    "haproxy": (("/etc/haproxy/haproxy.cfg", "/etc/haproxy"),),
}


def active_config_files(entry: str, server_root: str, base: str = "") -> List[str]:
    """Follow include directives from the main config so disabled/sample files are ignored."""
    seen: List[str] = []
    queue = [base + entry]
    while queue and len(seen) < MAX_FILES:
        path = queue.pop(0)
        if path in seen or not os.path.isfile(path):
            continue
        seen.append(path)
        for line in _read_lines(path):
            m = _INCLUDE_RE.match(line)
            if not m:
                continue
            pattern = m.group(1).strip()
            if not pattern.startswith("/"):
                pattern = os.path.join(server_root, pattern)
            target = base + pattern
            if os.path.isdir(target):  # Apache allows including a whole directory
                try:
                    matches = sorted(os.path.join(target, n) for n in os.listdir(target))
                except OSError:
                    matches = []
            else:
                matches = sorted(glob.glob(target))
            queue.extend(p for p in matches if os.path.isfile(p))
    return seen


# nginx ---------------------------------------------------------------------
_NGINX_RE = re.compile(
    r"^\s*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_certificate|ssl_conf_command)\s+([^;]+);")


def parse_nginx(paths: Iterable[str]) -> List[Directive]:
    out: List[Directive] = []
    for path in paths:
        for line in _read_lines(path):
            m = _NGINX_RE.match(line)
            if not m:
                continue
            name, value = m.group(1), m.group(2).strip().strip("\"'")
            if name == "ssl_conf_command":
                sub = value.split(None, 1)
                if len(sub) == 2 and sub[0].lower() in ("groups", "curves"):
                    out.append(Directive("nginx", path, "groups", sub[1]))
                elif len(sub) == 2 and sub[0].lower() == "ciphersuites":
                    out.append(Directive("nginx", path, "ciphersuites", sub[1]))
                continue
            kind = {"ssl_protocols": "protocols", "ssl_ciphers": "ciphers",
                    "ssl_ecdh_curve": "groups", "ssl_certificate": "cert"}[name]
            out.append(Directive("nginx", path, kind, value))
    return out


# Apache --------------------------------------------------------------------
_APACHE_RE = re.compile(
    r"^\s*(SSLProtocol|SSLCipherSuite|SSLOpenSSLConfCmd|SSLCertificateFile)\s+(.+?)\s*$", re.IGNORECASE)


def parse_apache(paths: Iterable[str]) -> List[Directive]:
    out: List[Directive] = []
    for path in paths:
        for line in _read_lines(path):
            m = _APACHE_RE.match(line)
            if not m:
                continue
            name, value = m.group(1).lower(), m.group(2).strip().strip("\"'")
            if name == "sslprotocol":
                out.append(Directive("apache", path, "protocols", value))
            elif name == "sslciphersuite":
                parts = value.split(None, 1)
                if len(parts) == 2 and parts[0].upper() == "TLSV1.3":
                    out.append(Directive("apache", path, "ciphersuites", parts[1]))
                elif len(parts) == 2 and parts[0].upper() in ("SSL", "TLSV1.2"):
                    out.append(Directive("apache", path, "ciphers", parts[1]))
                else:
                    out.append(Directive("apache", path, "ciphers", value))
            elif name == "sslopensslconfcmd":
                parts = value.split(None, 1)
                if len(parts) == 2 and parts[0].lower() in ("curves", "groups"):
                    out.append(Directive("apache", path, "groups", parts[1].strip("\"'")))
            elif name == "sslcertificatefile":
                out.append(Directive("apache", path, "cert", value))
    return out


# HAProxy -------------------------------------------------------------------
def parse_haproxy(paths: Iterable[str]) -> List[Directive]:
    out: List[Directive] = []
    keys = {"ssl-default-bind-ciphers": "ciphers", "ssl-default-bind-ciphersuites": "ciphersuites",
            "ssl-default-bind-curves": "groups"}
    for path in paths:
        for line in _read_lines(path):
            tokens = line.split()
            if not tokens:
                continue
            if tokens[0] in keys and len(tokens) > 1:
                out.append(Directive("haproxy", path, keys[tokens[0]], tokens[1]))
            for i, tok in enumerate(tokens[:-1]):
                if tok == "crt":
                    out.append(Directive("haproxy", path, "cert", tokens[i + 1]))
                elif tok == "ssl-min-ver":
                    idx = ALL_VERSIONS.index(tokens[i + 1]) if tokens[i + 1] in ALL_VERSIONS else 3
                    out.append(Directive("haproxy", path, "protocols", " ".join(ALL_VERSIONS[idx:])))
                elif tok == "curves":
                    out.append(Directive("haproxy", path, "groups", tokens[i + 1]))
    return out


# Interpretation -------------------------------------------------------------
def enabled_protocols(value: str) -> Set[str]:
    """Interpret nginx ('TLSv1.2 TLSv1.3') and Apache ('all -TLSv1 +TLSv1.3') syntax."""
    canon = {v.lower(): v for v in ALL_VERSIONS}
    enabled: Set[str] = set()
    for tok in value.split():
        sign = tok[0] if tok[0] in "+-" else ""
        name = tok.lstrip("+-").lower()
        names = set(ALL_VERSIONS[1:]) if name == "all" else ({canon[name]} if name in canon else set())
        enabled = enabled - names if sign == "-" else enabled | names
    return enabled


def expand_cipher_string(value: str) -> List[str]:
    """Expand an OpenSSL cipher string with the local library (same lib the server links)."""
    res = shell.run(["openssl", "ciphers", "-s", "-tls1_2", value + ":@SECLEVEL=0"])
    if res.ok and res.stdout.strip():
        return [c for c in res.stdout.strip().split(":") if c and not c.startswith("TLS_")]
    return [c for c in re.split(r"[:,\s]+", value)
            if c and not c.startswith(("!", "-", "+", "@")) and c.upper() not in ("HIGH", "MEDIUM", "DEFAULT", "ALL")]


def _split_list(value: str) -> List[str]:
    return [x for x in re.split(r"[:,\s]+", value) if x]


def cipher_list_findings(value: str, f) -> List[Finding]:
    """One finding per status for an expanded cipher string (keeps the inventory readable)."""
    by_status: Dict[Status, List[str]] = {}
    for c in expand_cipher_string(value):
        by_status.setdefault(classify_tls_cipher(c), []).append(c)
    out = []
    for st, names in sorted(by_status.items(), key=lambda kv: kv[0].value):
        label = names[0] if len(names) == 1 else "%d TLS 1.2 ciphers (%s%s)" % (
            len(names), ", ".join(names[:3]), ", ..." if len(names) > 3 else "")
        out.append(f(CIPHER, label, st, "configured: %s -> %s" % (value, ":".join(names))))
    return out


def directive_findings(host: str, d: Directive) -> List[Finding]:
    comp = "%s:%s" % (d.server, d.path)

    def f(usage: str, alg: str, st: Status, detail: str) -> Finding:
        return Finding(host, comp, "TLS", usage, alg, st, detail, SOURCE)

    if d.kind == "protocols":
        enabled = enabled_protocols(d.value)
        out = [f(PROTOCOL_VERSION, v, classify_tls_version(v), "configured") for v in sorted(enabled)]
        if "TLSv1.3" not in enabled:
            out.append(f(PROTOCOL_VERSION, "TLSv1.3 not enabled", Status.NOT_APPROVED, d.value))
        return out
    if d.kind == "ciphers":
        return cipher_list_findings(d.value, f)
    if d.kind == "ciphersuites":
        return [f(CIPHER, c, classify_tls_cipher(c), "configured TLS 1.3 suite") for c in _split_list(d.value)]
    if d.kind == "groups":
        groups = _split_list(d.value)
        if groups == ["auto"]:
            return [f(KEY_ESTABLISHMENT, "library default groups", Status.NOT_APPROVED,
                      "ssl_ecdh_curve auto: defaults include x25519/secp256r1")]
        return [f(KEY_ESTABLISHMENT, g.lstrip("?*"), classify_group(g.lstrip("?*")), "configured group")
                for g in groups]
    return []


def default_gap_findings(host: str, directives: Sequence[Directive]) -> List[Finding]:
    """Flag servers with TLS enabled but groups left at library defaults."""
    out: List[Finding] = []
    by_server: Dict[str, List[Directive]] = {}
    for d in directives:
        by_server.setdefault(d.server, []).append(d)
    for server, ds in sorted(by_server.items()):
        kinds = {d.kind for d in ds}
        if "cert" in kinds and "groups" not in kinds:
            out.append(Finding(host, "%s:(global)" % server, "TLS", KEY_ESTABLISHMENT,
                               "library default groups", Status.NOT_APPROVED,
                               "no explicit groups/curves set; OpenSSL defaults include x25519 and "
                               "secp256r1. Set them explicitly (guidance step 5)", SOURCE))
    return out


def _resolve(base: str, server: str, path: str) -> str:
    """Absolute config paths are under `base`; relative ones resolve against the server root."""
    if path.startswith("/"):
        return base + path
    for _entry, server_root in ENTRY_POINTS.get(server, ()):
        if os.path.isdir(base + server_root):
            return os.path.join(base + server_root, path)
    return os.path.join(base + "/etc", path)


def collect_webservers(host: str, root: str = "/") -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    directives: List[Directive] = []
    found: Dict[str, Dict[str, int]] = {}
    parsers = {"nginx": parse_nginx, "apache": parse_apache, "haproxy": parse_haproxy}
    for server, entries in ENTRY_POINTS.items():
        files: List[str] = []
        for entry, server_root in entries:
            files += [f for f in active_config_files(entry, server_root, base) if f not in files]
        if files:
            ds = parsers[server](files)
            found[server] = {"files": len(files), "tls_directives": len(ds)}
            directives.extend(ds)
    findings: List[Finding] = []
    for d in directives:
        findings.extend(directive_findings(host, d))
    findings.extend(default_gap_findings(host, directives))
    errors: List[str] = []
    cert_paths = sorted({(d.server, d.value) for d in directives if d.kind == "cert" and "$" not in d.value})
    for server, path in cert_paths:
        full = _resolve(base, server, path)
        targets = list(iter_cert_files([full])) if os.path.isdir(full) else [full]  # HAProxy `crt <dir>`
        for target in targets:
            cert_f, errs = analyze_file(target, host, SOURCE)
            findings.extend(cert_f)
            errors.extend(errs)
    return findings, {"tls_directives": found, "certificate_files": [p for _s, p in cert_paths]}, errors
