"""Code-signing trust (apt repository keys), on-disk certificates, and CA trust stores.

Covers guidance steps 3 and 4: roots of trust, certificates, and the keys that
verify software/firmware updates.
"""
from __future__ import annotations

import glob
import os
import tempfile
from typing import Dict, List, Optional, Tuple

from .. import shell
from ..certs import analyze_file, summarize_trust_store
from ..models import SIGNATURE, Finding
from ..policy import PGP_ALGOS, classify_pgp_key

SOURCE = "host-collect"
KEYRING_GLOBS = (
    "/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*.gpg", "/etc/apt/trusted.gpg.d/*.asc",
    "/etc/apt/keyrings/*", "/usr/share/keyrings/*.gpg", "/usr/share/keyrings/*.asc",
    "/etc/pki/rpm-gpg/RPM-GPG-KEY-*",
)
# *-removed-keys.gpg lists revoked keys apt no longer trusts; they are skipped.
TRUST_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                 "/etc/ssl/cert.pem")
CERT_GLOBS = ("/etc/letsencrypt/live/*/cert.pem", "/etc/letsencrypt/live/*/chain.pem",
              "/etc/pki/tls/certs/localhost.crt", "/etc/ssl/certs/ssl-cert-snakeoil.pem")


def parse_gpg_colons(text: str) -> List[Dict]:
    """Parse `gpg --with-colons` output into primary keys with their first uid."""
    keys: List[Dict] = []
    for line in text.splitlines():
        f = line.split(":")
        if f[0] == "pub" and len(f) > 4:
            curve = f[16] if len(f) > 16 and f[16] else None
            keys.append({"keyid": f[4], "validity": f[1], "bits": int(f[2]) if f[2].isdigit() else None,
                         "algo": int(f[3]) if f[3].isdigit() else -1, "curve": curve,
                         "expires": f[6], "uid": ""})
        elif f[0] == "uid" and keys and not keys[-1]["uid"] and len(f) > 9:
            keys[-1] = {**keys[-1], "uid": f[9]}
    return keys


def _key_label(key: Dict) -> str:
    alg = PGP_ALGOS.get(key["algo"], "algo%d" % key["algo"])
    if alg == "rsa" or alg == "dsa":
        return "%s-%s" % (alg.upper(), key["bits"])
    if key["curve"]:
        return "%s %s" % ("EdDSA" if alg in ("ed25519", "ed448") else alg.upper(), key["curve"])
    return alg.upper()


def keyring_findings(host: str, path: str, gpg_output: str) -> List[Finding]:
    out = []
    for key in parse_gpg_colons(gpg_output):
        status = classify_pgp_key(key["algo"], key["bits"], key["curve"])
        state = {"r": " [REVOKED - remove from keyring]", "e": " [EXPIRED - remove from keyring]"}.get(
            key["validity"], "")
        detail = "repo signing key %s %s (%s)%s" % (key["keyid"][-16:], key["uid"], os.path.basename(path), state)
        out.append(Finding(host, "keyring:%s" % path, "code-signing", SIGNATURE, _key_label(key),
                           status, detail, SOURCE))
    return out


def collect_keyrings(host: str, root: str = "/") -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    gpg = "gpg" if shell.have("gpg") else ("gpg2" if shell.have("gpg2") else None)
    files = sorted({p for g in KEYRING_GLOBS for p in glob.glob(base + g)
                    if os.path.isfile(p) and "removed-keys" not in os.path.basename(p)})
    if not files:
        return [], {"keyrings": []}, []
    if gpg is None:
        return [], {"keyrings": files}, ["gpg not installed: cannot inspect apt signing keys"]
    findings: List[Finding] = []
    with tempfile.TemporaryDirectory(prefix="pqc-audit-gnupg-") as home:
        for path in files:
            res = shell.run([gpg, "--homedir", home, "--batch", "--no-tty", "--with-colons",
                             "--show-keys", path], timeout=20)
            findings.extend(keyring_findings(host, path, res.stdout))
    return findings, {"keyrings": files}, []


def collect_certificates(host: str, root: str = "/", extra: Optional[List[str]] = None
                         ) -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    findings: List[Finding] = []
    errors: List[str] = []
    paths = sorted({p for g in CERT_GLOBS for p in glob.glob(base + g)} | set(extra or []))
    for path in paths:
        f, e = analyze_file(path, host, SOURCE)
        findings.extend(f)
        errors.extend(e)
    bundle = next((base + b for b in TRUST_BUNDLES if os.path.isfile(base + b)), None)
    if bundle:
        f, e = summarize_trust_store(bundle, host, SOURCE)
        findings.extend(f)
        errors.extend(e)
    return findings, {"certificate_files": paths, "trust_bundle": bundle}, errors
