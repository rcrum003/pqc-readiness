"""Local OpenSSH server configuration: effective algorithms, host keys, authorized keys."""
from __future__ import annotations

import glob
import os
import pwd
from typing import Dict, List, Tuple

from .. import shell
from ..models import SIGNATURE, Finding
from ..ssh_probe import KexInit, classify_ssh_key, kexinit_findings, parse_keygen_fingerprints

SOURCE = "host-collect"
SSHD_CANDIDATES = ("/usr/sbin/sshd", "/usr/local/sbin/sshd", "sshd")


def parse_sshd_t(text: str) -> Dict[str, List[str]]:
    """Parse `sshd -T` into {keyword: [values...]} (repeatable keywords accumulate)."""
    out: Dict[str, List[str]] = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out.setdefault(parts[0].lower(), []).append(parts[1])
    return out


def _csv(cfg: Dict[str, List[str]], key: str) -> Tuple[str, ...]:
    vals = cfg.get(key, [])
    return tuple(x for x in vals[0].split(",") if x) if vals else ()


def config_findings(host: str, cfg: Dict[str, List[str]]) -> List[Finding]:
    kex = KexInit(
        kex=_csv(cfg, "kexalgorithms"),
        hostkey=_csv(cfg, "hostkeyalgorithms"),
        enc_c2s=_csv(cfg, "ciphers"), enc_s2c=_csv(cfg, "ciphers"),
        mac_c2s=_csv(cfg, "macs"), mac_s2c=_csv(cfg, "macs"),
    )
    findings = kexinit_findings(host, 22, kex, SOURCE, component="sshd_config")
    return [Finding(f.host, f.component, f.protocol, f.usage, f.algorithm, f.status,
                    f.detail.replace("offered", "configured"), f.source) for f in findings]


def key_file_findings(host: str, paths: List[str], component: str, detail: str) -> List[Finding]:
    findings: List[Finding] = []
    for path in paths:
        # Refuse symlinks: a user could point ~/.ssh/authorized_keys at a root-only file.
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        res = shell.run(["ssh-keygen", "-lf", path])
        for bits, key_type, comment in parse_keygen_fingerprints(res.stdout):
            label, status = classify_ssh_key(bits, key_type)
            note = detail if not comment else "%s (%s)" % (detail, comment)
            findings.append(Finding(host, component, "SSH", SIGNATURE, label, status,
                                    "%s: %s" % (note, path), SOURCE))
    return findings


DEFAULT_AUTH_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")


def authorized_key_paths(base: str, patterns: List[str]) -> List[str]:
    """Expand AuthorizedKeysFile (%h, %u, %%) for every local account with a home dir."""
    if base:  # inspecting a mounted image: no passwd lookup, fall back to the usual homes
        homes = [(os.path.basename(h), h[len(base):]) for h in glob.glob(base + "/home/*")]
        homes.append(("root", "/root"))
    else:
        homes = [(pw.pw_name, pw.pw_dir) for pw in pwd.getpwall() if pw.pw_dir not in ("", "/")]
    paths = set()
    for user, home in homes:
        for pat in patterns:
            if pat.lower() == "none":
                continue
            expanded = pat.replace("%%", "\0").replace("%h", home).replace("%u", user).replace("\0", "%")
            full = expanded if expanded.startswith("/") else os.path.join(home, expanded)
            paths.add(base + full)
    return sorted(p for p in paths if os.path.lexists(p))


def find_sshd() -> str:
    for cand in SSHD_CANDIDATES:
        if os.path.isabs(cand) and os.access(cand, os.X_OK):
            return cand
        if not os.path.isabs(cand) and shell.have(cand):
            return cand
    return ""


def collect_sshd(host: str, root: str = "/") -> Tuple[List[Finding], Dict, List[str]]:
    base = root.rstrip("/")
    errors: List[str] = []
    raw: Dict = {}
    findings: List[Finding] = []
    sshd = find_sshd() if root == "/" else ""
    cfg: Dict[str, List[str]] = {}
    if sshd:
        res = shell.run([sshd, "-T"], timeout=10)
        if res.ok:
            cfg = parse_sshd_t(res.stdout)
            findings += config_findings(host, cfg)
            raw["kexalgorithms"] = list(_csv(cfg, "kexalgorithms"))
        else:
            errors.append("sshd -T failed (run collector with sudo): %s" % res.stderr.strip()[:200])
    hostkeys = [base + p + ".pub" for p in cfg.get("hostkey", [])] or \
        sorted(glob.glob(base + "/etc/ssh/ssh_host_*_key.pub"))
    findings += key_file_findings(host, hostkeys, "sshd_hostkeys", "host key")
    patterns = cfg.get("authorizedkeysfile", [" ".join(DEFAULT_AUTH_FILES)])[0].split()
    auth_files = authorized_key_paths(base, patterns)
    symlinked = [p for p in auth_files if os.path.islink(p)]
    if symlinked:
        errors.append("skipped symlinked authorized_keys (inspect manually): %s" % ", ".join(symlinked))
    findings += key_file_findings(host, auth_files, "authorized_keys", "user key")
    raw["hostkey_files"] = hostkeys
    raw["authorized_keys_files"] = auth_files
    if not sshd and root == "/":
        raw["sshd"] = "not installed"
    return findings, raw, errors

