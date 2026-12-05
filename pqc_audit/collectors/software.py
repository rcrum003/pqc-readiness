"""Crypto-relevant software inventory (guidance steps 1 and 5: make/model/patch level)."""
from __future__ import annotations

import re
from typing import Callable, List, Optional, Tuple

from .. import shell
from ..models import Product

Version = Tuple[int, ...]


def _ver(text: str, pattern: str) -> Tuple[Optional[str], Optional[Version]]:
    m = re.search(pattern, text)
    if not m:
        return None, None
    raw = m.group(1)
    nums = tuple(int(x) for x in re.findall(r"\d+", raw)[:3])
    return raw, nums


def openssl_product(host: str, text: str) -> Optional[Product]:
    raw, ver = _ver(text, r"OpenSSL (\d+\.\d+\.\d+\S*)")
    if raw is None or ver is None:
        return None
    if ver >= (3, 5):
        return Product(host, "OpenSSL", raw, True, "ML-KEM / ML-DSA / SLH-DSA built in (>= 3.5)")
    return Product(host, "OpenSSL", raw, False, "no ML-KEM; upgrade to OpenSSL >= 3.5 (or OQS provider)")


def openssh_client_product(host: str, text: str) -> Optional[Product]:
    raw, ver = _ver(text, r"OpenSSH_(\d+\.\d+[\w.]*)")
    if raw is None or ver is None:
        return None
    if ver >= (9, 9):
        return Product(host, "OpenSSH", raw, True, "mlkem768x25519-sha256 supported")
    if ver >= (8, 5):
        return Product(host, "OpenSSH", raw, True, "sntrup761x25519 only (>= 8.5); >= 9.9 adds ML-KEM")
    return Product(host, "OpenSSH", raw, False, "no PQ KEX; upgrade to >= 9.9")


def nginx_product(host: str, text: str) -> Optional[Product]:
    raw, _ = _ver(text, r"nginx/(\d+\.\d+\.\d+)")
    if raw is None:
        return None
    lib_raw, lib = _ver(text, r"built with OpenSSL (\d+\.\d+\.\d+\S*)")
    running = re.search(r"running with OpenSSL (\d+\.\d+\.\d+)", text)
    if running:
        lib_raw, lib = _ver(running.group(0), r"OpenSSL (\d+\.\d+\.\d+)")
    capable = None if lib is None else lib >= (3, 5)
    note = "linked OpenSSL %s" % (lib_raw or "unknown")
    return Product(host, "nginx", raw, capable, note + ("" if capable else "; needs OpenSSL >= 3.5 for ML-KEM"))


def apache_product(host: str, text: str) -> Optional[Product]:
    raw, _ = _ver(text, r"Apache/(\d+\.\d+\.\d+)")
    if raw is None:
        return None
    return Product(host, "Apache httpd", raw, None, "PQC depends on linked OpenSSL (see OpenSSL row)")


def haproxy_product(host: str, text: str) -> Optional[Product]:
    raw, _ = _ver(text, r"HAProxy version (\d+\.\d+\.\d+)")
    if raw is None:
        return None
    _lib_raw, lib = _ver(text, r"Running on: OpenSSL (\d+\.\d+\.\d+)")
    capable = None if lib is None else lib >= (3, 5)
    return Product(host, "HAProxy", raw, capable, "PQC depends on linked OpenSSL")


def strongswan_product(host: str, text: str) -> Optional[Product]:
    raw, ver = _ver(text, r"strongSwan[^\d]*(\d+\.\d+\.\d+)")
    if raw is None or ver is None:
        raw, ver = _ver(text, r"Libreswan[^\d]*(\d+\.\d+)")
        if raw is None or ver is None:
            return None
        return Product(host, "Libreswan", raw, None,
                       "verify ML-KEM / RFC 9370 support in this release with the vendor")
    if ver >= (6, 0):
        return Product(host, "strongSwan", raw, True, "ML-KEM via RFC 9370 additional key exchanges")
    return Product(host, "strongSwan", raw, False, "upgrade to strongSwan >= 6.0 for ML-KEM")


def wireguard_product(host: str, text: str) -> Optional[Product]:
    raw, _ = _ver(text, r"wireguard-tools v(\d+\.\d+\S*)")
    if raw is None:
        return None
    return Product(host, "WireGuard", raw, False, "Curve25519 only; use PresharedKey for PQ hardening")


def os_product(host: str, os_release: str, kernel: str) -> Optional[Product]:
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', os_release, re.MULTILINE)
    if not m:
        return None
    return Product(host, "Operating system", m.group(1), None, "kernel %s" % kernel.strip())


PROBES: List[Tuple[List[str], Callable[[str, str], Optional[Product]]]] = [
    (["openssl", "version"], openssl_product),
    (["ssh", "-V"], openssh_client_product),
    (["nginx", "-V"], nginx_product),
    (["apache2", "-v"], apache_product),
    (["httpd", "-v"], apache_product),
    (["haproxy", "-vv"], haproxy_product),
    (["ipsec", "--version"], strongswan_product),
    (["swanctl", "--version"], strongswan_product),
    (["wg", "--version"], wireguard_product),
]


def collect_software(host: str, root: str = "/") -> List[Product]:
    products: List[Product] = []
    seen = set()
    for cmd, parser in PROBES:
        if not shell.have(cmd[0]):
            continue
        res = shell.run(cmd, timeout=10)
        product = parser(host, res.output)
        if product and (product.name, product.version) not in seen:
            seen.add((product.name, product.version))
            products.append(product)
    try:
        with open(root.rstrip("/") + "/etc/os-release", encoding="utf-8") as fh:
            os_text = fh.read()
    except OSError:
        os_text = ""
    kernel = shell.run(["uname", "-sr"]).stdout
    osp = os_product(host, os_text, kernel)
    return ([osp] if osp else []) + products
