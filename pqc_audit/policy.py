"""CNSA 1.0 / CNSA 2.0 classification tables.

Maps algorithm names seen in TLS, SSH, IPsec, X.509 and OpenPGP to a Status,
following NSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956):

* CNSA 2.0 (target): ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512.
* CNSA 1.0 (interim): ECDH/ECDSA P-384 (P-521 accepted), RSA >= 3072,
  DH >= 3072, AES-256, SHA-384.
* Explicitly called out as not approved: DSA, curves other than P-384/P-521,
  EdDSA, deprecated DH groups (e.g. IKE 22-24), pairing-based crypto.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Iterable, Optional


class Status(str, Enum):
    CNSA2 = "cnsa2"                      # approved CNSA 2.0 (quantum resistant)
    CNSA1 = "cnsa1"                      # approved CNSA 1.0: interim, quantum-vulnerable
    PQ_TRANSITIONAL = "pq-transitional"  # quantum resistant, but not CNSA parameters
    NOT_APPROVED = "not-approved"        # classical and outside CNSA
    DEPRECATED = "deprecated"            # weak or broken: remove now
    UNKNOWN = "unknown"


# Higher = worse. Used for "worst of" roll-ups and priority scoring.
SEVERITY = {
    Status.CNSA2: 0,
    Status.PQ_TRANSITIONAL: 1,
    Status.CNSA1: 2,
    Status.UNKNOWN: 2,
    Status.NOT_APPROVED: 3,
    Status.DEPRECATED: 4,
}

QUANTUM_RESISTANT = frozenset({Status.CNSA2, Status.PQ_TRANSITIONAL})

MIN_RSA_CNSA = 3072
MIN_RSA_LEGACY = 2048
MIN_DH_CNSA = 3072
MIN_DH_LEGACY = 2048


def worst(statuses: Iterable[Status]) -> Status:
    items = list(statuses)
    if not items:
        return Status.UNKNOWN
    return max(items, key=lambda s: SEVERITY[s])


def _norm(name: str) -> str:
    return re.sub(r"[\s_\-]", "", name.strip().lower())


# --------------------------------------------------------------------------
# Key establishment groups (TLS named groups; also used for EC curve names)
# --------------------------------------------------------------------------
_GROUP_ALIASES = {
    "prime256v1": "secp256r1", "p256": "secp256r1", "nistp256": "secp256r1",
    "p384": "secp384r1", "nistp384": "secp384r1",
    "p521": "secp521r1", "nistp521": "secp521r1",
    "prime192v1": "secp192r1", "p192": "secp192r1", "p224": "secp224r1",
    "curve25519": "x25519", "curve448": "x448",
    "x25519kyber768draft00": "x25519kyber768draft00",
}

_GROUPS = {
    # CNSA 2.0: pure ML-KEM-1024, or the RFC-specified hybrid with P-384
    "mlkem1024": Status.CNSA2,
    "secp384r1mlkem1024": Status.CNSA2,
    # Post-quantum but below CNSA parameters (still protects vs harvest-now)
    "x25519mlkem768": Status.PQ_TRANSITIONAL,
    "secp256r1mlkem768": Status.PQ_TRANSITIONAL,
    "mlkem768": Status.PQ_TRANSITIONAL,
    "mlkem512": Status.PQ_TRANSITIONAL,
    "curvesm2mlkem768": Status.PQ_TRANSITIONAL,
    "x25519kyber768draft00": Status.PQ_TRANSITIONAL,
    # CNSA 1.0
    "secp384r1": Status.CNSA1,
    "secp521r1": Status.CNSA1,
    "ffdhe3072": Status.CNSA1,
    "ffdhe4096": Status.CNSA1,
    "ffdhe6144": Status.CNSA1,
    "ffdhe8192": Status.CNSA1,
    # Classical, not approved
    "secp256r1": Status.NOT_APPROVED,
    "x25519": Status.NOT_APPROVED,
    "x448": Status.NOT_APPROVED,
    "ffdhe2048": Status.NOT_APPROVED,
    "brainpoolp256r1": Status.NOT_APPROVED,
    "brainpoolp384r1": Status.NOT_APPROVED,
    "brainpoolp512r1": Status.NOT_APPROVED,
    "brainpoolp256r1tls13": Status.NOT_APPROVED,
    "brainpoolp384r1tls13": Status.NOT_APPROVED,
    "brainpoolp512r1tls13": Status.NOT_APPROVED,
    "secp256k1": Status.NOT_APPROVED,
    "curvesm2": Status.NOT_APPROVED,
    # Weak
    "secp192r1": Status.DEPRECATED,
    "secp224r1": Status.DEPRECATED,
    "secp160r1": Status.DEPRECATED,
}

# TLS named group code points (IANA), for passive traffic analysis.
TLS_GROUP_CODES = {
    23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
    26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1",
    31: "brainpoolP256r1tls13", 32: "brainpoolP384r1tls13", 33: "brainpoolP512r1tls13",
    256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    19: "secp192r1", 21: "secp224r1",
}


def canonical_group(name: str) -> str:
    key = _norm(name)
    return _GROUP_ALIASES.get(key, key)


def classify_group(name: str) -> Status:
    return _GROUPS.get(canonical_group(name), Status.UNKNOWN)


def classify_dh_bits(bits: Optional[int]) -> Status:
    if bits is None:
        return Status.UNKNOWN
    if bits < MIN_DH_LEGACY:
        return Status.DEPRECATED
    if bits < MIN_DH_CNSA:
        return Status.NOT_APPROVED
    return Status.CNSA1


# --------------------------------------------------------------------------
# TLS protocol versions and cipher suites
# --------------------------------------------------------------------------
_TLS_VERSIONS = {
    "tlsv1.3": Status.CNSA2,
    "tlsv1.2": Status.CNSA1,
    "tlsv1.1": Status.DEPRECATED,
    "tlsv1": Status.DEPRECATED,
    "tlsv1.0": Status.DEPRECATED,
    "sslv3": Status.DEPRECATED,
    "sslv2": Status.DEPRECATED,
}


def classify_tls_version(name: str) -> Status:
    key = name.strip().lower().replace(" ", "")
    if key.startswith("tls") and not key.startswith("tlsv"):
        key = "tlsv" + key[3:]
    return _TLS_VERSIONS.get(key, Status.UNKNOWN)


_TLS13_SUITES = {
    "TLS_AES_256_GCM_SHA384": Status.CNSA2,
    "TLS_AES_128_GCM_SHA256": Status.NOT_APPROVED,
    "TLS_CHACHA20_POLY1305_SHA256": Status.NOT_APPROVED,
    "TLS_AES_128_CCM_SHA256": Status.NOT_APPROVED,
    "TLS_AES_128_CCM_8_SHA256": Status.NOT_APPROVED,
}

# RFC 9151 (CNSA profile for TLS 1.2), in OpenSSL and IANA spellings.
_TLS12_CNSA = frozenset({
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES256-GCM-SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
})

_WEAK_CIPHER_TOKENS = (
    "RC4", "3DES", "DES-CBC", "DES_CBC", "_DES_", "DES40", "NULL", "EXPORT",
    "EXP-", "EXP1024", "ANON", "ADH", "AECDH", "MD5", "RC2", "IDEA",
)


def classify_tls_cipher(name: str) -> Status:
    upper = name.strip().upper()
    if upper in _TLS13_SUITES:
        return _TLS13_SUITES[upper]
    if upper in _TLS12_CNSA:
        return Status.CNSA1
    if any(tok in upper for tok in _WEAK_CIPHER_TOKENS):
        return Status.DEPRECATED
    if upper.startswith("0X"):
        return Status.UNKNOWN
    return Status.NOT_APPROVED


def tls12_key_exchange(cipher: str) -> str:
    """Return ECDHE / DHE / RSA / PSK / other for a TLS 1.2 suite name."""
    upper = cipher.upper()
    if upper.startswith("TLS_AES") or upper.startswith("TLS_CHACHA"):
        return "TLS13"
    for kx in ("ECDHE", "DHE", "PSK"):
        if upper.startswith(kx) or upper.startswith("TLS_" + kx + "_"):
            return kx
    if upper.startswith("TLS_RSA_") or re.match(r"^(AES|CAMELLIA|ARIA|SEED|DES|RC4|NULL|IDEA)", upper):
        return "RSA"
    return "other"


# --------------------------------------------------------------------------
# SSH
# --------------------------------------------------------------------------
SSH_PSEUDO_ALGS = frozenset({
    "ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com",
    "kex-strict-s-v00@openssh.com", "kex-strict-c", "kex-strict-s",
})

_SSH_KEX = {
    "mlkem1024nistp384-sha384": Status.CNSA2,
    "mlkem768x25519-sha256": Status.PQ_TRANSITIONAL,
    "mlkem768nistp256-sha256": Status.PQ_TRANSITIONAL,
    "sntrup761x25519-sha512": Status.PQ_TRANSITIONAL,
    "sntrup761x25519-sha512@openssh.com": Status.PQ_TRANSITIONAL,
    "ecdh-sha2-nistp384": Status.CNSA1,
    "ecdh-sha2-nistp521": Status.CNSA1,
    "diffie-hellman-group15-sha512": Status.CNSA1,
    "diffie-hellman-group16-sha512": Status.CNSA1,
    "diffie-hellman-group17-sha512": Status.CNSA1,
    "diffie-hellman-group18-sha512": Status.CNSA1,
    "diffie-hellman-group-exchange-sha256": Status.NOT_APPROVED,
    "diffie-hellman-group14-sha256": Status.NOT_APPROVED,
    "curve25519-sha256": Status.NOT_APPROVED,
    "curve25519-sha256@libssh.org": Status.NOT_APPROVED,
    "curve448-sha512": Status.NOT_APPROVED,
    "ecdh-sha2-nistp256": Status.NOT_APPROVED,
    "diffie-hellman-group14-sha1": Status.DEPRECATED,
    "diffie-hellman-group1-sha1": Status.DEPRECATED,
    "diffie-hellman-group-exchange-sha1": Status.DEPRECATED,
}

_SSH_HOSTKEY = {
    "ecdsa-sha2-nistp384": Status.CNSA1,
    "ecdsa-sha2-nistp521": Status.CNSA1,
    "rsa-sha2-512": Status.CNSA1,          # only if the RSA key is >= 3072 bits
    "rsa-sha2-256": Status.NOT_APPROVED,
    "ecdsa-sha2-nistp256": Status.NOT_APPROVED,
    "ssh-ed25519": Status.NOT_APPROVED,
    "ssh-ed448": Status.NOT_APPROVED,
    "sk-ssh-ed25519@openssh.com": Status.NOT_APPROVED,
    "sk-ecdsa-sha2-nistp256@openssh.com": Status.NOT_APPROVED,
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com": Status.NOT_APPROVED,
    "ssh-rsa": Status.DEPRECATED,          # RSA with SHA-1 signatures
    "ssh-dss": Status.DEPRECATED,
}

_SSH_CIPHER = {
    "aes256-gcm@openssh.com": Status.CNSA2,
    "aes256-ctr": Status.CNSA2,
    "aes192-ctr": Status.NOT_APPROVED,
    "aes128-ctr": Status.NOT_APPROVED,
    "aes128-gcm@openssh.com": Status.NOT_APPROVED,
    "chacha20-poly1305@openssh.com": Status.NOT_APPROVED,
}

_SSH_MAC = {
    "hmac-sha2-512": Status.CNSA2,
    "hmac-sha2-512-etm@openssh.com": Status.CNSA2,
    "hmac-sha2-256": Status.NOT_APPROVED,
    "hmac-sha2-256-etm@openssh.com": Status.NOT_APPROVED,
    "umac-128@openssh.com": Status.NOT_APPROVED,
    "umac-128-etm@openssh.com": Status.NOT_APPROVED,
    "umac-64@openssh.com": Status.DEPRECATED,
    "umac-64-etm@openssh.com": Status.DEPRECATED,
}


def _strip_ssh_cert_suffix(name: str) -> str:
    base = re.sub(r"-cert-v0[01]@openssh\.com$", "", name)
    if base != name and base.startswith("sk-"):
        base += "@openssh.com"  # sk-ssh-ed25519-cert-v01@openssh.com -> sk-ssh-ed25519@openssh.com
    return base


def classify_ssh_kex(name: str) -> Status:
    return _SSH_KEX.get(name.strip(), Status.UNKNOWN)


def classify_ssh_hostkey(name: str) -> Status:
    return _SSH_HOSTKEY.get(_strip_ssh_cert_suffix(name.strip()), Status.UNKNOWN)


def classify_ssh_cipher(name: str) -> Status:
    n = name.strip()
    if n in _SSH_CIPHER:
        return _SSH_CIPHER[n]
    if n.endswith("-cbc") or n.startswith(("arcfour", "3des", "blowfish", "cast128")) or n == "none":
        return Status.DEPRECATED
    return Status.UNKNOWN


def classify_ssh_mac(name: str) -> Status:
    n = name.strip()
    if n in _SSH_MAC:
        return _SSH_MAC[n]
    if "md5" in n or "sha1" in n or "ripemd" in n or n == "none":
        return Status.DEPRECATED
    return Status.UNKNOWN


# --------------------------------------------------------------------------
# Public keys and signatures (X.509, SSH keys, OpenPGP keys)
# --------------------------------------------------------------------------
_KEY_ALIASES = {
    "rsaencryption": "rsa", "rsassapss": "rsa", "rsapss": "rsa",
    "idecpublickey": "ec", "ecdsa": "ec", "ecpublickey": "ec",
    "dsaencryption": "dsa",
}


def classify_public_key(alg: str, bits: Optional[int] = None, curve: Optional[str] = None) -> Status:
    a = _norm(alg)
    a = _KEY_ALIASES.get(a, a)
    if a == "rsa":
        if bits is None:
            return Status.UNKNOWN
        if bits >= MIN_RSA_CNSA:
            return Status.CNSA1
        if bits >= MIN_RSA_LEGACY:
            return Status.NOT_APPROVED
        return Status.DEPRECATED
    if a == "ec":
        if curve:
            st = classify_group(curve)
            return Status.NOT_APPROVED if st == Status.UNKNOWN else st
        if bits in (384, 521):
            return Status.CNSA1
        if bits is not None and bits < 256:
            return Status.DEPRECATED
        return Status.NOT_APPROVED if bits else Status.UNKNOWN
    if a in ("ed25519", "ed448", "eddsa"):
        return Status.NOT_APPROVED
    if a in ("dsa", "elgamal"):
        return Status.DEPRECATED
    if a in ("mldsa87", "lms", "hsslms", "xmss", "xmssmt"):
        return Status.CNSA2
    if a.startswith("mldsa") or a.startswith("slhdsa"):
        return Status.PQ_TRANSITIONAL
    if a == "dh" or a == "dhkeyagreement":
        return classify_dh_bits(bits)
    return Status.UNKNOWN


def classify_signature_alg(name: str) -> Status:
    n = _norm(name)
    if n.startswith("mldsa87") or n in ("lms", "hsslms", "xmss", "xmssmt"):
        return Status.CNSA2
    if n.startswith("mldsa") or n.startswith("slhdsa"):
        return Status.PQ_TRANSITIONAL
    if "ed25519" in n or "ed448" in n:
        return Status.NOT_APPROVED
    if "md5" in n or "md2" in n or re.search(r"sha1(?!\d)", n) or "sha1with" in n:
        return Status.DEPRECATED
    if "dsa" in n and "ecdsa" not in n:
        return Status.DEPRECATED
    if "sha384" in n or "sha512" in n or "sha3384" in n or "sha3512" in n:
        return Status.CNSA1
    if "sha256" in n or "sha224" in n or "sha3256" in n:
        return Status.NOT_APPROVED
    return Status.UNKNOWN


# --------------------------------------------------------------------------
# IPsec / IKEv2 transform tokens (strongSwan and Libreswan spellings)
# --------------------------------------------------------------------------
IKE_GROUPS = {
    1: ("modp768", Status.DEPRECATED), 2: ("modp1024", Status.DEPRECATED),
    5: ("modp1536", Status.DEPRECATED), 14: ("modp2048", Status.NOT_APPROVED),
    15: ("modp3072", Status.CNSA1), 16: ("modp4096", Status.CNSA1),
    17: ("modp6144", Status.CNSA1), 18: ("modp8192", Status.CNSA1),
    19: ("ecp256", Status.NOT_APPROVED), 20: ("ecp384", Status.CNSA1),
    21: ("ecp521", Status.CNSA1),
    22: ("modp1024s160", Status.DEPRECATED), 23: ("modp2048s224", Status.DEPRECATED),
    24: ("modp2048s256", Status.DEPRECATED),
    25: ("ecp192", Status.DEPRECATED), 26: ("ecp224", Status.DEPRECATED),
    27: ("ecp224bp", Status.NOT_APPROVED), 28: ("ecp256bp", Status.NOT_APPROVED),
    29: ("ecp384bp", Status.NOT_APPROVED), 30: ("ecp512bp", Status.NOT_APPROVED),
    31: ("curve25519", Status.NOT_APPROVED), 32: ("curve448", Status.NOT_APPROVED),
    35: ("mlkem512", Status.PQ_TRANSITIONAL), 36: ("mlkem768", Status.PQ_TRANSITIONAL),
    37: ("mlkem1024", Status.CNSA2),
}
_IKE_GROUP_BY_NAME = {name: (num, st) for num, (name, st) in IKE_GROUPS.items()}
_IKE_GROUP_BY_NAME.update({
    "x25519": (31, Status.NOT_APPROVED), "x448": (32, Status.NOT_APPROVED),
    "ecp256": (19, Status.NOT_APPROVED),
})

_IKE_ENCR_PREFIX = (
    ("aes256", Status.CNSA2), ("aes192", Status.NOT_APPROVED), ("aes128", Status.NOT_APPROVED),
    ("aesgcm256", Status.CNSA2), ("aesgcm128", Status.NOT_APPROVED),
    ("chacha20", Status.NOT_APPROVED), ("camellia", Status.NOT_APPROVED),
    ("3des", Status.DEPRECATED), ("des", Status.DEPRECATED), ("blowfish", Status.DEPRECATED),
    ("cast", Status.DEPRECATED), ("null", Status.DEPRECATED),
)

_IKE_INTEG = {
    "sha384": Status.CNSA2, "sha512": Status.CNSA2, "sha2384": Status.CNSA2, "sha2512": Status.CNSA2,
    "sha256": Status.NOT_APPROVED, "sha2256": Status.NOT_APPROVED, "sha2": Status.NOT_APPROVED,
    "aesxcbc": Status.NOT_APPROVED, "aescmac": Status.NOT_APPROVED,
    "sha1": Status.DEPRECATED, "sha": Status.DEPRECATED, "md5": Status.DEPRECATED,
    "sha196": Status.DEPRECATED, "md596": Status.DEPRECATED,
}


def classify_ike_token(token: str) -> Optional[tuple]:
    """Classify one IKE/ESP transform token.

    Returns (kind, canonical_name, Status) where kind is 'dh', 'encr' or
    'integ', or None for tokens that carry no algorithm (e.g. 'esn', '!').
    """
    t = _norm(token).strip("!")
    if not t:
        return None
    t = re.sub(r"^ke\d+", "", t)        # strongSwan RFC 9370 additional KE prefix
    dh_num = re.fullmatch(r"(?:dh|group|modpgroup)(\d+)", t)
    if dh_num:
        num = int(dh_num.group(1))
        if num in IKE_GROUPS:
            name, st = IKE_GROUPS[num]
            return ("dh", "%s (group %d)" % (name, num), st)
        return ("dh", "group %d" % num, Status.UNKNOWN)
    if t in _IKE_GROUP_BY_NAME:
        num, st = _IKE_GROUP_BY_NAME[t]
        return ("dh", "%s (group %d)" % (t, num), st)
    prf = t[3:] if t.startswith("prf") else None
    if prf and prf in _IKE_INTEG:
        return ("integ", t, _IKE_INTEG[prf])
    if t in _IKE_INTEG:
        return ("integ", t, _IKE_INTEG[t])
    for prefix, st in _IKE_ENCR_PREFIX:
        if t.startswith(prefix):
            return ("encr", t, st)
    if t.startswith("aes") and ("gcm" in t or "ccm" in t or "ctr" in t or "cbc" in t):
        size = re.search(r"(128|192|256)", t)
        st = Status.CNSA2 if size and size.group(1) == "256" else Status.NOT_APPROVED
        return ("encr", t, st)
    if t in ("aes", "aescbc"):
        return ("encr", t, Status.NOT_APPROVED)  # Libreswan 'aes' defaults to 128
    return None


# --------------------------------------------------------------------------
# OpenPGP (apt repository signing keys)
# --------------------------------------------------------------------------
PGP_ALGOS = {1: "rsa", 2: "rsa", 3: "rsa", 16: "elgamal", 17: "dsa", 18: "ecdh",
             19: "ec", 22: "ed25519", 25: "x25519", 27: "ed25519", 28: "ed448"}


def classify_pgp_key(algo_id: int, bits: Optional[int], curve: Optional[str]) -> Status:
    alg = PGP_ALGOS.get(algo_id)
    if alg is None:
        return Status.UNKNOWN
    if alg == "ecdh":
        return classify_public_key("ec", bits, curve)
    if alg == "x25519":
        return Status.NOT_APPROVED
    if alg == "ed25519" and curve and "448" in curve:
        return Status.NOT_APPROVED
    return classify_public_key(alg, bits, curve)
