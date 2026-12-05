import pytest

from pqc_audit import policy as p
from pqc_audit.policy import Status as S


@pytest.mark.parametrize("name,expected", [
    ("MLKEM1024", S.CNSA2), ("SecP384r1MLKEM1024", S.CNSA2),
    ("X25519MLKEM768", S.PQ_TRANSITIONAL), ("SecP256r1MLKEM768", S.PQ_TRANSITIONAL),
    ("secp384r1", S.CNSA1), ("P-384", S.CNSA1), ("secp521r1", S.CNSA1), ("ffdhe3072", S.CNSA1),
    ("x25519", S.NOT_APPROVED), ("prime256v1", S.NOT_APPROVED), ("P-256", S.NOT_APPROVED),
    ("ffdhe2048", S.NOT_APPROVED), ("brainpoolP384r1", S.NOT_APPROVED),
    ("secp224r1", S.DEPRECATED), ("bogus", S.UNKNOWN),
])
def test_groups(name, expected):
    assert p.classify_group(name) == expected


@pytest.mark.parametrize("bits,expected", [(1024, S.DEPRECATED), (2048, S.NOT_APPROVED),
                                           (3072, S.CNSA1), (None, S.UNKNOWN)])
def test_dh_bits(bits, expected):
    assert p.classify_dh_bits(bits) == expected


@pytest.mark.parametrize("name,expected", [
    ("TLSv1.3", S.CNSA2), ("TLSv1.2", S.CNSA1), ("TLSv1.1", S.DEPRECATED), ("TLSv1", S.DEPRECATED),
    ("TLS1.2", S.CNSA1), ("SSLv3", S.DEPRECATED), ("QUIC", S.UNKNOWN),
])
def test_tls_versions(name, expected):
    assert p.classify_tls_version(name) == expected


@pytest.mark.parametrize("name,expected", [
    ("TLS_AES_256_GCM_SHA384", S.CNSA2), ("TLS_AES_128_GCM_SHA256", S.NOT_APPROVED),
    ("TLS_CHACHA20_POLY1305_SHA256", S.NOT_APPROVED),
    ("ECDHE-ECDSA-AES256-GCM-SHA384", S.CNSA1), ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", S.CNSA1),
    ("ECDHE-RSA-AES128-GCM-SHA256", S.NOT_APPROVED), ("AES256-GCM-SHA384", S.NOT_APPROVED),
    ("DES-CBC3-SHA", S.DEPRECATED), ("RC4-SHA", S.DEPRECATED), ("NULL-SHA", S.DEPRECATED),
    ("ADH-AES128-SHA", S.DEPRECATED), ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", S.DEPRECATED),
    ("0xABCD", S.UNKNOWN),
])
def test_tls_ciphers(name, expected):
    assert p.classify_tls_cipher(name) == expected


@pytest.mark.parametrize("name,expected", [
    ("ECDHE-RSA-AES256-GCM-SHA384", "ECDHE"), ("DHE-RSA-AES256-GCM-SHA384", "DHE"),
    ("AES256-SHA", "RSA"), ("TLS_RSA_WITH_AES_128_CBC_SHA", "RSA"),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE"), ("TLS_AES_128_GCM_SHA256", "TLS13"),
    ("PSK-AES128-CBC-SHA", "PSK"), ("SRP-AES-128-CBC-SHA", "other"),
])
def test_tls12_kx(name, expected):
    assert p.tls12_key_exchange(name) == expected


def test_ssh_tables():
    assert p.classify_ssh_kex("mlkem768x25519-sha256") == S.PQ_TRANSITIONAL
    assert p.classify_ssh_kex("mlkem1024nistp384-sha384") == S.CNSA2
    assert p.classify_ssh_kex("ecdh-sha2-nistp384") == S.CNSA1
    assert p.classify_ssh_kex("curve25519-sha256") == S.NOT_APPROVED
    assert p.classify_ssh_kex("diffie-hellman-group1-sha1") == S.DEPRECATED
    assert p.classify_ssh_hostkey("ssh-ed25519-cert-v01@openssh.com") == S.NOT_APPROVED
    assert p.classify_ssh_hostkey("ssh-rsa") == S.DEPRECATED
    assert p.classify_ssh_hostkey("sk-ssh-ed25519-cert-v01@openssh.com") == S.NOT_APPROVED
    assert p.classify_ssh_hostkey("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com") == S.NOT_APPROVED
    assert p.classify_ssh_hostkey("ecdsa-sha2-nistp384") == S.CNSA1
    assert p.classify_ssh_cipher("aes256-gcm@openssh.com") == S.CNSA2
    assert p.classify_ssh_cipher("aes256-cbc") == S.DEPRECATED
    assert p.classify_ssh_cipher("arcfour256") == S.DEPRECATED
    assert p.classify_ssh_cipher("weird") == S.UNKNOWN
    assert p.classify_ssh_mac("hmac-sha2-512-etm@openssh.com") == S.CNSA2
    assert p.classify_ssh_mac("hmac-sha1") == S.DEPRECATED
    assert p.classify_ssh_mac("umac-64@openssh.com") == S.DEPRECATED
    assert p.classify_ssh_mac("weird") == S.UNKNOWN


@pytest.mark.parametrize("alg,bits,curve,expected", [
    ("rsaEncryption", 4096, None, S.CNSA1), ("rsa", 3072, None, S.CNSA1), ("rsa", 2048, None, S.NOT_APPROVED),
    ("rsa", 1024, None, S.DEPRECATED), ("rsa", None, None, S.UNKNOWN),
    ("id-ecPublicKey", 384, "P-384", S.CNSA1), ("ec", 256, "prime256v1", S.NOT_APPROVED),
    ("ec", 256, "secp256k1", S.NOT_APPROVED), ("ec", 384, None, S.CNSA1), ("ec", 192, None, S.DEPRECATED),
    ("ec", 256, "weirdcurve", S.NOT_APPROVED), ("ec", None, None, S.UNKNOWN),
    ("ED25519", None, None, S.NOT_APPROVED), ("dsaEncryption", 2048, None, S.DEPRECATED),
    ("ML-DSA-87", None, None, S.CNSA2), ("ML-DSA-65", None, None, S.PQ_TRANSITIONAL),
    ("SLH-DSA-SHA2-256s", None, None, S.PQ_TRANSITIONAL), ("LMS", None, None, S.CNSA2),
    ("dh", 2048, None, S.NOT_APPROVED), ("mystery", None, None, S.UNKNOWN),
])
def test_public_keys(alg, bits, curve, expected):
    assert p.classify_public_key(alg, bits, curve) == expected


@pytest.mark.parametrize("name,expected", [
    ("sha256WithRSAEncryption", S.NOT_APPROVED), ("sha384WithRSAEncryption", S.CNSA1),
    ("ecdsa-with-SHA384", S.CNSA1), ("ecdsa-with-SHA256", S.NOT_APPROVED),
    ("sha1WithRSAEncryption", S.DEPRECATED), ("md5WithRSAEncryption", S.DEPRECATED),
    ("dsa_with_SHA256", S.DEPRECATED), ("ED25519", S.NOT_APPROVED), ("ML-DSA-87", S.CNSA2),
    ("ML-DSA-44", S.PQ_TRANSITIONAL), ("rsassaPss", S.UNKNOWN),
])
def test_signatures(name, expected):
    assert p.classify_signature_alg(name) == expected


@pytest.mark.parametrize("token,expected", [
    ("ecp384", ("dh", S.CNSA1)), ("modp2048", ("dh", S.NOT_APPROVED)), ("modp1024s160", ("dh", S.DEPRECATED)),
    ("dh22", ("dh", S.DEPRECATED)), ("dh24", ("dh", S.DEPRECATED)), ("dh20", ("dh", S.CNSA1)),
    ("dh99", ("dh", S.UNKNOWN)), ("ke1_mlkem1024", ("dh", S.CNSA2)), ("mlkem768", ("dh", S.PQ_TRANSITIONAL)),
    ("x25519", ("dh", S.NOT_APPROVED)), ("aes256gcm16", ("encr", S.CNSA2)), ("aes128", ("encr", S.NOT_APPROVED)),
    ("aes_gcm256", ("encr", S.CNSA2)), ("aes_ctr128", ("encr", S.NOT_APPROVED)),
    ("3des", ("encr", S.DEPRECATED)), ("aes", ("encr", S.NOT_APPROVED)),
    ("sha384", ("integ", S.CNSA2)), ("prfsha384", ("integ", S.CNSA2)), ("sha2_256", ("integ", S.NOT_APPROVED)),
    ("sha1", ("integ", S.DEPRECATED)), ("md5", ("integ", S.DEPRECATED)),
])
def test_ike_tokens(token, expected):
    kind, _name, status = p.classify_ike_token(token)
    assert (kind, status) == expected


def test_ike_trailing_bang_is_classified():
    assert p.classify_ike_token("modp2048!")[2] == S.NOT_APPROVED
    assert p.classify_ike_token("!ecp384")[2] == S.CNSA1


@pytest.mark.parametrize("token", ["esn", "noesn", "", "!"])
def test_ike_non_algorithm_tokens(token):
    assert p.classify_ike_token(token) is None


def test_pgp_keys():
    assert p.classify_pgp_key(1, 4096, None) == S.CNSA1
    assert p.classify_pgp_key(1, 2048, None) == S.NOT_APPROVED
    assert p.classify_pgp_key(17, 1024, None) == S.DEPRECATED
    assert p.classify_pgp_key(22, 255, "ed25519") == S.NOT_APPROVED
    assert p.classify_pgp_key(19, 384, "nistp384") == S.CNSA1
    assert p.classify_pgp_key(18, 256, "nistp256") == S.NOT_APPROVED
    assert p.classify_pgp_key(25, 255, "cv25519") == S.NOT_APPROVED
    assert p.classify_pgp_key(99, 1, None) == S.UNKNOWN


def test_worst():
    assert p.worst([S.CNSA2, S.DEPRECATED, S.CNSA1]) == S.DEPRECATED
    assert p.worst([]) == S.UNKNOWN
