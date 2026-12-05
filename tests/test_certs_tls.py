import subprocess

import pytest

from conftest import make_cert, needs_openssl
from pqc_audit import certs, tls_probe
from pqc_audit.models import CERTIFICATE, KEY_ESTABLISHMENT, PROTOCOL_VERSION, SIGNATURE
from pqc_audit.policy import Status as S

SAMPLE_TEXT = """Certificate:
    Data:
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C=US, O=Let's Encrypt, CN=R11
        Validity
            Not Before: Oct  1 00:00:00 2026 GMT
            Not After : Dec 30 00:00:00 2099 GMT
        Subject: CN=example.com
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
"""


def test_parse_x509_text():
    info = certs.parse_x509_text(SAMPLE_TEXT)
    assert (info.key_alg, info.key_bits, info.sig_alg) == ("rsa", 2048, "sha256WithRSAEncryption")
    assert info.key_label == "RSA-2048" and info.key_status == S.NOT_APPROVED
    assert info.subject == "CN=example.com" and not info.is_ca and not info.self_signed
    assert info.days_left() > 1000


def test_parse_openssl_date_bad():
    assert certs.parse_openssl_date("garbage") is None


def test_split_chain():
    pem = "x\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n" * 2
    assert len(certs.split_pem_chain(pem)) == 2


@needs_openssl
@pytest.mark.parametrize("newkey,digest,label,key_status,sig_status", [
    ("ec:ec_paramgen_curve:P-384", "-sha384", "ECDSA P-384", S.CNSA1, S.CNSA1),
    ("ec:ec_paramgen_curve:P-256", "-sha256", "ECDSA P-256", S.NOT_APPROVED, S.NOT_APPROVED),
    ("rsa:2048", "-sha256", "RSA-2048", S.NOT_APPROVED, S.NOT_APPROVED),
    ("rsa:3072", "-sha384", "RSA-3072", S.CNSA1, S.CNSA1),
    ("ed25519", "", "ED25519", S.NOT_APPROVED, S.NOT_APPROVED),
])
def test_real_certs(tmp_path, newkey, digest, label, key_status, sig_status):
    path = make_cert(tmp_path, "c", newkey, digest)
    findings, errors = certs.analyze_file(path, "h", "test")
    assert not errors
    key = next(f for f in findings if f.usage == CERTIFICATE)
    sig = next(f for f in findings if f.usage == SIGNATURE)
    assert (key.algorithm, key.status, sig.status) == (label, key_status, sig_status)
    assert "leaf CA" in key.detail


@needs_openssl
def test_ml_dsa_cert_if_supported(tmp_path):
    try:
        path = make_cert(tmp_path, "pq", "ML-DSA-87", "")
    except subprocess.CalledProcessError:
        pytest.skip("local OpenSSL lacks ML-DSA")
    findings, _ = certs.analyze_file(path, "h", "test")
    assert {f.status for f in findings} == {S.CNSA2}


@needs_openssl
def test_der_and_dirs_and_private_keys(tmp_path):
    pem = make_cert(tmp_path, "d", "ec:ec_paramgen_curve:P-384")
    der = str(tmp_path / "d.der")
    subprocess.run(["openssl", "x509", "-in", pem, "-outform", "DER", "-out", der], check=True)
    assert len(certs.read_cert_file(der)[0]) == 1
    assert certs.read_cert_file(pem.replace(".pem", ".key")) == ([], None)
    assert certs.read_cert_file(str(tmp_path / "missing.pem"))[1]
    files = list(certs.iter_cert_files([str(tmp_path)]))
    assert pem in files and der in files and not any(f.endswith(".key") for f in files)


@needs_openssl
def test_trust_store_summary(tmp_path):
    a = open(make_cert(tmp_path, "a", "rsa:2048", "-sha256")).read()
    b = open(make_cert(tmp_path, "b", "ec:ec_paramgen_curve:P-384")).read()
    bundle = tmp_path / "bundle.crt"
    bundle.write_text(a + b + a)
    findings, _ = certs.summarize_trust_store(str(bundle), "h", "t")
    algs = {f.algorithm: f for f in findings}
    assert "2 trusted root(s) of 3" in algs["RSA-2048 roots"].detail
    assert algs["ECDSA P-384 roots"].status == S.CNSA1
    assert "no PQC roots present" in algs


# --- TLS probe ---------------------------------------------------------------
@pytest.mark.parametrize("spec,host,port,sni,starttls", [
    ("example.com", "example.com", 443, "example.com", None),
    ("example.com:8443 sni=other.test", "example.com", 8443, "other.test", None),
    ("https://example.com/", "example.com", 443, "example.com", None),
    ("10.0.0.1:25 starttls=smtp", "10.0.0.1", 25, None, "smtp"),
    ("[2001:db8::1]:443", "2001:db8::1", 443, None, None),
])
def test_parse_target(spec, host, port, sni, starttls):
    t = tls_probe.parse_target(spec)
    assert (t.host, t.port, t.sni, t.starttls) == (host, port, sni, starttls)


@pytest.mark.parametrize("spec", ["", "host:0", "bad;host", "h starttls=$(x)", "-oProxyCommand=x"])
def test_parse_target_rejects(spec):
    with pytest.raises(ValueError):
        tls_probe.parse_target(spec)


def test_target_connect_ipv6():
    assert tls_probe.Target("::1", 443).connect == "[::1]:443"


def test_parse_s_client_variants():
    ok = tls_probe.parse_s_client(
        "CONNECTED(00000003)\nPeer Temp Key: ECDH, secp384r1, 384 bits\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
    assert ok.ok and ok.group == "secp384r1" and ok.protocol == "TLSv1.3"
    hybrid = tls_probe.parse_s_client("CONNECTED(3)\nNegotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is X\n")
    assert hybrid.group == "X25519MLKEM768"
    dh = tls_probe.parse_s_client("CONNECTED(3)\nServer Temp Key: DH, 2048 bits\nNew, TLSv1.2, Cipher is DHE-RSA-AES256-GCM-SHA384\n")
    assert dh.temp_key == "DH" and dh.temp_key_bits == 2048 and dh.group is None
    x = tls_probe.parse_s_client("CONNECTED(3)\nServer Temp Key: X25519, 253 bits\nNew, TLSv1.2, Cipher is Y\n")
    assert x.group == "X25519"
    fail = tls_probe.parse_s_client("CONNECTED(3)\nNew, (NONE), Cipher is (NONE)\n")
    assert fail.reachable and not fail.ok
    client = tls_probe.parse_s_client("Call to SSL_CONF_cmd(-groups, bogus) failed\n")
    assert client.client_error and not client.reachable


@needs_openssl
def test_scan_local_server(tls_server):
    target = tls_probe.Target("127.0.0.1", tls_server["port"])
    result = tls_probe.scan_target(target, workers=4, timeout=10, quick=True)
    assert not result.errors
    by = {(f.usage, f.algorithm): f.status for f in result.findings}
    assert by[(PROTOCOL_VERSION, "TLSv1.3")] == S.CNSA2
    assert by[(PROTOCOL_VERSION, "TLSv1.2")] == S.CNSA1
    assert (PROTOCOL_VERSION, "TLSv1") not in by
    assert by[(CERTIFICATE, "ECDSA P-384")] == S.CNSA1
    if "x25519" in tls_server["groups"]:
        assert by[(KEY_ESTABLISHMENT, "x25519")] == S.NOT_APPROVED
    if "SecP384r1MLKEM1024" in tls_server["groups"]:
        assert by[(KEY_ESTABLISHMENT, "SecP384r1MLKEM1024")] == S.CNSA2
        assert (KEY_ESTABLISHMENT, "no ML-KEM key exchange") not in by
    raw = result.raw["127.0.0.1:%d" % tls_server["port"]]
    assert "TLS_AES_256_GCM_SHA384" in raw["tls13_suites"]


@needs_openssl
def test_scan_unreachable():
    result = tls_probe.scan_target(tls_probe.Target("127.0.0.1", 1), workers=2, timeout=5)
    assert result.errors and not result.findings
