import socket
import threading

import pytest

from conftest import kexinit_payload, ssh_packet
from pqc_audit import ssh_probe
from pqc_audit.models import KEY_ESTABLISHMENT, MAC
from pqc_audit.policy import Status as S

KEX = ["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp384", "kex-strict-s-v00@openssh.com"]
HOSTKEY = ["ssh-ed25519", "rsa-sha2-512"]
CIPHERS = ["aes256-ctr", "aes128-ctr"]
MACS = ["hmac-sha2-512", "hmac-sha1"]


def test_parse_kexinit_roundtrip():
    k = ssh_probe.parse_kexinit(kexinit_payload(KEX, HOSTKEY, CIPHERS, MACS))
    assert k.kex == tuple(KEX) and k.hostkey == tuple(HOSTKEY) and k.mac_s2c == tuple(MACS)


@pytest.mark.parametrize("payload", [b"", b"\x15" + b"\x00" * 30, bytes([20]) + b"\x00" * 18])
def test_parse_kexinit_rejects(payload):
    with pytest.raises(ValueError):
        ssh_probe.parse_kexinit(payload)


def test_split_stream_with_prebanner():
    data = b"hello\r\nSSH-2.0-OpenSSH_9.6p1\r\n" + ssh_packet(kexinit_payload(KEX, HOSTKEY, CIPHERS, MACS))
    banner, payload = ssh_probe.split_ssh_stream(data)
    assert banner == "SSH-2.0-OpenSSH_9.6p1" and payload[0] == 20
    assert ssh_probe.split_ssh_stream(b"SSH-2.0-x\r\n\x00\x00")[1] is None
    assert ssh_probe.split_ssh_stream(b"no newline") == (None, None)


def test_kexinit_findings_and_pseudo_algs():
    k = ssh_probe.parse_kexinit(kexinit_payload(KEX, HOSTKEY, CIPHERS, MACS))
    findings = ssh_probe.kexinit_findings("h", 22, k)
    algs = {f.algorithm: f.status for f in findings}
    assert "kex-strict-s-v00@openssh.com" not in algs
    assert algs["mlkem768x25519-sha256"] == S.PQ_TRANSITIONAL
    assert algs["hmac-sha1"] == S.DEPRECATED
    assert "no PQ key exchange" not in algs


def test_no_pq_gap_and_aead_skips_macs():
    k = ssh_probe.parse_kexinit(kexinit_payload(["curve25519-sha256"], HOSTKEY,
                                                ["aes256-gcm@openssh.com"], ["hmac-sha1"]))
    findings = ssh_probe.kexinit_findings("h", 22, k)
    assert any(f.algorithm == "no PQ key exchange" for f in findings)
    assert not any(f.usage == MAC for f in findings)


@pytest.mark.parametrize("banner,capable", [
    ("SSH-2.0-OpenSSH_10.0", True), ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", True),
    ("SSH-2.0-OpenSSH_8.9p1", True), ("SSH-2.0-OpenSSH_8.4p1", False), ("SSH-2.0-dropbear_2022.83", None),
])
def test_openssh_product(banner, capable):
    assert ssh_probe.openssh_product("h", banner).pqc_capable is capable


def test_keygen_parse_and_classify():
    text = ("3072 SHA256:abc root@host (RSA)\n256 SHA256:def user@laptop (ED25519)\n"
            "384 SHA256:ghi (ECDSA)\n256 SHA256:jkl yubikey (ECDSA-SK)\n1024 SHA256:x (DSA)\ngarbage\n")
    parsed = ssh_probe.parse_keygen_fingerprints(text)
    assert parsed[0] == (3072, "RSA", "root@host")
    labels = [ssh_probe.classify_ssh_key(b, t) for b, t, _ in parsed]
    assert labels == [("RSA-3072", S.CNSA1), ("ED25519", S.NOT_APPROVED), ("ECDSA P-384", S.CNSA1),
                      ("ECDSA P-256 (FIDO)", S.NOT_APPROVED), ("DSA-1024", S.DEPRECATED)]
    assert ssh_probe.classify_ssh_key(256, "XYZ") == ("XYZ-256", S.UNKNOWN)


@pytest.fixture
def fake_sshd():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_8.4p1 Debian\r\n")
            conn.recv(256)
            pkt = ssh_packet(kexinit_payload(["curve25519-sha256", "diffie-hellman-group14-sha1"],
                                             ["ssh-rsa"], ["aes128-ctr"], ["hmac-sha1"]))
            conn.sendall(pkt[:10])
            conn.sendall(pkt[10:])

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield port
    srv.close()


def test_scan_ssh_against_fake_server(fake_sshd, monkeypatch):
    calls = []
    monkeypatch.setattr(ssh_probe, "host_key_findings", lambda *a: calls.append(a) or [])
    result = ssh_probe.scan_ssh("127.0.0.1", fake_sshd, timeout=5)
    assert not calls  # keyscan is opt-in: one pre-auth connection per host by default
    assert not result.errors
    algs = {f.algorithm: f.status for f in result.findings}
    assert algs["diffie-hellman-group14-sha1"] == S.DEPRECATED
    assert algs["no PQ key exchange"] == S.NOT_APPROVED
    assert result.products[0].pqc_capable is False
    assert any(f.usage == KEY_ESTABLISHMENT for f in result.findings)


def test_scan_ssh_unreachable():
    result = ssh_probe.scan_ssh("127.0.0.1", 1, timeout=2)
    assert result.errors and not result.findings
