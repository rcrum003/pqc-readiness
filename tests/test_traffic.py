import base64
import socket
import struct

import pytest

from conftest import kexinit_payload, make_cert, needs_openssl, ssh_packet
from pqc_audit import pcap, tls_wire, traffic
from pqc_audit.models import CERTIFICATE, CIPHER, KEY_ESTABLISHMENT, PROTOCOL_VERSION
from pqc_audit.policy import Status as S

CLIENT, SERVER = "10.0.0.5", "10.0.0.1"


# --- TLS message builders -----------------------------------------------------
def ext(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


def handshake(mtype: int, body: bytes) -> bytes:
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def record(payload: bytes, ctype: int = 22) -> bytes:
    return struct.pack(">BHH", ctype, 0x0303, len(payload)) + payload


def client_hello(groups, shares, versions=(0x0304, 0x0303), sni=b"svc.test") -> bytes:
    exts = ext(0, struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni)
    exts += ext(10, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups))
    exts += ext(43, bytes([2 * len(versions)]) + b"".join(struct.pack(">H", v) for v in versions))
    ks = b"".join(struct.pack(">HH", g, 4) + b"\x00" * 4 for g in shares)
    exts += ext(51, struct.pack(">H", len(ks)) + ks)
    body = struct.pack(">H", 0x0303) + b"\x01" * 32 + b"\x00" + struct.pack(">HH", 2, 0x1302) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    return record(handshake(1, body))


def server_hello(cipher: int, exts: bytes = b"", random: bytes = b"\x02" * 32) -> bytes:
    body = struct.pack(">H", 0x0303) + random + b"\x00" + struct.pack(">H", cipher) + b"\x00"
    body += struct.pack(">H", len(exts)) + exts
    return handshake(2, body)


def tls13_server_flight(group: int, hrr_first: bool = False) -> bytes:
    data = b""
    if hrr_first:
        data += record(server_hello(0x1302, ext(43, b"\x03\x04") + ext(51, struct.pack(">H", 0x0018)),
                                    random=tls_wire.HRR_RANDOM))
        data += record(b"\x01", ctype=20)
    data += record(server_hello(0x1302, ext(43, b"\x03\x04") + ext(51, struct.pack(">HH", group, 4) + b"\0" * 4)))
    data += record(b"\x01", ctype=20) + record(b"\xff" * 20, ctype=23)
    return data


def tls12_server_flight(cipher: int, cert_der: bytes, ske: bytes) -> bytes:
    certs = len(cert_der).to_bytes(3, "big") + cert_der
    cert_msg = handshake(11, len(certs).to_bytes(3, "big") + certs)
    return record(server_hello(cipher) + cert_msg + handshake(12, ske) + handshake(14, b""))


# --- pcap builders ------------------------------------------------------------
def tcp_frame(src, sport, dst, dport, seq, flags, payload=b"") -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst)) + tcp
    return b"\x00" * 12 + b"\x08\x00" + ip


def session(sport, dport, c_payload: bytes, s_payload: bytes, split: bool = False):
    frames = [tcp_frame(CLIENT, sport, SERVER, dport, 1000, 0x02),
              tcp_frame(SERVER, dport, CLIENT, sport, 5000, 0x12)]
    frames.append(tcp_frame(CLIENT, sport, SERVER, dport, 1001, 0x18, c_payload))
    if split:  # out-of-order delivery plus a retransmission
        half = len(s_payload) // 2
        frames.append(tcp_frame(SERVER, dport, CLIENT, sport, 5001 + half, 0x18, s_payload[half:]))
        frames.append(tcp_frame(SERVER, dport, CLIENT, sport, 5001, 0x18, s_payload[:half]))
        frames.append(tcp_frame(SERVER, dport, CLIENT, sport, 5001, 0x18, s_payload[:half]))
    else:
        frames.append(tcp_frame(SERVER, dport, CLIENT, sport, 5001, 0x18, s_payload))
    return frames


def write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for f in frames:
            fh.write(struct.pack("<IIII", 0, 0, len(f), len(f)) + f)


def write_pcapng(path, frames):
    def block(btype, body):
        pad = (4 - len(body) % 4) % 4
        body += b"\x00" * pad
        return struct.pack("<II", btype, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
        for f in frames:
            fh.write(block(6, struct.pack("<IIIII", 0, 0, 0, len(f), len(f)) + f))


# --- tests ----------------------------------------------------------------------
def test_tls13_pcap_with_hrr_and_reordering(tmp_path):
    frames = session(50000, 443, client_hello([0x001D, 0x0017], [0x001D]),
                     tls13_server_flight(0x11EC, hrr_first=True), split=True)
    frames += session(50001, 443, client_hello([0x11ED, 0x0018], [0x11ED]), tls13_server_flight(0x11ED))
    path = str(tmp_path / "t.pcap")
    write_pcap(path, frames)
    result = traffic.detect([path], include_approved=True)
    algs = {(f.host, f.usage, f.algorithm): f for f in result.findings}
    assert algs[(SERVER, KEY_ESTABLISHMENT, "X25519MLKEM768")].status == S.PQ_TRANSITIONAL
    assert algs[(SERVER, KEY_ESTABLISHMENT, "SecP384r1MLKEM1024")].status == S.CNSA2
    assert "2 session(s)" in algs[(SERVER, PROTOCOL_VERSION, "TLSv1.3")].detail
    client_gap = algs[(CLIENT, KEY_ESTABLISHMENT, "client offers no PQC group")]
    assert client_gap.status == S.NOT_APPROVED and "x25519" in client_gap.detail
    assert result.raw[path]["sessions"] == 2


@needs_openssl
def test_tls12_pcapng_with_certificate(tmp_path):
    pem = open(make_cert(tmp_path, "srv", "rsa:2048", "-sha256")).read()
    der = base64.b64decode("".join(ln for ln in pem.splitlines() if "CERTIFICATE" not in ln))
    s_flight = tls12_server_flight(0xC02F, der, b"\x03\x00\x17" + b"\x00" * 8)
    frames = session(40000, 8443, client_hello([0x0017], [], versions=(0x0303,)), s_flight)
    dhe = tls12_server_flight(0x009F, der, struct.pack(">H", 256) + b"\xff" * 256 + b"\x00" * 6)
    frames += session(40001, 9443, client_hello([0x0017], [], versions=(0x0303,)), dhe)
    rsa = tls12_server_flight(0x000A, der, b"")
    frames += session(40002, 10443, client_hello([0x0017], []), rsa)
    path = str(tmp_path / "t.pcapng")
    write_pcapng(path, frames)
    result = traffic.detect([path])
    algs = {(f.component, f.usage, f.algorithm): f.status for f in result.findings}
    assert algs[("traffic:8443", KEY_ESTABLISHMENT, "secp256r1")] == S.NOT_APPROVED
    assert algs[("traffic:8443", CIPHER, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")] == S.NOT_APPROVED
    assert algs[("traffic:8443", CERTIFICATE, "RSA-2048")] == S.NOT_APPROVED
    assert algs[("traffic:9443", KEY_ESTABLISHMENT, "DHE-2048")] == S.NOT_APPROVED
    assert algs[("traffic:10443", CIPHER, "TLS_RSA_WITH_3DES_EDE_CBC_SHA")] == S.DEPRECATED
    assert algs[("traffic:10443", KEY_ESTABLISHMENT, "RSA key transport")] == S.NOT_APPROVED
    assert ("traffic:8443", PROTOCOL_VERSION, "TLSv1.2") in algs


def test_ssh_pcap_negotiation(tmp_path):
    c = b"SSH-2.0-OpenSSH_9.6\r\n" + ssh_packet(kexinit_payload(
        ["curve25519-sha256", "ecdh-sha2-nistp384", "ext-info-c"], ["ssh-ed25519", "rsa-sha2-512"],
        ["aes128-ctr", "aes256-ctr"], ["hmac-sha2-256"]))
    s = b"SSH-2.0-OpenSSH_8.2\r\n" + ssh_packet(kexinit_payload(
        ["ecdh-sha2-nistp384", "curve25519-sha256"], ["rsa-sha2-512"], ["aes256-ctr", "aes128-ctr"],
        ["hmac-sha2-512", "hmac-sha2-256"]))
    path = str(tmp_path / "s.pcap")
    write_pcap(path, session(50022, 22, c, s))
    result = traffic.detect([path], include_approved=True)
    algs = {(f.usage, f.algorithm): f.status for f in result.findings}
    assert algs[(KEY_ESTABLISHMENT, "curve25519-sha256")] == S.NOT_APPROVED  # client preference wins
    assert algs[(CIPHER, "aes128-ctr")] == S.NOT_APPROVED
    assert ("mac", "hmac-sha2-256") in algs


def test_ignores_non_crypto_and_bad_files(tmp_path):
    path = str(tmp_path / "http.pcap")
    write_pcap(path, session(50080, 80, b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"))
    bad = tmp_path / "bad.log"
    bad.write_bytes(b"\x00\x01garbage")
    result = traffic.detect([path, str(bad), str(tmp_path / "missing")])
    assert not result.findings
    assert any("missing" in e for e in result.errors)
    assert any("no TLS/SSH handshakes" in e for e in result.errors)  # empty inputs are reported, not silent
    with pytest.raises(ValueError):
        list(pcap.iter_frames(str(bad)))


ZEEK_TSV = """#separator \\x09
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve
#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring
1\tC1\t10.0.0.9\t5000\t10.0.0.2\t443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tsecp256r1
2\tC2\t10.0.0.9\t5001\t10.0.0.2\t443\tTLSv10\tTLS_RSA_WITH_3DES_EDE_CBC_SHA\t-
"""
ZEEK_SSH_JSON = ('{"id.orig_h":"10.0.0.9","id.resp_h":"10.0.0.3","id.resp_p":22,"version":2,'
                 '"kex_alg":"diffie-hellman-group14-sha1","host_key_alg":"ssh-rsa",'
                 '"cipher_alg":"aes128-ctr","mac_alg":"hmac-sha1"}\nnot json\n')


def test_zeek_logs(tmp_path):
    tsv = tmp_path / "ssl.log"
    tsv.write_text(ZEEK_TSV)
    js = tmp_path / "ssh.log"
    js.write_text(ZEEK_SSH_JSON)
    result = traffic.detect([str(tsv), str(js)])
    algs = {(f.host, f.algorithm): f.status for f in result.findings}
    assert algs[("10.0.0.2", "TLSv1")] == S.DEPRECATED
    assert algs[("10.0.0.2", "secp256r1")] == S.NOT_APPROVED
    assert algs[("10.0.0.3", "diffie-hellman-group14-sha1")] == S.DEPRECATED
    assert algs[("10.0.0.3", "hmac-sha1")] == S.DEPRECATED
    assert result.raw[str(tsv)]["sessions"] == 2


def test_wire_helpers():
    assert tls_wire.is_grease(0x0A0A) and not tls_wire.is_grease(0x001D)
    assert tls_wire.cipher_name(0xBEEF) == "0xBEEF" and tls_wire.group_name(0x9999) == "group-0x9999"
    assert tls_wire.parse_server_flight([]) is None
    ch = tls_wire.parse_client_hello(tls_wire.handshake_messages(client_hello([0x0A0A, 0x001D], [0x001D]))[0][1])
    assert ch.groups == ("x25519",) and ch.sni == "svc.test" and ch.versions[0] == "TLSv1.3"


def test_linktypes_and_ipv6():
    tcp = struct.pack(">HHIIBBHHH", 1234, 443, 1, 0, 5 << 4, 0x18, 0, 0, 0) + b"\x16\x03\x01"
    v6 = struct.pack(">IHBB16s16s", 6 << 28, len(tcp), 6, 64,
                     socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
                     socket.inet_pton(socket.AF_INET6, "2001:db8::2")) + tcp
    for lt, frame in ((101, v6), (0, b"\x1e\x00\x00\x00" + v6), (113, b"\x00" * 16 + v6),
                      (276, b"\x00" * 20 + v6), (1, b"\x00" * 12 + b"\x81\x00\x00\x01\x86\xdd" + v6)):
        seg = pcap.parse_segment(lt, frame)
        assert seg is not None and seg.key[0] == "2001:db8:0:0:0:0:0:1" and seg.payload == b"\x16\x03\x01"
    assert pcap.parse_segment(999, v6) is None
    assert pcap.parse_segment(1, b"\x00" * 12 + b"\x08\x06" + b"\x00" * 30) is None


# --- regressions from code review ----------------------------------------------
def test_truncated_handshakes_do_not_abort_detect(tmp_path):
    bad_ch = record(handshake(1, b"\x03\x03" + b"\x00" * 10))      # ClientHello cut short
    bad_sh = record(handshake(2, b"\x03\x03" + b"\x00" * 33))      # ServerHello ends at session id
    frames = session(41000, 443, bad_ch, bad_sh)
    frames += session(41001, 443, client_hello([0x001D], [0x001D]), tls13_server_flight(0x001D))
    path = str(tmp_path / "bad.pcap")
    write_pcap(path, frames)
    result = traffic.detect([path])
    assert any(f.algorithm == "x25519" for f in result.findings)  # the good flow still counts


def test_port_reuse_keeps_both_connections(tmp_path):
    frames = session(42000, 443, client_hello([0x001D], [0x001D]), tls13_server_flight(0x001D))
    second = session(42000, 443, client_hello([0x11ED], [0x11ED]), tls13_server_flight(0x11ED))
    second = [tcp_frame(CLIENT, 42000, SERVER, 443, 9000, 0x02), tcp_frame(SERVER, 443, CLIENT, 42000, 7000, 0x12),
              tcp_frame(CLIENT, 42000, SERVER, 443, 9001, 0x18, client_hello([0x11ED], [0x11ED])),
              tcp_frame(SERVER, 443, CLIENT, 42000, 7001, 0x18, tls13_server_flight(0x11ED))]
    path = str(tmp_path / "reuse.pcap")
    write_pcap(path, frames + second)
    algs = {f.algorithm for f in traffic.detect([path], include_approved=True).findings}
    assert {"x25519", "SecP384r1MLKEM1024"} <= algs


def test_corrupt_lengths_raise_cleanly(tmp_path):
    p1 = tmp_path / "huge.pcap"
    p1.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 0, 0, 2**31, 0))
    p2 = tmp_path / "tiny.pcapng"
    p2.write_bytes(struct.pack("<II", 0x0A0D0D0A, 4) + struct.pack("<I", 0x1A2B3C4D))
    for p in (p1, p2):
        result = traffic.detect([str(p)])
        assert result.errors and "corrupt" in result.errors[0]


def test_zeek_bare_separator_and_gzip(tmp_path):
    import gzip
    text = ZEEK_TSV.replace("#separator \\x09", "#separator")
    gz = tmp_path / "ssl.log.gz"
    with gzip.open(str(gz), "wt") as fh:
        fh.write(text)
    result = traffic.detect([str(gz)])
    assert any(f.algorithm == "TLSv1" for f in result.findings)


def test_unexpected_exception_is_contained(tmp_path, monkeypatch):
    monkeypatch.setattr(traffic, "analyze_zeek", lambda p, a: 1 / 0)
    f = tmp_path / "x.log"
    f.write_text("x")
    result = traffic.detect([str(f)])
    assert "unexpected parse failure" in result.errors[0]
