import socket
import threading
import time

import pytest

from conftest import free_port, kexinit_payload, needs_openssl, ssh_packet
from pqc_audit import cli, discovery
from pqc_audit.discovery import OTHER, PLAINTEXT, SSH, TLS
from pqc_audit.models import load_result
from pqc_audit.sweep import SweepOptions, sweep


# --- expansion -----------------------------------------------------------------
@pytest.mark.parametrize("spec,expected", [
    ("10.0.0.0/24", True), ("2001:db8::/126", True), ("10.0.0.1-50", True), ("10.0.0.1-10.0.0.9", True),
    ("connect-dev.example.com", False), ("10.0.0.1", False), ("example.com/path", False),
])
def test_is_range(spec, expected):
    assert discovery.is_range(spec) is expected


def test_expand_forms():
    assert discovery.expand("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]
    assert discovery.expand("10.0.0.7/32") == ["10.0.0.7"]
    assert discovery.expand("10.0.0.254-255") == ["10.0.0.254", "10.0.0.255"]
    assert discovery.expand("10.0.0.255-10.0.1.1") == ["10.0.0.255", "10.0.1.0", "10.0.1.1"]
    assert discovery.expand("2001:db8::/127") == ["2001:db8::", "2001:db8::1"]
    assert discovery.expand("host.example") == ["host.example"]
    assert discovery.count_hosts("10.0.0.0/24") == 254 and discovery.count_hosts("10.0.0.1-10") == 10


@pytest.mark.parametrize("spec", ["10.0.0.9-1", "10.0.0.1-2001:db8::1", "-oProxyCommand=x", ""])
def test_expand_rejects(spec):
    with pytest.raises(ValueError):
        discovery.expand(spec)


def test_expand_all_exclude_dedupe_and_cap():
    hosts = discovery.expand_all(["10.0.0.0/29", "10.0.0.4-8"], exclude=["10.0.0.1", "10.0.0.2-3"])
    assert hosts == ["10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"]
    with pytest.raises(ValueError, match="max-hosts"):
        discovery.expand_all(["10.0.0.0/16"], max_hosts=1024)
    with pytest.raises(ValueError, match="max-hosts"):
        discovery.expand_all(["2001:db8::/64"])   # must not try to materialise 2^64 addresses


def test_parse_ports():
    assert discovery.parse_ports("22, 443,8443-8445,443") == [22, 443, 8443, 8444, 8445]
    crypto = discovery.parse_ports("crypto,9000")
    assert crypto[-1] == 9000 and 993 in crypto and len(crypto) == len(discovery.CRYPTO_PORTS) + 1
    assert len(discovery.parse_ports("all")) == 65535
    assert discovery.compress_ports([443, 22, 444, 445, 8443]) == "22,443-445,8443"
    for bad in ("0", "70000", "10-5", "", "x"):
        with pytest.raises(ValueError):
            discovery.parse_ports(bad)


def test_rate_limiter_spaces_connections():
    limiter = discovery.RateLimiter(50)
    start = time.monotonic()
    for _ in range(6):
        limiter.wait()
    assert time.monotonic() - start >= 0.09
    unlimited = discovery.RateLimiter(0)
    unlimited.wait()


# --- live identification ----------------------------------------------------------
def serve(handler, count=8):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def loop():
        for _ in range(count):
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                try:
                    handler(conn)
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    return srv, port


def ssh_handler(conn):
    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
    conn.recv(256)
    conn.sendall(ssh_packet(kexinit_payload(["curve25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"], ["hmac-sha2-512"])))


def http_handler(conn):
    conn.recv(1024)
    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")


def smtp_handler(conn):
    conn.sendall(b"220 mail.example ESMTP\r\n")
    conn.recv(256)                                   # EHLO, like a real MTA: no STARTTLS offered
    conn.sendall(b"250-mail.example\r\n250 SIZE 10240000\r\n")


@pytest.fixture
def servers():
    made = [serve(h) for h in (ssh_handler, http_handler, smtp_handler)]
    yield {"ssh": made[0][1], "http": made[1][1], "smtp": made[2][1]}
    for srv, _ in made:
        srv.close()


def test_identify_services(servers):
    ssh = discovery.identify("127.0.0.1", servers["ssh"], sniff=1)
    assert ssh.protocol == SSH and ssh.kexinit.kex == ("curve25519-sha256",) and "OpenSSH_9.6" in ssh.banner
    http = discovery.identify("127.0.0.1", servers["http"], sniff=0.3)
    assert http.protocol == OTHER and http.banner.startswith("HTTP/1.1 400")
    smtp = discovery.identify("127.0.0.1", servers["smtp"], sniff=1)
    assert smtp.protocol == PLAINTEXT and smtp.starttls == "smtp" and smtp.banner.startswith("220")
    assert discovery.identify("127.0.0.1", free_port(), timeout=1) is None


def test_identify_ssh_without_kexinit():
    def banner_only(conn):
        conn.sendall(b"SSH-2.0-dropbear\r\n")
    srv, port = serve(banner_only, 1)
    svc = discovery.identify("127.0.0.1", port, sniff=1, timeout=2)
    srv.close()
    assert svc.protocol == SSH and svc.kexinit is None and "KEXINIT not read" in svc.error


@needs_openssl
def test_identify_tls(tls_server):
    svc = discovery.identify("127.0.0.1", tls_server["port"], sniff=0.3)
    assert svc.protocol == TLS


@needs_openssl
def test_sweep_end_to_end(tls_server, servers):
    opts = SweepOptions(ports=(tls_server["port"], servers["ssh"], servers["http"]), rate=0, tls_workers=4,
                        quick=True)
    result = sweep(["127.0.0.1/32"], opts)
    protos = {(s["port"], s["protocol"]) for s in result.raw["discovery"]["services"]}
    assert protos == {(tls_server["port"], TLS), (servers["ssh"], SSH), (servers["http"], OTHER)}
    comps = {f.component for f in result.findings}
    assert "tls:%d" % tls_server["port"] in comps and "ssh:%d" % servers["ssh"] in comps
    assert any(p.name == "OpenSSH" for p in result.products)


def test_sweep_only_filter_and_ssh_errors(servers):
    def banner_only(conn):
        conn.sendall(b"SSH-2.0-weird\r\n")
    srv, port = serve(banner_only, 1)
    result = sweep(["127.0.0.1"], SweepOptions(ports=(servers["ssh"], port, servers["http"]), rate=0, only="ssh"))
    srv.close()
    assert {f.component for f in result.findings} == {"ssh:%d" % servers["ssh"]}
    assert any("KEXINIT not read" in e for e in result.errors)


# --- CLI wiring ------------------------------------------------------------------------
@needs_openssl
def test_cli_sweep_and_ranges_in_scan_commands(tls_server, servers, tmp_path, capsys):
    out = str(tmp_path / "sweep.json")
    ports = "%d,%d" % (tls_server["port"], servers["ssh"])
    assert cli.main(["sweep", "127.0.0.1/32", "-p", ports, "--rate", "0", "--quick", "-q", "-o", out]) == 0
    assert "discovered 2 service(s)" in capsys.readouterr().err
    assert load_result(out).kind == "sweep"

    tls_out = str(tmp_path / "tls.json")
    assert cli.main(["tls-scan", "127.0.0.1-1", "--range-port", str(tls_server["port"]), "--quick",
                     "--rate", "0", "-q", "-o", tls_out]) == 0
    assert any(f.protocol == "TLS" for f in load_result(tls_out).findings)

    ssh_out = str(tmp_path / "ssh.json")
    assert cli.main(["ssh-scan", "127.0.0.1/32", "--range-port", str(servers["ssh"]), "--rate", "0",
                     "-q", "-o", ssh_out]) == 0
    assert any(f.protocol == "SSH" for f in load_result(ssh_out).findings)


def test_cli_sweep_guards(capsys):
    assert cli.main(["sweep", "10.0.0.0/16", "-q"]) == 1
    assert "max-hosts" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["sweep"])
