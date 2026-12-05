import pytest

from conftest import free_port
from pqc_audit import cli, discovery, nmap, shell, starttls
from pqc_audit import sweep as sweep_mod
from pqc_audit.discovery import OTHER, PLAINTEXT, TLS, UNTESTED, Endpoint, Service
from pqc_audit.models import Finding, ScanResult, load_result
from pqc_audit.policy import Status
from pqc_audit.sweep import SweepOptions, sweep, sweep_nmap_xml
from test_discovery import serve, ssh_handler

SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - 10.0.0.5">
<host><status state="up"/>
 <address addr="10.0.0.5" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
 <hostnames><hostname name="mail.example" type="user"/><hostname name="ptr.example" type="PTR"/></hostnames>
 <ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
  <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
  <port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
  <port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
  <port protocol="udp" portid="500"><state state="open"/><service name="isakmp"/></port>
  <port protocol="udp" portid="161"><state state="open|filtered"/></port>
 </ports></host>
<host><address addr="2001:db8::1" addrtype="ipv6"/>
 <ports><port protocol="tcp" portid="993"><state state="open"/></port></ports></host>
<host><status state="down"/></host>
</nmaprun>"""


def mysql_greeting(ssl: bool) -> bytes:
    caps = 0xFFFF if ssl else 0xFFFF & ~starttls.MYSQL_CLIENT_SSL
    payload = b"\x0a" + b"8.0.36\x00" + b"\x01\x00\x00\x00" + b"abcdefgh" + b"\x00" + caps.to_bytes(2, "little")
    payload += b"\x21\x02\x00" + b"\x00" * 13
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


# --- nmap XML / command ---------------------------------------------------------------
def test_parse_nmap_xml():
    eps = nmap.parse_nmap_xml(SAMPLE)
    assert [(e.host, e.port, e.transport, e.hint) for e in eps] == [
        ("10.0.0.5", 22, "tcp", "ssh"), ("10.0.0.5", 443, "tcp", "http"), ("10.0.0.5", 5432, "tcp", "postgresql"),
        ("10.0.0.5", 500, "udp", "isakmp"), ("2001:db8::1", 993, "tcp", ""),
    ]
    assert eps[0].sni == "mail.example" and eps[-1].sni is None     # PTR names are not used for SNI


@pytest.mark.parametrize("text", ["garbage", "<scan/>"])
def test_parse_nmap_xml_rejects(text):
    with pytest.raises(ValueError, match="not nmap XML"):
        nmap.parse_nmap_xml(text)


def test_split_args_and_command():
    assert nmap.split_args("-T4 -Pn --max-rate 300") == ["-T4", "-Pn", "--max-rate", "300"]
    for bad in ("-oN out.txt", "-p 1-10", "-p1-10", "-iL hosts", "--resume x"):
        with pytest.raises(ValueError, match="may not set"):
            nmap.split_args(bad)
    cmd = nmap.nmap_command([22, 443, 444], ["-T4"])
    assert cmd[:5] == ["nmap", "-n", "--open", "-p", "22,443-444"] and cmd[-4:] == ["-oX", "-", "-iL", "-"]
    assert "-T4" in cmd


def test_run_nmap(monkeypatch):
    seen = {}

    def fake_run(cmd, timeout, stdin):
        seen.update(cmd=cmd, stdin=stdin)
        return shell.CmdResult(0, SAMPLE, "")
    monkeypatch.setattr(shell, "have", lambda tool: True)
    monkeypatch.setattr(shell, "run", fake_run)
    assert len(nmap.run_nmap(["10.0.0.5", "10.0.0.6"], [22, 443])) == 5
    assert seen["stdin"] == "10.0.0.5\n10.0.0.6\n" and "22,443" in seen["cmd"]

    monkeypatch.setattr(shell, "run", lambda *a, **k: shell.CmdResult(1, "", "Failed to resolve"))
    with pytest.raises(RuntimeError, match="Failed to resolve"):
        nmap.run_nmap(["x"], [22])
    monkeypatch.setattr(shell, "run", lambda *a, **k: shell.CmdResult(shell.RC_TIMEOUT, "", ""))
    with pytest.raises(RuntimeError, match="timed out"):
        nmap.run_nmap(["x"], [22])
    monkeypatch.setattr(shell, "have", lambda tool: False)
    with pytest.raises(RuntimeError, match="not found"):
        nmap.run_nmap(["x"], [22])


# --- STARTTLS / inventory-only recognition ------------------------------------------------
@pytest.mark.parametrize("first,port,proto", [
    (b"* OK IMAP4rev1 ready\r\n", 143, "imap"), (b"+OK POP3 ready\r\n", 110, "pop3"),
    (b"220 ProFTPD Server\r\n", 21, "ftp"), (b"220 mx.example ESMTP Postfix\r\n", 25, "smtp"),
    (b"HTTP/1.1 400\r\n", 80, None), (mysql_greeting(True), 3306, "mysql"), (b"\x05\x00\x00\x00\x0b", 9, None),
])
def test_banner_protocol(first, port, proto):
    assert starttls.banner_protocol(first, port) == proto


def test_mysql_greeting_flags():
    assert starttls.mysql_offers_tls(mysql_greeting(True)) is True
    assert starttls.mysql_offers_tls(mysql_greeting(False)) is False
    assert starttls.mysql_offers_tls(mysql_greeting(True)[:12]) is None


@pytest.mark.parametrize("transport,port,name,label", [
    ("udp", 500, "", "IPsec"), ("tcp", 500, "", None), ("tcp", 3389, "", "RDP"), ("tcp", 9999, "ms-wbt-server", "RDP"),
    ("udp", 443, "", "QUIC"), ("tcp", 443, "https", None), ("tcp", 1194, "", "OpenVPN"), ("udp", 51820, "", "WireGuard"),
])
def test_untested(transport, port, name, label):
    assert starttls.untested(transport, port, name) == label


def test_from_nmap_and_port_fallback():
    assert starttls.from_nmap("PostgreSQL") == "postgres" and starttls.from_nmap("http") is None
    ldap = discovery._port_fallback(Service("h", 389, OTHER, error="silent"))
    assert (ldap.protocol, ldap.starttls, ldap.error) == (TLS, "ldap", "")
    rdp = discovery._port_fallback(Service("h", 3389, OTHER))
    assert (rdp.protocol, rdp.banner) == (UNTESTED, "RDP")
    assert discovery._port_fallback(Service("h", 8080, OTHER)).protocol == OTHER


def smtp_starttls_handler(conn):
    conn.sendall(b"220 mx.test ESMTP\r\n")
    if conn.recv(256).startswith(b"EHLO"):
        conn.sendall(b"250-mx.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 SMTPUTF8\r\n")


def imap_handler(conn):
    conn.sendall(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\n")


def pop3_plain_handler(conn):
    conn.sendall(b"+OK ready\r\n")
    conn.recv(64)
    conn.sendall(b"+OK\r\nUSER\r\n.\r\n")


def mysql_handler(ssl):
    return lambda conn: conn.sendall(mysql_greeting(ssl))


def closes_handler(conn):
    conn.recv(1024)


@pytest.mark.parametrize("handler,protocol,proto", [
    (smtp_starttls_handler, TLS, "smtp"), (imap_handler, TLS, "imap"), (pop3_plain_handler, PLAINTEXT, "pop3"),
    (mysql_handler(True), TLS, "mysql"), (mysql_handler(False), PLAINTEXT, "mysql"),
])
def test_identify_starttls(handler, protocol, proto):
    srv, port = serve(handler, 1)
    svc = discovery.identify("127.0.0.1", port, timeout=2, sniff=1)
    srv.close()
    assert (svc.protocol, svc.starttls) == (protocol, proto)


def test_probe_endpoint_hints():
    srv, port = serve(closes_handler, 2)
    pg = discovery.probe_endpoint(Endpoint("127.0.0.1", port, hint="postgresql"), timeout=2, sniff=0.3)
    plain = discovery.probe_endpoint(Endpoint("127.0.0.1", port), timeout=2, sniff=0.3)
    srv.close()
    assert (pg.protocol, pg.starttls) == (TLS, "postgres") and plain.protocol == OTHER
    ike = discovery.probe_endpoint(Endpoint("127.0.0.1", 500, transport="udp", hint="isakmp"))
    assert (ike.protocol, ike.banner, ike.transport) == (UNTESTED, "IPsec", "udp")
    assert discovery.probe_endpoint(Endpoint("127.0.0.1", 161, transport="udp")) is None
    gone = free_port()
    assert discovery.probe_endpoint(Endpoint("127.0.0.1", gone, hint="ssh"), timeout=1).error.startswith("nmap")
    assert discovery.probe_endpoint(Endpoint("127.0.0.1", gone), timeout=1) is None


def test_connect_discovery_refuses_huge_sweeps():
    with pytest.raises(ValueError, match="--nmap"):
        discovery.discover(["10.0.0.%d" % i for i in range(1, 255)], list(range(1, 1000)))


# --- sweep with nmap ----------------------------------------------------------------------
@pytest.fixture
def fake_tls(monkeypatch):
    targets = []

    def fake_scan(target, workers, timeout, quick):
        targets.append(target)
        return ScanResult(kind="tls-scan", findings=(Finding(target.host, "tls:%d" % target.port, "TLS",
                                                             "protocol-version", "TLSv1.3", Status.CNSA2),))
    monkeypatch.setattr(sweep_mod, "scan_target", fake_scan)
    return targets


def nmap_xml(tmp_path, ports):
    rows = "".join('<port protocol="%s" portid="%d"><state state="open"/><service name="%s"/></port>' % p
                   for p in ports)
    path = tmp_path / "scan.xml"
    path.write_text('<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/>'
                    '<hostnames><hostname name="mx.test" type="user"/></hostnames><ports>%s</ports></host></nmaprun>'
                    % rows)
    return str(path)


def test_sweep_nmap_xml(tmp_path, fake_tls):
    ssh_srv, ssh_port = serve(ssh_handler, 1)
    smtp_srv, smtp_port = serve(smtp_starttls_handler, 1)
    pop_srv, pop_port = serve(pop3_plain_handler, 1)
    path = nmap_xml(tmp_path, [("tcp", ssh_port, "ssh"), ("tcp", smtp_port, "smtp"), ("tcp", pop_port, "pop3"),
                               ("udp", 500, "isakmp")])
    result = sweep_nmap_xml([path], SweepOptions(rate=0))
    for srv in (ssh_srv, smtp_srv, pop_srv):
        srv.close()
    comps = {f.component: f for f in result.findings}
    assert "ssh:%d" % ssh_port in comps
    assert comps["udp:500"].status == Status.UNKNOWN and comps["udp:500"].protocol == "IPsec"
    assert comps["tcp:%d" % pop_port].algorithm == "plaintext (no STARTTLS offered)"
    assert [(t.port, t.starttls, t.sni) for t in fake_tls] == [(smtp_port, "smtp", "mx.test")]
    assert result.raw["discovery"]["method"] == "nmap-xml" and result.raw["discovery"]["nmap_open_ports"] == 4

    excluded = sweep_nmap_xml([path], SweepOptions(rate=0, exclude=("127.0.0.0/30",)))
    assert not excluded.findings and excluded.raw["discovery"]["services"] == []


def test_sweep_runs_nmap(monkeypatch, fake_tls):
    srv, port = serve(ssh_handler, 1)
    calls = []

    def fake_nmap(hosts, ports, extra):
        calls.append((list(hosts), list(ports), list(extra)))
        return [Endpoint("127.0.0.1", port, hint="ssh")]
    monkeypatch.setattr(sweep_mod, "run_nmap", fake_nmap)
    result = sweep(["127.0.0.1/32"], SweepOptions(ports=tuple(range(1, 2000)), rate=0, nmap=True,
                                                  nmap_args=("-T4",)))
    srv.close()
    assert calls == [(["127.0.0.1"], list(range(1, 2000)), ["-T4"])]
    assert result.raw["discovery"]["ports"] == "1999 ports"
    assert any(f.component == "ssh:%d" % port for f in result.findings)


@pytest.mark.skipif(not shell.have("nmap"), reason="nmap not installed")
def test_sweep_with_real_nmap(fake_tls):
    srv, port = serve(ssh_handler, 4)          # nmap's own connect scan uses one accept
    closed = free_port()
    result = sweep(["127.0.0.1"], SweepOptions(ports=(port, closed), rate=0, nmap=True, nmap_args=("-Pn",)))
    srv.close()
    assert [(s["port"], s["protocol"]) for s in result.raw["discovery"]["services"]] == [(port, "ssh")]


def test_cli_nmap_options(tmp_path, capsys, fake_tls):
    srv, port = serve(ssh_handler, 1)
    path = nmap_xml(tmp_path, [("tcp", port, "ssh")])
    out = str(tmp_path / "r.json")
    assert cli.main(["sweep", "--nmap-xml", path, "--rate", "0", "-q", "-o", out]) == 0
    srv.close()
    assert "nmap: 1 open port(s)" in capsys.readouterr().err and load_result(out).kind == "sweep"
    with pytest.raises(SystemExit):
        cli.main(["sweep", "10.0.0.1", "--nmap-xml", path])
    assert cli.main(["sweep", "10.0.0.1", "--nmap", "--nmap-args=-oN x", "-q"]) == 1
    assert cli.main(["sweep", "10.0.0.0/24", "-p", "all", "-q"]) == 1
    assert "--nmap" in capsys.readouterr().err
