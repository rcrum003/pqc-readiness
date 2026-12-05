import os

from conftest import make_cert, needs_openssl
from pqc_audit.collectors import collect_host, default_hostname, software, sshd, trust, vpn, webservers
from pqc_audit.models import CIPHER, KEY_ESTABLISHMENT, PROTOCOL_VERSION
from pqc_audit.policy import Status as S


def write(root, rel, text):
    path = os.path.join(str(root), rel.lstrip("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


# --- web servers ------------------------------------------------------------
@needs_openssl
def test_nginx_follows_includes_and_ignores_disabled(tmp_path):
    cert_src = make_cert(tmp_path, "site", "rsa:2048", "-sha256")
    cert = "/etc/ssl/site.pem"
    write(tmp_path, cert, open(cert_src).read())
    write(tmp_path, "/etc/nginx/nginx.conf",
          "http {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2; # old\n  include /etc/nginx/sites-enabled/*;\n}\n")
    write(tmp_path, "/etc/nginx/sites-enabled/app",
          "server {\n ssl_certificate %s;\n ssl_certificate_key /x.key;\n"
          " ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;\n"
          " ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n}\n" % cert)
    write(tmp_path, "/etc/nginx/sites-available/disabled", "ssl_protocols SSLv3;\n")
    findings, raw, errors = webservers.collect_webservers("h", str(tmp_path))
    algs = {(f.usage, f.algorithm): f.status for f in findings}
    assert algs[(PROTOCOL_VERSION, "TLSv1")] == S.DEPRECATED
    assert algs[(PROTOCOL_VERSION, "TLSv1.3 not enabled")] == S.NOT_APPROVED
    assert (PROTOCOL_VERSION, "SSLv3") not in algs  # sites-available is not included
    assert algs[(CIPHER, "ECDHE-RSA-AES256-GCM-SHA384")] == S.CNSA1
    assert algs[(CIPHER, "TLS_AES_256_GCM_SHA384")] == S.CNSA2
    assert algs[(KEY_ESTABLISHMENT, "library default groups")] == S.NOT_APPROVED
    assert any(f.algorithm == "RSA-2048" for f in findings)
    assert raw["tls_directives"]["nginx"]["files"] == 2 and not errors


def test_apache_directives_and_protocol_math(tmp_path):
    write(tmp_path, "/etc/apache2/apache2.conf", "IncludeOptional mods-enabled/*.conf\n")
    write(tmp_path, "/etc/apache2/mods-enabled/ssl.conf",
          "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256\n"
          "SSLCipherSuite SSL HIGH:!aNULL\nSSLOpenSSLConfCmd Curves X25519MLKEM768:secp384r1\n"
          "SSLCertificateFile /nonexistent.pem\n")
    findings, _raw, errors = webservers.collect_webservers("h", str(tmp_path))
    algs = {(f.usage, f.algorithm): f.status for f in findings}
    assert algs[(PROTOCOL_VERSION, "TLSv1.3")] == S.CNSA2
    assert (PROTOCOL_VERSION, "TLSv1") not in algs
    assert algs[(KEY_ESTABLISHMENT, "X25519MLKEM768")] == S.PQ_TRANSITIONAL
    assert algs[(CIPHER, "TLS_AES_128_GCM_SHA256")] == S.NOT_APPROVED
    assert errors  # missing cert file reported, not raised


def test_haproxy_parse(tmp_path):
    path = write(tmp_path, "/etc/haproxy/haproxy.cfg",
                 "global\n ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384\n"
                 " ssl-default-bind-curves secp384r1\nfrontend f\n bind :443 ssl crt /c.pem ssl-min-ver TLSv1.2\n")
    ds = webservers.parse_haproxy([path])
    kinds = {(d.kind, d.value) for d in ds}
    assert ("protocols", "TLSv1.2 TLSv1.3") in kinds and ("cert", "/c.pem") in kinds
    assert ("groups", "secp384r1") in kinds


def test_enabled_protocols():
    assert webservers.enabled_protocols("all -SSLv3 -TLSv1 -TLSv1.1") == {"TLSv1.2", "TLSv1.3"}
    assert webservers.enabled_protocols("TLSv1.2 TLSv1.3") == {"TLSv1.2", "TLSv1.3"}
    assert webservers.enabled_protocols("+TLSv1.3 bogus") == {"TLSv1.3"}


def test_auto_groups():
    d = webservers.Directive("nginx", "/f", "groups", "auto")
    assert webservers.directive_findings("h", d)[0].algorithm == "library default groups"


@needs_openssl
def test_cipher_list_aggregates_by_status():
    d = webservers.Directive("nginx", "/f", "ciphers", "HIGH:!aNULL")
    findings = webservers.directive_findings("h", d)
    assert len(findings) <= 4 and any("TLS 1.2 ciphers" in f.algorithm for f in findings)


# --- sshd -------------------------------------------------------------------
SSHD_T = """port 22
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com
hostkey /etc/ssh/ssh_host_rsa_key
hostkey /etc/ssh/ssh_host_ed25519_key
"""


def test_parse_sshd_t_and_findings():
    cfg = sshd.parse_sshd_t(SSHD_T)
    assert len(cfg["hostkey"]) == 2
    findings = sshd.config_findings("h", cfg)
    algs = {f.algorithm: f for f in findings}
    assert algs["curve25519-sha256"].status == S.NOT_APPROVED
    assert algs["curve25519-sha256"].component == "sshd_config"
    assert "configured" in algs["curve25519-sha256"].detail
    assert "no PQ key exchange" not in algs  # sntrup is PQ


def test_sshd_collect_key_files(tmp_path, monkeypatch):
    write(tmp_path, "/etc/ssh/ssh_host_ed25519_key.pub", "x")
    write(tmp_path, "/home/alice/.ssh/authorized_keys", "x")

    class R:
        ok = True
        stdout = "256 SHA256:abc alice@laptop (ED25519)\n"
    monkeypatch.setattr(sshd.shell, "run", lambda *a, **k: R())
    findings, raw, _ = sshd.collect_sshd("h", str(tmp_path))
    comps = {f.component for f in findings}
    assert comps == {"sshd_hostkeys", "authorized_keys"}
    assert raw["authorized_keys_files"]
    assert any("alice@laptop" in f.detail for f in findings)


# --- VPN --------------------------------------------------------------------
def test_ipsec_swanctl_and_libreswan(tmp_path):
    write(tmp_path, "/etc/swanctl/swanctl.conf",
          "connections {\n gw {\n  proposals = aes256-sha384-ecp384-ke1_mlkem1024,aes128-sha256-modp2048\n"
          "  children { c { esp_proposals = aes256gcm16-modp2048s256 } }\n }\n}\n")
    write(tmp_path, "/etc/ipsec.d/old.conf", "conn old\n  ike=3des-sha1;dh2\n")
    write(tmp_path, "/etc/ipsec.d/def.conf", "conn d\n  left=1.2.3.4\n")
    findings, raw, _ = vpn.collect_ipsec("h", str(tmp_path))
    algs = {f.algorithm: f.status for f in findings}
    assert algs["ecp384 (group 20)"] == S.CNSA1
    assert algs["mlkem1024 (group 37)"] == S.CNSA2
    assert algs["modp2048s256 (group 24)"] == S.DEPRECATED
    assert algs["modp1024 (group 2)"] == S.DEPRECATED
    assert algs["3des"] == S.DEPRECATED
    assert algs["default proposals"] == S.NOT_APPROVED
    assert raw["proposal_lines"] == 3


def test_ipsec_strict_proposal_keeps_last_token():
    algs = {f.algorithm: f.status for f in vpn.proposal_findings("h", "/f", "ike", "aes256gcm16-modp2048!")}
    assert algs["modp2048 (group 14)"] == S.NOT_APPROVED


def test_ipsec_unreadable_file_is_reported(tmp_path, monkeypatch):
    write(tmp_path, "/etc/ipsec.conf", "conn x\n ike=aes256-sha384-ecp384\n")
    real_open = open

    def deny(path, *a, **k):
        if str(path).endswith("ipsec.conf"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", deny)
    _f, _raw, errors = vpn.collect_ipsec("h", str(tmp_path))
    assert errors and "Permission denied" in errors[0]


def test_ipsec_default_keyword():
    findings = vpn.proposal_findings("h", "/f", "proposals", "default")
    assert findings[0].algorithm == "default proposals"


def test_wireguard(tmp_path):
    write(tmp_path, "/etc/wireguard/wg0.conf",
          "[Interface]\nPrivateKey = SECRET\n[Peer]\nPublicKey = a\nPresharedKey = b\n[Peer]\nPublicKey = c\n")
    write(tmp_path, "/etc/wireguard/wg1.conf", "[Interface]\n[Peer]\nPresharedKey = z\n")
    findings, _, _ = vpn.collect_wireguard("h", str(tmp_path))
    kex = {f.component.split("/")[-1]: f for f in findings if f.usage == KEY_ESTABLISHMENT}
    assert kex["wg0.conf"].status == S.NOT_APPROVED and "1/2" in kex["wg0.conf"].detail
    assert kex["wg1.conf"].status == S.PQ_TRANSITIONAL
    assert not any("SECRET" in f.detail for f in findings)


# --- keyrings / certificates -------------------------------------------------
GPG_COLONS = """pub:-:4096:1:871920D1991BC93C:1537196506:::-:::scSC::::::23::0:
fpr:::::::::843938DF228D22F7B3742BC0D94AA3F0EFE21092:
uid:-::::1537196506::B9F5::Ubuntu Archive Automatic Signing Key (2018) <ftpmaster@ubuntu.com>::::::::::0:
pub:-:255:22:AAAAAAAABBBBBBBB:1600000000:::-:::scSC:::::ed25519:::0:
uid:-::::1::X::Some Vendor <a@b>::::::::::0:
pub:-:1024:17:CCCCCCCCDDDDDDDD:1100000000:::-:::scSC::::::::0:
"""


def test_keyring_findings():
    findings = trust.keyring_findings("h", "/usr/share/keyrings/x.gpg", GPG_COLONS)
    got = [(f.algorithm, f.status) for f in findings]
    assert got == [("RSA-4096", S.CNSA1), ("EdDSA ed25519", S.NOT_APPROVED), ("DSA-1024", S.DEPRECATED)]
    assert "Ubuntu Archive" in findings[0].detail


def test_collect_keyrings_without_gpg(tmp_path, monkeypatch):
    write(tmp_path, "/etc/apt/trusted.gpg.d/a.gpg", "x")
    write(tmp_path, "/usr/share/keyrings/ubuntu-archive-removed-keys.gpg", "x")
    monkeypatch.setattr(trust.shell, "have", lambda tool: False)
    findings, raw, errors = trust.collect_keyrings("h", str(tmp_path))
    assert not findings and errors and len(raw["keyrings"]) == 1


@needs_openssl
def test_collect_certificates(tmp_path):
    root = tmp_path / "root"
    cert = make_cert(tmp_path, "le", "ec:ec_paramgen_curve:P-256", "-sha256")
    write(root, "/etc/letsencrypt/live/site/cert.pem", open(cert).read())
    write(root, "/etc/ssl/certs/ca-certificates.crt", open(cert).read())
    findings, raw, errors = trust.collect_certificates("h", str(root))
    assert any(f.component.startswith("truststore:") for f in findings)
    assert any(f.algorithm == "ECDSA P-256" for f in findings) and not errors


# --- software ---------------------------------------------------------------
def test_software_parsers():
    assert software.openssl_product("h", "OpenSSL 3.0.13 30 Jan 2024").pqc_capable is False
    assert software.openssl_product("h", "OpenSSL 3.5.1 1 Jul 2025").pqc_capable is True
    assert software.openssh_client_product("h", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL").version == "9.6p1"
    assert software.openssh_client_product("h", "OpenSSH_8.2p1").pqc_capable is False
    assert software.openssh_client_product("h", "OpenSSH_8.9p1").pqc_capable is True
    assert software.openssh_client_product("h", "OpenSSH_10.0p2").pqc_capable is True
    ng = software.nginx_product("h", "nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.2 15 Mar 2022 "
                                     "(running with OpenSSL 3.5.0 8 Apr 2025)")
    assert ng.pqc_capable is True and "3.5.0" in ng.note
    assert software.apache_product("h", "Server version: Apache/2.4.58 (Ubuntu)").version == "2.4.58"
    assert software.haproxy_product("h", "HAProxy version 2.8.5\nRunning on: OpenSSL 3.0.13").pqc_capable is False
    assert software.strongswan_product("h", "Linux strongSwan U5.9.13/K6.8").pqc_capable is False
    assert software.strongswan_product("h", "strongSwan swanctl 6.0.1").pqc_capable is True
    assert software.strongswan_product("h", "Libreswan 4.14").pqc_capable is None
    assert software.wireguard_product("h", "wireguard-tools v1.0.20210914").pqc_capable is False
    assert software.os_product("h", 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n', "Linux 6.8").name == "Operating system"
    for fn in (software.openssl_product, software.nginx_product, software.haproxy_product,
               software.strongswan_product, software.wireguard_product, software.apache_product):
        assert fn("h", "nothing here") is None


def test_collect_host_on_fake_root(tmp_path):
    write(tmp_path, "/etc/os-release", 'PRETTY_NAME="Test OS 1"\n')
    result = collect_host("box", str(tmp_path), skip=("keyrings",))
    assert result.kind == "host-collect" and "box" in result.raw
    assert any(p.name == "Operating system" for p in result.products)
    assert default_hostname()


def test_collect_host_survives_broken_collector(tmp_path, monkeypatch):
    import pqc_audit.collectors as col

    def boom(host, root):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(col, "COLLECTORS", (("broken", boom),))
    result = col.collect_host("box", str(tmp_path))
    assert any("kaboom" in e for e in result.errors)


def test_authorized_keys_symlink_refused(tmp_path, monkeypatch):
    secret = write(tmp_path, "/etc/shadow-ish", "root:x")
    link = os.path.join(str(tmp_path), "home/mallory/.ssh/authorized_keys")
    os.makedirs(os.path.dirname(link))
    os.symlink(secret, link)
    calls = []
    monkeypatch.setattr(sshd.shell, "run", lambda cmd, **k: calls.append(cmd) or type("R", (), {"ok": True, "stdout": ""})())
    findings, _raw, errors = sshd.collect_sshd("h", str(tmp_path))
    assert not any(secret in " ".join(c) for c in calls)
    assert any("symlinked" in e for e in errors)


def test_authorized_keys_file_patterns(tmp_path):
    write(tmp_path, "/home/bob/.ssh/authorized_keys2", "x")
    write(tmp_path, "/etc/ssh/keys/bob", "x")
    paths = sshd.authorized_key_paths(str(tmp_path), [".ssh/authorized_keys2", "/etc/ssh/keys/%u", "none"])
    assert [p[len(str(tmp_path)):] for p in paths] == ["/etc/ssh/keys/bob", "/home/bob/.ssh/authorized_keys2"]


def test_authorized_keys_live_system_lookup():
    assert isinstance(sshd.authorized_key_paths("", [".ssh/authorized_keys"]), list)


def test_revoked_gpg_key_flagged():
    text = "pub:r:2048:1:AAAA:1:::-:::sc::::::23::0:\nuid:r::::1::X::Old Key <o@x>::::::::::0:\n"
    f = trust.keyring_findings("h", "/k.gpg", text)[0]
    assert "REVOKED" in f.detail


@needs_openssl
def test_haproxy_crt_directory_and_relative_paths(tmp_path):
    cert = make_cert(tmp_path, "hp", "ec:ec_paramgen_curve:P-384")
    root = tmp_path / "root"
    write(root, "/etc/haproxy/certs/site.pem", open(cert).read())
    write(root, "/etc/nginx/rel.pem", open(cert).read())
    write(root, "/etc/haproxy/haproxy.cfg", "frontend f\n bind :443 ssl crt /etc/haproxy/certs/\n")
    write(root, "/etc/nginx/nginx.conf", "ssl_certificate rel.pem;\n")
    findings, raw, errors = webservers.collect_webservers("h", str(root))
    comps = {f.component for f in findings if f.algorithm == "ECDSA P-384"}
    assert any(c.endswith("/etc/haproxy/certs/site.pem") for c in comps)
    assert any(c.endswith("/etc/nginx/rel.pem") for c in comps) and not errors
