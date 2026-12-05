import csv
import json
import os

import pytest

from conftest import make_cert, needs_openssl
from pqc_audit import assets as assets_mod
from pqc_audit import cli, report
from pqc_audit.models import (KEY_ESTABLISHMENT, SIGNATURE, Finding, Product, ScanResult, dump_result,
                              load_result)
from pqc_audit.policy import Status as S

ASSETS = """host,aliases,owner,product,criticality,internet_facing,long_term_data,widely_depended,notes
portal.example,10.0.0.1;portal,Infra Team,nginx/Ubuntu 24.04,high,yes,yes,no,client portal
# comment row,,,,,,,,
intranet.example,,IT,,low,no,no,no,
"""


@pytest.fixture
def assets_file(tmp_path):
    p = tmp_path / "assets.csv"
    p.write_text(ASSETS)
    return str(p)


def F(host, alg, status, usage=KEY_ESTABLISHMENT, protocol="TLS", comp="tls:443"):
    return Finding(host, comp, protocol, usage, alg, status, "d", "tls-scan")


def test_load_assets_and_lookup(assets_file, tmp_path):
    a = assets_mod.load_assets(assets_file)
    portal = assets_mod.lookup(a, "10.0.0.1")
    assert portal.owner == "Infra Team" and portal.flagged and portal.internet_facing
    assert assets_mod.lookup(a, "intranet.example:443").criticality == "low"
    assert assets_mod.lookup(a, "unknown") is None
    assert assets_mod.load_assets(None) == {}
    bad = tmp_path / "bad.csv"
    bad.write_text("host,criticality\nx,extreme\n")
    with pytest.raises(ValueError):
        assets_mod.load_assets(str(bad))
    nohost = tmp_path / "nohost.csv"
    nohost.write_text("name\nx\n")
    with pytest.raises(ValueError):
        assets_mod.load_assets(str(nohost))


def test_priority_ordering(assets_file):
    a = assets_mod.load_assets(assets_file)
    rows = report.build_rows([
        F("intranet.example", "x25519", S.NOT_APPROVED),
        F("portal.example", "x25519", S.NOT_APPROVED),
        F("portal.example", "MLKEM1024", S.CNSA2),
        F("portal.example", "x25519", S.NOT_APPROVED),  # duplicate dropped
    ], a)
    assert len(rows) == 3
    assert rows[0].finding.host == "portal.example" and rows[0].priority > rows[1].priority
    assert next(r for r in rows if r.finding.status == S.CNSA2).priority == 0


def test_plan_groups_and_actions(assets_file):
    a = assets_mod.load_assets(assets_file)
    rows = report.build_rows([
        F("portal.example", "x25519", S.NOT_APPROVED), F("portal.example", "ffdhe2048", S.NOT_APPROVED),
        F("portal.example", "TLSv1", S.DEPRECATED, usage="protocol-version"),
        F("portal.example", "RSA-2048", S.NOT_APPROVED, usage=SIGNATURE),
        F("other", "ssh-rsa", S.DEPRECATED, usage=SIGNATURE, protocol="SSH", comp="ssh:22"),
        F("other", "weird", S.UNKNOWN, protocol="Other"),
    ], a)
    plan = report.plan_items(rows)
    kx = next(i for i in plan if i["usage"] == KEY_ESTABLISHMENT and i["host"] == "portal.example")
    assert kx["affected_algorithms"] == "ffdhe2048; x25519" and kx["owner"] == "Infra Team"
    assert "SecP384r1MLKEM1024" in kx["proposed_path"]
    assert plan[0]["poam_id"] == "PQC-0001"
    sig = next(i for i in plan if i["host"] == "portal.example" and i["usage"] == SIGNATURE)
    assert "Reissue" in sig["proposed_path"]  # TLS cert findings map to PKI actions
    assert next(i for i in plan if i["host"] == "other" and i["protocol"] == "SSH")["owner"] == "UNASSIGNED"
    assert report.suggested_action("Other", "x") == report.DEFAULT_ACTION


def test_write_report_and_fail_on(tmp_path, assets_file):
    a = assets_mod.load_assets(assets_file)
    findings = [F("portal.example", "x25519", S.NOT_APPROVED), F("portal.example", "TLSv1.3", S.CNSA2)]
    products = [Product("portal.example", "OpenSSL", "3.0.13", False, "upgrade"),
                Product("portal.example", "OpenSSL", "3.0.13", False, "upgrade")]
    paths = report.write_report(findings, products, a, str(tmp_path / "out"), ["gap one"])
    with open(paths["products.csv"]) as fh:
        prods = list(csv.DictReader(fh))
    assert len(prods) == 1 and prods[0]["owner"] == "Infra Team"
    summary = open(paths["summary.md"]).read()
    assert "portal.example" in summary and "gap one" in summary and "OpenSSL 3.0.13" in summary
    assert report.count_at_or_above(findings, S.NOT_APPROVED) == 1
    assert report.count_at_or_above(findings, None) == 0


def test_result_roundtrip_and_validation(tmp_path):
    r = ScanResult("x", (F("h", "a", S.CNSA1),), (Product("h", "p", "1", None),), {"k": 1}, ("e",))
    path = str(tmp_path / "r.json")
    dump_result(r, path)
    back = load_result(path)
    assert back.findings == r.findings and back.products == r.products and back.errors == ("e",)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"tool": "other"}))
    with pytest.raises(ValueError):
        load_result(str(bad))


# --- CLI ---------------------------------------------------------------------
@needs_openssl
def test_cli_certs_then_report(tmp_path, assets_file, capsys):
    make_cert(tmp_path, "c", "rsa:2048", "-sha256")
    out = str(tmp_path / "certs.json")
    assert cli.main(["certs", str(tmp_path), "--hostname", "portal.example", "-o", out]) == 0
    assert "RSA-2048" in capsys.readouterr().out
    rep = str(tmp_path / "rep")
    assert cli.main(["report", str(tmp_path), "--assets", assets_file, "--out-dir", rep]) == 0
    assert os.path.exists(os.path.join(rep, "mitigation_plan.csv"))
    assert cli.main(["report", out, "--out-dir", rep, "--fail-on", "not-approved"]) == 2


def test_cli_targets_file_and_errors(tmp_path, monkeypatch, capsys):
    tf = tmp_path / "t.txt"
    tf.write_text("# comment\nhost1:2222  # inline\n\nhost2\n")
    assert cli.read_targets(["x"], [str(tf)]) == ["x", "host1:2222", "host2"]
    import pqc_audit.ssh_probe as sp
    monkeypatch.setattr(sp, "scan_ssh", lambda h, p, t, k: ScanResult("ssh-scan", (F(h, "ssh-rsa", S.DEPRECATED),)))
    assert cli.main(["ssh-scan", "-f", str(tf), "-q", "-o", str(tmp_path / "s.json")]) == 0
    assert len(load_result(str(tmp_path / "s.json")).findings) == 2
    assert cli.main(["report", str(tmp_path / "missing.json")]) == 1
    with pytest.raises(SystemExit):
        cli.main(["ssh-scan"])


def test_cli_tls_and_detect_wiring(tmp_path, monkeypatch, capsys):
    import pqc_audit.tls_probe as tp
    import pqc_audit.traffic as tr
    monkeypatch.setattr(tp, "scan_target", lambda t, w, to, q: ScanResult("tls-scan", (F(t.host, "x25519", S.NOT_APPROVED),),
                                                                       errors=("warn",)))
    assert cli.main(["tls-scan", "a.example", "b.example:8443", "--show", "cnsa2"]) == 0
    out = capsys.readouterr().out
    assert "a.example" in out and "! warn" in out
    monkeypatch.setattr(tr, "detect", lambda inputs, include_approved: ScanResult("traffic"))
    assert cli.main(["detect", "x.pcap"]) == 0
    with pytest.raises(SystemExit):
        cli.main(["tls-scan"])


def test_cli_collect(tmp_path, capsys):
    assert cli.main(["collect", "--root", str(tmp_path), "--hostname", "box", "--skip", "keyrings", "-q",
                     "-o", str(tmp_path / "c.json")]) == 0
    assert load_result(str(tmp_path / "c.json")).kind == "host-collect"


def test_csv_formula_cells_are_neutralised(tmp_path):
    f = Finding("h", "authorized_keys", "SSH", SIGNATURE, "ED25519", S.NOT_APPROVED,
                "=HYPERLINK(\"http://x\")", "host-collect")
    paths = report.write_report([f], [], {}, str(tmp_path))
    with open(paths["inventory.csv"]) as fh:
        row = next(csv.DictReader(fh))
    assert row["detail"].startswith("'=")


def test_cli_stdout_output(tmp_path, capsys):
    assert cli.main(["collect", "--root", str(tmp_path), "--hostname", "box", "--skip", "keyrings", "-o", "-"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "pqc-audit" and data["kind"] == "host-collect"


def test_no_arguments_prints_help(capsys, monkeypatch):
    from pqc_audit import cli
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: pqc-audit") and "START HERE" in out
    monkeypatch.setattr("sys.argv", ["pqc-audit"])
    assert cli.main() == 0 and "usage: pqc-audit" in capsys.readouterr().out
    assert cli.main(["-v"]) == 0 and "START HERE" in capsys.readouterr().out
