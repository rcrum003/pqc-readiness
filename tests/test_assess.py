import io
import subprocess

import pytest

from conftest import needs_openssl
from pqc_audit import assess, cli, fleet
from pqc_audit.assess import CLI, COLLECT, AssessOptions, plan_steps, run_assessment


@pytest.fixture
def inventory(tmp_path):
    inv = tmp_path / "inventory"
    (inv / "nmap").mkdir(parents=True)
    (inv / "captures").mkdir()
    (inv / "hosts.txt").write_text("# servers\nweb1\n")
    (inv / "tls-targets.txt").write_text("example.com\n")
    (inv / "ssh-targets.txt").write_text("\n# nothing yet\n")          # comments only: skipped
    (inv / "ranges.txt").write_text("10.0.0.0/30\n")
    (inv / "nmap" / "udp.xml").write_text("<nmaprun/>")
    (inv / "captures" / "a.pcap").write_bytes(b"")
    (inv / "captures" / ".keep").write_text("")
    (inv / "assets.csv").write_text("host\n")
    return inv


def test_has_entries(tmp_path):
    f = tmp_path / "x.txt"
    assert not assess.has_entries(f)
    f.write_text("  # c\n\n")
    assert not assess.has_entries(f)
    f.write_text("# c\nhost\n")
    assert assess.has_entries(f)


def test_plan_steps(inventory, tmp_path):
    out = str(tmp_path / "out")
    steps = plan_steps(AssessOptions(inventory=str(inventory), out=out, quick=True, ports="crypto", nmap=True,
                                     nmap_args="-T4 -Pn"))
    assert [s.args[0] if s.kind == CLI else COLLECT for s in steps] == [
        COLLECT, "tls-scan", "sweep", "sweep", "detect", "report"]
    collect, tls, swp, imp, det, rep = steps
    assert collect.args == [str(inventory / "hosts.txt"), out]
    assert "--quick" in tls.args and tls.args[-1].endswith("tls-scan.json")
    assert swp.args[swp.args.index("-p") + 1] == "crypto" and "--nmap-args=-T4 -Pn" in swp.args
    assert "via nmap" in swp.label
    assert imp.args[1:3] == ["--nmap-xml", str(inventory / "nmap" / "udp.xml")]
    assert det.args[1:2] == [str(inventory / "captures" / "a.pcap")]          # dotfiles ignored
    assert rep.required and rep.args[-2:] == ["--out-dir", out + "/report"]
    assert "--assets" in rep.args

    bare = plan_steps(AssessOptions(inventory=str(inventory), out=out, collect=False))
    assert COLLECT not in [s.kind for s in bare]
    assert "--nmap" not in bare[1].args and "--quick" not in bare[0].args


class Recorder:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def cli(self, argv):
        self.calls.append(argv[0])
        if argv[0] in self.fail:
            raise RuntimeError("boom") if argv[0] == "detect" else SystemExit(2)
        return 3 if argv[0] == "tls-scan" and "tls-scan" in self.fail else 0

    def collect(self, hosts, files, out):
        self.calls.append(COLLECT)
        return 1


def run(opts, rec, monkeypatch):
    monkeypatch.setattr(assess, "openssl_supports_mlkem", lambda: False)
    stream = io.StringIO()
    rc = run_assessment(opts, run_cli=rec.cli, run_collect=rec.collect, log=assess._Log(stream))
    return rc, stream.getvalue()


def test_run_assessment_continues_after_failures(inventory, tmp_path, monkeypatch):
    rec = Recorder(fail=("detect", "sweep"))
    rc, text = run(AssessOptions(inventory=str(inventory), out=str(tmp_path / "o")), rec, monkeypatch)
    assert rc == 0 and rec.calls == [COLLECT, "tls-scan", "sweep", "sweep", "detect", "report"]
    assert "ML-KEM groups cannot be tested" in text and "4 step(s) had problems" in text
    assert "detect" in text and "summary.md" in text and "\033[" not in text      # no colour when not a tty


def test_run_assessment_report_failure_fails(inventory, tmp_path, monkeypatch):
    class BadReport(Recorder):
        def cli(self, argv):
            self.calls.append(argv[0])
            return 1 if argv[0] == "report" else 0
    rc, text = run(AssessOptions(inventory=str(inventory), out=str(tmp_path / "o"), collect=False),
                   BadReport(), monkeypatch)
    assert rc == 1 and "building report failed" in text


def test_run_assessment_systemexit_message(inventory, tmp_path, monkeypatch):
    class Exits(Recorder):
        def cli(self, argv):
            if argv[0] == "tls-scan":
                raise SystemExit("no targets given")
            return 0
    rc, text = run(AssessOptions(inventory=str(inventory), out=str(tmp_path / "o"), collect=False), Exits(),
                   monkeypatch)
    assert rc == 0 and "no targets given" in text and "1 step(s) had problems" in text


def test_run_assessment_missing_inventory(tmp_path):
    with pytest.raises(ValueError, match="inventory directory"):
        run_assessment(AssessOptions(inventory=str(tmp_path / "nope")))


def test_openssl_version_check(monkeypatch):
    from pqc_audit import shell
    for version, ok in (("OpenSSL 3.5.5 1 Jul 2026", True), ("OpenSSL 3.0.13 30 Jan 2024", False),
                        ("OpenSSL 4.1.0 7 Oct 2026", True), ("LibreSSL 3.3.6", False)):
        monkeypatch.setattr(shell, "run", lambda *a, v=version, **k: shell.CmdResult(0, v, ""))
        assert assess.openssl_supports_mlkem() is ok


@needs_openssl
def test_assess_end_to_end(tls_server, tmp_path):
    inv = tmp_path / "inv"
    inv.mkdir()
    (inv / "tls-targets.txt").write_text("127.0.0.1:%d\n" % tls_server["port"])
    out = tmp_path / "results"
    assert cli.main(["assess", "--inventory", str(inv), "--out", str(out), "--quick"]) == 0
    assert (out / "tls-scan.json").is_file() and (out / "report" / "summary.md").is_file()


def test_cli_assess_validates_and_passes_options(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(assess, "run_assessment", lambda opts: seen.append(opts) or 0)
    assert cli.main(["assess", "--no-collect", "-p", "crypto", "--nmap", "--nmap-args=-T4", "--out", "o"]) == 0
    assert seen[0] == AssessOptions(inventory=seen[0].inventory, out="o", collect=False, ports="crypto",
                                    nmap=True, nmap_args="-T4")
    assert cli.main(["assess", "-p", "99999"]) == 1
    assert cli.main(["assess", "--nmap-args=-oN x"]) == 1
    assert len(seen) == 1


# --- fleet-collect wrapper --------------------------------------------------------------
def test_fleet_command_and_run(monkeypatch):
    cmd = fleet.fleet_command(["web1", "web2"], ["hosts.txt"], "out")
    assert cmd[0] == "bash" and cmd[1].endswith("libexec/fleet-collect.sh")
    assert cmd[2:] == ["-o", "out", "-f", "hosts.txt", "--", "web1", "web2"]
    seen = []
    monkeypatch.setattr(subprocess, "run", lambda c, check: seen.append(c) or subprocess.CompletedProcess(c, 3))
    assert fleet.fleet_collect(["web1"], [], "out") == 3 and seen[0][-1] == "web1"
    with pytest.raises(ValueError, match="no hosts"):
        fleet.fleet_collect([], [], "out")


def test_fleet_missing_script(monkeypatch, tmp_path):
    monkeypatch.setattr(fleet, "FLEET_SCRIPT", tmp_path / "missing.sh")
    with pytest.raises(RuntimeError, match="full toolkit"):
        fleet.fleet_collect(["web1"], [], "out")


def test_cli_fleet_collect(monkeypatch):
    seen = []
    monkeypatch.setattr(fleet, "fleet_collect", lambda h, f, o: seen.append((h, f, o)) or 0)
    assert cli.main(["fleet-collect", "web1", "-f", "hosts.txt", "-o", "out"]) == 0
    assert seen == [(["web1"], ["hosts.txt"], "out")]


def test_fleet_script_rejects_bad_hosts(tmp_path):
    res = subprocess.run(["bash", str(fleet.FLEET_SCRIPT), "-o", str(tmp_path), "--", "-oProxyCommand=x"],
                         capture_output=True, text=True, check=False)
    assert res.returncode == 1 and "suspicious host name" in res.stderr


def test_run_assessment_empty_inventory(tmp_path, monkeypatch):
    inv = tmp_path / "inv"
    inv.mkdir()
    (inv / "hosts.txt").write_text("# only comments\n")
    rec = Recorder()
    rc, text = run(AssessOptions(inventory=str(inv), out=str(tmp_path / "o")), rec, monkeypatch)
    assert rc == 1 and "nothing to scan" in text and rec.calls == []
