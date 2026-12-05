"""`pqc-audit assess`: run every step of the guidance from the inventory/ directory.

Steps run in this order, each skipped when its input is missing or empty:
  collect (hosts.txt) -> tls-scan (tls-targets.txt) -> ssh-scan (ssh-targets.txt)
  -> sweep (ranges.txt) -> nmap import (nmap/*.xml) -> detect (captures/*) -> report
Authenticated collection runs first: the unauthenticated SSH scan opens a pre-auth
connection per host, which strict fail2ban setups may count against us. A failed step
is reported and the rest still run; the report is always built from whatever exists.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from . import shell
from .fleet import TOOLKIT_ROOT, fleet_collect

COLLECT, CLI = "collect", "cli"
OPENSSL_PQC = re.compile(r"OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]|[1-9][0-9])\.")


@dataclass(frozen=True)
class AssessOptions:
    inventory: str = str(TOOLKIT_ROOT / "inventory")
    out: str = ""                    # default results/<YYYYMMDD> in the toolkit
    collect: bool = True
    quick: bool = False
    ports: str = "22,443"
    nmap: bool = False
    nmap_args: str = ""


@dataclass(frozen=True)
class Step:
    label: str
    kind: str                        # "collect" (SSH helper) or "cli" (a pqc-audit command)
    args: Sequence[str]
    required: bool = False           # a failure here fails the whole run


def default_out() -> str:
    return str(TOOLKIT_ROOT / "results" / _dt.date.today().strftime("%Y%m%d"))


def has_entries(path: Path) -> bool:
    """True when the file has at least one line that is not blank or a comment."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return any(line.strip() and not line.lstrip().startswith("#") for line in fh)
    except OSError:
        return False


def plan_steps(opts: AssessOptions) -> List[Step]:
    inv, out = Path(opts.inventory), opts.out or default_out()
    quick = ["--quick"] if opts.quick else []
    steps: List[Step] = []
    if opts.collect and has_entries(inv / "hosts.txt"):
        steps.append(Step("steps 1/3/4/5: on-host collection", COLLECT, [str(inv / "hosts.txt"), out]))
    if has_entries(inv / "tls-targets.txt"):
        steps.append(Step("step 2: TLS scan", CLI, ["tls-scan", "-f", str(inv / "tls-targets.txt"), *quick,
                                                    "-q", "-o", os.path.join(out, "tls-scan.json")]))
    if has_entries(inv / "ssh-targets.txt"):
        steps.append(Step("step 1: SSH scan", CLI, ["ssh-scan", "-f", str(inv / "ssh-targets.txt"),
                                                    "-q", "-o", os.path.join(out, "ssh-scan.json")]))
    if has_entries(inv / "ranges.txt"):
        nmap = ["--nmap", "--nmap-args=" + opts.nmap_args] if opts.nmap else []
        via = ", via nmap" if opts.nmap else ""
        steps.append(Step("steps 1/2: sweeping subnets/ranges (ports %s%s)" % (opts.ports, via),
                          CLI, ["sweep", "-f", str(inv / "ranges.txt"), "-p", opts.ports, *quick, *nmap,
                                "-q", "-o", os.path.join(out, "sweep.json")]))
    xml = sorted(str(p) for p in (inv / "nmap").glob("*.xml"))
    if xml:
        steps.append(Step("steps 1/2: importing %d nmap XML file(s)" % len(xml), CLI,
                          ["sweep", *[a for f in xml for a in ("--nmap-xml", f)], *quick,
                           "-q", "-o", os.path.join(out, "nmap-import.json")]))
    captures = sorted(str(p) for p in (inv / "captures").glob("*") if p.is_file() and not p.name.startswith("."))
    if captures:
        steps.append(Step("step 6: traffic detection on %d file(s)" % len(captures), CLI,
                          ["detect", *captures, "-q", "-o", os.path.join(out, "traffic.json")]))
    assets = ["--assets", str(inv / "assets.csv")] if (inv / "assets.csv").is_file() else []
    steps.append(Step("building report", CLI, ["report", out, *assets, "--out-dir", os.path.join(out, "report")],
                      required=True))
    return steps


class _Log:
    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stderr
        color = hasattr(self.stream, "isatty") and self.stream.isatty()
        self.green, self.yellow, self.reset = ("\033[0;32m", "\033[1;33m", "\033[0m") if color else ("", "", "")

    def _at(self) -> str:
        return _dt.datetime.now().strftime("%H:%M:%S")

    def info(self, msg: str) -> None:
        self.stream.write("%s[%s] %s%s\n" % (self.green, self._at(), msg, self.reset))

    def warn(self, msg: str) -> None:
        self.stream.write("%s[%s] WARNING: %s%s\n" % (self.yellow, self._at(), msg, self.reset))


def openssl_supports_mlkem() -> bool:
    return bool(OPENSSL_PQC.search(shell.run(["openssl", "version"], timeout=10).output))


def run_assessment(opts: AssessOptions, run_cli: Optional[Callable[[Sequence[str]], int]] = None,
                   run_collect: Callable[[Sequence[str], Sequence[str], str], int] = fleet_collect,
                   log: Optional[_Log] = None) -> int:
    if run_cli is None:
        from .cli import main as cli_main
        run_cli = cli_main
    log = log or _Log()
    out = opts.out or default_out()
    if not Path(opts.inventory).is_dir():
        raise ValueError("inventory directory not found: %s" % opts.inventory)
    os.makedirs(out, exist_ok=True)
    if not openssl_supports_mlkem():
        log.warn("local OpenSSL < 3.5: ML-KEM groups cannot be tested by tls-scan")
    problems = 0
    steps = plan_steps(AssessOptions(**{**opts.__dict__, "out": out}))
    if len(steps) == 1:                 # only the report: nothing to scan yet
        log.warn("nothing to scan: add hosts, targets or ranges to the files in %s (see 'pqc-audit assess -h')"
                 % opts.inventory)
        return 1
    for step in steps:
        log.info(step.label)
        try:
            rc = run_collect([], [step.args[0]], step.args[1]) if step.kind == COLLECT else run_cli(list(step.args))
        except SystemExit as exc:       # argparse / "no targets given" inside a step
            rc = exc.code if isinstance(exc.code, int) else 1
            if not isinstance(exc.code, int) and exc.code:
                log.warn("%s: %s" % (step.label, exc.code))
        except (OSError, ValueError, RuntimeError) as exc:
            log.warn("%s: %s" % (step.label, exc))
            rc = 1
        if rc and step.required:
            log.warn("%s failed (exit %d)" % (step.label, rc))
            return 1
        if rc:
            problems += 1
            log.warn("%s finished with problems (exit %d); continuing" % (step.label, rc))
    log.info("open %s" % os.path.join(out, "report", "summary.md"))
    if problems:
        log.warn("%d step(s) had problems; see the messages above" % problems)
    return 0
