"""Command-line entry point: pqc-audit <command> ..."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .assets import load_assets
from .certs import analyze_file, iter_cert_files
from . import helptext as H
from .discovery import CRYPTO_PORTS
from .models import Finding, ScanResult, dump_result, load_result, merge_results
from .policy import SEVERITY, Status

log = logging.getLogger("pqc_audit")

COLORS = {Status.DEPRECATED: "\033[31m", Status.NOT_APPROVED: "\033[33m", Status.UNKNOWN: "\033[35m",
          Status.CNSA1: "\033[36m", Status.PQ_TRANSITIONAL: "\033[34m", Status.CNSA2: "\033[32m"}
RESET = "\033[0m"


TARGET_OPTIONS = ("sni=", "starttls=")


def group_target_options(tokens: Sequence[str]) -> List[str]:
    """['a.com', 'sni=b.com', 'c.com'] -> ['a.com sni=b.com', 'c.com']: options join the target before them."""
    out: List[str] = []
    for tok in tokens:
        if tok.startswith(TARGET_OPTIONS):
            if not out:
                raise ValueError("%s must follow a host, e.g. example.com %s" % (tok, tok))
            out[-1] = out[-1] + " " + tok
        else:
            out.append(tok)
    return out


def read_targets(args_targets: Sequence[str], files: Optional[Sequence[str]]) -> List[str]:
    out = group_target_options(args_targets)
    for path in files or []:
        with open(path, encoding="utf-8") as fh:
            out += [line.split("#", 1)[0].strip() for line in fh]
    return [t for t in out if t]


def print_findings(result: ScanResult, min_status: Status = Status.CNSA2, stream=None) -> None:
    stream = stream or sys.stdout
    color = stream.isatty() and os.environ.get("NO_COLOR") is None
    rows = sorted((f for f in result.findings if SEVERITY[f.status] >= SEVERITY[min_status]),
                  key=lambda f: (f.host, f.component, -SEVERITY[f.status], f.usage, f.algorithm))
    for f in rows:
        status = f.status.value
        if color:
            status = COLORS[f.status] + status + RESET
        stream.write("%-28s %-30s %-17s %-34s %s\n" % (
            f.host[:28], f.component[-30:], f.usage, f.algorithm[:34], status))
    for err in result.errors:
        stream.write("! %s\n" % err)
    counts: Dict[str, int] = {}
    for f in result.findings:
        counts[f.status.value] = counts.get(f.status.value, 0) + 1
    stream.write("-- %d finding(s): %s\n" % (
        len(result.findings), ", ".join("%s=%d" % kv for kv in sorted(counts.items())) or "none"))


def _emit(result: ScanResult, args: argparse.Namespace) -> int:
    if getattr(args, "output", None) == "-":
        json.dump(result.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    if getattr(args, "output", None):
        dump_result(result, args.output)
        sys.stderr.write("wrote %s\n" % args.output)
    if not getattr(args, "quiet", False):
        print_findings(result, Status(args.show))
    return 0


def _split_ranges(specs: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Separate CIDR / IP-range specs (swept) from plain host[:port] targets."""
    from .discovery import is_range
    ranges = [t for t in specs if is_range(t.split()[0])]
    return [t for t in specs if t not in ranges], ranges


def _sweep_options(args: argparse.Namespace, ports: Sequence[int], only: Optional[str] = None):
    from .sweep import SweepOptions
    return SweepOptions(ports=tuple(ports), exclude=tuple(args.exclude or ()), max_hosts=args.max_hosts,
                        rate=args.rate, timeout=min(args.timeout, 5.0), tls_parallel=args.parallel,
                        tls_workers=getattr(args, "workers", 8), tls_timeout=args.timeout,
                        quick=getattr(args, "quick", False), host_keys=getattr(args, "host_keys", False),
                        only=only)


def _ranged(args: argparse.Namespace, ranges: List[str], port: int, only: str) -> List[ScanResult]:
    if not ranges:
        return []
    from .sweep import sweep
    return [sweep(ranges, _sweep_options(args, [port], only))]


def cmd_tls(args: argparse.Namespace) -> int:
    from .tls_probe import parse_target, scan_target
    plain, ranges = _split_ranges(read_targets(args.targets, args.file))
    if not plain and not ranges:
        raise SystemExit("no targets given")
    targets = [parse_target(t) for t in plain]
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        results = list(pool.map(lambda t: scan_target(t, args.workers, args.timeout, args.quick), targets))
    results += _ranged(args, ranges, args.range_port or 443, "tls")
    return _emit(merge_results("tls-scan", results), args)


def cmd_ssh(args: argparse.Namespace) -> int:
    from .ssh_probe import scan_ssh
    from .tls_probe import parse_target
    plain, ranges = _split_ranges(read_targets(args.targets, args.file))
    if not plain and not ranges:
        raise SystemExit("no targets given")
    targets = [parse_target(t, default_port=22) for t in plain]
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        results = list(pool.map(lambda t: scan_ssh(t.host, t.port, args.timeout, args.host_keys), targets))
    results += _ranged(args, ranges, args.range_port or 22, "ssh")
    return _emit(merge_results("ssh-scan", results), args)


def cmd_sweep(args: argparse.Namespace) -> int:
    from .discovery import parse_ports
    from .nmap import split_args
    from .sweep import sweep, sweep_nmap_xml
    specs = read_targets(args.targets, args.file)
    if args.nmap_xml and specs:
        raise SystemExit("give either subnets/ranges or --nmap-xml, not both")
    if not specs and not args.nmap_xml:
        raise SystemExit("no subnets / ranges given")
    opts = replace(_sweep_options(args, parse_ports(args.ports)), nmap=args.nmap,
                   nmap_args=tuple(split_args(args.nmap_args)))
    result = sweep_nmap_xml(args.nmap_xml, opts) if args.nmap_xml else sweep(specs, opts)
    disc = result.raw["discovery"]
    services = disc["services"]
    sys.stderr.write("discovered %d service(s) on %d host(s)%s: %s\n" % (
        len(services), disc["hosts_probed"],
        " (nmap: %d open port(s))" % disc["nmap_open_ports"] if "nmap_open_ports" in disc else "",
        ", ".join("%s:%s/%s" % (s["host"], s["port"], s["starttls"] or s["protocol"]) for s in services[:20])
        + (" ..." if len(services) > 20 else "")))
    return _emit(result, args)


def cmd_assess(args: argparse.Namespace) -> int:
    from .assess import AssessOptions, run_assessment
    from .discovery import parse_ports
    from .nmap import split_args
    parse_ports(args.ports)            # validate before anything runs
    split_args(args.nmap_args)
    return run_assessment(AssessOptions(inventory=args.inventory, out=args.out or "", collect=not args.no_collect,
                                        quick=args.quick, ports=args.ports, nmap=args.nmap,
                                        nmap_args=args.nmap_args))


def cmd_fleet_collect(args: argparse.Namespace) -> int:
    from .assess import default_out
    from .fleet import fleet_collect
    return fleet_collect(args.hosts, args.file or [], args.output or default_out())


def cmd_collect(args: argparse.Namespace) -> int:
    from .collectors import collect_host
    result = collect_host(args.hostname, args.root, tuple(args.skip or ()))
    return _emit(result, args)


def cmd_certs(args: argparse.Namespace) -> int:
    findings: List[Finding] = []
    errors: List[str] = []
    for path in iter_cert_files(args.paths):
        f, e = analyze_file(path, args.hostname, "cert-scan")
        findings += f
        errors += e
    return _emit(ScanResult("cert-scan", tuple(findings), errors=tuple(errors)), args)


def cmd_detect(args: argparse.Namespace) -> int:
    from .traffic import detect
    return _emit(detect(args.inputs, include_approved=args.all), args)


def cmd_report(args: argparse.Namespace) -> int:
    from .report import count_at_or_above, write_report
    results = [load_result(p) for p in _expand_results(args.results)]
    merged = merge_results("report", results)
    assets = load_assets(args.assets)
    paths = write_report(merged.findings, merged.products, assets, args.out_dir, merged.errors)
    for path in paths.values():
        sys.stdout.write("wrote %s\n" % path)
    threshold = Status(args.fail_on) if args.fail_on else None
    bad = count_at_or_above(merged.findings, threshold)
    if bad:
        sys.stderr.write("%d finding(s) at or above '%s'\n" % (bad, args.fail_on))
        return 2
    return 0


def _expand_results(paths: Iterable[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(os.path.join(p, n) for n in os.listdir(p) if n.endswith(".json"))
        else:
            out.append(p)
    return out


def _sub(sub, name: str, summary: str, desc: str, epilog: str) -> argparse.ArgumentParser:
    return sub.add_parser(name, help=summary, description=desc, epilog=epilog,
                          formatter_class=argparse.RawDescriptionHelpFormatter)


def _workflow_parsers(sub) -> None:
    """The one-stop commands, listed first in --help."""
    asm = _sub(sub, "assess", "START HERE: run every step from inventory/ and build the report",
               H.ASSESS_DESC, H.ASSESS)
    asm.add_argument("--inventory", default=str(_toolkit_root() / "inventory"), metavar="DIR",
                     help="inventory folder to read (default: the toolkit's inventory/)")
    asm.add_argument("--out", metavar="DIR", help="folder for results and report (default: results/<YYYYMMDD>)")
    asm.add_argument("--no-collect", action="store_true",
                     help="skip fleet-collect (don't SSH into hosts.txt); scan from outside only")
    asm.add_argument("--quick", action="store_true",
                     help="test a curated TLS 1.2 cipher list instead of every cipher (much faster)")
    asm.add_argument("-p", "--ports", default="22,443", metavar="PORTS",
                     help="ports to sweep on ranges.txt: list/ranges like 22,443,8443-8445, or "
                          "'crypto' (%d common encrypted ports) or 'all' (needs --nmap). Default 22,443"
                          % len(CRYPTO_PORTS))
    asm.add_argument("--nmap", action="store_true",
                     help="find open ports on ranges.txt with nmap first, then connect to each one")
    asm.add_argument("--nmap-args", default="", metavar="ARGS",
                     help="extra nmap options, written with '=': --nmap-args=\"-T4 -Pn\"")
    asm.set_defaults(func=cmd_assess)

    flt = _sub(sub, "fleet-collect", "steps 1/3/4/5: run 'collect' on servers over SSH (sudo when possible)",
               H.FLEET_DESC, H.FLEET)
    flt.add_argument("hosts", nargs="*", metavar="HOST", help="SSH host names (as in ~/.ssh/config)")
    flt.add_argument("-f", "--file", action="append", metavar="FILE",
                     help="file with one host per line (repeatable)")
    flt.add_argument("-o", "--output", metavar="DIR", help="folder for the results (default: results/<YYYYMMDD>)")
    flt.set_defaults(func=cmd_fleet_collect)


def _toolkit_root():
    from .fleet import TOOLKIT_ROOT
    return TOOLKIT_ROOT


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-audit", description="PQC / CNSA readiness toolkit for NSA PP-26-4956, "
                                "'Immediate Actions to Push Toward Post-Quantum'.",
                                epilog=H.MAIN, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging (put it before the command)")
    sub = p.add_subparsers(dest="command", title="commands", metavar="COMMAND")
    _workflow_parsers(sub)
    _scan_parsers(sub)
    _host_parsers(sub)
    return p


def _common(sp: argparse.ArgumentParser) -> None:
    statuses = [s.value for s in Status]
    g = sp.add_argument_group("output")
    g.add_argument("-o", "--output", metavar="FILE",
                   help="write JSON results here ('-' for stdout); 'report' merges these files")
    g.add_argument("--show", default=Status.CNSA1.value, choices=statuses, metavar="STATUS",
                   help="print findings at or worse than STATUS (default cnsa1; cnsa2 shows everything). "
                        "The statuses are explained in the main help")
    g.add_argument("-q", "--quiet", action="store_true", help="don't print the findings table")


def _ranges(sp: argparse.ArgumentParser) -> None:
    g = sp.add_argument_group("subnet / range options",
                              "targets may be CIDR (10.0.0.0/24) or ranges (10.0.0.1-50, 10.0.0.1-10.0.0.99)")
    g.add_argument("--exclude", action="append", metavar="SPEC",
                   help="IP, CIDR or range to skip (repeatable)")
    g.add_argument("--max-hosts", type=int, default=1024, metavar="N",
                   help="refuse to expand more than N addresses, so a typo can't scan a /16 (default 1024)")
    g.add_argument("--rate", type=float, default=20.0, metavar="N",
                   help="at most N new connections per second while discovering (default 20; 0 = no limit)")


def _tls_tuning(sp: argparse.ArgumentParser, parallel: int) -> None:
    sp.add_argument("--quick", action="store_true",
                    help="test a curated TLS 1.2 cipher list instead of every cipher (much faster)")
    sp.add_argument("--workers", type=int, default=8, metavar="N",
                    help="handshakes run at once against each TLS endpoint (default 8)")
    sp.add_argument("--parallel", type=int, default=parallel, metavar="N",
                    help="endpoints scanned at once (default %d)" % parallel)
    sp.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                    help="give up on a connection or handshake after this long (default 10)")


def _scan_parsers(sub) -> None:
    tls = _sub(sub, "tls-scan", "step 2: test TLS endpoints (versions, ML-KEM groups, ciphers, certificate)",
               H.TLS_DESC, H.TLS)
    tls.add_argument("targets", nargs="*", metavar="TARGET",
                     help="host[:port], optionally followed by sni=NAME and/or starttls=PROTO")
    tls.add_argument("-f", "--file", action="append", metavar="FILE",
                     help="file with one target per line (# comments allowed; repeatable)")
    _tls_tuning(tls, parallel=4)
    tls.add_argument("--range-port", type=int, metavar="PORT", help="port tested on CIDR/range targets (default 443)")
    _ranges(tls)
    _common(tls)
    tls.set_defaults(func=cmd_tls)

    ssh = _sub(sub, "ssh-scan", "steps 1/2: list the algorithms SSH servers offer (no login)", H.SSH_DESC, H.SSH)
    ssh.add_argument("targets", nargs="*", metavar="TARGET", help="host[:port] (default port 22)")
    ssh.add_argument("-f", "--file", action="append", metavar="FILE",
                     help="file with one target per line (# comments allowed; repeatable)")
    ssh.add_argument("--parallel", type=int, default=8, metavar="N", help="servers scanned at once (default 8)")
    ssh.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                     help="give up on a server after this long (default 10)")
    ssh.add_argument("--host-keys", action="store_true",
                     help="also run ssh-keyscan to get host key sizes (3 extra pre-auth connections; "
                          "strict fail2ban may count them)")
    ssh.add_argument("--range-port", type=int, metavar="PORT", help="port tested on CIDR/range targets (default 22)")
    _ranges(ssh)
    _common(ssh)
    ssh.set_defaults(func=cmd_ssh)

    swp = _sub(sub, "sweep", "steps 1/2: find TLS/SSH/STARTTLS services in subnets or IP ranges, then scan them",
               H.SWEEP_DESC, H.SWEEP)
    swp.add_argument("targets", nargs="*", metavar="RANGE",
                     help="CIDR, IP range, IP or host name, e.g. 10.0.0.0/24 10.0.1.5-20")
    swp.add_argument("-f", "--file", action="append", metavar="FILE",
                     help="file with one subnet/range per line (# comments allowed; repeatable)")
    swp.add_argument("-p", "--ports", default="22,443", metavar="PORTS",
                     help="ports to probe, protocol auto-detected: list/ranges like 22,443,8443-8445, or "
                          "'crypto' (%d common TLS/SSH/STARTTLS/VPN ports) or 'all' (1-65535, needs --nmap). "
                          "Default 22,443" % len(CRYPTO_PORTS))
    swp.add_argument("--nmap", action="store_true",
                     help="find open ports with nmap first (fast for many ports), then connect to each one")
    swp.add_argument("--nmap-args", default="", metavar="ARGS",
                     help="extra nmap options, written with '=': --nmap-args=\"-T4 -Pn --max-rate 300\". "
                          "Targets, ports and output are set for you")
    swp.add_argument("--nmap-xml", action="append", metavar="FILE",
                     help="instead of scanning, use the open ports in a saved 'nmap -oX' file (repeatable; "
                          "UDP IPsec/WireGuard/QUIC ports are added to the inventory)")
    swp.add_argument("--host-keys", action="store_true",
                     help="also run ssh-keyscan on SSH servers found, for host key sizes (extra connections)")
    _tls_tuning(swp, parallel=4)
    _ranges(swp)
    _common(swp)
    swp.set_defaults(func=cmd_sweep)


def _host_parsers(sub) -> None:
    col = _sub(sub, "collect", "steps 1/3/4/5: inventory crypto config on this machine (run with sudo)",
               H.COLLECT_DESC, H.COLLECT)
    col.add_argument("--hostname", metavar="NAME", help="host name to record in the findings (default: this FQDN)")
    col.add_argument("--root", default="/", metavar="DIR",
                     help="filesystem root to inspect, e.g. a mounted disk image (default /)")
    col.add_argument("--skip", action="append", metavar="PART",
                     choices=["sshd", "webservers", "ipsec", "wireguard", "keyrings", "certificates"],
                     help="skip one part: sshd, webservers, ipsec, wireguard, keyrings, certificates (repeatable)")
    _common(col)
    col.set_defaults(func=cmd_collect)

    crt = _sub(sub, "certs", "step 4: grade certificate files or folders (PEM or DER)", H.CERTS_DESC, H.CERTS)
    crt.add_argument("paths", nargs="+", metavar="PATH", help="certificate files or folders (searched recursively)")
    crt.add_argument("--hostname", default="local-files", metavar="NAME",
                     help="host name to record in the findings (default: local-files)")
    _common(crt)
    crt.set_defaults(func=cmd_certs)

    det = _sub(sub, "detect", "step 6: find weak crypto in packet captures or Zeek logs", H.DETECT_DESC, H.DETECT)
    det.add_argument("inputs", nargs="+", metavar="FILE",
                     help="pcap/pcapng captures or Zeek ssl.log / ssh.log files (.gz OK)")
    det.add_argument("--all", action="store_true",
                     help="also keep CNSA 2.0 observations (by default only things needing action are kept)")
    _common(det)
    det.set_defaults(func=cmd_detect)

    statuses = [s.value for s in Status]
    rep = _sub(sub, "report", "merge results into the inventory, product list and mitigation plan (POA&M)",
               H.REPORT_DESC, H.REPORT)
    rep.add_argument("results", nargs="+", metavar="RESULT", help="result JSON files, or folders of them")
    rep.add_argument("--assets", metavar="CSV", help="assets.csv with owners, aliases and risk flags")
    rep.add_argument("--out-dir", default="pqc-report", metavar="DIR",
                     help="folder for the report files (default: ./pqc-report)")
    rep.add_argument("--fail-on", choices=statuses, metavar="STATUS",
                     help="exit with code 2 if any finding is at or worse than STATUS (for CI / cron)")
    rep.set_defaults(func=cmd_report)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:           # bare `pqc-audit` (or only -v): show the help, not an error
        parser.print_help()
        return 0
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        return int(args.func(args) or 0)
    except (OSError, ValueError, RuntimeError) as exc:
        sys.stderr.write("pqc-audit: error: %s\n" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
