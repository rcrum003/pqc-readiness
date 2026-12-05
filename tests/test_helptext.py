"""Keep --help honest: every example must parse with the real parser and carry an explanation."""
import shlex

import pytest

from pqc_audit import cli
from pqc_audit import helptext as H

BLOCKS = {name: getattr(H, name) for name in dir(H) if name.isupper() and isinstance(getattr(H, name), str)}
COMMANDS = ["assess", "fleet-collect", "tls-scan", "ssh-scan", "sweep", "collect", "certs", "detect", "report"]


def command_lines(text):
    """(line, explained?) for each example command; explained = inline '#' or a '#' line before the next blank."""
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith(("pqc-audit ", "sudo pqc-audit ", "sudo nmap ", "sudo tcpdump ")):
            continue
        explained = " # " in stripped
        for nxt in lines[i + 1:]:
            if not nxt.strip() or explained:
                break
            explained = nxt.strip().startswith("#")
        out.append((stripped.split(" # ")[0], explained))
    return out


EXAMPLES = [(name, line, ok) for name, text in BLOCKS.items() for line, ok in command_lines(text)]


def test_examples_found():
    assert len(EXAMPLES) > 40
    for cmd in COMMANDS:
        assert any(line.split()[1 if line.startswith("pqc") else 2] == cmd for _, line, _ in EXAMPLES
                   if "pqc-audit" in line), cmd


@pytest.mark.parametrize("block,line,explained", EXAMPLES, ids=[e[1][:60] for e in EXAMPLES])
def test_every_example_is_explained(block, line, explained):
    assert explained, "%s: example has no explanation: %s" % (block, line)


@pytest.mark.parametrize("line", sorted({e[1] for e in EXAMPLES if "pqc-audit " in e[1]}))
def test_every_example_parses(line):
    argv = shlex.split(line.replace("sudo ", "", 1))
    assert argv[0] == "pqc-audit"
    args = cli.build_parser().parse_args(argv[1:])
    assert args.command in COMMANDS and callable(args.func)


def _subparsers():
    parser = cli.build_parser()
    action = next(a for a in parser._actions if a.dest == "command")
    return parser, action.choices


@pytest.mark.parametrize("cmd", COMMANDS)
def test_every_command_documents_itself(cmd, capsys):
    with pytest.raises(SystemExit):
        cli.main([cmd, "-h"])
    assert "examples:" in capsys.readouterr().out
    sub = _subparsers()[1][cmd]
    assert sub.description, "%s has no description" % cmd
    undocumented = [a.option_strings or a.dest for a in sub._actions if not a.help]
    assert not undocumented, "%s options without help text: %s" % (cmd, undocumented)


def test_main_parser_options_documented():
    parser, choices = _subparsers()
    assert set(choices) == set(COMMANDS)
    assert all(a.help for a in parser._actions if a.dest != "command")


def test_target_options_join_previous_host():
    assert cli.group_target_options(["a.com", "sni=b.com", "c.com:25", "starttls=smtp", "sni=mx.c.com"]) == [
        "a.com sni=b.com", "c.com:25 starttls=smtp sni=mx.c.com"]
    with pytest.raises(ValueError, match="must follow a host"):
        cli.group_target_options(["sni=b.com"])


@pytest.mark.parametrize("line", sorted({e[1] for e in EXAMPLES if " tls-scan " in " " + e[1]}))
def test_tls_examples_make_valid_targets(line):
    """Each tls-scan example's targets parse to what the comment promises (no stray 'sni=' hosts)."""
    from pqc_audit.discovery import is_range
    from pqc_audit.tls_probe import parse_target
    args = cli.build_parser().parse_args(shlex.split(line)[1:])
    for spec in cli.group_target_options(args.targets):
        if not is_range(spec.split()[0]):
            assert not parse_target(spec).host.startswith(("sni=", "starttls="))
