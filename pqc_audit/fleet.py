"""Run the on-host collector across servers over SSH (wraps libexec/fleet-collect.sh).

The shell helper packs pqc_audit into a zipapp, copies it to each host, runs `collect`
with sudo when possible (prompting on the host's terminal if sudo needs a password),
pulls the JSON back and cleans up. Its stdin/stdout stay attached to this terminal so
those sudo prompts work.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import List, Sequence

TOOLKIT_ROOT = Path(__file__).resolve().parent.parent
FLEET_SCRIPT = TOOLKIT_ROOT / "libexec" / "fleet-collect.sh"


def fleet_command(hosts: Sequence[str], files: Sequence[str], out_dir: str) -> List[str]:
    cmd = ["bash", str(FLEET_SCRIPT), "-o", out_dir]
    for f in files:
        cmd += ["-f", f]
    return cmd + ["--", *hosts]


def fleet_collect(hosts: Sequence[str], files: Sequence[str], out_dir: str) -> int:
    """Returns the helper's exit code (non-zero when any host failed)."""
    if not FLEET_SCRIPT.is_file():
        raise RuntimeError("fleet collection needs the full toolkit checkout (%s is missing)" % FLEET_SCRIPT)
    if not hosts and not files:
        raise ValueError("no hosts given (use host names or -f hosts.txt)")
    return subprocess.run(fleet_command(hosts, files, out_dir), check=False).returncode  # noqa: S603
