"""Subprocess helper: never uses a shell, never raises for missing tools or timeouts."""
from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional, Sequence

log = logging.getLogger(__name__)

RC_NOT_FOUND = 127
RC_TIMEOUT = 124


@dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def output(self) -> str:
        return self.stdout + self.stderr


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def run(cmd: Sequence[str], timeout: float = 15.0, stdin: Optional[str] = "") -> CmdResult:
    """Run a command and capture output. stdin defaults to empty (closes s_client)."""
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, no shell
            list(cmd),
            input=stdin,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return CmdResult(RC_NOT_FOUND, "", "%s: command not found" % cmd[0])
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return CmdResult(RC_TIMEOUT, out, "timed out after %ss" % timeout)
    except OSError as exc:
        log.debug("command failed: %s: %s", cmd, exc)
        return CmdResult(1, "", str(exc))
    return CmdResult(proc.returncode, proc.stdout, proc.stderr)
