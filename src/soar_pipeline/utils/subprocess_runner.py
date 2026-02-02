from __future__ import annotations
import subprocess
from dataclasses import dataclass
from typing import Sequence, Optional

@dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str
    stderr: str

def run_cmd(cmd: Sequence[str], timeout_s: int = 120, cwd: Optional[str] = None) -> CmdResult:
    """Run a command safely and return captured output.
    Designed for sandbox usage (no shell=True).
    """
    p = subprocess.run(
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout_s,
        cwd=cwd,
        check=False,
    )
    return CmdResult(returncode=p.returncode, stdout=p.stdout, stderr=p.stderr)
