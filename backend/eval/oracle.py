"""Running a case's test commands: the oracles the census and the evaluation
read, never an input to Mendra's decision.

Commands run inside the checkout's date-pinned venv (prepare.py). Tests that
already fail on the reference checkout are environment noise and are
deselected before the oracle is judged (calibrated()).
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.remediation.context import apply_patch

from .prepare import command_env, uv_pip

TEST_TIMEOUT_SECONDS = 1800
# pytest exit 5 = no tests collected: nothing for a patch to break.
BASELINE_OK = (0, 5)
CALIBRATION_ROUNDS = 4
_SUMMARY = re.compile(r"^(FAILED|ERROR) (.+?)(?: - .*)?$")


def run_cmd_rc(cmd: str, cwd: Path, log: Path | None = None, exempt: tuple[str, ...] = ()) -> int:
    """Exit status of a corpus test command run in the checkout's venv; -1 on timeout."""
    try:
        result = subprocess.run(
            shlex.split(uv_pip(cmd)), cwd=cwd, env=command_env(cwd, cmd, exempt), capture_output=True, text=True,
            timeout=TEST_TIMEOUT_SECONDS,
        )
        rc, output = result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        rc, output = -1, f"timed out after {TEST_TIMEOUT_SECONDS}s"
    if log:
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(f"$ {cmd}\n[exit {rc}]\n{output}", encoding="utf-8")
    _drop_special_files(cwd)
    return rc


def _drop_special_files(root: Path) -> None:
    """Remove sockets and FIFOs a test run left in the checkout (a gpg-agent,
    say); the copytree-based gates would otherwise fail on them."""
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISSOCK(mode) or stat.S_ISFIFO(mode):
                path.unlink(missing_ok=True)


@contextmanager
def patched_in_place(target: Path, fixed_code: str, start: int, end: int) -> Iterator[None]:
    """Patch the checkout itself rather than a copy: projects are installed
    editable into their venv, so a copy would still import the unpatched code."""
    original = target.read_bytes()
    text = original.decode("utf-8", errors="replace")
    target.write_text(apply_patch(text, fixed_code, start, end), encoding="utf-8")
    try:
        yield
    finally:
        target.write_bytes(original)


def failing_tests(pytest_output: str) -> list[str]:
    """Node ids from pytest's short summary (`FAILED <id> - msg`, `ERROR <id>`).
    The id itself is never truncated there, unlike the message after it."""
    ids = []
    for line in pytest_output.splitlines():
        m = _SUMMARY.match(line)
        if m and m.group(2) not in ids:
            ids.append(m.group(2))
    return ids


def without_tests(cmd: str, ids: list[str]) -> str:
    # --deselect only filters collected items; a file that fails to collect needs --ignore.
    flags = [f"--deselect {shlex.quote(i)}" if "::" in i else f"--ignore={shlex.quote(i)}" for i in ids]
    if not flags:
        return cmd
    argv = shlex.split(cmd)
    if argv[:2] == ["sh", "-c"]:
        # `sh -c 'install && pytest'`: the flags belong to pytest, the script's last command.
        argv[2] = " ".join([argv[2], *flags])
        return shlex.join(argv)
    return " ".join([cmd, *flags])


def calibrated(cmd: str, reference: Path, log_dir: Path, kind: str) -> tuple[str, list[str], int]:
    """A test that fails on the reference checkout (the project before the
    bump) is environment noise, so it is deselected; a test the bump breaks
    still shows, because the reference never has the bump.

    Returns the calibrated command, the deselected ids and the exit status of
    that command on the reference checkout, so the caller need not rerun it."""
    noise: list[str] = []
    # A file that fails to collect interrupts the session and hides the other
    # failures, so repeat until the run is green or nothing new shows up.
    for attempt in range(CALIBRATION_ROUNDS + 1):
        log = log_dir / f"{kind}_{reference.name}.log"
        rc = run_cmd_rc(without_tests(cmd, noise), reference, log=log)
        new = [] if rc == 0 else [i for i in failing_tests(log.read_text(encoding="utf-8")) if i not in noise]
        if not new or attempt == CALIBRATION_ROUNDS:
            break
        noise += new
    return without_tests(cmd, noise), noise, rc
