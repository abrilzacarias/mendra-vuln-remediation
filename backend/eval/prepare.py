"""Materialize one workspace per corpus case at its pinned commit(s).

SAST cases get two checkouts sharing one object store (git worktree):
  workspaces/<slug>/vulnerable   at vulnerable_commit
  workspaces/<slug>/fixed        at fixed_commit
SCA cases get one checkout with the dependency pinned at vulnerable_version:
  workspaces/<slug>/project      at project_commit

Each checkout gets its own virtualenv next to it (workspaces/<slug>/<checkout>.venv)
with the case's install_cmds applied; test commands run inside it.

Usage:
  python -m backend.eval.prepare [--track sast|sca|all] [--cases ID,ID] [--frame]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

import git
from git.exc import GitCommandError

from app.remediation.sca_bumper import _find_dep_line, _rewrite_version

EVAL_DIR = Path(__file__).resolve().parent
CORPUS_DIR = EVAL_DIR / "corpus"
WORKSPACES_DIR = EVAL_DIR / "workspaces"
TRACKS = ("sast", "sca")
# Where the human fix lives: one unit, several units of one file, several files.
FIX_SCOPES = ("intra-function", "inter-function", "cross-file")
DEFAULT_INSTALL_CMDS = ["pip install -e ."]
INSTALL_TIMEOUT_SECONDS = 3600
# setuptools 81 dropped pkg_resources, which older test suites still import.
# pytest is held to 7.x-8.x, the range Vul4Py validated against: pytest 9 adds
# deprecation warnings that projects with `filterwarnings = error` turn into
# collection errors, and pytest < 7 does not run on Python 3.11.
_PYTEST = "'pytest>=7,<9'"
BASE_INSTALL_CMD = f"python -m pip install -q -U pip wheel 'setuptools<81' {_PYTEST}"
# Last step, after the project's own dev requirements (which may pin another
# pytest): no -U, so a pytest already in range and the project's plugins stay;
# the plugins are the ones project configs most often require via addopts.
TEST_TOOLS_CMD = f"python -m pip install -q {_PYTEST} pytest-cov pytest-mock pytest-timeout"
_TEST_EXTRAS = ("test", "tests", "testing", "dev")
_TEST_REQUIREMENTS = (
    "requirements.txt",
    "requirements-dev.txt", "requirements_dev.txt", "dev-requirements.txt",
    "requirements-test.txt", "requirements_test.txt", "test-requirements.txt",
    "requirements-tests.txt", "requirements/test.txt", "requirements/tests.txt",
    "requirements/dev.txt", "tests/requirements.txt", "test/requirements.txt",
)

_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_ADVISORY_ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+", re.IGNORECASE)

_SCHEMA: dict[str, dict[str, type]] = {
    "sast": {
        "id": str, "cwe": str, "repo_url": str,
        "vulnerable_commit": str, "fixed_commit": str,
        "target_unit": dict, "fix_spans_single_unit": bool,
        "exploit_test_cmd": str, "baseline_test_cmd": str,
    },
    "sca": {
        "id": str, "repo_url": str, "project_commit": str, "package": str,
        "manifest_path": str, "vulnerable_version": str, "fixed_version": str,
        "baseline_test_cmd": str,
    },
}


# ── corpus ──────────────────────────────────────────────────────────────────


def corpus_path(track: str, frame: bool = False) -> Path:
    """corpus/<track>.jsonl is the sample; corpus/frame_<track>.jsonl is the
    eligible population it is drawn from (see reproduce.py)."""
    return CORPUS_DIR / (f"frame_{track}.jsonl" if frame else f"{track}.jsonl")


def load_cases(track: str, frame: bool = False) -> list[dict[str, Any]]:
    """Read and validate a corpus file. The corpus is a system boundary:
    a malformed line aborts the run instead of silently shrinking the sample."""
    path = corpus_path(track, frame)
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        where = f"{path.name}:{lineno}"
        try:
            case = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{where}: invalid JSON: {exc}") from exc
        _validate_case(track, case, where)
        if case["id"] in seen:
            raise ValueError(f"{where}: duplicate id {case['id']!r}")
        seen.add(case["id"])
        cases.append(case)
    return cases


def _validate_case(track: str, case: Any, where: str) -> None:
    if not isinstance(case, dict):
        raise ValueError(f"{where}: case must be a JSON object")
    for key, typ in _SCHEMA[track].items():
        if not isinstance(case.get(key), typ) or case.get(key) in ("", {}):
            raise ValueError(f"{where}: field {key!r} missing or not a non-empty {typ.__name__}")

    # Determinism: a branch name or tag would let the sample drift between runs.
    for key in ("vulnerable_commit", "fixed_commit", "project_commit"):
        if key in case and not _SHA.match(case[key]):
            raise ValueError(f"{where}: {key} must be a hex commit SHA, got {case[key]!r}")

    install_cmds = case.get("install_cmds", [])
    if not (isinstance(install_cmds, list) and all(isinstance(c, str) and c for c in install_cmds)):
        raise ValueError(f"{where}: install_cmds must be a list of non-empty commands")

    if track == "sast":
        unit = case["target_unit"]
        if not isinstance(unit.get("file_path"), str):
            raise ValueError(f"{where}: target_unit.file_path must be a string")
        _require_relative(unit["file_path"], f"{where}: target_unit.file_path")
        start, end = unit.get("start_line"), unit.get("end_line")
        if not (isinstance(start, int) and isinstance(end, int) and 1 <= start <= end):
            raise ValueError(f"{where}: target_unit needs 1 <= start_line <= end_line")
        if case.get("fix_scope", FIX_SCOPES[0]) not in FIX_SCOPES:
            raise ValueError(f"{where}: fix_scope must be one of {FIX_SCOPES}")
        test_files = case.get("test_files", [])
        if not (isinstance(test_files, list) and all(isinstance(t, str) for t in test_files)):
            raise ValueError(f"{where}: test_files must be a list of paths")
        for t in test_files:
            _require_relative(t, f"{where}: test_files entry")
    else:
        _require_relative(case["manifest_path"], f"{where}: manifest_path")
        if not advisory_ids(case["id"]):
            raise ValueError(f"{where}: id must contain a CVE, GHSA or PYSEC identifier")


def advisory_ids(case_id: str) -> set[str]:
    return {m.upper() for m in _ADVISORY_ID.findall(case_id)}


def _require_relative(path: str, label: str) -> None:
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or "\\" in path:
        raise ValueError(f"{label} must be a relative POSIX path inside the repo, got {path!r}")


def _slug(case_id: str) -> str:
    # Advisory ids look like "GHSA-xxxx / CVE-20xx-xxxx"; never let them shape a path.
    return re.sub(r"[^A-Za-z0-9._-]+", "_", case_id).strip("_")


def workspace_dir(case_id: str) -> Path:
    return WORKSPACES_DIR / _slug(case_id)


def venv_dir(checkout: Path) -> Path:
    # Outside the git tree so `git clean`, Semgrep and Trivy never see it.
    return checkout.parent / f"{checkout.name}.venv"


def venv_env(checkout: Path) -> dict[str, str] | None:
    """Environment that runs commands inside the checkout's virtualenv, or None
    (inherit) when prepare did not create one."""
    venv = venv_dir(checkout)
    if not venv.is_dir():
        return None
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONHOME", "PYTHONPATH")}
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = os.pathsep.join([str(venv / "bin"), env.get("PATH", "")])
    env["PYTHONNOUSERSITE"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    # Node ids (and so --deselect) must be relative to the checkout, not to
    # whatever ancestor pytest would otherwise pick as rootdir. -rfE keeps the
    # FAILED/ERROR summary lines reproduce.py reads, even when a project's
    # addopts sets its own -r (PYTEST_ADDOPTS comes after ini addopts).
    env["PYTEST_ADDOPTS"] = f"--rootdir={checkout} -rfE"
    return env


def _fence_pytest_config() -> None:
    """Workspaces live under backend/, whose pyproject.toml carries Mendra's own
    pytest config. A project without its own config would inherit it (pytest
    searches ancestors), so an empty pytest.ini stops the search here."""
    WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
    fence = WORKSPACES_DIR / "pytest.ini"
    if not fence.exists():
        fence.write_text("[pytest]\n", encoding="utf-8")


def _install(checkout: Path, install_cmds: list[str]) -> None:
    """Create the checkout's virtualenv and run install_cmds in it. A stamp of
    the commands skips the work when prepare is re-run on the same case."""
    venv = venv_dir(checkout)
    stamp = venv / ".mendra_install"
    script = [BASE_INSTALL_CMD, *install_cmds, TEST_TOOLS_CMD]
    if stamp.is_file() and stamp.read_text(encoding="utf-8") == json.dumps(script):
        return
    shutil.rmtree(venv, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    for cmd in script:
        result = _run_install(cmd, checkout)
        if result.returncode != 0 and "cython_sources" in result.stdout + result.stderr:
            # PyYAML 5.x sdists do not build with Cython 3; only the failing
            # step is retried with the old Cython, so newer packages are unaffected.
            result = _run_install(cmd, checkout, constraint="cython<3")
        if result.returncode != 0:
            tail = (result.stderr or result.stdout).strip().splitlines()[-5:]
            raise RuntimeError(f"install failed in {checkout.name}: {cmd!r}: {' / '.join(tail)}")
    stamp.write_text(json.dumps(script), encoding="utf-8")


def _run_install(cmd: str, checkout: Path, constraint: str | None = None) -> subprocess.CompletedProcess:
    env = venv_env(checkout)
    if constraint:
        constraints = checkout.parent / "pip-constraints.txt"
        constraints.write_text(constraint + "\n", encoding="utf-8")
        env["PIP_CONSTRAINT"] = str(constraints)
    # install_cmds come from the corpus (Vul4Py's per-case setup) and use
    # shell syntax: quoted specifiers, env-var prefixes, `&&`.
    return subprocess.run(
        ["sh", "-c", cmd], cwd=checkout, env=env,
        capture_output=True, text=True, timeout=INSTALL_TIMEOUT_SECONDS,
    )


def _declared_test_deps(checkout: Path) -> list[str]:
    """Best-effort install of the test dependencies the project declares
    (extras, requirement files): `pip install -e .` alone omits them, and a
    missing plugin fails both revisions alike. A failure here is tolerated;
    reproduce.py decides whether the case still runs."""
    cmds = [f"pip install -e '.[{extra}]' || true" for extra in _TEST_EXTRAS]
    cmds += [f"pip install -r {req} || true" for req in _TEST_REQUIREMENTS if (checkout / req).is_file()]
    return cmds


def _test_file_source(case_id: str, fixed_dir: Path, rel: str) -> Path:
    """Vul4Py ships patched versions of some exploit tests (test_overrides) so
    they run on both revisions; those take precedence over the fixed checkout."""
    override = CORPUS_DIR / "test_overrides" / _slug(case_id) / rel
    return override if override.is_file() else fixed_dir / rel


# ── dependency pinning (SCA) ────────────────────────────────────────────────


def set_pinned_version(manifest: Path, package: str, version: str, current: str = "") -> None:
    """Rewrite the manifest line declaring `package` to pin `version`, using the
    same line rewriter as the production SCA bumper."""
    text = manifest.read_text(encoding="utf-8")
    line = _find_dep_line(manifest, package, 0)
    if _mentions_version(line, version):
        return
    new_line = _rewrite_version(line, package, current, version)
    if not _mentions_version(new_line, version):
        raise ValueError(f"cannot pin {package}=={version} in {manifest.name}: {line.strip()!r}")
    manifest.write_text(text.replace(line, new_line, 1), encoding="utf-8")


def _mentions_version(line: str, version: str) -> bool:
    return re.search(rf"(?<![\w.]){re.escape(version)}(?![\w.])", line) is not None


# ── git ─────────────────────────────────────────────────────────────────────


def _ensure_commit(repo: git.Repo, sha: str) -> None:
    try:
        repo.git.cat_file("-e", f"{sha}^{{commit}}")
    except GitCommandError:
        repo.git.fetch("origin", sha)


def _reset_to(repo: git.Repo, sha: str) -> None:
    repo.git.checkout("--force", "--detach", sha)
    repo.git.clean("-fdx")


def _open_or_clone(repo_url: str, dest: Path) -> git.Repo:
    if (dest / ".git").exists():
        return git.Repo(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Blobless partial clone: full commit graph (any pinned SHA resolves) but
    # file contents are fetched only for what gets checked out. Repos with long
    # histories (gradio) otherwise spend most of the case downloading.
    return git.Repo.clone_from(repo_url, dest, no_checkout=True, multi_options=["--filter=blob:none"])


def prepare_sast(case: dict[str, Any]) -> None:
    _fence_pytest_config()
    root = workspace_dir(case["id"])
    vuln_dir, fixed_dir = root / "vulnerable", root / "fixed"
    repo = _open_or_clone(case["repo_url"], vuln_dir)
    _ensure_commit(repo, case["vulnerable_commit"])
    _ensure_commit(repo, case["fixed_commit"])
    _reset_to(repo, case["vulnerable_commit"])
    if not fixed_dir.exists():
        repo.git.worktree("prune")
        repo.git.worktree("add", "--detach", "--force", str(fixed_dir), case["fixed_commit"])
    _reset_to(git.Repo(fixed_dir), case["fixed_commit"])

    # Fix commits usually add the exploit test alongside the fix; it has to exist
    # in the vulnerable tree to observe it going from red to green.
    for rel in case.get("test_files", []):
        src = _test_file_source(case["id"], fixed_dir, rel)
        if not src.is_file():
            raise FileNotFoundError(f"test_files entry not in fixed checkout: {rel}")
        for checkout in (vuln_dir, fixed_dir):
            dst = checkout / rel
            if dst != src:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

    target = vuln_dir / case["target_unit"]["file_path"]
    if not target.is_file():
        raise FileNotFoundError(f"target_unit.file_path not in vulnerable checkout: {target}")

    install_cmds = case.get("install_cmds", DEFAULT_INSTALL_CMDS)
    _install(vuln_dir, [*install_cmds, *_declared_test_deps(vuln_dir)])
    _install(fixed_dir, [*install_cmds, *_declared_test_deps(fixed_dir)])


def prepare_sca(case: dict[str, Any]) -> None:
    _fence_pytest_config()
    project_dir = workspace_dir(case["id"]) / "project"
    repo = _open_or_clone(case["repo_url"], project_dir)
    _ensure_commit(repo, case["project_commit"])
    _reset_to(repo, case["project_commit"])
    set_pinned_version(project_dir / case["manifest_path"], case["package"], case["vulnerable_version"])
    # SCA baseline commands install from the manifest themselves (README), so
    # the venv only isolates them from the backend's environment.
    _install(project_dir, case.get("install_cmds", []))


# ── CLI ─────────────────────────────────────────────────────────────────────


def select_cases(
    track_arg: str, cases_arg: str | None, frame: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    tracks = TRACKS if track_arg == "all" else (track_arg,)
    wanted = {c.strip() for c in cases_arg.split(",")} if cases_arg else None
    selected = [(t, c) for t in tracks for c in load_cases(t, frame) if wanted is None or c["id"] in wanted]
    if wanted:
        missing = wanted - {c["id"] for _, c in selected}
        if missing:
            raise ValueError(f"unknown case ids: {sorted(missing)}")
    return selected


def add_selection_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--track", choices=[*TRACKS, "all"], default="all")
    p.add_argument("--cases", default=None, help="comma-separated case ids (default: all)")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Materialize evaluation workspaces")
    add_selection_args(p)
    p.add_argument("--frame", action="store_true", help="read corpus/frame_<track>.jsonl")
    args = p.parse_args(argv)

    selected = select_cases(args.track, args.cases, args.frame)
    if not selected:
        print("no cases in corpus/*.jsonl — nothing to prepare")
        return 0

    failures = 0
    for i, (track, case) in enumerate(selected, start=1):
        print(f"[{i}/{len(selected)}] {track} {case['id']} …", flush=True)
        try:
            (prepare_sast if track == "sast" else prepare_sca)(case)
        except Exception as exc:
            failures += 1
            print(f"    FAILED: {exc}", file=sys.stderr)
    print(f"prepared {len(selected) - failures}/{len(selected)} workspaces under {WORKSPACES_DIR}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
