"""Materialize one workspace per SCA case: one checkout with the dependency
pinned at vulnerable_version.

  workspaces/<slug>/project      at project_commit

The checkout gets its own virtualenv next to it (workspaces/<slug>/project.venv)
with the case's install_cmds applied; test commands run inside it.

Environments are pinned to a date: every install, including the ones the test
commands run, resolves with `uv --exclude-newer <cutoff>` on the CPython minor
that was current at that date. The cutoff is the later of the project commit
and the release of fixed_version (an earlier cutoff could not install the
bump). `pip` in any command is rewritten to `uv pip` so the cutoff cannot be
bypassed.

Two documented exemptions, both forced by uv rather than chosen:
  - the build tools (setuptools, wheel) are floored at setuptools 64.0.0's
    release (2022-08-11): uv only does PEP 660 editable installs, older
    setuptools has no `build_editable` (pip used to fall back to
    `setup.py develop`), and setuptools 64 needs a wheel with `wheelfile`.
    Everything else keeps the cutoff.
  - a command with its own index (`--index-url`, e.g. torch's CPU wheels)
    runs without the cutoff: those indexes publish no upload times, and the
    corpus already pins those requirements exactly.

Usage:
  python -m eval.prepare [--cases ID,ID] [--frame]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

import git
from git.exc import GitCommandError

from app.remediation.sca_bumper import _find_dep_line, _rewrite_version

EVAL_DIR = Path(__file__).resolve().parent
CORPUS_DIR = EVAL_DIR / "corpus"
WORKSPACES_DIR = EVAL_DIR / "workspaces"
INSTALL_TIMEOUT_SECONDS = 3600
# setuptools 81 dropped pkg_resources, which older test suites still import.
# pytest itself is not capped: the cutoff picks the pytest of the project's
# era, which is the one that era's suites and interpreter were written for.
BASE_INSTALL_CMD = "uv pip install -q pip wheel 'setuptools<81' pytest"
# Last step, after the project's own dev requirements (which may pin another
# pytest): no -U, so the project's pytest and plugins stay; these plugins are
# the ones project configs most often require via addopts.
TEST_TOOLS_CMD = "uv pip install -q pytest pytest-cov pytest-mock pytest-timeout"

# CPython minors baked into the eval image, with their x.y.0 release dates.
# The interpreter for a cutoff is the newest minor that had been out for a
# year by then: third-party wheels lag a new minor by months, so the newest
# one at the date would push most of the pinned tree into sdist builds.
PYTHON_RELEASES = (("3.8", "2019-10-14"), ("3.9", "2020-10-05"), ("3.10", "2021-10-04"), ("3.11", "2022-10-24"))
PYTHON_MATURITY = timedelta(days=365)
ENV_SPEC_FILE = "env.json"
SETUPTOOLS_PEP660 = datetime(2022, 8, 11, 13, 56, 49, tzinfo=UTC)
BUILD_TOOLS = ("setuptools", "wheel")
# pytest, the plugins TEST_TOOLS_CMD adds and their runtime dependencies. The
# cutoff picks the pytest of the case's era, but never one older than the
# interpreter: when the Python range clamps an early case up to 3.8, the
# era's pytest predates 3.8 (and the --deselect/--rootdir the corpus commands
# use). Floored at the interpreter's release, they are the oldest that run on it.
TEST_TOOLS = ("pytest", "pluggy", "py", "attrs", "more-itertools", "atomicwrites", "iniconfig", "packaging",
              "tomli", "exceptiongroup", "importlib-metadata", "zipp", "wcwidth",
              "pytest-cov", "coverage", "pytest-mock", "pytest-timeout")
NO_CUTOFF = "2100-01-01T00:00:00Z"
_OWN_INDEX = re.compile(r"(?:^|\s)(?:--index-url|--extra-index-url|-i)(?:\s|=)")
_PIP_COMMAND = re.compile(
    r"(?P<pre>(?:^|&&|\|\||[;|('\"])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)(?:python3?\s+-m\s+)?pip3?(?=\s)"
)
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_ADVISORY_ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+", re.IGNORECASE)

_SCHEMA: dict[str, type] = {
    "id": str, "repo_url": str, "project_commit": str, "package": str,
    "manifest_path": str, "vulnerable_version": str, "fixed_version": str,
    "baseline_test_cmd": str,
}


# ── corpus ──────────────────────────────────────────────────────────────────


def corpus_path(frame: bool = False) -> Path:
    """corpus/frame_sca.jsonl is the eligible population; corpus/v2/sca.jsonl
    is the sample the census draws from it (census.select)."""
    return CORPUS_DIR / ("frame_sca.jsonl" if frame else "v2/sca.jsonl")


def load_cases(frame: bool = False) -> list[dict[str, Any]]:
    """Read and validate a corpus file. The corpus is a system boundary:
    a malformed line aborts the run instead of silently shrinking the sample."""
    path = corpus_path(frame)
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
        _validate_case(case, where)
        if case["id"] in seen:
            raise ValueError(f"{where}: duplicate id {case['id']!r}")
        seen.add(case["id"])
        cases.append(case)
    return cases


def _validate_case(case: Any, where: str) -> None:
    if not isinstance(case, dict):
        raise ValueError(f"{where}: case must be a JSON object")
    for key, typ in _SCHEMA.items():
        if not isinstance(case.get(key), typ) or case.get(key) in ("", {}):
            raise ValueError(f"{where}: field {key!r} missing or not a non-empty {typ.__name__}")

    # Determinism: a branch name or tag would let the sample drift between runs.
    if not _SHA.match(case["project_commit"]):
        raise ValueError(f"{where}: project_commit must be a hex commit SHA, got {case['project_commit']!r}")

    install_cmds = case.get("install_cmds", [])
    if not (isinstance(install_cmds, list) and all(isinstance(c, str) and c for c in install_cmds)):
        raise ValueError(f"{where}: install_cmds must be a list of non-empty commands")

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


def uv_pip(cmd: str) -> str:
    """Rewrite `pip …` / `python -m pip …` in command position to `uv pip …`,
    so every install honours the cutoff. Requirement tokens named `pip`
    (`pip install -U pip`) are left alone."""
    return _PIP_COMMAND.sub(r"\g<pre>uv pip", cmd)


def python_for(cutoff: datetime) -> str:
    chosen = PYTHON_RELEASES[0][0]
    for minor, released in PYTHON_RELEASES:
        if date.fromisoformat(released) + PYTHON_MATURITY <= cutoff.date():
            chosen = minor
    return chosen


def env_spec(cutoff: datetime, basis: str) -> dict[str, str]:
    cutoff = cutoff.astimezone(UTC)
    return {
        "cutoff": _utc(cutoff),
        "cutoff_basis": basis,
        "python": python_for(cutoff),
        "build_tools_cutoff": _utc(max(cutoff, SETUPTOOLS_PEP660)),
        "test_tools_cutoff": _utc(max(cutoff, python_release(python_for(cutoff)))),
    }


def python_release(minor: str) -> datetime:
    return datetime.fromisoformat(dict(PYTHON_RELEASES)[minor]).replace(tzinfo=UTC)


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uv_config(spec: dict[str, str], exempt: tuple[str, ...] = ()) -> str:
    per_package = {tool: spec["test_tools_cutoff"] for tool in TEST_TOOLS}
    per_package.update({tool: spec["build_tools_cutoff"] for tool in BUILD_TOOLS})
    per_package.update({pkg: NO_CUTOFF for pkg in exempt})
    return (
        "[pip]\n"
        f'exclude-newer = "{spec["cutoff"]}"\n'
        "exclude-newer-package = { "
        + ", ".join(f'"{pkg}" = "{date}"' for pkg, date in per_package.items())
        + " }\n"
    )


def command_env(checkout: Path, cmd: str, exempt: tuple[str, ...] = ()) -> dict[str, str] | None:
    """venv_env for one command: drops the cutoff when the command brings
    its own package index (see module docstring). `exempt` lifts the cutoff
    for named packages only: the SCA run after a bump, whose target version
    (Trivy's FixedVersion) may postdate the case's cutoff and is pinned
    exactly by the bump itself."""
    env = venv_env(checkout)
    if env is None:
        return None
    if _OWN_INDEX.search(cmd):
        env.pop("UV_CONFIG_FILE", None)
    elif exempt and "UV_CONFIG_FILE" in env:
        venv = Path(env["VIRTUAL_ENV"])
        spec = json.loads((venv / ".mendra_env.json").read_text(encoding="utf-8"))
        config = venv / ".mendra_uv_exempt.toml"
        config.write_text(_uv_config(spec, exempt), encoding="utf-8")
        env["UV_CONFIG_FILE"] = str(config)
    return env


def venv_env(checkout: Path) -> dict[str, str] | None:
    """Environment that runs commands inside the checkout's virtualenv, or None
    (inherit) when prepare did not create one."""
    venv = venv_dir(checkout)
    if not venv.is_dir():
        return None
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONHOME", "PYTHONPATH")}
    uv_config = venv / ".mendra_uv.toml"
    if uv_config.is_file():
        env["UV_CONFIG_FILE"] = str(uv_config)
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = os.pathsep.join([str(venv / "bin"), env.get("PATH", "")])
    env["PYTHONNOUSERSITE"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    # Node ids (and so --deselect) must be relative to the checkout, not to
    # whatever ancestor pytest would otherwise pick as rootdir. -rfE keeps the
    # FAILED/ERROR summary lines reproduce.py reads, even when a project's
    # addopts sets its own -r (PYTEST_ADDOPTS comes after ini addopts).
    # --tb=native: pytest 7.4's own traceback renderer crashes on some
    # failures (IndexError in get_source → INTERNALERROR, no summary, nothing
    # to calibrate); the native one only changes how a failure is printed.
    env["PYTEST_ADDOPTS"] = f"--rootdir={checkout} -rfE --tb=native"
    return env


def _fence_pytest_config() -> None:
    """Workspaces live under backend/, whose pyproject.toml carries Mendra's own
    pytest config. A project without its own config would inherit it (pytest
    searches ancestors), so an empty pytest.ini stops the search here."""
    WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
    fence = WORKSPACES_DIR / "pytest.ini"
    if not fence.exists():
        fence.write_text("[pytest]\n", encoding="utf-8")


class InstallError(RuntimeError):
    """The environment could not be rebuilt: the census's first funnel stage."""


def _install(checkout: Path, install_cmds: list[str], spec: dict[str, str]) -> None:
    """Create the checkout's virtualenv on the spec's interpreter and run
    install_cmds in it under the spec's cutoff. A stamp of commands + spec
    skips the work when prepare is re-run on the same case; the resolved
    tree is kept in .mendra_freeze.txt for the record."""
    venv = venv_dir(checkout)
    stamp = venv / ".mendra_install"
    script = [BASE_INSTALL_CMD, *(uv_pip(c) for c in install_cmds), TEST_TOOLS_CMD]
    fingerprint = json.dumps({"script": script, "spec": spec})
    if stamp.is_file() and stamp.read_text(encoding="utf-8") == fingerprint:
        return
    shutil.rmtree(venv, ignore_errors=True)
    created = subprocess.run(["uv", "venv", "-q", "--python", spec["python"], str(venv)],
                             capture_output=True, text=True)
    if created.returncode != 0:
        raise InstallError(f"uv venv --python {spec['python']} failed: {created.stderr.strip()[-300:]}")
    (venv / ".mendra_env.json").write_text(json.dumps(spec), encoding="utf-8")
    (venv / ".mendra_uv.toml").write_text(_uv_config(spec), encoding="utf-8")
    log = checkout.parent / "logs" / f"install_{checkout.name}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w", encoding="utf-8") as fh:
        for cmd in script:
            result = _run_install(cmd, checkout)
            if result.returncode != 0 and "cython_sources" in result.stdout + result.stderr:
                # PyYAML 5.x sdists do not build with Cython 3; only the failing
                # step is retried with the old Cython, so newer packages are unaffected.
                result = _run_install(cmd, checkout, constraint="cython<3")
            if result.returncode != 0 and not (checkout / "pyproject.toml").is_file():
                # pip built projects without pyproject.toml inside the venv
                # (legacy `setup.py develop`), so their setup.py could import
                # what the venv had (owlmixin imports `wheel`). uv isolates by
                # default; the failing step is retried the way pip did it.
                result = _run_install(cmd, checkout, isolated=False)
            fh.write(f"$ {cmd}\n[exit {result.returncode}]\n{result.stdout}{result.stderr}\n")
            if result.returncode != 0:
                tail = (result.stderr or result.stdout).strip().splitlines()[-5:]
                raise InstallError(f"install failed in {checkout.name}: {cmd!r}: {' / '.join(tail)}")
    freeze = subprocess.run(["uv", "pip", "freeze"], env=venv_env(checkout), capture_output=True, text=True)
    (venv / ".mendra_freeze.txt").write_text(freeze.stdout, encoding="utf-8")
    stamp.write_text(fingerprint, encoding="utf-8")


def _run_install(
    cmd: str, checkout: Path, constraint: str | None = None, isolated: bool = True,
) -> subprocess.CompletedProcess:
    env = command_env(checkout, cmd)
    if not isolated:
        env["UV_NO_BUILD_ISOLATION"] = "1"
    if constraint:
        constraints = checkout.parent / "pip-constraints.txt"
        constraints.write_text(constraint + "\n", encoding="utf-8")
        env["UV_CONSTRAINT"] = str(constraints)
    # install_cmds come from the corpus and use shell syntax: quoted
    # specifiers, env-var prefixes, `&&`.
    return subprocess.run(
        ["sh", "-c", cmd], cwd=checkout, env=env,
        capture_output=True, text=True, timeout=INSTALL_TIMEOUT_SECONDS,
    )


def _commit_date(repo: git.Repo, sha: str) -> datetime:
    return datetime.fromisoformat(repo.git.show("-s", "--format=%cI", sha))


def _pypi_release_time(package: str, version: str) -> datetime:
    """Upload time of the last file of a release (wheels can trail the sdist
    by hours; the cutoff must admit all of them)."""
    import httpx

    resp = httpx.get(f"https://pypi.org/pypi/{package}/{version}/json", timeout=30)
    resp.raise_for_status()
    times = [u["upload_time_iso_8601"] for u in resp.json()["urls"]]
    if not times:
        raise ValueError(f"{package}=={version} has no files on PyPI")
    return max(datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)


def _stored_spec(root: Path, compute) -> dict[str, str]:
    """The spec is computed once per workspace and reused, so a re-prepare
    never drifts (the SCA one depends on a PyPI lookup)."""
    path = root / ENV_SPEC_FILE
    if path.is_file():
        stored = json.loads(path.read_text(encoding="utf-8"))
        # A spec written under an older schema is recomputed, never half-used.
        if stored.keys() == env_spec(SETUPTOOLS_PEP660, "").keys():
            return stored
    spec = compute()
    root.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(spec), encoding="utf-8")
    return spec


def workspace_spec(case_id: str) -> dict[str, str] | None:
    path = workspace_dir(case_id) / ENV_SPEC_FILE
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


# ── dependency pinning ──────────────────────────────────────────────────────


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
    # histories otherwise spend most of the case downloading.
    return git.Repo.clone_from(repo_url, dest, no_checkout=True, multi_options=["--filter=blob:none"])


def prepare_sca(case: dict[str, Any]) -> None:
    _fence_pytest_config()
    project_dir = workspace_dir(case["id"]) / "project"
    repo = _open_or_clone(case["repo_url"], project_dir)
    _ensure_commit(repo, case["project_commit"])
    _reset_to(repo, case["project_commit"])
    set_pinned_version(project_dir / case["manifest_path"], case["package"], case["vulnerable_version"])

    def compute() -> dict[str, str]:
        project = _commit_date(repo, case["project_commit"])
        release = _pypi_release_time(case["package"], case["fixed_version"])
        if release > project:
            return env_spec(release, f"release of {case['package']}=={case['fixed_version']}")
        return env_spec(project, f"project_commit {case['project_commit']}")

    # Baseline commands install from the manifest themselves (README); the
    # venv isolates them and carries the cutoff they install under.
    _install(project_dir, case.get("install_cmds", []), _stored_spec(project_dir.parent, compute))


# ── CLI ─────────────────────────────────────────────────────────────────────


def select_cases(cases_arg: str | None, frame: bool = False) -> list[dict[str, Any]]:
    wanted = {c.strip() for c in cases_arg.split(",")} if cases_arg else None
    selected = [c for c in load_cases(frame) if wanted is None or c["id"] in wanted]
    if wanted:
        missing = wanted - {c["id"] for c in selected}
        if missing:
            raise ValueError(f"unknown case ids: {sorted(missing)}")
    return selected


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Materialize SCA evaluation workspaces")
    p.add_argument("--cases", default=None, help="comma-separated case ids (default: all)")
    p.add_argument("--frame", action="store_true", help="read corpus/frame_sca.jsonl")
    args = p.parse_args(argv)

    selected = select_cases(args.cases, args.frame)
    if not selected:
        print("no cases in the corpus — nothing to prepare")
        return 0

    failures = 0
    for i, case in enumerate(selected, start=1):
        print(f"[{i}/{len(selected)}] sca {case['id']} …", flush=True)
        try:
            prepare_sca(case)
        except Exception as exc:
            failures += 1
            print(f"    FAILED: {exc}", file=sys.stderr)
    print(f"prepared {len(selected) - failures}/{len(selected)} workspaces under {WORKSPACES_DIR}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
