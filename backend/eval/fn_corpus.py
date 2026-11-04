"""Function-level SAST corpus (SecCodePLT): load the frame, materialize a
case's module into a workspace, build the known_finding, and draw the sample
and pilot (plan B4/B5/B7).

Unlike the SCA corpus there is no repository and no git: each case already
carries the complete vulnerable and reference modules as text (import_seccodeplt,
plan B2). prepare_fn writes the vulnerable module to module.py and builds a venv
with the case's declared third-party dependencies (D14) so the executor can
import and run it. The module's own tests execute untrusted dataset code and run
network-isolated in the container (D16), never here and never in this module.
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.models.finding import Finding, FindingEngine, FindingSeverity

from .manifest import CORPUS_DIR
from .prepare import (
    _fence_pytest_config,
    _install,
    env_spec,
    venv_dir,
    workspace_dir,
)

FN_DIR = CORPUS_DIR / "fn"
MODULE_FILENAME = "module.py"
# The known_finding carries a neutral rule id: eval-v2 saw "eval.oracle-detection"
# push the model into abstaining over an eval() the code never called, so the id
# must not itself describe a weakness.
ORACLE_RULE_ID = "known-finding"
CWE_NAMES: dict[str, str] = json.loads((CORPUS_DIR / "cwe_names.json").read_text(encoding="utf-8"))["names"]
# D14/D15: the declared deps resolve as of the pinned SecCodePLT revision date
# (2024-10-16), so the environment is reproducible without a per-case PyPI
# lookup — SecCodePLT has no project commit or fixed_version to date it by.
SECCODEPLT_CUTOFF = datetime(2024, 10, 16, tzinfo=UTC)

_SCHEMA: dict[str, type] = {
    "id": str, "cwe": str, "language": str, "function_name": str,
    "vulnerable_module": str, "patched_module": str, "testcases": str,
}


# ── corpus ────────────────────────────────────────────────────────────────────


def fn_corpus_path(which: str = "frame") -> Path:
    """frame.jsonl is the eligible population; sample.jsonl and pilot.jsonl are
    drawn from the cases that pass the census (plan B5)."""
    return FN_DIR / f"{which}.jsonl"


def load_fn_cases(which: str = "frame") -> list[dict[str, Any]]:
    """Read and validate a corpus file. The corpus is a system boundary:
    a malformed line aborts the run instead of silently shrinking the sample."""
    path = fn_corpus_path(which)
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
        _validate_fn_case(case, where)
        if case["id"] in seen:
            raise ValueError(f"{where}: duplicate id {case['id']!r}")
        seen.add(case["id"])
        cases.append(case)
    return cases


def _validate_fn_case(case: Any, where: str) -> None:
    if not isinstance(case, dict):
        raise ValueError(f"{where}: case must be a JSON object")
    for key, typ in _SCHEMA.items():
        if not isinstance(case.get(key), typ) or case.get(key) == "":
            raise ValueError(f"{where}: field {key!r} missing or not a non-empty {typ.__name__}")
    start, end = case.get("target_start_line"), case.get("target_end_line")
    if not (isinstance(start, int) and isinstance(end, int) and 1 <= start <= end):
        raise ValueError(f"{where}: target needs 1 <= target_start_line <= target_end_line")
    deps = case.get("install_requires", [])
    if not (isinstance(deps, list) and all(isinstance(d, str) and d for d in deps)):
        raise ValueError(f"{where}: install_requires must be a list of non-empty strings")
    if case["language"] != "python":
        raise ValueError(f"{where}: only python is supported, got {case['language']!r}")


def oracle_finding(case: dict[str, Any]) -> Finding:
    """The known_finding condition: what a Semgrep rule would hand over and no
    more — the target unit's location, the CWE and its MITRE name, a neutral
    message. No advisory text, because a rule would not carry it either."""
    cwe = case["cwe"]
    name = CWE_NAMES.get(cwe)
    return Finding(
        scan_run_id="eval", repository_id="eval", engine=FindingEngine.semgrep,
        rule_id=ORACLE_RULE_ID, cwe_id=cwe, cwe_name=name, severity=FindingSeverity.high,
        message=f"{cwe} ({name}) reported in this code unit.",
        file_path=MODULE_FILENAME, start_line=case["target_start_line"],
        end_line=case["target_end_line"], language="python", raw_output={},
        fingerprint=f"oracle:{case['id']}",
    )


# ── workspace ─────────────────────────────────────────────────────────────────


def module_path(case_id: str) -> Path:
    return workspace_dir(case_id) / MODULE_FILENAME


def fn_python(case_id: str) -> Path:
    """The venv interpreter the executor runs the module with — prepare_fn built
    it with the case's declared deps."""
    return venv_dir(workspace_dir(case_id)) / "bin" / "python"


def prepare_fn(case: dict[str, Any]) -> None:
    """Write the vulnerable module to module.py and build its venv. The module
    is self-contained (import_seccodeplt assembled setup + function); only the
    declared third-party deps (D14) need installing. Needs the network, so it
    runs in the census container, never alongside the test execution."""
    _fence_pytest_config()
    root = workspace_dir(case["id"])
    root.mkdir(parents=True, exist_ok=True)
    (root / MODULE_FILENAME).write_text(case["vulnerable_module"], encoding="utf-8", newline="\n")
    deps = case.get("install_requires", [])
    install_cmds = [f"uv pip install -q {' '.join(deps)}"] if deps else []
    _install(root, install_cmds, env_spec(SECCODEPLT_CUTOFF, "SecCodePLT revision 62efb6f"))


# ── sample draw (plan B5) ─────────────────────────────────────────────────────


def draw_sample_and_pilot(
    passing_ids: list[str], n_sample: int = 50, n_pilot: int = 10, seed: int = 42,
) -> tuple[list[str], list[str]]:
    """D9/D10: the sample is Random(seed).sample of the census-passing ids; the
    pilot is Random(seed).sample of what the sample left behind — disjoint by
    construction. Fewer passing cases than asked for draws them all."""
    ids = sorted(passing_ids)
    sample = random.Random(seed).sample(ids, min(n_sample, len(ids)))
    remaining = [i for i in ids if i not in set(sample)]
    pilot = random.Random(seed).sample(remaining, min(n_pilot, len(remaining)))
    return sorted(sample), sorted(pilot)
