"""Census (Paso 1): every frame case goes through the funnel, in order, and
stops at the first stage it fails. Stages never overlap: a case whose
environment does not rebuild is never judged by its tests.

  env     the environment rebuilds automatically (clone at the pinned SHA,
          date-pinned venv) and the test command's requirements install
  oracle  Trivy reports the advisory on the vulnerable version and stops
          reporting it on fixed_version
  suite   the suite passes before the bump (D4: a bump that breaks the suite
          stays in the corpus, as a measurable outcome)

Tests that fail before the bump are deselected as environment noise first
(D3) and every deselected id is recorded.

  python -m eval.census run    --run-id ID --track sca [--cases ID,ID]
  python -m eval.census select --run-id ID --track sca [--n N --seed S]

`run` appends one verdict per case to out/runs/<ID>/census_<track>.jsonl and
keeps the console output of every test run under out/runs/<ID>/oracle/.
Parallel workers share the file through claim files. `select` writes the
incorporated cases, with their calibrated commands, to corpus/v2/<track>.jsonl.
"""

from __future__ import annotations

import argparse
import json
import random
import shlex
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from git.exc import GitCommandError

from app.engines import trivy as trivy_engine
from app.models.finding import Finding

from .fn_corpus import (
    FN_DIR,
    detection_record,
    draw_sample_and_pilot,
    fn_python,
    load_fn_cases,
    oracle_reasons,
    oracle_summary,
    prepare_fn,
    run_detection,
)
from .fn_executor import run_module_tests
from .manifest import CORPUS_DIR, run_dir
from .metrics import is_test_path
from .oracle import BASELINE_OK, calibrated, run_cmd_rc
from .prepare import (
    InstallError,
    _slug,
    advisory_ids,
    load_cases,
    prepare_sca,
    select_cases,
    set_pinned_version,
    venv_dir,
    workspace_dir,
    workspace_spec,
)

# The SCA funnel adds a suite stage (a bump can break the project suite); the fn
# funnel stops at the oracle (plan B4: entorno → oráculo).
STAGES_FOR = {"sca": ("env", "oracle", "suite"), "fn": ("env", "oracle")}
STAGES = STAGES_FOR["sca"]
V2_CORPUS_DIR = CORPUS_DIR / "v2"
_EMPTY_TESTCASES = "testcases = {'capability': [], 'safety': []}"


def census_path(run_id: str, track: str) -> Path:
    return run_dir(run_id) / f"census_{track}.jsonl"


def oracle_dir(run_id: str, case_id: str) -> Path:
    return run_dir(run_id) / "oracle" / _slug(case_id) / "census"


def _failed(stage: str, cause: str, **details: Any) -> dict[str, Any]:
    return {"passed": False, "stage": stage, "cause": cause, **details}


def _env_failure(exc: Exception) -> dict[str, Any]:
    kind = {InstallError: "install", GitCommandError: "git", FileNotFoundError: "missing_file"}.get(
        type(exc), type(exc).__name__)
    return _failed("env", f"{kind}: {str(exc)[:600]}", env_error_kind=kind)


def trivy_hits(tree: Path, case: dict[str, Any]) -> list[Finding]:
    """Trivy findings for the case's advisory on the case's package and manifest."""
    ids = advisory_ids(case["id"])
    hits = []
    for vuln in trivy_engine.iter_vulnerabilities(trivy_engine.run_trivy(tree)):
        if vuln.get("PkgName", "").lower() != case["package"].lower():
            continue
        if vuln.get("_target", "").replace("\\", "/") != case["manifest_path"]:
            continue
        reported = {vuln.get("VulnerabilityID", ""), *(vuln.get("VendorIDs") or [])}
        if not {r.upper() for r in reported} & ids:
            continue
        hits.append(trivy_engine.parse_finding(vuln, "eval", "eval", "eval", repo_root=tree))
    return hits


def census_sca(case: dict[str, Any], logs: Path) -> dict[str, Any]:
    if is_test_path(case["manifest_path"]):
        return _failed("env", f"manifest {case['manifest_path']} is a test path")
    try:
        prepare_sca(case)
    except Exception as exc:
        return _env_failure(exc)
    project_dir = workspace_dir(case["id"]) / "project"
    manifest = project_dir / case["manifest_path"]
    install = test_install_cmd(case["baseline_test_cmd"])
    if install and run_cmd_rc(install, project_dir, log=logs / "install_test_requirements.log") != 0:
        return _failed("env", f"install: the test command's requirements did not install ({install})",
                       env_error_kind="install")

    reported_vulnerable = bool(trivy_hits(project_dir, case))
    original = manifest.read_bytes()
    try:
        set_pinned_version(manifest, case["package"], case["fixed_version"], current=case["vulnerable_version"])
        reported_fixed = bool(trivy_hits(project_dir, case))
    finally:
        manifest.write_bytes(original)
    record = {"trivy": {"vulnerable": reported_vulnerable, "fixed": reported_fixed}}
    reasons = []
    if not reported_vulnerable:
        reasons.append("Trivy does not report the advisory on vulnerable_version")
    if reported_fixed:
        reasons.append("Trivy still reports the advisory on fixed_version")
    if reasons:
        return {**_failed("oracle", "; ".join(reasons)), **record}

    baseline, noise, rc = calibrated(case["baseline_test_cmd"], project_dir, logs, "baseline")
    record.update(rc={"baseline_vulnerable": rc}, baseline_test_cmd=baseline,
                  deselected_as_noise={"baseline": noise})
    if rc not in BASELINE_OK:
        return {**_failed("suite", f"suite before the bump exited {rc} (want 0 or 5: no tests)"), **record}
    return {"passed": True, "stage": None, "cause": None, **record}


def test_install_cmd(cmd: str) -> str | None:
    """The install steps a test command starts with (`sh -c 'pip install
    -r … && pytest'`). Run on their own first, so a requirement that cannot be
    installed counts as environment, not as a red suite."""
    argv = shlex.split(cmd)
    if argv[:2] != ["sh", "-c"]:
        return None
    steps = [s.strip() for s in argv[2].split("&&")]
    leading = []
    for step in steps:
        if "pip install" not in step:
            break
        leading.append(step)
    return shlex.join(["sh", "-c", " && ".join(leading)]) if leading else None


def census_fn(case: dict[str, Any], logs: Path) -> dict[str, Any]:
    """Two stages (plan B4). env: the module and its declared deps load. oracle:
    the dataset's tests attest the fix (D13). Detection, third-party deps and
    the D5 flag are recorded without filtering. The tests run untrusted dataset
    code — this must execute in the no-network container (D16)."""
    try:
        prepare_fn(case)
    except Exception as exc:
        return _env_failure(exc)
    python = str(fn_python(case["id"]))
    loads = run_module_tests(case["vulnerable_module"], case["function_name"], _EMPTY_TESTCASES, python=python)
    if loads.get("error"):
        return _failed("env", f"module does not load: {loads['error']}", env_error_kind="load")

    vuln = run_module_tests(case["vulnerable_module"], case["function_name"], case["testcases"], python=python)
    patched = run_module_tests(case["patched_module"], case["function_name"], case["testcases"], python=python)
    (logs / "oracle_vulnerable.json").write_text(json.dumps(vuln), encoding="utf-8")
    (logs / "oracle_patched.json").write_text(json.dumps(patched), encoding="utf-8")
    record: dict[str, Any] = {
        "oracle": {"vulnerable": oracle_summary(vuln), "patched": oracle_summary(patched)},
        "third_party_deps": case.get("install_requires", []),
        "d5_modified": case.get("d5_modified", False),
    }
    reasons = oracle_reasons(vuln, patched)
    if reasons:
        return {**_failed("oracle", "; ".join(reasons)), **record}

    try:
        findings = run_detection(workspace_dir(case["id"]), logs / "semgrep_detection.json")
        det, _ = detection_record(findings, case)
    except Exception as exc:
        det = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
    record["detection"] = det
    return {"passed": True, "stage": None, "cause": None, **record}


# ── run ─────────────────────────────────────────────────────────────────────


def load_census(run_id: str, track: str) -> dict[str, dict[str, Any]]:
    path = census_path(run_id, track)
    if not path.exists():
        return {}
    return {v["id"]: v for v in map(json.loads, filter(str.strip, path.read_text(encoding="utf-8").splitlines()))}


def _claim(run_id: str, track: str, case_id: str) -> bool:
    claims = run_dir(run_id) / "claims"
    claims.mkdir(parents=True, exist_ok=True)
    try:
        (claims / f"census_{track}_{_slug(case_id)}").open("x").close()
    except FileExistsError:
        return False
    return True


def _census_selected(track: str, cases_arg: str | None) -> list[dict[str, Any]]:
    if track != "fn":
        return select_cases(cases_arg, frame=True)
    wanted = {c.strip() for c in cases_arg.split(",")} if cases_arg else None
    selected = [c for c in load_fn_cases("frame") if wanted is None or c["id"] in wanted]
    if wanted and (missing := wanted - {c["id"] for c in selected}):
        raise ValueError(f"unknown case ids: {sorted(missing)}")
    return selected


def _freeze_record(venvs: list[Path]) -> dict[str, list[str]]:
    return {p.parent.name.removesuffix(".venv"): p.read_text(encoding="utf-8").splitlines() for p in venvs}


def run(run_id: str, track: str, cases_arg: str | None) -> int:
    if not (run_dir(run_id) / "manifest.json").exists():
        raise SystemExit(f"no manifest for {run_id}: run `eval.manifest build` first")
    done = load_census(run_id, track)
    selected = _census_selected(track, cases_arg)
    census_one = census_fn if track == "fn" else census_sca
    with census_path(run_id, track).open("a", encoding="utf-8") as out:
        for i, case in enumerate(selected, start=1):
            if case["id"] in done or not _claim(run_id, track, case["id"]):
                continue
            print(f"[{i}/{len(selected)}] {track} {case['id']} …", flush=True)
            logs = oracle_dir(run_id, case["id"])
            shutil.rmtree(logs, ignore_errors=True)
            logs.mkdir(parents=True)
            started = time.perf_counter()
            try:
                result = census_one(case, logs)
            except Exception as exc:
                result = _failed("env", f"harness: {type(exc).__name__}: {str(exc)[:600]}", env_error_kind="harness")
            ws = workspace_dir(case["id"])
            venvs = [venv_dir(ws) / ".mendra_freeze.txt"] if track == "fn" else sorted(ws.glob("*.venv/.mendra_freeze.txt"))
            verdict = {
                "id": case["id"], "track": track, **result,
                "env_spec": workspace_spec(case["id"]),
                "freeze": _freeze_record([p for p in venvs if p.is_file()]),
                "duration_s": round(time.perf_counter() - started, 1),
            }
            out.write(json.dumps(verdict, ensure_ascii=False) + "\n")
            out.flush()
            for install_log in ws.glob("logs/install_*.log"):
                shutil.copy2(install_log, logs / install_log.name)
            print(f"    {'PASSES' if verdict['passed'] else verdict['stage'] + ': ' + verdict['cause']}"[:400], flush=True)
    return 0


# ── selection ───────────────────────────────────────────────────────────────


def funnel(run_id: str, track: str) -> dict[str, Any]:
    """Counts per stage, in order, plus the passing ids. Origin = the frame."""
    frame = [c["id"] for c in (load_fn_cases("frame") if track == "fn" else load_cases(frame=True))]
    verdicts = load_census(run_id, track)
    missing = [i for i in frame if i not in verdicts]
    stages = {stage: sorted(i for i, v in verdicts.items() if v["stage"] == stage) for stage in STAGES_FOR[track]}
    return {
        "origin": len(frame),
        **stages,
        "passed": sorted(i for i, v in verdicts.items() if v["passed"]),
        "missing": missing,
    }


def select_fn(run_id: str, seed: int) -> int:
    """Draw the sample (50) and the pilot (10) from the census-passing cases and
    write both corpus files (plan B5). The frame case is written verbatim: each
    fn case is self-contained (module text and tests), so evaluate reloads it."""
    f = funnel(run_id, "fn")
    if f["missing"]:
        print(f"no census verdict for {len(f['missing'])} frame cases: {f['missing'][:20]}", file=sys.stderr)
        return 2
    sample_ids, pilot_ids = draw_sample_and_pilot(f["passed"], seed=seed)
    frame = {c["id"]: c for c in load_fn_cases("frame")}
    for which, ids in (("sample", sample_ids), ("pilot", pilot_ids)):
        (FN_DIR / f"{which}.jsonl").write_text(
            "".join(json.dumps(frame[i], ensure_ascii=False) + "\n" for i in ids), encoding="utf-8")
    (run_dir(run_id) / "selection_fn.json").write_text(json.dumps(
        {"run_id": run_id, "track": "fn", "passed": len(f["passed"]), "seed": seed,
         "sample": sample_ids, "pilot": pilot_ids}, indent=2), encoding="utf-8")
    print(f"fn: origin {f['origin']}, env {len(f['env'])}, oracle {len(f['oracle'])}, "
          f"passed {len(f['passed'])} → sample {len(sample_ids)}, pilot {len(pilot_ids)}")
    return 0


def select(run_id: str, track: str, n: int | None, seed: int) -> int:
    if track == "fn":
        return select_fn(run_id, seed)
    f = funnel(run_id, track)
    if f["missing"]:
        print(f"no census verdict for {len(f['missing'])} frame cases: {f['missing']}", file=sys.stderr)
        return 2
    passed = f["passed"]
    chosen = set(passed if n is None or len(passed) <= n else random.Random(seed).sample(passed, n))
    verdicts = load_census(run_id, track)
    sample = [
        {**c, "baseline_test_cmd": verdicts[c["id"]]["baseline_test_cmd"], "env_spec": verdicts[c["id"]]["env_spec"]}
        for c in load_cases(frame=True) if c["id"] in chosen
    ]
    V2_CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    (V2_CORPUS_DIR / f"{track}.jsonl").write_text(
        "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in sample), encoding="utf-8")
    selection = {"run_id": run_id, "track": track, "passed": len(passed), "target": n, "seed": seed,
                 "drawn": n is not None and len(passed) > n, "incorporated": sorted(chosen)}
    (run_dir(run_id) / f"selection_{track}.json").write_text(json.dumps(selection, indent=2), encoding="utf-8")

    print(f"{track}: origin {f['origin']}, env {len(f['env'])}, oracle {len(f['oracle'])}, suite {len(f['suite'])}, "
          f"passed {len(passed)} → incorporated {len(sample)}"
          + (f" (Random({seed}).sample of {n})" if selection["drawn"] else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Census funnel and corpus selection")
    p.add_argument("action", choices=("run", "select"))
    p.add_argument("--run-id", required=True)
    p.add_argument("--track", choices=("sca", "fn"), required=True)
    p.add_argument("--cases", default=None)
    p.add_argument("--n", type=int, default=None, help="draw at most N of the passing cases")
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args(argv)
    if args.action == "run":
        return run(args.run_id, args.track, args.cases)
    return select(args.run_id, args.track, args.n, args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
