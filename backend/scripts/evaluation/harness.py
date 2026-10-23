"""Run ONE evaluation case under ONE config and emit per-case metrics.

The harness is intentionally slim: it reuses the production engines, LLM
module, validator and regression gate — so what we measure here is the same
pipeline that runs in Docker. Only the orchestration (and DB writes) are
replaced.

Usage:
  python -m scripts.evaluation.harness --case cwe_89_sql_injection
  python -m scripts.evaluation.harness --case cwe_89_sql_injection \
      --temperature 0.2 --few-shot 1 --model qwen2.5-coder:3b
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import os
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Make `app.*` importable when running from the repo root
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

# Default Semgrep to the broader `auto` ruleset for the eval harness only.
# The production path (settings.semgrep_rules → p/owasp-top-ten) stays as-is;
# we override it here because the dev cases cover CWEs that OWASP's narrow
# OWASP Top 10 ruleset doesn't catch (e.g. CWE-22 path traversal rules are
# only in p/security-audit or auto). The sweep can override SEMGREP_RULES
# via config to compare.
os.environ.setdefault("SEMGREP_RULES", "auto")

from app.engines import gitleaks as gitleaks_engine  # noqa: E402
from app.engines import semgrep as semgrep_engine  # noqa: E402
from app.models.finding import Finding, FindingEngine, FindingSeverity, FindingState
from app.remediation.context import apply_patch, extract_target_unit
from app.remediation.llm import propose_patch
from app.remediation.redact import redact_secrets_for_llm
from app.remediation.regression import check_regression
from app.remediation.validator import validate_patch

CASES_DIR = Path(__file__).parent / "cases"


# ── result shape ─────────────────────────────────────────────────────────────


@dataclass
class CaseResult:
    case_id: str
    config: dict
    detected: bool = False
    detected_rule: str | None = None
    patch_proposed: bool = False
    patch_confidence: float = 0.0
    syntactic_valid: bool | None = None
    rule_cleared: bool | None = None
    scope_ok: bool | None = None
    tests_pass: bool | None = None
    test_output: str = ""
    # Captured from Ollama's prompt_eval_count (RF-LLM-01 item 9) so Chapter VI
    # can correlate context-window usage with outcome. None for abstentions
    # that short-circuited before an LLM call completed.
    prompt_tokens: int | None = None
    error: str | None = None
    elapsed_seconds: float = 0.0
    stages: dict = field(default_factory=dict)  # per-stage timings


# ── load case ────────────────────────────────────────────────────────────────


def load_case(case_id: str) -> dict[str, Any]:
    """Read the case's metadata.yaml plus the on-disk paths of src/, tests/, oracle/."""
    case_dir = CASES_DIR / case_id
    if not case_dir.exists():
        raise ValueError(f"Case not found: {case_id} (looked in {case_dir})")
    meta = yaml.safe_load((case_dir / "metadata.yaml").read_text(encoding="utf-8"))
    return {
        **meta,
        "case_dir": case_dir,
        "src_dir": case_dir / "src",
        "tests_dir": case_dir / "tests",
        "oracle_dir": case_dir / "oracle",
    }


# ── scan ─────────────────────────────────────────────────────────────────────


def _run_scan(case: dict, work_dir: Path) -> tuple[list[dict], str]:
    """Return (findings, engine_name) for the first engine that matches the case."""
    engine = case["engine"]
    if engine == "semgrep":
        results = semgrep_engine.run_semgrep(work_dir)
        return list(results or []), "semgrep"
    if engine == "gitleaks":
        results = gitleaks_engine.run_gitleaks(work_dir)
        return list(results or []), "gitleaks"
    raise ValueError(f"Unknown engine: {engine}")


def _finding_matches_case(f: dict, case: dict, engine_name: str) -> bool:
    """Loose match: the case names a substring that should appear in the rule id."""
    needle = (case.get("expected_rule_substring") or "").lower()
    if engine_name == "semgrep":
        rule_id = (f.get("check_id") or "").lower()
    else:
        rule_id = (f.get("RuleID") or f.get("Description") or "").lower()
    return needle in rule_id if needle else True


def _finding_from_raw(f: dict, engine_name: str, repo_root: Path, case: dict) -> Finding:
    """Convert the engine's raw output into a Finding model object the LLM/validator can consume."""
    if engine_name == "semgrep":
        return Finding(
            scan_run_id="eval",
            repository_id="eval",
            engine=FindingEngine.semgrep,
            rule_id=f.get("check_id", "unknown"),
            cwe_id=case.get("cwe"),
            severity=FindingSeverity(case.get("severity", "HIGH")),
            message=(f.get("extra", {}).get("message") or "")[:500],
            file_path=case["file_path"],
            start_line=f.get("start", {}).get("line") or 1,
            end_line=f.get("end", {}).get("line") or (f.get("start", {}).get("line") or 1),
            language=case.get("language", "python"),
            state=FindingState.pending,
            raw_output=f,
        )
    # gitleaks
    start = f.get("StartLine") or 1
    return Finding(
        scan_run_id="eval",
        repository_id="eval",
        engine=FindingEngine.gitleaks,
        rule_id=f.get("RuleID", "unknown"),
        cwe_id=case.get("cwe"),
        severity=FindingSeverity(case.get("severity", "HIGH")),
        message=(f.get("Description") or "")[:500],
        file_path=case["file_path"],
        start_line=start,
        end_line=f.get("EndLine") or start,
        language=case.get("language", "python"),
        state=FindingState.pending,
        raw_output=f,
    )


# ── pytest ───────────────────────────────────────────────────────────────────


def _run_pytest(work_dir: Path, case: dict) -> tuple[bool, str]:
    """Run the case's pytest file against the (patched) code in work_dir."""
    # Copy tests next to the src so the sys.path hack in each test file lands
    # on the right src/ dir.
    tests_target = work_dir / "tests"
    if tests_target.exists():
        shutil.rmtree(tests_target)
    shutil.copytree(case["tests_dir"], tests_target)

    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-x", "-q", "--no-header", str(tests_target)],
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        return False, f"pytest timed out: {exc}"
    passed = result.returncode == 0
    return passed, (result.stdout + "\n" + result.stderr).strip()[:2000]


# ── main orchestration ──────────────────────────────────────────────────────


def run_case(case_id: str, config: dict | None = None) -> CaseResult:
    config = config or {}
    case = load_case(case_id)
    result = CaseResult(case_id=case_id, config=dict(config))
    t0 = time.time()
    stage_t = time.time()

    with tempfile.TemporaryDirectory(prefix=f"mendra_eval_{case_id}_") as _tmp:
        work_dir = Path(_tmp)
        # Materialize the vulnerable src tree
        shutil.copytree(case["src_dir"], work_dir / Path(case["file_path"]).parent, dirs_exist_ok=True)

        # 1. scan
        try:
            raw_findings, engine_name = _run_scan(case, work_dir)
        except Exception as exc:
            result.error = f"scan failed: {exc}"
            result.elapsed_seconds = time.time() - t0
            return result
        result.stages["scan"] = round(time.time() - stage_t, 2)
        stage_t = time.time()

        matched = [f for f in raw_findings if _finding_matches_case(f, case, engine_name)]
        if not matched:
            # Fall back to ANY finding if the expected substring didn't match
            matched = raw_findings
        if not matched:
            result.error = f"no findings reported by {engine_name}"
            result.elapsed_seconds = time.time() - t0
            return result
        result.detected = True
        result.detected_rule = (
            matched[0].get("check_id") or matched[0].get("RuleID") or ""
        )

        finding = _finding_from_raw(matched[0], engine_name, work_dir, case)

        # 2. context + LLM
        try:
            unit = extract_target_unit(finding, work_dir)
        except Exception as exc:
            result.error = f"context extraction failed: {exc}"
            result.elapsed_seconds = time.time() - t0
            return result
        result.stages["context"] = round(time.time() - stage_t, 2)
        stage_t = time.time()

        # Parity with production (worker/tasks.py:_remediate_findings): the
        # secret literal is replaced with "<REDACTED:rule_id>" before the LLM
        # ever sees it. Without this, the CWE-798 case shows an inflated fix
        # rate for the harness vs. production — invalidating Chapter VI.
        prompt_unit = redact_secrets_for_llm(unit.text, unit.start_line, finding)

        try:
            patch = propose_patch(
                finding,
                prompt_unit,
                few_shot_examples=_few_shot_block(config.get("few_shot", 0)),
                output_language=config.get("output_language", "english"),
                model=config.get("model"),
                options_override={
                    k: v for k, v in {
                        "temperature": config.get("temperature"),
                        "top_p": config.get("top_p"),
                        "num_ctx": config.get("num_ctx"),
                        "seed": config.get("seed"),
                    }.items() if v is not None
                } or None,
            )
        except Exception as exc:
            result.error = f"LLM call failed: {exc}"
            result.elapsed_seconds = time.time() - t0
            return result
        result.stages["llm"] = round(time.time() - stage_t, 2)
        stage_t = time.time()

        result.patch_proposed = patch.can_fix
        result.patch_confidence = patch.confidence
        result.prompt_tokens = patch.prompt_tokens
        if not patch.can_fix:
            # Honest abstention — pipeline worked but model declined
            result.elapsed_seconds = time.time() - t0
            return result

        # 3. VAL-01 — pass fixed_code directly; validate_patch splices into a
        # scratch copy internally, the disk work_dir stays unmodified here.
        validation = validate_patch(
            finding, patch.fixed_code, work_dir,
            unit_start_line=unit.start_line, unit_end_line=unit.end_line,
        )
        result.syntactic_valid = validation.compiles
        result.stages["val01"] = round(time.time() - stage_t, 2)
        stage_t = time.time()

        # 4. GATE-02 — ALSO uses an internal scratch copy. CRITICAL: it reads
        # the ORIGINAL file from work_dir and applies the patch itself; writing
        # the patched content to disk BEFORE this call used to cause a
        # double-splice (apply_patch on an already-patched file), which
        # corrupted the regression result and systematically underreported
        # `rule_cleared` for any patch that changed line count.
        regression = check_regression(
            finding, patch.fixed_code, work_dir,
            unit_start_line=unit.start_line, unit_end_line=unit.end_line,
        )
        result.rule_cleared = regression.rule_cleared
        result.scope_ok = regression.diff_in_scope
        result.stages["gate02"] = round(time.time() - stage_t, 2)
        stage_t = time.time()

        # 5. functional test — now safe to splice to disk because the previous
        # two gates have already consumed the unmodified work_dir.
        file_path = work_dir / case["file_path"]
        original = file_path.read_text(encoding="utf-8")
        patched_source = apply_patch(original, patch.fixed_code, unit.start_line, unit.end_line)
        file_path.write_text(patched_source, encoding="utf-8")

        passed, output = _run_pytest(work_dir, case)
        result.tests_pass = passed
        result.test_output = output
        result.stages["pytest"] = round(time.time() - stage_t, 2)

    result.elapsed_seconds = round(time.time() - t0, 2)
    return result


def _few_shot_block(n: int) -> str:
    """Return a block of worked examples to append to the user prompt. We ship a
    minimal library here; later we can source these from CVEfixes."""
    if n <= 0:
        return ""
    examples = [
        (
            "CWE-89 — SQL injection\n"
            "Before:\n"
            "    cur.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
            "After:\n"
            "    cur.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
        ),
        (
            "CWE-22 — Path traversal\n"
            "Before:\n"
            "    path = os.path.join(BASE, filename)\n"
            "    return open(path).read()\n"
            "After:\n"
            "    base = os.path.realpath(BASE)\n"
            "    target = os.path.realpath(os.path.join(base, filename))\n"
            "    if not target.startswith(base + os.sep):\n"
            "        raise ValueError('path escapes base')\n"
            "    return open(target).read()\n"
        ),
        (
            "CWE-798 — Hardcoded secret\n"
            "Before:\n"
            "    API_KEY = \"sk_live_abcdef...\"\n"
            "After:\n"
            "    API_KEY = os.environ.get(\"API_KEY\")\n"
            "    if not API_KEY:\n"
            "        raise RuntimeError(\"API_KEY env var is required\")\n"
        ),
    ]
    return "\n---\n".join(examples[:n])


# ── CLI ─────────────────────────────────────────────────────────────────────


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run one Mendra evaluation case")
    p.add_argument("--case", required=True, help="case id, e.g. cwe_89_sql_injection")
    p.add_argument("--model", default=None, help="override Ollama model")
    p.add_argument("--temperature", type=float, default=None)
    p.add_argument("--top-p", dest="top_p", type=float, default=None)
    p.add_argument("--num-ctx", dest="num_ctx", type=int, default=None)
    p.add_argument("--few-shot", type=int, default=0, help="number of worked examples (0..3)")
    p.add_argument("--output-language", default="english")
    p.add_argument("--json", action="store_true", help="emit raw JSON instead of a pretty summary")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    config = {k: v for k, v in vars(args).items() if k not in ("case", "json") and v is not None}

    result = run_case(args.case, config)

    if args.json:
        print(json.dumps(asdict(result), indent=2))
        return 0 if (result.tests_pass and result.rule_cleared) else 1

    _print_pretty(result)
    return 0 if (result.tests_pass and result.rule_cleared) else 1


def _print_pretty(r: CaseResult) -> None:
    ok = "✓"; bad = "✗"; neutral = "·"
    def mark(v):
        if v is True: return ok
        if v is False: return bad
        return neutral
    print(f"\n[case] {r.case_id}")
    print(f"[config] {r.config or '(defaults)'}")
    print(f"[detected]        {mark(r.detected)} rule={r.detected_rule}")
    print(f"[patch_proposed]  {mark(r.patch_proposed)} confidence={r.patch_confidence:.2f}")
    print(f"[syntactic_valid] {mark(r.syntactic_valid)}")
    print(f"[rule_cleared]    {mark(r.rule_cleared)}")
    print(f"[scope_ok]        {mark(r.scope_ok)}")
    print(f"[tests_pass]      {mark(r.tests_pass)}")
    print(f"[elapsed]         {r.elapsed_seconds}s  stages={r.stages}")
    if r.error:
        print(f"[ERROR] {r.error}")
    if r.tests_pass is False and r.test_output:
        print(f"[pytest tail] {r.test_output[-400:]}")


if __name__ == "__main__":
    raise SystemExit(main())
