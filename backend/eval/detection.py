"""SAST detection under alternative Semgrep rulesets (secondary measurement).

The production ruleset (settings.semgrep_rules, p/owasp-top-ten) stays the
primary detection result: it is what run_eval measures end to end. This module
re-measures only detection over the same SAST sample with broader rulesets,
fixed here before any result was seen, to tell "the ruleset cannot see these
cases" apart from "nothing could". Broader rules also fire more, so each run
reports the noise cost: total findings per vulnerable repository.

Same criteria as run_eval: TP = a finding with the case's CWE overlapping the
target unit in the vulnerable checkout; TN = no finding with that CWE in the
target file of the fixed checkout.

Usage:
  python -m eval.detection --ruleset p/python   → out/detection_p-python.jsonl
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import mean, median
from typing import Any

from app.core.config import settings
from app.engines import semgrep as semgrep_engine

from app.models.finding import Finding

from .metrics import wilson
from .prepare import EVAL_DIR, load_cases, workspace_dir

OUT_DIR = EVAL_DIR / "out"
PRODUCTION_RULESET = "p/owasp-top-ten"
RULESETS = (PRODUCTION_RULESET, "p/python", "p/security-audit", "p/default")


def _semgrep_hits(
    tree: Path, rel: str, cwe: str, line_range: tuple[int, int] | None = None,
) -> list[Finding]:
    hits = []
    for raw in semgrep_engine.run_semgrep(tree, include_path=rel):
        if not raw.get("path", "").replace("\\", "/").endswith(rel):
            continue
        f = semgrep_engine.parse_finding(raw, "eval", "eval", repo_path=tree)
        if (f.cwe_id or "").upper() != cwe.upper():
            continue
        if line_range and (f.end_line < line_range[0] or f.start_line > line_range[1]):
            continue
        f.file_path = rel
        hits.append(f)
    return sorted(hits, key=lambda f: f.start_line)


def detection_path(ruleset: str) -> Path:
    return OUT_DIR / f"detection_{re.sub(r'[^A-Za-z0-9]+', '-', ruleset).strip('-')}.jsonl"


def _export(repo: Path, sha: str, dest: Path) -> Path:
    """Pristine tree of `sha` from git objects. Detection must not read the
    workspace checkouts: run_eval patches them in place while it tests."""
    dest.mkdir(parents=True)
    archive = subprocess.run(["git", "-C", str(repo), "archive", sha], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive, check=True)
    return dest


def measure(case: dict[str, Any]) -> dict[str, Any]:
    repo = workspace_dir(case["id"]) / "vulnerable"
    unit, rel = case["target_unit"], case["target_unit"]["file_path"]
    with tempfile.TemporaryDirectory(prefix="mendra_det_") as scratch:
        vuln_dir = _export(repo, case["vulnerable_commit"], Path(scratch) / "vulnerable")
        fixed_dir = _export(repo, case["fixed_commit"], Path(scratch) / "fixed")
        hits = _semgrep_hits(vuln_dir, rel, case["cwe"], (unit["start_line"], unit["end_line"]))
        fixed_hits = _semgrep_hits(fixed_dir, rel, case["cwe"])
        repo_findings = semgrep_engine.run_semgrep(vuln_dir)
    in_file = [r for r in repo_findings if r.get("path", "").replace("\\", "/").endswith(rel)]
    return {
        "id": case["id"], "cwe": case["cwe"], "fix_scope": case.get("fix_scope"),
        "detection_vulnerable": "TP" if hits else "FN",
        "detection_fixed": "FP" if fixed_hits else "TN",
        "matching_rules": sorted({h.rule_id for h in hits}),
        "findings_repo_vulnerable": len(repo_findings),
        "findings_target_file_vulnerable": len(in_file),
    }


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(r["detection_vulnerable"] == "TP" for r in rows)
    tn = sum(r["detection_fixed"] == "TN" for r in rows)
    per_repo = [r["findings_repo_vulnerable"] for r in rows]
    return {
        "cases": len(rows),
        "tp": tp, "fn": len(rows) - tp, "tpr": round(tp / len(rows), 4) if rows else None, "tpr_ci95": wilson(tp, len(rows)),
        "tn": tn, "fp": len(rows) - tn, "tnr": round(tn / len(rows), 4) if rows else None, "tnr_ci95": wilson(tn, len(rows)),
        "findings_per_repo": {
            "total": sum(per_repo), "median": median(per_repo) if per_repo else None,
            "mean": round(mean(per_repo), 1) if per_repo else None,
            "min": min(per_repo, default=None), "max": max(per_repo, default=None),
        },
    }


def load(ruleset: str) -> list[dict[str, Any]]:
    path = detection_path(ruleset)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Re-measure SAST detection under a fixed alternative ruleset")
    p.add_argument("--ruleset", required=True, choices=RULESETS)
    args = p.parse_args(argv)

    # run_semgrep reads the ruleset from settings; scoped to this process only.
    settings.semgrep_rules = args.ruleset
    cases = load_cases("sast")
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(measure, cases))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    detection_path(args.ruleset).write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8",
    )
    s = summarize(rows)
    print(f"{args.ruleset}: TPR {s['tp']}/{s['cases']} {s['tpr_ci95']}  TNR {s['tn']}/{s['cases']} {s['tnr_ci95']}  "
          f"findings/repo median {s['findings_per_repo']['median']} total {s['findings_per_repo']['total']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
