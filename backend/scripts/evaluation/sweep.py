"""Phase 1 — ablation sweep.

Iterates the Cartesian product of a config matrix (or a list of named presets)
over every case in `cases/__init__.py::CASE_IDS`, calls `harness.run_case` for
each, and writes:
  outputs/<run_id>/results.csv     one row per (config, case)
  outputs/<run_id>/results.json    the same, structured
  outputs/<run_id>/summary.md      human-readable comparison table

Default run compares a handful of likely-interesting dimensions one at a time
while holding everything else at Mendra's production default. To go wider,
pass --preset full or hand-write a YAML config file.

Usage:
  python -m scripts.evaluation.sweep                 # default: 7 configs × 5 cases
  python -m scripts.evaluation.sweep --preset full   # ~16 configs × 5 cases (~1-2h on CPU)
  python -m scripts.evaluation.sweep --cases cwe_89_sql_injection,cwe_22_path_traversal
  python -m scripts.evaluation.sweep --configs my_sweep.yaml
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

# Windows consoles default to cp1252 which rejects the ✓/✗/· marks used by
# `_print_oneline`. Reconfigure before any print happens; if the terminal
# does not support UTF-8 (very old Windows), the print marks degrade to ASCII.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, OSError):
    pass

# Make `app.*` + harness importable when run from backend/
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.evaluation.cases import CASE_IDS  # noqa: E402
from scripts.evaluation.harness import CaseResult, run_case  # noqa: E402


OUTPUTS_DIR = Path(__file__).parent / "outputs"


# ── config presets ──────────────────────────────────────────────────────────


# Each entry is {name: dict-of-overrides}. The default harness config applies
# wherever a knob is omitted. These are the "obvious" sweeps for Mendra —
# vary ONE dimension at a time so differences in metrics are attributable.
DEFAULT_PRESET: dict[str, dict] = {
    "baseline":               {},
    "temp_0.2":               {"temperature": 0.2},
    "few_shot_1":             {"few_shot": 1},
    "few_shot_3":             {"few_shot": 3},
    "few_shot_4":             {"few_shot": 4},
    "temp_0.2__few_shot_1":   {"temperature": 0.2, "few_shot": 1},
    "num_ctx_4096":           {"num_ctx": 4096},
    "num_ctx_16384":          {"num_ctx": 16384},
}

# A larger sweep — adds model variants. Each `model` tag below must exist on the
# host's Ollama (run `ollama list` to check). Pull them with e.g.
#   ollama pull qwen2.5-coder:14b
FULL_PRESET: dict[str, dict] = {
    **DEFAULT_PRESET,
    "model_7b":            {"model": "qwen2.5-coder:7b"},
    "model_14b":           {"model": "qwen2.5-coder:14b"},
    "model_7b__fewshot_1": {"model": "qwen2.5-coder:7b", "few_shot": 1},
    "model_7b__fewshot_3": {"model": "qwen2.5-coder:7b", "few_shot": 3},
    "model_7b__temp_0.2":  {"model": "qwen2.5-coder:7b", "temperature": 0.2},
    "top_p_0.9":           {"top_p": 0.9},
    "top_p_0.5":           {"top_p": 0.5},
    "spanish_output":      {"output_language": "spanish"},
    # Seed variance (bug D consequence): with the canonical seed removed and
    # replaced per-run, we can measure how much of the across-config variance
    # is actually attributable to configuration vs. sampling noise.
    "seed_17":             {"seed": 17},
    "seed_99":             {"seed": 99},
}


def load_configs(preset: str, config_file: Path | None) -> dict[str, dict]:
    if config_file:
        raw = yaml.safe_load(config_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"{config_file} must be a mapping of config_name → overrides")
        return raw
    return {"baseline": {}, **(DEFAULT_PRESET if preset == "default" else FULL_PRESET)}


# ── runner ──────────────────────────────────────────────────────────────────


def run_sweep(
    configs: dict[str, dict],
    cases: list[str],
    out_dir: Path,
) -> list[dict[str, Any]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    total = len(configs) * len(cases)
    done = 0
    for config_name, overrides in configs.items():
        for case_id in cases:
            done += 1
            print(f"[{done}/{total}] {config_name} × {case_id} …", flush=True)
            try:
                # Seed/temperature repetitions are separate configs, so
                # sweep + config name tells repeated runs of a case apart.
                result = run_case(case_id, overrides, run_id=f"{out_dir.name}:{config_name}")
            except Exception as exc:
                # Never let one bad combo crash the whole sweep
                result = CaseResult(
                    case_id=case_id,
                    config=dict(overrides),
                    error=f"harness crashed: {exc}",
                )
            row = _flatten_row(config_name, result)
            rows.append(row)
            _print_oneline(row)
            # Checkpoint after every row so a crash doesn't lose the sweep
            _write_outputs(out_dir, rows)

    _write_summary(out_dir, configs, cases, rows)
    print(f"\n✓ sweep complete — outputs/{out_dir.name}/")
    return rows


# ── scoring + reporting ─────────────────────────────────────────────────────


def _flatten_row(config_name: str, r: CaseResult) -> dict[str, Any]:
    base = asdict(r)
    # inline the config so it reads naturally in the CSV
    config = base.pop("config")
    stages = base.pop("stages")
    return {
        "config_name": config_name,
        **{f"cfg_{k}": v for k, v in config.items()},
        **base,
        **{f"stage_{k}": v for k, v in stages.items()},
    }


def _print_oneline(row: dict) -> None:
    def mark(v):
        # `·` means "did not run / not verified" (None); distinguishing it
        # from "✗" (verified fail) matters for aggregates and for Chapter VI.
        if v is True: return "✓"
        if v is False: return "✗"
        return "·"
    print(
        f"    detected={mark(row['detected'])} "
        f"proposed={mark(row['patch_proposed'])} "
        f"compile={mark(row['syntactic_valid'])} "
        f"gate={mark(row['rule_cleared'])}/{mark(row['scope_ok'])} "
        f"tests={mark(row['tests_pass'])} "
        f"{row['elapsed_seconds']:.1f}s"
        + (f" ERROR: {row['error']}" if row.get("error") else "")
    )


def _write_outputs(out_dir: Path, rows: list[dict]) -> None:
    (out_dir / "results.json").write_text(
        json.dumps(rows, indent=2, default=str),
        encoding="utf-8",
    )
    if not rows:
        return
    fieldnames = sorted({k for r in rows for k in r.keys()})
    with (out_dir / "results.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: _csv_safe(r.get(k)) for k in fieldnames})


def _csv_safe(v):
    if v is None: return ""
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, dict): return json.dumps(v, default=str)
    if isinstance(v, str): return v.replace("\n", " ⏎ ")[:500]
    return v


def _write_summary(out_dir: Path, configs: dict, cases: list[str], rows: list[dict]) -> None:
    """Markdown summary — one row per config, showing aggregate pass rates.

    Three-valued accounting (bug B fix): each boolean gate (`syntactic_valid`,
    `rule_cleared`, `scope_ok`, `tests_pass`) can be True (verified pass),
    False (verified fail) or None (did not run — toolchain missing, abstention
    short-circuit, …). Previously `bool(None) == False` folded "unverified"
    into "failed" and biased every rate downward. We now track verified-passes
    over verified-runs; unverified rows do not inflate the denominator.
    """
    def _three_valued_denom(key_num: str, key_runs: str):
        return key_num, key_runs

    totals = {
        name: {
            "n": 0,
            "detected": 0,
            "proposed": 0,
            # (hits, verified_runs) pairs for each three-valued gate
            "compile_pass": 0, "compile_runs": 0,
            "rule_cleared_pass": 0, "rule_cleared_runs": 0,
            "scope_pass": 0, "scope_runs": 0,
            "tests_pass_pass": 0, "tests_pass_runs": 0,
            "time": 0.0,
        }
        for name in configs
    }

    def _tally(t: dict, hits_key: str, runs_key: str, value):
        if value is None:
            return
        t[runs_key] += 1
        if value is True:
            t[hits_key] += 1

    for r in rows:
        name = r["config_name"]
        t = totals[name]
        t["n"] += 1
        t["detected"] += int(bool(r.get("detected")))
        t["proposed"] += int(bool(r.get("patch_proposed")))
        _tally(t, "compile_pass", "compile_runs", r.get("syntactic_valid"))
        _tally(t, "rule_cleared_pass", "rule_cleared_runs", r.get("rule_cleared"))
        _tally(t, "scope_pass", "scope_runs", r.get("scope_ok"))
        _tally(t, "tests_pass_pass", "tests_pass_runs", r.get("tests_pass"))
        t["time"] += float(r.get("elapsed_seconds") or 0)

    def pct(num, den): return f"{(num / den * 100):.0f}%" if den else "—"

    # Bug F — surface the ruleset the harness ran under so Chapter VI can
    # compare apples to apples. The harness overrides SEMGREP_RULES=auto at
    # import time (see harness.py); we document that here.
    import os as _os
    rules_used = _os.environ.get("SEMGREP_RULES", "p/owasp-top-ten (default)")

    lines = []
    lines.append(f"# Sweep summary\n")
    lines.append(f"- Run: `{out_dir.name}`")
    lines.append(f"- Cases: {len(cases)} — {', '.join(cases)}")
    lines.append(f"- Configs: {len(configs)}")
    lines.append(f"- Semgrep ruleset: `{rules_used}` "
                 f"(production default is `p/owasp-top-ten`)")
    lines.append(f"- Rates below use three-valued accounting: percentages "
                 f"are over VERIFIED runs only (None/not-run excluded).\n")
    lines.append("| config | detected | proposed | compiles | rule cleared | scope ok | tests pass | avg time |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for name, t in totals.items():
        if t["n"] == 0:
            lines.append(f"| {name} | — | — | — | — | — | — | — |")
            continue
        avg_time = f"{t['time'] / t['n']:.1f}s"
        lines.append(
            f"| {name} "
            f"| {pct(t['detected'], t['n'])} "
            f"| {pct(t['proposed'], t['n'])} "
            f"| {pct(t['compile_pass'], t['compile_runs'])} "
            f"| {pct(t['rule_cleared_pass'], t['rule_cleared_runs'])} "
            f"| {pct(t['scope_pass'], t['scope_runs'])} "
            f"| {pct(t['tests_pass_pass'], t['tests_pass_runs'])} "
            f"| {avg_time} |"
        )
    lines.append("")
    lines.append("## Winner per metric")
    winner_specs = [
        ("tests_pass", "Functional adequacy (tests pass)", "tests_pass_pass", "tests_pass_runs"),
        ("rule_cleared", "Rule cleared", "rule_cleared_pass", "rule_cleared_runs"),
        ("compile", "Syntactic validity", "compile_pass", "compile_runs"),
    ]
    for _key, label, pass_k, runs_k in winner_specs:
        candidates = [(n, t) for n, t in totals.items() if t[runs_k] > 0]
        if not candidates:
            lines.append(f"- **{label}**: — (no verified runs)")
            continue
        best = max(candidates, key=lambda kv: kv[1][pass_k] / kv[1][runs_k])
        lines.append(f"- **{label}**: `{best[0]}` — {pct(best[1][pass_k], best[1][runs_k])}")

    (out_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")


# ── CLI ─────────────────────────────────────────────────────────────────────


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run the Mendra ablation sweep")
    p.add_argument("--preset", choices=["default", "full"], default="default")
    p.add_argument("--configs", type=Path, default=None,
                   help="YAML file: {config_name: {override_dict}}")
    p.add_argument("--cases", default=",".join(CASE_IDS),
                   help="comma-separated case ids (default: all)")
    p.add_argument("--run-id", default=None,
                   help="output subdirectory name; defaults to a timestamp")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    configs = load_configs(args.preset, args.configs)
    cases = [c.strip() for c in args.cases.split(",") if c.strip()]
    unknown = [c for c in cases if c not in CASE_IDS]
    if unknown:
        print(f"unknown case ids: {unknown}", file=sys.stderr)
        return 2
    run_id = args.run_id or _dt.datetime.now().strftime("sweep_%Y%m%d_%H%M%S")
    out_dir = OUTPUTS_DIR / run_id
    run_sweep(configs, cases, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
