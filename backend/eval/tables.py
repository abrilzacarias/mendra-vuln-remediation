"""Derived tables (Paso 5.5), regenerated from the raw records with one
command so a corrected criterion never needs a new run:

  python -m eval.tables --run-id ID

Writes out/runs/<ID>/tables/: funnel.csv, cases.csv, variables.csv,
times.csv, failure_classes.csv, plus tables.md (readable) and tables.json.

Aggregates are computed per repetition (r1, r2, r3), never pooled: the three
runs of a case are repetitions of the same case, not independent
observations, so a Wilson interval over cases × 3 would overstate precision.
`consistent` counts the cases whose three runs ended in the same outcome.

Denominators (Paso 3), per track and condition:
  outcomes, abstention, pre-model discard   all cases
  syntactic validity                         proposed patches with a verifiable result
  functional adequacy                        all cases
  minimality, destination                    proposed patches
  publication precision                      published patches (publish + publish_draft)
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from statistics import mean, median, quantiles, stdev
from typing import Any

from app.remediation.sca_bumper import _first_version

from .census import STAGES_FOR, funnel, load_census
from .evaluate import CONDITIONS, OUTCOMES, REPETITIONS, load_records
from .fn_corpus import fn_corpus_path, load_fn_cases
from .manifest import run_dir
from .metrics import proportion
from .prepare import load_cases

DECISIONS = ("publish", "publish_draft", "discard")
TRACKS = ("sca", "fn")


def describe(values: list[float]) -> dict[str, Any]:
    """Mean, median, sample standard deviation and interquartile range."""
    if not values:
        return {"n": 0, "mean": None, "median": None, "sd": None, "q1": None, "q3": None, "iqr": None,
                "min": None, "max": None}
    q1, _, q3 = quantiles(values, n=4, method="inclusive") if len(values) > 1 else (values[0],) * 3
    return {
        "n": len(values), "mean": round(mean(values), 3), "median": round(median(values), 3),
        "sd": round(stdev(values), 3) if len(values) > 1 else None,
        "q1": round(q1, 3), "q3": round(q3, 3), "iqr": round(q3 - q1, 3),
        "min": round(min(values), 3), "max": round(max(values), 3),
    }


def _proposed(r: dict[str, Any]) -> bool:
    return bool((r.get("patch") or {}).get("can_fix"))


def _published(r: dict[str, Any]) -> bool:
    return r["decision"]["decision"] in ("publish", "publish_draft")


# ── variables ───────────────────────────────────────────────────────────────


def variables(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per (track, condition, rep, variable) with count, denominator,
    proportion and Wilson 95% interval."""
    rows = []
    for (track, condition, rep), group in sorted(_groups(records).items()):
        n = len(group)
        proposed = [r for r in group if _proposed(r)]
        verifiable = [r for r in proposed if (r.get("validation") or {}).get("compiles") is not None]
        published = [r for r in proposed if _published(r)]

        def add(variable: str, num: int, den: int, denominator: str) -> None:
            rows.append({"track": track, "condition": condition, "rep": rep, "variable": variable,
                         "denominator_kind": denominator, **proportion(num, den)})

        for code, label in OUTCOMES.items():
            add(f"outcome_{code}_{label}", sum(r["outcome"] == code for r in group), n, "cases")
        add("abstention_total (1+2)", sum(r["outcome"] in (1, 2) for r in group), n, "cases")
        add("pre_model_discard (1)", sum(r["outcome"] == 1 for r in group), n, "cases")
        add("explicit_abstention (2)", sum(r["outcome"] == 2 for r in group), n, "cases")
        add("syntactic_validity", sum(r["validation"]["compiles"] is True for r in verifiable), len(verifiable),
            "proposed, verifiable")
        add("functional_adequacy", sum(r["outcome"] == 5 for r in group), n, "cases")
        for d in DECISIONS:
            add(f"destination_{d}", sum(r["decision"]["decision"] == d for r in proposed), len(proposed), "proposed")
        add("publication_precision", sum(r["outcome"] == 5 for r in published), len(published), "published")
        with_suite = [r for r in published if r.get("decision_with_suite")]
        add("published_but_suite_would_not_publish_normally",
            sum(r["decision_with_suite"]["decision"] != "publish" for r in with_suite), len(with_suite),
            "published with a suite result")
        add("published_but_suite_would_discard",
            sum(r["decision_with_suite"]["decision"] == "discard" for r in with_suite), len(with_suite),
            "published with a suite result")
        if condition == "production":
            add("engine_detected_case", sum(bool(r.get("detected")) for r in group), n, "cases")
    return rows


def _groups(records: list[dict[str, Any]]) -> dict[tuple[str, str, int], list[dict[str, Any]]]:
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for r in records:
        groups.setdefault((r["track"], r["condition"], r["rep"]), []).append(r)
    return groups


def minimality(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for (track, condition, rep), group in sorted(_groups(records).items()):
        proposed = [r for r in group if _proposed(r) and r.get("minimality")]
        lines = [r["minimality"]["added"] + r["minimality"]["removed"] for r in proposed]
        ref = [r["reference"]["added"] + r["reference"]["removed"] for r in proposed]
        ratios = [m / f for m, f in zip(lines, ref, strict=True) if f]
        rows.append({
            "track": track, "condition": condition, "rep": rep, "proposed": len(proposed),
            "lines_changed": describe(lines), "reference_lines_changed": describe(ref),
            "ratio_to_reference": describe(ratios),
            "same_size_as_reference": sum(m == f for m, f in zip(lines, ref, strict=True)),
            # The bumper pins the first version of Trivy's FixedVersion list.
            **({"same_version_as_reference": sum(
                _first_version((r.get("finding") or {}).get("fixed_version") or "") == r["reference"]["fixed_version"]
                for r in proposed)}
               if track == "sca" else {}),
        })
    return rows


def times(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for (track, condition, rep), group in sorted(_groups(records).items()):
        stages = sorted({s for r in group for s in (r.get("stage_s") or {})})
        rows.append({"track": track, "condition": condition, "rep": rep, "stage": "total (finding → decision)",
                     **describe([r["time_to_decision_s"] for r in group if r.get("time_to_decision_s") is not None])})
        for stage in stages:
            rows.append({"track": track, "condition": condition, "rep": rep, "stage": stage,
                         **describe([r["stage_s"][stage] for r in group if stage in (r.get("stage_s") or {})])})
    return rows


def failure_classes(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Outcomes other than 5, grouped by the cause's class (text before ':')."""
    counts: Counter[tuple[str, str, int, int, str]] = Counter()
    for r in records:
        if r["outcome"] != 5:
            cause = (r.get("outcome_cause") or "").split(":", 1)[0]
            counts[(r["track"], r["condition"], r["rep"], r["outcome"], cause)] += 1
    return [{"track": t, "condition": c, "rep": rep, "outcome": o, "outcome_label": OUTCOMES[o], "class": k, "count": n}
            for (t, c, rep, o, k), n in sorted(counts.items())]


def consistency(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_case: dict[tuple[str, str, str], list[int]] = {}
    for r in records:
        by_case.setdefault((r["track"], r["condition"], r["case_id"]), []).append(r["outcome"])
    rows = []
    for track, condition in sorted({(t, c) for t, c, _ in by_case}):
        outs = [v for (t, c, _), v in by_case.items() if (t, c) == (track, condition)]
        rows.append({"track": track, "condition": condition, "cases": len(outs),
                     "consistent": sum(len(set(v)) == 1 for v in outs),
                     "deterministic_records": sum(r.get("deterministic", False) for r in records
                                                  if (r["track"], r["condition"]) == (track, condition))})
    return rows


# ── per-case table ──────────────────────────────────────────────────────────


def _case_label(track: str, case: dict[str, Any]) -> str:
    if track == "sca":
        return f"{case['package']} {case['vulnerable_version']}→{case['fixed_version']}"
    return f"{case['cwe']} {case.get('function_name', '')}".strip()


def case_table(records: list[dict[str, Any]], cases: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for case_id, case in cases.items():
        for condition in CONDITIONS:
            runs = sorted((r for r in records if r["case_id"] == case_id and r["condition"] == condition),
                          key=lambda r: r["rep"])
            if not runs:
                continue
            first = runs[0]
            rows.append({
                "case": case_id, "track": first["track"], "condition": condition,
                "label": _case_label(first["track"], case),
                "project_commit": case.get("project_commit"),
                "detected_in_production": first.get("detected") if condition == "production" else None,
                "outcomes": " ".join(f"r{r['rep']}:{r['outcome']} {r['outcome_label']}" for r in runs),
                "syntactic_valid": (first.get("validation") or {}).get("compiles"),
                "functionally_adequate": first["outcome"] == 5 if _proposed(first) else None,
                "lines_changed": (first["minimality"]["added"] + first["minimality"]["removed"]) if first.get("minimality") else None,
                "reference_lines": first["reference"]["added"] + first["reference"]["removed"] if first.get("reference") else None,
                "destination": first["decision"]["decision"],
                "destination_with_suite": (first.get("decision_with_suite") or {}).get("decision"),
                "confidence": (first.get("patch") or {}).get("confidence"),
                "time_to_decision_s": first.get("time_to_decision_s"),
                "cause": first.get("outcome_cause"),
            })
    return rows


def funnel_table(run_id: str, track: str) -> list[dict[str, Any]]:
    f = funnel(run_id, track)
    verdicts = load_census(run_id, track)
    selection_path = run_dir(run_id) / f"selection_{track}.json"
    selection = json.loads(selection_path.read_text(encoding="utf-8")) if selection_path.exists() else None
    rows = [{"stage": "origin", "cases": f["origin"], "case": "", "cause": ""}]
    for stage in STAGES_FOR[track]:
        rows += [{"stage": stage, "cases": 1, "case": i, "cause": verdicts[i]["cause"]} for i in f[stage]]
    rows.append({"stage": "passed_filter", "cases": len(f["passed"]), "case": "", "cause": ""})
    if selection and track == "fn":
        rows.append({"stage": "incorporated", "cases": len(selection["sample"]), "case": "",
                     "cause": f"sample, Random({selection['seed']})"})
        rows.append({"stage": "pilot", "cases": len(selection["pilot"]), "case": "",
                     "cause": f"pilot, Random({selection['seed']})"})
    elif selection:
        rows.append({"stage": "incorporated", "cases": len(selection["incorporated"]), "case": "",
                     "cause": f"Random({selection['seed']}).sample of {selection['target']}" if selection["drawn"] else "all"})
    return rows


# ── output ──────────────────────────────────────────────────────────────────


def _csv(path: Path, rows: list[dict[str, Any]]) -> None:
    flat = [{k: (json.dumps(v) if isinstance(v, dict | list) else v) for k, v in r.items()} for r in rows]
    fields = list(dict.fromkeys(k for r in flat for k in r))
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(flat)


def _pct(row: dict[str, Any]) -> str:
    if not row["of"]:
        return "—"
    lo, hi = row["ci95"]
    return f"{row['n']}/{row['of']} ({row['rate'] * 100:.1f} %, IC95 {lo * 100:.1f}–{hi * 100:.1f} %)"


def _dist(d: dict[str, Any]) -> str:
    if not d["n"]:
        return "—"
    return (f"media {d['mean']} · mediana {d['median']} · DE {d['sd'] if d['sd'] is not None else '—'}"
            f" · RIC {d['iqr']} [{d['q1']}–{d['q3']}]")


def render(data: dict[str, Any]) -> str:
    lines = [f"# Tablas — corrida `{data['run_id']}`", "",
             "Generadas desde los registros crudos (`python -m eval.tables`). Proporciones con IC95 de Wilson; "
             "variables por corrida (r1–r3), sin agregar repeticiones.", ""]
    for track in data["tracks"]:
        lines += [f"## Vía {track.upper()}", "", "### Embudo de selección", "", "| Etapa | Casos |", "|---|---|"]
        counts = Counter({stage: 0 for stage in ("origin", "env", "oracle", "suite", "passed_filter", "incorporated")})
        for row in data["funnel"][track]:
            counts[row["stage"]] += row["cases"]
        lines += [f"| {stage} | {n} |" for stage, n in counts.items()]
        lines += ["", "Descartes:", ""]
        lines += [f"- `{r['case']}` ({r['stage']}): {r['cause'][:200]}" for r in data["funnel"][track]
                  if r["case"]]
        for condition in CONDITIONS:
            rows = [v for v in data["variables"] if v["track"] == track and v["condition"] == condition]
            if not rows:
                continue
            reps = sorted({v["rep"] for v in rows})
            lines += ["", f"### Variables — condición `{condition}`", "",
                      "| Variable | Denominador | " + " | ".join(f"r{r}" for r in reps) + " |",
                      "|---|---|" + "---|" * len(reps)]
            for variable in dict.fromkeys(v["variable"] for v in rows):
                cells = {v["rep"]: v for v in rows if v["variable"] == variable}
                lines.append(f"| {variable} | {cells[reps[0]]['denominator_kind']} | "
                             + " | ".join(_pct(cells[r]) for r in reps) + " |")
            for m in (x for x in data["minimality"] if x["track"] == track and x["condition"] == condition and x["rep"] == 1):
                lines += ["", f"Minimalidad (r1, {m['proposed']} parches): líneas cambiadas {_dist(m['lines_changed'])}; "
                          f"arreglo de referencia {_dist(m['reference_lines_changed'])}; mismo tamaño que la referencia "
                          f"{m['same_size_as_reference']}/{m['proposed']}"
                          + (f"; misma versión que la referencia {m['same_version_as_reference']}/{m['proposed']}"
                             if "same_version_as_reference" in m else "") + "."]
            lines += ["", "Tiempos (r1, segundos):", "", "| Etapa | Estadísticos |", "|---|---|"]
            lines += [f"| {t['stage']} | {_dist(t)} |" for t in data["times"]
                      if t["track"] == track and t["condition"] == condition and t["rep"] == 1]
            lines += ["", "Clases de fallo (r1):", "", "| Desenlace | Clase | Casos |", "|---|---|---|"]
            lines += [f"| {f['outcome']} {f['outcome_label']} | {f['class']} | {f['count']} |"
                      for f in data["failure_classes"] if f["track"] == track and f["condition"] == condition
                      and f["rep"] == 1]
        lines += ["", "### Consistencia entre corridas", "", "| Condición | Casos | Corridas coinciden | Registros deterministas |",
                  "|---|---|---|---|"]
        lines += [f"| {c['condition']} | {c['cases']} | {c['consistent']} | {c['deterministic_records']} |"
                  for c in data["consistency"] if c["track"] == track]
        lines += ["", "### Caso por caso", "",
                  "| Caso | Condición | Etiqueta | Detectado | Desenlaces | Destino | Destino con suite | Causa |",
                  "|---|---|---|---|---|---|---|---|"]
        lines += [f"| {c['case']} | {c['condition']} | {c['label']} | {c['detected_in_production']} | "
                  f"{c['outcomes']} | {c['destination']} | "
                  f"{c['destination_with_suite']} | {(c['cause'] or '')[:90]} |"
                  for c in data["cases"] if c["track"] == track]
        lines.append("")
    lines += ["## Pendiente", "", "- Tiempo del ciclo completo (evento del repositorio → PR publicado): "
              "se mide en la corrida con GitLab real (D11).",
              "- Consumo de contexto y VRAM: solo aplican a la vía SAST (el bumper SCA no invoca al modelo).", ""]
    return "\n".join(lines)


def _corpus_cases(track: str) -> dict[str, dict[str, Any]]:
    if track == "sca":
        return {c["id"]: c for c in load_cases()}
    out: dict[str, dict[str, Any]] = {}
    for which in ("sample", "pilot"):
        if fn_corpus_path(which).exists():
            out.update({c["id"]: c for c in load_fn_cases(which)})
    return out


def build(run_id: str) -> dict[str, Any]:
    tracks = [t for t in TRACKS if (run_dir(run_id) / f"records_{t}.jsonl").exists()]
    records = [r for t in tracks for r in load_records(run_id, t)]
    ids_by_track: dict[str, set[str]] = {}
    for r in records:
        ids_by_track.setdefault(r["track"], set()).add(r["case_id"])
    cases: dict[str, dict[str, Any]] = {}
    expected = 0
    for t in tracks:
        corpus = _corpus_cases(t)
        ids = ids_by_track.get(t, set())
        cases.update({i: corpus[i] for i in ids if i in corpus})
        expected += len(ids) * len(CONDITIONS) * REPETITIONS[t]
    return {
        "run_id": run_id, "tracks": tracks, "records": len(records), "expected_records": expected,
        "funnel": {t: funnel_table(run_id, t) for t in tracks},
        "variables": variables(records),
        "minimality": minimality(records),
        "times": times(records),
        "failure_classes": failure_classes(records),
        "consistency": consistency(records),
        "cases": case_table(records, cases),
    }


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="Regenerate every derived table from the raw records")
    p.add_argument("--run-id", required=True)
    args = p.parse_args(argv)
    data = build(args.run_id)
    if data["records"] != data["expected_records"]:
        print(f"warning: {data['records']} records, expected {data['expected_records']} (run incomplete?)",
              file=sys.stderr)
    out = run_dir(args.run_id) / "tables"
    out.mkdir(parents=True, exist_ok=True)
    _csv(out / "funnel.csv", [{"track": t, **r} for t, rows in data["funnel"].items() for r in rows])
    _csv(out / "cases.csv", data["cases"])
    _csv(out / "variables.csv", [{**v, "ci95_low": (v["ci95"] or [None, None])[0],
                                   "ci95_high": (v["ci95"] or [None, None])[1]} for v in data["variables"]])
    _csv(out / "minimality.csv", data["minimality"])
    _csv(out / "times.csv", data["times"])
    _csv(out / "failure_classes.csv", data["failure_classes"])
    _csv(out / "consistency.csv", data["consistency"])
    (out / "tables.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "tables.md").write_text(render(data), encoding="utf-8")
    print(f"→ {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
