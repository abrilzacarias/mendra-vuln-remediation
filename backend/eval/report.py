"""Render out/summary.md (and out/summary.json) from out/<track>_results.jsonl.

Regenerable at any time: appending cases to the results files and re-running
this module updates every table.

Usage:
  python -m eval.report
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .detection import PRODUCTION_RULESET
from .detection import load as load_detection
from .metrics import (
    DECISIONS,
    DISCARD_REASONS,
    FIX_SCOPES,
    OUTCOMES,
    minimality_ratio,
    summarize_by_scope,
    summarize_track,
)
from .run_eval import METADATA_PATH, OUT_DIR, load_results

OUTCOME_ES = {"proposed": "parche propuesto", "abstention": "abstención (can_fix=false)",
              "context_overflow": "desborde de contexto", "timeout": "timeout", "malformed": "salida mal formada"}
DECISION_ES = {"publish": "publish (MR normal)", "publish_draft": "publish_draft (MR Draft)", "discard": "discard"}
REASON_ES = {"scope": "fuera de alcance (GATE-02)", "rule": "regla no limpiada (GATE-02)",
             "compile": "no compila (VAL-01)", "confidence": "confianza bajo el mínimo"}


def build() -> dict[str, Any]:
    sast, sca = load_results("sast"), load_results("sca")
    meta = json.loads(METADATA_PATH.read_text(encoding="utf-8")) if METADATA_PATH.exists() else {}
    return {
        "metadata": meta,
        "detection_context": _detection_context(sca),
        "sast": summarize_track(sast),
        "sast_by_scope": summarize_by_scope(sast),
        "sca": summarize_track(sca),
        "subsets": {t: _subsets(rows, set(meta.get("first_cut", {}).get(t, [])))
                    for t, rows in (("sast", sast), ("sca", sca))},
        "records": {"sast": sast, "sca": sca},
    }


def _subsets(rows: list[dict[str, Any]], first_cut: set[str]) -> dict[str, Any]:
    """The extension differs from the first cut by construction (SAST: CWEs
    outside the OWASP Top 10, none covered by the frozen RAG data), so it is
    always shown apart before being pooled."""
    return {
        "first_cut": summarize_track([r for r in rows if r["id"] in first_cut]),
        "extension": summarize_track([r for r in rows if r["id"] not in first_cut]),
        "total": summarize_track(rows),
    }


def _detection_context(sca: list[dict[str, Any]]) -> dict[str, Any]:
    rows = load_detection(PRODUCTION_RULESET)
    sca_missed = sum(1 for r in sca if "did not report" in (r.get("error") or ""))
    return {
        "sast": {"ruleset": PRODUCTION_RULESET, "tp": sum(1 for r in rows if r.get("detection_vulnerable") == "TP"), "cases": len(rows)},
        "sca": {"tp": len(sca) - sca_missed, "cases": len(sca)},
    }


# ── markdown ────────────────────────────────────────────────────────────────


def _pct(p: dict[str, Any]) -> str:
    if not p["of"]:
        return "—"
    ci = p["ci95"]
    return f"{p['n']}/{p['of']} ({p['rate'] * 100:.1f}%, IC95 {ci[0] * 100:.1f}–{ci[1] * 100:.1f}%)"


def _count(p: dict[str, Any]) -> str:
    return f"{p['n']}/{p['of']}" + (f" ({p['rate'] * 100:.0f}%)" if p["of"] else "")


def _dist(d: dict[str, Any], unit: str = "") -> str:
    if not d["n"]:
        return "—"
    return f"{d['median']}{unit} [{d['min']}–{d['max']}{unit}]"


def render(data: dict[str, Any]) -> str:
    meta, det = data["metadata"], data["detection_context"]
    cfg = meta.get("frozen_config", {})
    lines = [
        "# Evaluación de remediación — Capítulo VI",
        "",
        f"- Tag: `{meta.get('tag')}` · commit `{(meta.get('mendra_commit') or '')[:12]}` · creado {meta.get('created_at')}",
        f"- Modelo: `{cfg.get('llm_model')}` · digest `{cfg.get('llm_model_digest')}` · num_ctx {cfg.get('llm_num_ctx')}"
        f" · seed {cfg.get('llm_seed')} · few-shot {cfg.get('few_shot_n')}",
        f"- Umbrales RF-VAL-02: publish ≥ {cfg.get('publish_confidence')}, mínimo {cfg.get('min_confidence')}",
        f"- Semgrep `{meta.get('semgrep_version')}` · Trivy `{meta.get('trivy_version')}`"
        f" · Trivy DB {meta.get('trivy_db_updated_at')} · hardware: {meta.get('hardware')}",
        f"- Casos: SAST {data['sast']['cases']}, SCA {data['sca']['cases']}"
        f" (primer corte: {len(meta.get('first_cut', {}).get('sast', []))} SAST /"
        f" {len(meta.get('first_cut', {}).get('sca', []))} SCA)",
        "",
        "## Contexto: por qué se parte de vulnerabilidades confirmadas",
        "",
        f"Con la configuración de producción, Semgrep (`{det['sast']['ruleset']}`) detectó "
        f"{det['sast']['tp']}/{det['sast']['cases']} casos SAST y Trivy {det['sca']['tp']}/{det['sca']['cases']} "
        "casos SCA. La detección mide a esos motores, no a Mendra; por eso esta evaluación arranca desde "
        "la vulnerabilidad confirmada y mide solo la remediación.",
        "",
        "## Notas de método",
        "",
        "- **SAST**: el hallazgo de entrada es el oráculo (unidad vulnerable conocida + CWE del caso), igual en "
        "todos los casos. GATE-02 \"regla limpiada\" = null (no hay regla de origen); el test de explotación "
        "nunca se usa como sustituto.",
        "- **Señal VAL-01 para la matriz**: la suite base del proyecto después del parche, en ambos tracks. El "
        "test de explotación queda solo como oráculo de adecuación. En producción el worker hoy no corre tests "
        "(`tests_pass = None`), así que la matriz evaluada es algo más estricta que la de producción.",
        "- **Denominadores**: abstención, adecuación y resultados sobre casos; validez sintáctica y destino "
        "sobre parches propuestos. Desborde de contexto, timeout y salida mal formada son categorías propias, "
        "no abstenciones. Los errores de infraestructura se listan y quedan fuera.",
        "- IC95 de Wilson. Sin intervalos por CWE.",
        "",
    ]
    lines += _track_section("Track SAST (parches del LLM)", data["sast"], sast=True)
    lines += _subset_section("SAST", data["subsets"]["sast"],
                             "La extensión SAST son casos de Vul4Py con CWE **fuera** del OWASP Top 10, "
                             "y ninguno de sus CWE tiene contexto RAG en la configuración congelada: "
                             "difiere del primer corte en población y en condición. Leer los subconjuntos "
                             "por separado antes del total.")
    lines += _scope_section(data["sast_by_scope"])
    lines += _track_section("Track SCA (bumper determinista, sin LLM)", data["sca"], sast=False)
    lines += _subset_section("SCA", data["subsets"]["sca"],
                             "La extensión SCA usa los mismos criterios que el primer corte, con proyectos y "
                             "avisos nuevos. El criterio de reproducción exige la suite verde después del "
                             "bump, así que excluye los bumps que rompen el proyecto.")
    lines += _case_tables(data["records"])
    return "\n".join(lines) + "\n"


def _track_section(title: str, s: dict[str, Any], sast: bool) -> list[str]:
    m, dest = s["minimality"], s["destination"]
    lines = [f"## {title}", "", f"{s['cases']} casos evaluados"
             + (f"; {len(s['errors'])} con error de infraestructura (excluidos): "
                + ", ".join(e["id"] for e in s["errors"]) if s["errors"] else "") + ".", "",
             "| Variable | Valor |", "|---|---|"]
    lines += [
        f"| Tasa de abstención (sobre casos) | {_pct(s['abstention_rate'])} |",
        *[f"| Resultado: {OUTCOME_ES[o]} | {_pct(s['outcomes'][o])} |" for o in OUTCOMES],
        f"| Validez sintáctica (sobre parches propuestos) | {_pct(s['syntactic_validity'])} |",
        f"| Adecuación funcional (sobre **todos** los casos) | {_pct(s['functional_adequacy'])}"
        + (f"; {s['functional_adequacy_unverifiable']} no verificables" if s["functional_adequacy_unverifiable"] else "")
        + " |",
        *[f"| Destino: {DECISION_ES[d]} (sobre propuestos) | {_pct(dest[d])} |" for d in DECISIONS],
        "| Motivos de discard | " + ", ".join(f"{REASON_ES[k]}: {v}" for k, v in dest["discard_reasons"].items() if v)
        + " |" if any(dest["discard_reasons"].values()) else "| Motivos de discard | — |",
        f"| Minimalidad: ratio de líneas Mendra/mantenedores, mediana [rango] (n={m['patches']}) | {_dist(m['lines_ratio'])} |",
        f"| Líneas +/− Mendra, mediana [rango] | +{_dist(m['mendra_added'])} / −{_dist(m['mendra_removed'])} |",
        f"| Líneas +/− mantenedores, mediana [rango] | +{_dist(m['ref_added'])} / −{_dist(m['ref_removed'])} |",
        f"| Archivos Mendra / mantenedores, mediana [rango] | {_dist(m['mendra_files'])} / {_dist(m['ref_files'])} |",
    ]
    if not sast:
        lines.append(f"| Bumps que cruzan versión mayor | {_count(s['major_bumps'])} |")
    lines += [
        f"| Tiempo de remediación (entrada al módulo → decisión), mediana [rango] | {_dist(s['time_to_decision_s'], ' s')} |",
        *[f"| — etapa `{k}` | {_dist(v, ' s')} |" for k, v in s["stage_s"].items()],
        "",
        ("Registrado, no reportado como variable principal: explicación no vacía "
         f"{_count(s['secondary']['explanation_nonempty'])}, CWE declarado = CWE del caso "
         f"{_count(s['secondary']['cwe_match'])}, confianza mediana [rango] {_dist(s['secondary']['confidence'])}."
         if sast else
         "Explicación y CWE declarado: no aplican (el bumper es determinista, no hay LLM). Confianza fija "
         f"del bumper: {_dist(s['secondary']['confidence'])}."),
        "",
        "**Destino × adecuación funcional** (parches propuestos):",
        "",
        "| Destino | Adecuado | No adecuado | No verificable |",
        "|---|---|---|---|",
        *[f"| {DECISION_ES[d]} | {row['adequate']} | {row['not_adequate']} | {row['unverifiable']} |"
          for d, row in s["destination_x_adequacy"].items()],
        "",
    ]
    if s["abstention_reasons"]:
        lines += ["Motivos de abstención:", ""]
        lines += [f"- `{a['id']}`: {(a['reason'] or '')[:300]}" for a in s["abstention_reasons"]]
        lines.append("")
    return lines


def _subset_section(track: str, subsets: dict[str, Any], note: str) -> list[str]:
    names = {"first_cut": "Primer corte", "extension": "Extensión", "total": "Total"}
    lines = [f"### {track} por subconjunto", "", note, "",
             "| Subconjunto | Casos | Abstención | Validez sintáctica | Adecuación (sobre casos) | publish | publish_draft | discard |",
             "|---|---|---|---|---|---|---|---|"]
    for key, s in subsets.items():
        d = s["destination"]
        lines.append(
            f"| {names[key]} | {s['cases']} | {_pct(s['abstention_rate'])} | {_pct(s['syntactic_validity'])} | "
            f"{_pct(s['functional_adequacy'])} | {_count(d['publish'])} | {_count(d['publish_draft'])} | "
            f"{_count(d['discard'])} |"
        )
    return lines + [""]


def _scope_section(by_scope: dict[str, Any]) -> list[str]:
    lines = ["### SAST por alcance del arreglo humano", "",
             "| Alcance | Casos | Abstención | Validez sintáctica | Adecuación (sobre casos) | publish | publish_draft | discard | Ratio minimalidad, mediana |",
             "|---|---|---|---|---|---|---|---|---|"]
    for scope in FIX_SCOPES:
        s = by_scope[scope]
        d = s["destination"]
        lines.append(
            f"| {scope} | {s['cases']} | {_count(s['abstention_rate'])} | {_count(s['syntactic_validity'])} | "
            f"{_count(s['functional_adequacy'])} | {_count(d['publish'])} | {_count(d['publish_draft'])} | "
            f"{_count(d['discard'])} | {s['minimality']['lines_ratio']['median'] if s['minimality']['patches'] else '—'} |"
        )
    lines += ["", "Subgrupos chicos: leer los conteos, no solo las tasas.", ""]
    return lines


def _case_tables(records: dict[str, list[dict[str, Any]]]) -> list[str]:
    lines = ["## Detalle por caso", ""]
    for track, rows in records.items():
        if not rows:
            continue
        lines += [f"### {track.upper()}", "",
                  "| Caso | " + ("Alcance | " if track == "sast" else "Paquete | ")
                  + "Resultado | Sintaxis | Adecuado | Destino | Motivo | Confianza | Ratio | Tiempo (s) |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            mark = {True: "✓", False: "✗"}
            reason = r.get("discard_reason") or r.get("weak_signal") or ""
            lines.append(
                f"| {r['id']} | {r.get('fix_scope') if track == 'sast' else r.get('label')} | "
                f"{r.get('outcome')}{' — ' + r['error'] if r.get('error') else ''} | "
                f"{mark.get(r.get('syntactic_valid'), '·')} | {mark.get(r.get('functional_adequate'), '·')} | "
                f"{r.get('decision') or '—'} | {reason} | {r.get('confidence')} | "
                f"{minimality_ratio(r) if minimality_ratio(r) is not None else '—'} | {r.get('time_to_decision_s')} |"
            )
        lines.append("")
        excluded = [(r["id"], k, t) for r in rows for k, ids in (r.get("excluded_tests") or {}).items() for t in ids]
        if excluded:
            lines += [f"Tests excluidos en {track.upper()} por fallar también en la versión de referencia:", ""]
            lines += [f"- `{cid}` ({kind}): `{t}`" for cid, kind, t in excluded]
            lines.append("")
    return lines


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    data = build()
    (OUT_DIR / "summary.md").write_text(render(data), encoding="utf-8")
    (OUT_DIR / "summary.json").write_text(
        json.dumps({k: v for k, v in data.items() if k != "records"}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"→ {OUT_DIR / 'summary.md'}\n→ {OUT_DIR / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
