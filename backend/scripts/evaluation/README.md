# Mendra evaluation harness

An ablation harness for Mendra's remediation pipeline. Runs a small, controlled
set of known-vulnerable cases through the full pipeline (gate → context → LLM →
validator → regression → decision) under a configurable matrix of knobs, then
reports per-config KPIs.

Two phases:

- **Phase 0 — dev set + runner (this directory).** Hand-curated cases we author
  ourselves so we can iterate quickly on prompt/config tuning. 5 cases covering
  different CWE classes.
- **Phase 1 — ablation sweep.** `sweep.py` runs the matrix of configs × cases
  and emits a comparison table.
- **Phase 2 — CVEfixes integration (later).** Replaces the dev set with the
  stratified CVEfixes sample for the Chapter VI numbers.

## Layout

```
cases/
  _registry.py                      list of all cases with metadata
  cwe_89_sql_injection/
    metadata.yaml
    README.md
    src/<file>.py                   vulnerable code the pipeline will scan
    tests/test_<file>.py            pytest asserting both legit + security behaviour
    oracle/<file>.py                maintainer's "known good" fix for reference
  cwe_22_path_traversal/...
  cwe_798_hardcoded_secret/...
  cwe_918_ssrf/...
  cwe_502_insecure_deserialization/...
harness.py                          run ONE case under ONE config, emit per-case metrics
sweep.py                            (Phase 1) run every (case, config) combination
report.py                           (Phase 1) aggregate sweep results into a table
```

## Usage

```bash
# Run one case under default config
python -m scripts.evaluation.harness --case cwe_89_sql_injection

# Run one case under a specific config
python -m scripts.evaluation.harness --case cwe_89_sql_injection --temperature 0 --few-shot 1

# Run the whole sweep (Phase 1)
python -m scripts.evaluation.sweep --out outputs/sweep_01.csv
```

## Metrics (per case per config)

- `detected`        — did any engine fire on the vulnerable file?
- `patch_proposed`  — did the LLM return `can_fix=True`?
- `syntactic_valid` — does the patched code compile?
- `rule_cleared`    — does the originating rule stop firing after the patch?
- `tests_pass`      — does the case's pytest pass against the patched code?
- `scope_ok`        — did the diff stay within the finding's line range?
- `elapsed_seconds` — total time from scan start to decision resolved

The aggregate report rolls these up into the Chapter VI KPIs
(true-positive rate, syntactic validity %, functional adequacy %, median time).
