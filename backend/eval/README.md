# Corpus evaluation

**Chapter VI (tag `eval-v1`) measures remediation only, starting from
confirmed vulnerabilities**, in two tracks reported separately:

- **SAST**: the oracle finding (known vulnerable unit + the case's CWE) →
  RF-SAST-02 → RF-LLM-01 → RF-VAL-01 → RF-GATE-02 (scope only; "rule cleared"
  is null) → RF-VAL-02.
- **SCA**: the real Trivy finding → deterministic bumper (no LLM) → RF-VAL-01
  → RF-GATE-02 (Trivy re-run + scope) → RF-VAL-02.

Detection is not a variable (it measures Semgrep/Trivy). `eval.detection`
keeps the production detection numbers as context. The harness calls the same
`app/` functions as the worker; no MR is opened.

```bash
python -m eval.prepare  --track sast|sca|all   # reset/clone workspaces at pinned SHAs
python -m eval.run_eval --track sast|sca|all   # → out/<track>_results.jsonl (resumable)
python -m eval.report                          # → out/summary.md + out/summary.json
```

- `run_eval` writes one line per case and skips cases already present, so a
  crash costs only the case in flight and new corpus cases can be appended
  later. Infrastructure errors are retried; the last line per id wins.
- `out/run_metadata.json` records the tag, commit, model digest, Trivy DB
  date, Semgrep version, hardware, the **first-cut case ids**, and a
  **frozen-config fingerprint** (model + digest, num_ctx, seed, few-shot,
  thresholds, hashes of prompts, RAG data, `decision.py`, `few_shot.py`). The
  runner refuses to append cases if the fingerprint changed.
- `decide()` receives the **baseline suite** after the patch as its VAL-01
  signal. The exploit test is used only as the adequacy oracle (it arrives
  with the fix commit, so feeding it to the matrix would be circular).
- Per-case fields: `outcome` (proposed / abstention / context_overflow /
  timeout / malformed / error), syntactic validity, functional adequacy,
  minimality vs the maintainers' fix, destination (publish / publish_draft /
  discard + reason), remediation time with per-stage durations, model CWE
  match, non-empty explanation, confidence, tests excluded as noise.
  Denominators are fixed in `eval/metrics.py`.

The sections below describe how the corpus was built and validated (frame →
reproduction → sample), which is unchanged.

`backend/scripts/evaluation/` is a different harness: hand-written fixtures for
ablation sweeps of prompt and config settings. This one is for measuring the
pipeline on a reproducible sample of real projects.

## Running

Requires Ollama serving `LLM_MODEL` (canonical: `qwen2.5-coder:7b`), plus `trivy` and `git`; in practice the backend image, run as a throwaway container (see below). `prepare` and `run_eval` accept `--track sast|sca|all` and `--cases ID,ID`. `run_eval` exits early if Ollama is unreachable or the model is not pulled, so an outage never shows up as abstentions.

### Building the sample: frame → reproduction → seeded draw

`corpus/frame_<track>.jsonl` is the eligible population (SAST: the Vul4Py
cases whose CWE is in the OWASP Top 10). A case enters the sample only if it
**reproduces** when actually run:

```bash
python -m eval.reproduce --track sast            # verdict per frame case → out/reproduce_sast.jsonl
python -m eval.reproduce --track sast --select 50 --seed 42   # → corpus/sast.jsonl
```

- SAST reproduces when the exploit test fails on `vulnerable` with pytest
  exit 1 (tests ran and failed; a collection error proves nothing), passes on
  `fixed`, and the baseline passes on `vulnerable`.
- SCA reproduces when Trivy reports the id on `vulnerable_version`, stops
  reporting it on `fixed_version`, and the baseline is green before and after
  the bump.
- Tests that fail on the **fixed** checkout are environment noise (the fix
  does not make them pass) and are deselected, following Vul4Py's
  `auto_skip` rule. This is computed on `fixed` only, so it cannot hide a real
  failure on `vulnerable`. The frame keeps the original commands; the sample
  carries the calibrated ones, and the deselected ids are in the verdict file.
- `--select N --seed S` draws N of the reproducing cases with
  `random.Random(S)` (all of them if fewer reproduce) and writes them in frame
  order. `--resume` skips cases that already have a verdict, so partitions can
  run in parallel containers.

Run it in a throwaway container with the backend mounted read-only. Project
test suites are untrusted code, and some cases ship deliberately malicious
pickle samples:

```bash
docker run --rm --env-file .env -v "$PWD/backend:/app:ro" \
  -v "$PWD/backend/eval/workspaces:/app/eval/workspaces" \
  -v "$PWD/backend/eval/out:/app/eval/out" -v "$PWD/backend/eval/corpus:/app/eval/corpus" \
  -w /app mendra-vuln-remediation-app python -m eval.reproduce --track sast
```
Determinism: SHAs are pinned (branch names are rejected), and the LLM runs with `temperature: 0` and the fixed `LLM_SEED`.

## Corpus

`corpus/sast.jsonl` and `corpus/sca.jsonl` have one case per line and are
versioned: they are the reproducible record of the sample. Project code is
never versioned. `prepare` clones it into `workspaces/<id>/`, which is
gitignored, as is `out/`. Build the corpus from open sources: CVE, the GitHub
Advisory Database and OSV, plus Vul4Py's per-project commits for SAST.

SAST:

```json
{"id": "CVE-20xx-xxxx", "cwe": "CWE-79", "repo_url": "https://github.com/<org>/<proj>",
 "vulnerable_commit": "<sha>", "fixed_commit": "<sha>",
 "target_unit": {"file_path": "pkg/mod.py", "start_line": 40, "end_line": 88},
 "fix_spans_single_unit": true,
 "exploit_test_cmd": "python -m pytest -q tests/test_exploit.py",
 "baseline_test_cmd": "python -m pytest -q --ignore=tests/test_exploit.py",
 "install_cmds": ["python -m pip install -U pip wheel", "pip install -e ."],
 "test_files": ["tests/test_exploit.py"]}
```

`cwe` is a single string: Semgrep detection is matched against it. When OSV
lists several Top-10 CWEs the first one is used, and the full list is kept in
`cwe_osv` for reference (extra keys are ignored).

`target_unit` is the unit in the vulnerable file that Mendra extracts: the
function with the most changed lines in the human fix (or the module-level
statement, when no function changed). `fix_spans_single_unit` records
whether that fix touched one unit in one file: one function or module-level
statement, or one function plus one module-level constant/dict it uses.
Import-only changes don't count, since the splicer relocates stdlib imports
itself. Multi-unit cases stay in the sample. For them, an abstention or a
GATE-02 scope failure is a measured outcome, not an error.

`install_cmds` (optional, default `pip install -e .`) run with `sh -c` in the
checkout's own virtualenv (`workspaces/<id>/<checkout>.venv`, outside the git
tree), and every test command runs in that venv. They come from Vul4Py's
per-case setup, which needs ordering, version pins and index URLs (torch's CPU
wheel), so they are commands rather than a package list.

`test_files` is optional. These paths are copied from the fixed checkout into
the vulnerable one. Fix commits usually add the exploit test, and it has to
exist before the patch to be seen going from red to green. When
`corpus/test_overrides/<id>/<path>` exists, it replaces the fixed version in
both checkouts. These are Vul4Py's test overrides, pre-applied, which let the
same test run on both revisions.

Patched code is tested **in place** (and restored afterwards), not in a copy,
because projects are installed editable and a copy would import the
unpatched tree.

SCA:

```json
{"id": "GHSA-xxxx-xxxx-xxxx / CVE-20xx-xxxx", "repo_url": "https://github.com/<org>/<proj>",
 "project_commit": "<sha>", "package": "<name>", "manifest_path": "requirements.txt",
 "vulnerable_version": "x.y.z", "fixed_version": "x.y.w", "baseline_test_cmd": "pytest -q"}
```

The `id` must contain at least one CVE, GHSA or PYSEC identifier. Trivy's
`VulnerabilityID` or `VendorIDs` must match one of them. `prepare` pins
`vulnerable_version` in the manifest if the commit doesn't pin it already.

Test commands are split like a shell would split them, but no shell runs them.
Write compound steps as `sh -c '...'`. They run with the backend's Python
environment, so each project's test dependencies must be installed there. **For
SCA, `baseline_test_cmd` must install from the manifest itself** (for example
`sh -c 'pip install -r requirements.txt && pytest -q'`, or a tox env).
Otherwise the "after bump" run tests the version that is already installed.

## Metrics

See the docstring of `eval/metrics.py` for the denominators and `out/summary.md` for the generated tables.
