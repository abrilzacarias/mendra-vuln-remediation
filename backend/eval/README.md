# Corpus evaluation

Measures the full Mendra pipeline (engines → RF-GATE-01 → RF-SAST-02 →
RF-LLM-01 / SCA bumper → RF-VAL-01 → RF-GATE-02 → RF-VAL-02 → vcs) on real
vulnerabilities pinned at real commits, in two separate tracks (SAST and SCA).
All metrics are absolute; nothing is compared against another tool.

The harness calls into the same `app/` functions the Celery worker uses. VCS
always runs as a **dry run**: the worker's own publish helpers
(`_publish_individual_patch`, `_publish_sca_batch`) build the branch, splice
and MR body, but receive a client that only records *when* the MR would have
opened. No branch, commit or MR is ever created.

`backend/scripts/evaluation/` is a different harness: hand-written fixtures for
ablation sweeps of prompt and config settings. This one is for measuring the
pipeline on a reproducible sample of real projects.

## Running

Requires: Ollama serving `LLM_MODEL` (default `qwen2.5-coder:7b-instruct-q8_0`),
plus `semgrep`, `trivy` and `git` on PATH. In practice that means the backend
container, since Semgrep doesn't install on Windows:

```bash
# from the repo root, with backend deps + tools installed
python -m backend.eval.prepare        # clone each case at its pinned SHA(s)
python -m backend.eval.run_eval       # run the pipeline, write out/raw.jsonl
python -m backend.eval.report         # metrics → out/by_case.csv + out/summary.json

# or inside the backend container (backend/ is mounted at /app)
docker compose exec backend python -m eval.prepare
docker compose exec backend python -m eval.run_eval
docker compose exec backend python -m eval.report
```

`prepare` and `run_eval` accept `--track sast|sca|all` and `--cases ID,ID`.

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
`run_eval` overwrites `out/raw.jsonl` with whatever cases it ran. It exits
early if a tool is missing, or if Ollama is unreachable or the model isn't
pulled. Without that check, a down Ollama would show up as model abstentions.

Determinism: SHAs are pinned (branch names are rejected), and the LLM runs
with `temperature: 0` and the fixed `LLM_SEED`. The run's settings and the
Mendra commit are written to `out/run_meta.json` and copied into
`summary.json`. Semgrep uses the production ruleset (`SEMGREP_RULES`, default
`p/owasp-top-ten`). Override it via the environment if you want to measure
another ruleset, and report the value you used.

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

## What each case records

| Field | SAST | SCA |
|---|---|---|
| `detection_vulnerable` | `TP` if a Semgrep finding with the case's CWE overlaps `target_unit`, else `FN` | `TP` if Trivy reports the case's id on `package` in `manifest_path`, else `FN` |
| `detection_fixed` | `TN` if no finding with that CWE fires on the file at `fixed_commit`, else `FP` | `TN` if Trivy doesn't report the id once the manifest pins `fixed_version`, else `FP` |
| `stopped_at` | `detection` / `gate` (RF-GATE-01) / `context` (RF-SAST-02 discard) / `model` (abstention) / empty = reached RF-VAL-02 | same, `model` = bumper abstained |
| `syntactic_valid` | `validator.validate_patch` → `ast.parse` of the patched file | `validator.validate_patch` → the manifest parsed with its own grammar (requirements / TOML / JSON / XML); empty when no parser exists for that format |
| `exploit_*` | exploit test red before the patch, green after; the "after" result is passed to `decide()` as `tests_pass` | — |
| `rule_cleared`, `scope_ok` | `regression.check_regression` (RF-GATE-02) | same (Trivy re-run) |
| `functional_adequate` | syntax ok **and** exploit green after **and** baseline green after | syntax ok **and** id cleared **and** baseline green after |
| `decision` | `decision.decide(...)` with no per-repo config (thesis defaults 0.85 / 0.5) | same |
| `time_to_pr_s` | engine emits the finding → dry-run MR is built, for `auto_publish` and `human_review` (reviewer wait excluded: approval is assumed immediate); empty for `discard` | same |

`functional_adequate` is left empty (unverifiable) when the baseline suite was
not green before the patch, or (SAST) the exploit test did not fail before it.
In those cases a green result afterwards says nothing about the patch.

Ground-truth-only steps run *before* the clock starts: scanning the fixed
version, and running the tests before the patch. The baseline suite after the
patch runs *after* the dry-run MR. So `time_to_pr_s` covers pipeline stages
only.

## Metrics (`summary.json`, per track and total)

- **Detection**: TPR = TP/(TP+FN) on vulnerable versions; TNR = TN/(TN+FP) on fixed versions.
- **Abstention rate**: abstentions / (abstentions + attempts). Malformed model
  output counts as an abstention. An Ollama transport error does not: it is
  recorded as an `error`.
- **Syntactic validity, functional adequacy, rule cleared, scope ok**: `rate`
  is over all attempts (patches with `can_fix: true`, abstentions excluded).
  `rate_verified` excludes attempts where the check could not run.
- **Time to PR / time to decision**: n, median, min–max, mean. Split time
  to PR by `decision` in `by_case.csv` to separate automatic from reviewed MRs.
- Errored cases (unprepared workspace, engine crash) are counted under
  `errors` and left out of every rate.
