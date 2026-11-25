# Corpus evaluation

Chapter VI measures what Mendra does with a known vulnerability, one track
per remediation path, reported separately:

- **SCA**: the real Trivy finding → deterministic bumper (no LLM) → RF-VAL-01
  → RF-GATE-02 (Trivy re-run + scope) → RF-VAL-02, on real projects pinned at
  a commit.

The harness calls the same `app/` functions as the worker; no MR is opened.

`backend/scripts/evaluation/` is a different harness: hand-written fixtures for
ablation sweeps of prompt and config settings.

## Run layout

Every run has an id and lives under `out/runs/<ID>/` (gitignored):

```bash
python -m eval.launch --run-id ID --workers 3 -- census run --track sca     # Paso 1: funnel
python -m eval.launch --run-id ID -- census select --track sca --n 30         # seeded draw → corpus/v2/sca.jsonl
python -m eval.launch --run-id ID --workers 3 -- evaluate run --track sca    # Paso 2: records
python -m eval.tables --run-id ID                                             # derived tables
```

- `launch` writes the host half of the manifest (commit, dirty state, GPU,
  CPU, RAM, Docker image), builds the frozen half in a container (engines and
  their databases, model digest as served by Ollama, inference options,
  remediation config, content hashes) and refuses to continue if the tree is
  dirty or the frozen half changed since the run started.
- Workers are throwaway containers with the backend mounted read-only:
  project test suites are untrusted code. They split the cases through claim
  files, so a crashed batch is resumed by launching the same command again
  (clear `out/runs/<ID>/claims/` first).
- `census` runs every frame case through `env → oracle → suite` and stops at
  the first stage it fails. Tests that already fail before the bump are
  environment noise and are deselected first; every deselected id is
  recorded.
- `evaluate` writes one record per case × condition × repetition
  (`production`, `known_finding`) with exactly one outcome (1–5, see the
  module docstring), the gates that applied, the decision, the suite
  counterfactual and the oracle logs. The bumper is deterministic, so each
  case × condition runs once and is recorded for every repetition, marked
  `deterministic`.
- `tables` recomputes every table from the raw records (per repetition,
  Wilson 95 % intervals), so a corrected criterion never needs a new run.

## Environments

`prepare` clones the project at the pinned SHA into `workspaces/<id>/project`
(gitignored) with its own virtualenv next to it. Installs are date-pinned:
`uv --exclude-newer <cutoff>` on the CPython minor that had been out for a
year at the cutoff, where the cutoff is the later of the project commit and
the release of `fixed_version`. `pip` in any command is rewritten to `uv pip`
so nothing bypasses the cutoff. The documented exemptions (build tools,
test tools, commands with their own index, the bumped package after the bump)
are listed in the `prepare` docstring and recorded in the manifest.

Patched manifests are tested **in place** (and restored afterwards).

## Corpus

`corpus/frame_sca.jsonl` is the eligible population and
`corpus/v2/sca.jsonl` the sample drawn from it; both are versioned, project
code never is.

```json
{"id": "GHSA-xxxx-xxxx-xxxx / CVE-20xx-xxxx", "repo_url": "https://github.com/<org>/<proj>",
 "project_commit": "<sha>", "package": "<name>", "manifest_path": "requirements.txt",
 "vulnerable_version": "x.y.z", "fixed_version": "x.y.w", "baseline_test_cmd": "pytest -q"}
```

The `id` must contain at least one CVE, GHSA or PYSEC identifier, and Trivy's
`VulnerabilityID` or `VendorIDs` must match one of them. `prepare` pins
`vulnerable_version` in the manifest if the commit doesn't pin it already.
SHAs are pinned; branch names are rejected.

Test commands are split like a shell would split them, but no shell runs them;
write compound steps as `sh -c '...'`. **`baseline_test_cmd` must install from
the manifest itself** (for example `sh -c 'pip install -r requirements.txt &&
pytest -q'`), otherwise the run after the bump tests the version that is
already installed.
