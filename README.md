# Mendra

**Open-source, self-hosted security remediation for CI/CD pipelines.**

Mendra listens to your repository, detects vulnerabilities in code and dependencies, and proposes fixes as reviewable Pull Requests — using a Large Language Model that runs locally on your own hardware. No code ever leaves your infrastructure.

---

## Why this exists

The average vulnerability takes **252 days** to remediate in industry (Veracode, 2025), and most small teams don't have a dedicated AppSec engineer. Commercial AI-assisted security platforms exist, but they either (a) send your code to a cloud service, or (b) cost more than a startup can justify.

Mendra closes that gap: a free, auditable tool that automates vulnerability detection *and* remediation inside the CI/CD pipeline, with the LLM running locally so proprietary code stays inside the organization's network.

---

## What it does

Mendra runs on every push and merge request against a connected repository:

1. **Detects** vulnerabilities using three complementary engines:
   - **Semgrep** — static analysis of source code (SAST), scoped to OWASP Top 10.
   - **Trivy** — dependency scanning (SCA) against the public CVE database.
   - **Gitleaks** — exposed secrets and credentials in code and git history.
2. **Interprets** each finding by extracting the minimal function or manifest block that contains it.
3. **Proposes a fix** by running a code-focused LLM (Qwen2.5-Coder-7B-Instruct via Ollama) with the finding, the target code and authoritative secure-coding guidance for the specific weakness.
4. **Validates** every patch deterministically — it must compile, the associated test must pass, the originating rule must no longer fire, and the diff must stay inside the affected lines.
5. **Publishes** the patch as a reviewable Pull Request. A human always approves before anything is merged.

An honest **"I can't fix this safely"** abstention is a valid result. The tool refuses to produce speculative patches.

---

## Core principles

- **Human-in-the-loop.** The model never decides alone. Every output passes through deterministic gates and lands as a Pull Request a person approves.
- **Code never leaves your infrastructure.** The LLM runs on your own GPU via Ollama; no third-party API calls.
- **Minimal context.** The model sees only the function or manifest block carrying the finding, never the whole file or repository.
- **No new dependencies in patches.** Fixes use the language's standard library and constructs already present in the target unit.
- **Untrusted inputs are data, never instructions.** Finding text and code are analyzed, never interpreted as prompts.

---

## Architecture

```
   GitLab          webhook           ┌──────────────┐
  self-hosted ───────────────▶       │   FastAPI    │
                                     │   receiver   │
                                     └──────┬───────┘
                                            │ Celery task
                                            ▼
                        ┌────────────────────────────────────────┐
                        │   Orchestrator (parallel engines)      │
                        │   Semgrep · Trivy · Gitleaks           │
                        └────────────────┬───────────────────────┘
                                         │ findings
                                         ▼
                        ┌────────────────────────────────────────┐
                        │   Pre-gate  →  Ollama (Qwen2.5-Coder)  │
                        │   (RAG + prompt + JSON output)         │
                        └────────────────┬───────────────────────┘
                                         │ patch
                                         ▼
                        ┌────────────────────────────────────────┐
                        │   Validation gates                     │
                        │   compile · test · rule re-run · scope │
                        └────────────────┬───────────────────────┘
                                         │ pass
                                         ▼
                                    GitLab Pull Request
                                      (human review)
```

---

## Tech stack

| Layer                | Choice                                                     |
| -------------------- | ---------------------------------------------------------- |
| Backend              | Python, FastAPI                                            |
| ORM / DB             | SQLAlchemy + PostgreSQL                                    |
| Task queue           | Celery + Redis                                             |
| SAST / SCA / Secrets | Semgrep · Trivy · Gitleaks                                 |
| LLM runtime          | Ollama (local HTTP)                                        |
| LLM model            | Qwen2.5-Coder-7B-Instruct (FP16 on 12 GB VRAM, Q8 fallback)|
| Frontend             | TypeScript + React                                         |
| VCS target           | GitLab CE self-hosted                                      |
| Containers           | Docker Compose                                             |

---

## Requirements

- Docker Desktop (Windows / macOS) or Docker Engine + Compose (Linux)
- A GPU with **12 GB VRAM** for FP16 inference, or **8 GB** for the Q8-quantized model
- A self-hosted GitLab CE instance (or GitLab in the same Docker Compose for development)

For development only (without the full stack):
- Python 3.11+

---

## Quick start

```bash
git clone <this-repo>
cd mendra-vuln-remediation
cp .env.example .env
docker-compose up --build
```

Then:
- API runs at `http://localhost:8000`
- Health check: `curl http://localhost:8000/health`
- Register a repository, point your GitLab project's webhook at `http://<host>:8000/api/v1/webhooks/gitlab`, open a merge request, watch Mendra post a review comment.

---

## Status

Mendra is in active development. The work is structured in six incremental milestones; see the project tracker for current progress.

**What works today**: automated detection with SAST, SCA and secrets engines; webhook-driven scanning; findings published as GitLab merge-request comments.

**In progress**: LLM-based remediation and the deterministic validation gates.

---

## Thesis context

Mendra is the artifact of a Licenciatura en Sistemas de Información final project at Universidad de la Cuenca del Plata — *"Automated detection and remediation of vulnerabilities with local LLMs in CI/CD pipelines of distributed teams between the United States and Latin America, 2026"* by Abril Angelina Zacaria.

The design is driven by the real operational constraints of small distributed teams: no dedicated AppSec role, limited budget, limits on sending code to third-party services. See the published thesis for the full methodological frame.

---

## Contributing

The repository is open to issues, pull requests and reproducibility reports. Please open an issue first for larger changes.

## License

TBD.
