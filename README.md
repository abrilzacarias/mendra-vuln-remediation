# 🛡️ Mendra

> **Self-hosted security remediation for CI/CD pipelines.**
> Detect vulnerabilities, propose fixes as reviewable Pull Requests, and keep the code inside your own network.

<p align="center">
  <sub>Python 3.11 · FastAPI · PostgreSQL · Celery · Ollama (Qwen2.5-Coder) · React · GitLab CE</sub>
</p>

---

## 💡 Why

The average vulnerability takes **252 days** to remediate (Veracode, 2025). Most small teams don't have a dedicated AppSec engineer, and commercial AI-assisted security tools either send your code to a cloud service or cost more than a startup can justify.

Mendra closes that gap: a free, auditable tool that automates both **detection** and **remediation** inside the CI/CD pipeline, with the LLM running locally so proprietary code never leaves the organization's network.

---

## ⚙️ What it does

For every push and merge request on a connected repository, Mendra:

1. **Detects** vulnerabilities with three complementary engines:
   - **Semgrep** — static analysis of source code (SAST), scoped to OWASP Top 10.
   - **Trivy** — dependency scanning (SCA) against the public CVE database.
   - **Gitleaks** — exposed secrets and credentials in code and git history.
2. **Interprets** each finding by extracting the minimal function or manifest block that contains it.
3. **Proposes a fix** by running a code-focused LLM (Qwen2.5-Coder-7B via Ollama) with the finding, the target code, and authoritative secure-coding guidance for the specific weakness.
4. **Validates** every patch deterministically — it must compile, the associated test must pass, the originating rule must stop firing, and the diff must stay inside the affected lines.
5. **Publishes** the patch as a reviewable Pull Request. A human always approves before anything is merged.

An honest **"I can't fix this safely"** abstention is a valid result. Mendra refuses to produce speculative patches.

---

## 🧭 Core principles

| | |
| --- | --- |
| **Human-in-the-loop** | The model never decides alone. Every output passes through deterministic gates and lands as a PR a person approves. |
| **Code stays local** | The LLM runs on your own GPU via Ollama; no third-party API calls, no telemetry. |
| **Minimal context** | The model sees only the function or manifest block carrying the finding — never the whole file or repository. |
| **No new dependencies in patches** | Fixes use the language's standard library and constructs already present in the target unit. |
| **Untrusted inputs are data** | Finding text and code are analyzed, never interpreted as prompt instructions. |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    GL[GitLab CE<br/>self-hosted] -- webhook --> API[FastAPI receiver]
    API -- enqueue --> Q[(Celery · Redis)]
    Q --> ORCH[Scan orchestrator]
    ORCH --> SEM[Semgrep]
    ORCH --> TRV[Trivy]
    ORCH --> GLK[Gitleaks]
    SEM & TRV & GLK --> GATE[Pre-LLM gate<br/>RF-GATE-01]
    GATE --> LLM[Ollama · Qwen2.5-Coder-7B<br/>RF-LLM-01]
    LLM --> VAL[Validation gates<br/>compile · test · rule · scope]
    VAL -- pass --> PR[GitLab Pull Request]
    VAL -- fail / low confidence --> REV[Human review queue<br/>RF-VAL-02]
    PR --> HUMAN{Human reviewer}
    REV --> HUMAN
    HUMAN -- approve --> MERGED[Merged]
    HUMAN -- reject --> DISCARD[Discarded + logged]
```

The entire path from webhook to proposed PR is designed around the invariant **"the model never decides alone"**: every patch passes through four deterministic checks before a reviewer sees it, and the reviewer always has the final word.

---

## 🧱 Tech stack

| Layer                | Choice                                                       |
| -------------------- | ------------------------------------------------------------ |
| Backend              | Python 3.11, FastAPI                                         |
| ORM / DB             | SQLAlchemy + PostgreSQL (Alembic for migrations)             |
| Task queue           | Celery + Redis                                               |
| SAST / SCA / Secrets | Semgrep · Trivy · Gitleaks (invoked as CLIs → JSON)          |
| LLM runtime          | Ollama (local HTTP, `format: "json"`, `temperature: 0`)      |
| LLM model            | Qwen2.5-Coder-7B-Instruct (FP16 on 12 GB VRAM, Q8 fallback)  |
| Frontend             | TypeScript + React (Vite)                                    |
| VCS target           | GitLab CE self-hosted (OAuth + webhooks + REST API)          |
| Containers           | Docker Compose                                               |

---

## 📋 Requirements

- Docker Desktop (Windows / macOS) or Docker Engine + Compose (Linux)
- GPU with **12 GB VRAM** for FP16 inference, or **8 GB** for the Q8-quantized model
- A self-hosted GitLab CE instance (or GitLab in the same Docker Compose for development)

For development without the full stack: Python 3.11+ and Node 20+.

---

## 🚀 Quick start

```bash
git clone https://github.com/abrilzacarias/mendra-vuln-remediation.git
cd mendra-vuln-remediation
cp .env.example .env
# edit .env — set GITLAB_OAUTH_CLIENT_ID / SECRET and TOKEN_ENCRYPTION_KEY
docker compose up --build
```

Services come up at:

| Service     | URL                                 |
| ----------- | ----------------------------------- |
| Dashboard   | http://localhost:5173               |
| API         | http://localhost:8000               |
| Health      | http://localhost:8000/health        |
| GitLab CE   | http://localhost:8929               |

Then: sign in with GitLab OAuth, connect a repository, and point your GitLab project's webhook at `http://<host>:8000/api/v1/webhooks/gitlab`. Open a merge request and watch Mendra scan, validate, and propose a fix.

---

## 📊 Status

Mendra is a working thesis artifact under active development.

**Running today**
- Webhook-driven scanning (push + MR, with per-repo toggles)
- SAST + SCA + Secrets detection with cross-engine deduplication
- LLM-based remediation (Qwen2.5-Coder via Ollama) with JSON validation
- Deterministic validation gates: compile, tests, rule re-run, diff scope
- Decision matrix (RF-VAL-02) that routes patches to auto-publish, human review, or discard
- Reviewable Pull Requests opened on GitLab, with merged-state tracking back from GitLab
- Operator panel with per-repo settings persistence and OWASP-grouped findings

**In progress**
- Chapter VI empirical evaluation: function-level SAST corpus (see `docs/eval-fn-plan.md`) and SCA on real projects (see `docs/results/eval-v2-sca.md`)
- Expanded CWE coverage beyond the current ablation set

---

## 📁 Project layout

```
backend/
  app/
    api/          # FastAPI routers (webhooks, findings, repos, metrics, settings)
    models/       # SQLAlchemy ORM
    engines/      # Semgrep / Trivy / Gitleaks runners
    remediation/  # LLM, RAG, validator, decision matrix (RF-*)
    vcs/          # GitLab API client (branch + MR)
    worker/       # Celery tasks
  alembic/        # DB migrations
  eval/           # Chapter VI evaluation harness
  tests/
frontend/
  src/            # React + TypeScript dashboard
docs/             # Chapter notes
docker-compose.yml
```

---

## 🎓 Thesis context

Mendra is the artifact of a Licenciatura en Sistemas de Información final project at Universidad de la Cuenca del Plata — *"Automated detection and remediation of vulnerabilities with local LLMs in CI/CD pipelines of distributed teams between the United States and Latin America, 2026"* by Abril Angelina Zacaria.

The design is driven by the real operational constraints of small distributed teams: no dedicated AppSec role, limited budget, and limits on sending code to third-party services. See the published thesis for the full methodological frame.

Requirement IDs referenced in the codebase (`RF-LLM-01`, `RF-SAST-02`, `RF-VAL-01`, `RF-VAL-02`, `RF-GATE-01`, `RF-GATE-02`) trace design decisions back to the thesis.

---

## 🤝 Contributing

Issues, pull requests, and reproducibility reports are welcome. For larger changes, please open an issue first so we can align on scope.

---

## 📜 License

MIT — see [LICENSE](./LICENSE).
