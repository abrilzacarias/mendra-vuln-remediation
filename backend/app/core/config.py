from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql://mendra:mendra@localhost:5432/mendra"
    redis_url: str = "redis://localhost:6379/0"
    gitlab_url: str = "http://localhost:8929"
    gitlab_token: str = ""
    ollama_url: str = "http://localhost:11434"
    secret_key: str = "dev-secret-key-change-in-production"

    # p/default over p/owasp-top-ten: on the 2026-10-29 sample set it caught 16/19
    # vulnerable files vs 9/19 (owasp-top-ten misses e.g. sqlite3 SQLi, pickle,
    # eval). Same coverage as `auto`, which the eval harness uses, but `auto`
    # forces --metrics=on, sending usage data to semgrep.dev.
    semgrep_rules: str = "p/default"
    semgrep_timeout_seconds: int = 300
    trivy_timeout_seconds: int = 600
    gitleaks_timeout_seconds: int = 300

    # LLM / Ollama — Q8 chosen as the Phase C running model.
    # CLAUDE.md tech stack lists "FP16 on RTX 3060 12 GB, Q8 fallback"; FP16 at
    # ~15 GB does not fit in 12 GB VRAM once context + KV cache are loaded, so
    # Q8_0 (~8 GB) is the practical canonical. Quality delta vs FP16 is <1%.
    # Canonical Chapter VI model (eval-v1): 14B, the Ollama `14b` tag.
    llm_model: str = "qwen2.5-coder:14b"
    llm_num_ctx: int = 8192
    # Sampling knobs, overridable per deployment (LLM_TEMPERATURE / LLM_TOP_P)
    # regardless of which model is loaded. Defaults are the eval-v1 validated
    # values: temperature 0 (greedy) is what makes a finding yield the same
    # patch on re-scan — raising it trades that reproducibility for sampling
    # variance. Exposed as config so an operator on another setup can tune them
    # without editing code.
    llm_temperature: float = 0.0
    llm_top_p: float = 0.1
    llm_timeout_seconds: int = 300
    # Fixed seed for sampling determinism (temperature=0 is only a necessary
    # condition — Qwen+Ollama can still produce different top-logits ties
    # across runs without a seed). Set this canonically so Chapter VI numbers
    # are reproducible on re-run; the eval harness can override per-config.
    llm_seed: int = 42

    # Telemetry only: run the analyzed repo's full pytest suite on every patch
    # (and once unpatched per scan, as baseline) and log the result; decide()
    # never sees it. Off by default because it executes the analyzed
    # repository's own code inside the worker, which the production gates
    # otherwise never do.
    telemetry_test_suite: bool = False
    test_suite_timeout_seconds: int = 300

    log_level: str = "INFO"

    # Dashboard dev + self-hosted deployment origins allowed by CORS
    cors_allow_origins: list[str] = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
    ]

    # GitLab OAuth (RF-LOG-01). The GitLab instance Mendra authenticates
    # against is the same one it already clones from (see `gitlab_url`).
    # `gitlab_public_url` is used only to build the browser-facing authorize
    # redirect — on docker-compose the backend reaches GitLab via the internal
    # `http://gitlab` hostname, but the browser needs `http://localhost:8929`.
    gitlab_oauth_client_id: str = ""
    gitlab_oauth_client_secret: str = ""
    gitlab_public_url: str = "http://localhost:8929"
    oauth_redirect_uri: str = "http://localhost:8000/api/v1/auth/gitlab/callback"
    dashboard_url: str = "http://localhost:5173"  # where to send the user post-login
    # Base URL GitLab uses to reach this backend when delivering webhooks. It is
    # the server-to-server address (the compose service name), unrelated to
    # the browser-facing dashboard URL.
    webhook_base_url: str = "http://app:8000"

    # Signed session cookie. Change in production.
    session_secret: str = "dev-session-secret-change-in-production"

    # RF-SEC-01 — Fernet key for OAuth tokens at rest. If empty, app/core/
    # crypto.py falls back to a key derived from `secret_key` (dev only — the
    # repo-published secret_key is not confidential). Production MUST set
    # TOKEN_ENCRYPTION_KEY to a 32-byte url-safe-base64 Fernet key:
    #   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    token_encryption_key: str = ""

    # Static token for MCP server auth (X-MCP-Token header). When empty the
    # MCP path is disabled. Set to a long random string in production:
    #   python -c "import secrets; print(secrets.token_urlsafe(32))"
    mcp_api_token: str = ""


settings = Settings()
