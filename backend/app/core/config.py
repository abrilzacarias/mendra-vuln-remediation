from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql://mendra:mendra@localhost:5432/mendra"
    redis_url: str = "redis://localhost:6379/0"
    gitlab_url: str = "http://localhost:8929"
    gitlab_token: str = ""
    ollama_url: str = "http://localhost:11434"
    secret_key: str = "dev-secret-key-change-in-production"

    semgrep_rules: str = "p/owasp-top-ten"  # R8: scope to OWASP Top 10
    semgrep_timeout_seconds: int = 300
    trivy_timeout_seconds: int = 600
    gitleaks_timeout_seconds: int = 300

    # LLM / Ollama
    llm_model: str = "qwen2.5-coder:7b-instruct"
    llm_num_ctx: int = 8192
    llm_timeout_seconds: int = 300

    log_level: str = "INFO"


settings = Settings()
