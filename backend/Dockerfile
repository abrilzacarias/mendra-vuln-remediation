FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    wget \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Trivy (SCA)
RUN wget -qO- https://aquasecurity.github.io/trivy-repo/deb/public.key \
      | gpg --dearmor -o /usr/share/keyrings/trivy.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb bookworm main" \
       > /etc/apt/sources.list.d/trivy.list \
    && apt-get update && apt-get install -y --no-install-recommends trivy \
    && rm -rf /var/lib/apt/lists/*

# Pre-download the vulnerability DB so first-scan isn't blocked on a slow GitHub pull.
# --timeout 20m survives slow connections; the artifact is ~130 MB.
RUN trivy --cache-dir /root/.cache/trivy image --timeout 20m --download-db-only

# Gitleaks (secrets) — pinned release
ARG GITLEAKS_VERSION=8.21.2
RUN curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks

# esbuild — RF-VAL-01 TypeScript/JavaScript parse-only validator. Standalone
# binary, no Node runtime needed. Picked over `tsc --noEmit` so VAL-01 stays
# scoped per-file and does not drag project-wide type errors into the gate.
ARG ESBUILD_VERSION=0.24.0
RUN curl -sSfL "https://registry.npmjs.org/@esbuild/linux-x64/-/linux-x64-${ESBUILD_VERSION}.tgz" \
      | tar -xz -C /tmp \
    && mv /tmp/package/bin/esbuild /usr/local/bin/esbuild \
    && chmod +x /usr/local/bin/esbuild \
    && rm -rf /tmp/package

COPY pyproject.toml .
RUN pip install --no-cache-dir -e ".[dev]"
# semgrep comes in via pip, included in pyproject.toml

COPY . .

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
