from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware

from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.findings import router as findings_router
from app.api.health import router as health_router
from app.api.metrics import router as metrics_router
from app.api.onboarding import router as onboarding_router
from app.api.patches import router as patches_router
from app.api.repositories import router as repositories_router
from app.api.scans import router as scans_router
from app.api.settings import router as settings_router
from app.api.webhooks import router as webhooks_router
from app.core.config import settings
from app.core.logging import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level)
    yield


app = FastAPI(
    title="Mendra",
    version="0.1.0",
    description=(
        "Open-source, self-hosted security remediation for CI/CD pipelines. "
        "Receives webhook events, runs SAST/SCA/secret scanning on the target commit, "
        "and (from Increment 3 onward) proposes fixes as reviewable Pull Requests."
    ),
    openapi_tags=[
        {"name": "health", "description": "Liveness and readiness checks."},
        {"name": "scans", "description": "Register repositories and inspect scan results."},
        {"name": "webhooks", "description": "VCS platform webhook receivers."},
        {"name": "dashboard", "description": "Hub summary consumed by the web dashboard."},
        {"name": "findings", "description": "Findings list and detail for RF-PAN-02."},
        {"name": "patches", "description": "Patch detail and pull-request list."},
        {"name": "metrics", "description": "RF-PAN-01 — the five absolute indicators."},
    ],
    lifespan=lifespan,
)

# The Vite dev server (http://localhost:5173) and the self-hosted dashboard
# both call this backend from the browser. Dev-friendly CORS is fine for a
# self-hosted tool whose auth is handled upstream (RF-LOG-01).
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Signed-cookie session (RF-LOG-01). `https_only=False` so the dev dashboard
# at http://localhost:5173 can set/receive the cookie; flip to True in prod.
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie="mendra_session",
    https_only=False,
    same_site="lax",
    max_age=60 * 60 * 24 * 14,  # 14 days
)

app.include_router(health_router)
app.include_router(scans_router)
app.include_router(webhooks_router)
app.include_router(dashboard_router)
app.include_router(findings_router)
app.include_router(patches_router)
app.include_router(metrics_router)
app.include_router(auth_router)
app.include_router(repositories_router)
app.include_router(settings_router)
app.include_router(onboarding_router)
