from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.health import router as health_router
from app.api.scans import router as scans_router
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
    ],
    lifespan=lifespan,
)

app.include_router(health_router)
app.include_router(scans_router)
app.include_router(webhooks_router)
