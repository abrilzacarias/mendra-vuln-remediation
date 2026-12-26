"""Mendra MCP server — HTTP + SSE transport.

Exposes Mendra's vulnerability management capabilities as MCP tools so any
MCP-compatible client (Claude Desktop, Cursor, Zed, etc.) can query and act on
security findings from natural language.

The server proxies all calls to the Mendra FastAPI backend via HTTP using an
X-MCP-Token header for authentication (RF-MCP-01).

Environment variables:
    MENDRA_API_URL  — base URL of the backend (default: http://app:8000)
    MCP_API_TOKEN   — shared secret; must match MCP_API_TOKEN in the backend .env

Claude Desktop config (~/.config/claude/claude_desktop_config.json):
    {
      "mcpServers": {
        "mendra": {
          "transport": {
            "type": "sse",
            "url": "http://localhost:3001/sse"
          }
        }
      }
    }
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Literal

import uvicorn
from mcp.server.mcpserver import MCPServer

sys.path.insert(0, str(Path(__file__).parent))
import client

mcp = MCPServer(
    "mendra",
    instructions=(
        "Mendra is a self-hosted vulnerability remediation tool for CI/CD pipelines. "
        "Start with list_repositories to get repository IDs, then use get_dashboard "
        "or list_findings to explore security findings. Use trigger_scan to run a new "
        "analysis, and publish_patch / discard_patch to act on proposed fixes."
    ),
)


# ── Repositories & metrics ──────────────────────────────────────────────────


@mcp.tool()
def list_repositories() -> str:
    """List all repositories connected to Mendra."""
    data = client.get("/api/v1/repositories")
    return json.dumps(data.get("repositories", data), indent=2)


@mcp.tool()
def get_dashboard(repository_id: str) -> str:
    """Get the health dashboard for a repository.

    Returns health score, open findings by severity, recent scan runs,
    open pull requests, and 30-day trend data.
    """
    return json.dumps(client.get("/api/v1/dashboard", {"repository_id": repository_id}), indent=2)


@mcp.tool()
def get_metrics(repository_id: str) -> str:
    """Get the five absolute indicator metrics for a repository (RF-PAN-01).

    Includes pass rate gauges, findings by engine, and trend data.
    """
    return json.dumps(client.get("/api/v1/metrics", {"repository_id": repository_id}), indent=2)


# ── Findings ────────────────────────────────────────────────────────────────


@mcp.tool()
def list_findings(
    repository_id: str,
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None,
    engine: Literal["SAST", "SCA", "SECRETS"] | None = None,
    patch_state: Literal["none", "proposed", "validated", "published"] | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> str:
    """List security findings for a repository with optional filters.

    - severity: CRITICAL / HIGH / MEDIUM / LOW / INFO
    - engine: SAST (Semgrep + Gitleaks), SCA (Trivy), SECRETS
    - patch_state: filter by remediation state
    - search: free-text search across rule ID, message, file path
    - page / page_size: pagination (default page_size=20)
    """
    return json.dumps(client.get("/api/v1/findings", {
        "repository_id": repository_id,
        "severity": severity,
        "engine": engine,
        "patch_state": patch_state,
        "search": search,
        "page": page,
        "page_size": page_size,
    }), indent=2)


@mcp.tool()
def get_finding(finding_id: str) -> str:
    """Get full details of a single finding, including its latest patch proposal."""
    return json.dumps(client.get(f"/api/v1/findings/{finding_id}"), indent=2)


# ── Patches ─────────────────────────────────────────────────────────────────


@mcp.tool()
def get_patch(patch_id: str) -> str:
    """Get full details of a patch proposal.

    Includes the original and fixed code, validation results (compile + tests),
    confidence score, residual risk, and MR state.
    """
    return json.dumps(client.get(f"/api/v1/patches/{patch_id}"), indent=2)


@mcp.tool()
def publish_patch(patch_id: str) -> str:
    """Approve and publish a validated patch as a GitLab merge request.

    Only patches in 'validated' or 'needs_review' state can be published.
    """
    return json.dumps(client.post(f"/api/v1/patches/{patch_id}/publish"), indent=2)


@mcp.tool()
def discard_patch(patch_id: str, reason: str | None = None) -> str:
    """Discard a patch proposal, optionally providing a reason.

    Use when the proposed fix is incorrect or not needed.
    """
    return json.dumps(client.post(f"/api/v1/patches/{patch_id}/discard", {"reason": reason} if reason else {}), indent=2)


# ── Scans ────────────────────────────────────────────────────────────────────


@mcp.tool()
def trigger_scan(
    repository_id: str,
    repo_url: str,
    commit_sha: str,
    branch: str,
) -> str:
    """Trigger a manual vulnerability scan on a specific commit.

    - repository_id: UUID of the repository registered in Mendra
    - repo_url: clone URL of the repository
    - commit_sha: full 40-char SHA of the commit to scan
    - branch: branch name the commit belongs to

    Returns a task_id you can use to track progress via get_dashboard.
    """
    return json.dumps(client.post("/api/v1/scans", {
        "repository_id": repository_id,
        "repo_url": repo_url,
        "commit_sha": commit_sha,
        "branch": branch,
    }), indent=2)


# ── Pull requests ────────────────────────────────────────────────────────────


@mcp.tool()
def list_pull_requests(
    repository_id: str,
    state: Literal["opened", "merged", "closed", "all"] = "opened",
) -> str:
    """List merge requests generated by Mendra for a repository.

    - state: opened | merged | closed | all (default: opened)
    """
    return json.dumps(client.get("/api/v1/pull-requests", {
        "repository_id": repository_id,
        "state": state,
    }), indent=2)


# ── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.environ.get("MCP_PORT", "3001"))
    uvicorn.run(mcp.sse_app(), host="0.0.0.0", port=port)
