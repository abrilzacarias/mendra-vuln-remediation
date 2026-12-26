"""Thin httpx wrapper for the Mendra FastAPI backend.

Reads MENDRA_API_URL and MCP_API_TOKEN from the environment.
Every tool module imports `mendra` from here and calls its methods.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

_BASE_URL = os.environ.get("MENDRA_API_URL", "http://localhost:8000").rstrip("/")
_TOKEN = os.environ.get("MCP_API_TOKEN", "")

_HEADERS = {"X-MCP-Token": _TOKEN} if _TOKEN else {}


def _client() -> httpx.Client:
    return httpx.Client(base_url=_BASE_URL, headers=_HEADERS, timeout=30)


def get(path: str, params: dict[str, Any] | None = None) -> Any:
    with _client() as c:
        resp = c.get(path, params={k: v for k, v in (params or {}).items() if v is not None})
        resp.raise_for_status()
        return resp.json()


def post(path: str, body: dict[str, Any] | None = None) -> Any:
    with _client() as c:
        resp = c.post(path, json=body or {})
        resp.raise_for_status()
        return resp.json()
