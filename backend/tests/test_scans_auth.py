"""The manual scan / repository router exposes findings and triggers work, so
it must refuse anonymous callers like the rest of the dashboard API."""

from fastapi.testclient import TestClient

from app.main import app


def test_scan_routes_require_a_session():
    client = TestClient(app)
    assert client.get("/api/v1/scans/anything").status_code == 401
    assert client.get("/api/v1/scans/anything/findings").status_code == 401
    assert client.post("/api/v1/scans", json={}).status_code == 401
    assert client.post("/api/v1/repositories", json={}).status_code == 401
