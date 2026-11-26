"""HU-02: /health, CSP headers, Host/Origin allowlist."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_returns_contract_fields(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] in ("ok", "degraded")
    assert body["sqlite_wal"] is True
    assert body["bind_address"] == "127.0.0.1"
    assert body["llm_mode"] == "external"
    assert body["llm_provider"] == "nvidia"
    assert body["attack_catalog_version"] == "enterprise-attack-16.1"
    assert body["enabled_export_formats"] == ["md", "json", "zip"]
    assert body["active_workers"] == 0


def test_security_headers_present(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "geolocation=()" in response.headers["permissions-policy"]


def test_rejects_external_host(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"Host": "evil.example:8000"})
    assert response.status_code == 400
    assert response.json()["type"] == "urn:cti-pipeline:error:invalid-host"


def test_rejects_external_origin(client: TestClient) -> None:
    response = client.get(
        "/api/v1/health",
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert response.json()["type"] == "urn:cti-pipeline:error:invalid-origin"


def test_allows_localhost_host(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"Host": "localhost:8000"})
    assert response.status_code == 200
