"""Security hardening tests for DFIR_Suite backend and Electron bridge."""
from pathlib import Path
import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_renderer_has_csp_meta():
    html = (ROOT / "electron" / "renderer" / "index.html").read_text(encoding="utf-8")
    assert 'http-equiv="Content-Security-Policy"' in html


def test_backend_no_wildcard_cors():
    src = (ROOT / "backend" / "main.py").read_text(encoding="utf-8")
    assert 'allow_origins=["*"]' not in src
    assert "require_launch_token" in src


def test_electron_generates_launch_token():
    src = (ROOT / "electron" / "main.js").read_text(encoding="utf-8")
    assert "DFIR_API_TOKEN" in src
    assert "get-api-token" in src


def test_cors_blocks_arbitrary_origin():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.main import app

    client = TestClient(app)
    res = client.options(
        "/api/health",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res.headers.get("access-control-allow-origin") is None


def test_launch_token_enforced_when_configured(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.main import app

    monkeypatch.setenv("DFIR_API_TOKEN", "test-secret-token-123")
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200

    unauth = client.get("/api/cases")
    assert unauth.status_code == 401

    wrong = client.get("/api/cases", headers={"X-DFIR-Token": "wrong"})
    assert wrong.status_code == 401

    authed = client.get("/api/cases", headers={"X-DFIR-Token": "test-secret-token-123"})
    assert authed.status_code == 200
