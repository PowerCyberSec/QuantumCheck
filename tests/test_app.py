"""Security tests for the local QuantumCheck web application."""

import pytest
from fastapi.testclient import TestClient

from quantumcheck.app import app


@pytest.fixture
def client():
    """Create a test client whose TCP peer is an IPv4 loopback address."""
    return TestClient(app, client=("127.0.0.1", 54321))


def test_openapi_schema_is_disabled():
    assert app.openapi_url is None


def test_docs_routes_are_disabled(client):
    headers = {"host": "127.0.0.1:8000"}
    assert client.get("/docs", headers=headers).status_code == 404
    assert client.get("/redoc", headers=headers).status_code == 404
    assert client.get("/openapi.json", headers=headers).status_code == 404


def test_local_homepage_returns_security_headers(client):
    response = client.get("/", headers={"host": "127.0.0.1:8000"})

    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert "script-src 'none'" in response.headers["Content-Security-Policy"]
    assert "style-src 'self' 'unsafe-inline'" in response.headers["Content-Security-Policy"]
    assert response.headers["Permissions-Policy"]
    assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"


def test_rejects_unexpected_host(client):
    response = client.get("/", headers={"host": "evil.example"})
    assert response.status_code == 400


def test_rejects_non_loopback_tcp_peer():
    remote_client = TestClient(app, client=("203.0.113.10", 54321))
    response = remote_client.get("/", headers={"host": "127.0.0.1:8000"})
    assert response.status_code == 403


def test_accepts_ipv6_loopback_peer():
    ipv6_client = TestClient(app, client=("::1", 54321))
    response = ipv6_client.get("/", headers={"host": "[::1]:8000"})
    assert response.status_code == 200


def test_rejects_post_without_valid_origin(client):
    response = client.post(
        "/analisar",
        data={"dominio": "example.com"},
        headers={"host": "127.0.0.1:8000"},
    )
    assert response.status_code == 403


def test_rejects_cross_site_post_even_with_local_origin(client):
    response = client.post(
        "/analisar",
        data={"dominio": "example.com"},
        headers={
            "host": "127.0.0.1:8000",
            "origin": "http://127.0.0.1:8000",
            "sec-fetch-site": "cross-site",
        },
    )
    assert response.status_code == 403


def test_accepts_same_origin_post_metadata_and_reaches_validation(client):
    response = client.post(
        "/analisar",
        data={"dominio": "invalid domain"},
        headers={
            "host": "127.0.0.1:8000",
            "origin": "http://127.0.0.1:8000",
            "sec-fetch-site": "same-origin",
        },
    )
    # The request passes the middleware and reaches application validation.
    assert response.status_code == 400
    assert "Pedido rejeitado" not in response.text


def test_report_routes_keep_no_store_cache_policy(client):
    response = client.get(
        "/relatorios/00000000000000000000000000000000.pdf",
        headers={"host": "127.0.0.1:8000"},
    )
    assert response.status_code == 404
    # The middleware currently applies no-store to report paths, including 404s.
    assert response.headers["Cache-Control"] == "no-store"
