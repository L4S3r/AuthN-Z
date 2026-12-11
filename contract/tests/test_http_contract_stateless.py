"""
Stateless Black-Box HTTP Contract Tests (contract/tests/test_http_contract_stateless.py)
----------------------------------------------------------------------------------------
Validates all HTTP wire invariants that must hold identically between Python v1 and Rust v2:
- Health probes & Prometheus exposition format
- Correlation ID header propagation (X-Request-ID)
- CORS allowlist & rejection
- RFC 7807 Problem Details envelopes on 401, 404, 422
- OAuth provider discovery endpoint
- Golden compatibility fixture integrity
"""

import json
import pathlib
import uuid
import pytest
from httpx import AsyncClient

CONTRACT_DIR = pathlib.Path(__file__).resolve().parents[1]


@pytest.mark.asyncio
async def test_root_and_health_probes(contract_client: AsyncClient):
    root = await contract_client.get("/")
    assert root.status_code == 200
    body = root.json()
    assert body["status"] == "HEALTHY"
    assert "version" in body
    assert "environment" in body

    live = await contract_client.get("/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "ALIVE"}

    health = await contract_client.get("/health")
    assert health.status_code == 200
    hbody = health.json()
    assert hbody["status"] == "HEALTHY"
    assert "features" in hbody
    assert hbody["features"]["mfa_totp"] is True
    assert hbody["features"]["device_trust"] is True
    assert hbody["features"]["webauthn_passkeys"] is True
    assert hbody["features"]["multi_tenancy"] is True


@pytest.mark.asyncio
async def test_prometheus_metrics_exposition(contract_client: AsyncClient):
    res = await contract_client.get("/metrics")
    assert res.status_code == 200
    assert "text/plain" in res.headers.get("content-type", "")
    text = res.text
    for metric in (
        "authnz_uptime_seconds",
        "authnz_auth_attempts_total",
        "authnz_token_validations_total",
        "authnz_security_events_total",
        "authnz_active_sessions",
        "authnz_http_requests_total",
        "authnz_http_request_duration_seconds_total",
    ):
        assert metric in text, f"Missing expected Prometheus metric: {metric}"


@pytest.mark.asyncio
async def test_request_id_echo_and_generation(contract_client: AsyncClient):
    custom_id = f"contract-{uuid.uuid4()}"
    r1 = await contract_client.get("/health/live", headers={"X-Request-ID": custom_id})
    assert r1.status_code == 200
    assert r1.headers.get("x-request-id") == custom_id

    r2 = await contract_client.get("/health/live")
    assert r2.status_code == 200
    generated = r2.headers.get("x-request-id")
    assert generated is not None and len(generated) >= 32


@pytest.mark.asyncio
async def test_cors_allow_and_reject(contract_client: AsyncClient):
    ok = await contract_client.options(
        "/health/live",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"

    bad = await contract_client.options(
        "/health/live",
        headers={
            "Origin": "https://evil.example.org",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert bad.headers.get("access-control-allow-origin") is None


@pytest.mark.asyncio
async def test_rfc7807_error_envelopes(contract_client: AsyncClient):
    # 401 Unauthorized on protected route with no credentials
    unauth = await contract_client.get("/auth/me")
    assert unauth.status_code == 401
    err = unauth.json()
    for field in ("type", "title", "status", "detail", "code"):
        assert field in err, f"RFC 7807 field '{field}' missing in 401 body: {err}"
    assert err["status"] == 401
    assert err["type"].startswith("https://errors.authnz.dev/")

    # 401 Unauthorized on invalid bearer token
    bad_tok = await contract_client.get(
        "/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert bad_tok.status_code == 401
    assert bad_tok.json()["status"] == 401

    # 422 Validation Error on malformed register body
    bad_reg = await contract_client.post("/auth/register", json={"username": "a"})
    assert bad_reg.status_code == 422
    verr = bad_reg.json()
    assert verr["status"] == 422
    assert verr["code"] == "VALIDATION_ERROR"
    assert isinstance(verr.get("errors"), list) and len(verr["errors"]) >= 1

    # 404 Not Found
    nf = await contract_client.get("/this-route-does-not-exist-contract")
    assert nf.status_code == 404


@pytest.mark.asyncio
async def test_oauth_providers_discovery(contract_client: AsyncClient):
    res = await contract_client.get("/auth/oauth/providers")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "SUCCESS"
    assert isinstance(body["available_providers"], list)

    unknown = await contract_client.get("/auth/oauth/nonexistent-provider/login")
    assert unknown.status_code == 404
    err = unknown.json()
    assert err["status"] == 404
    assert err["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_webauthn_passwordless_auth_options(contract_client: AsyncClient):
    res = await contract_client.post("/auth/webauthn/authenticate/options", json={})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "SUCCESS"
    opts = body["options"]
    assert "challenge" in opts
    assert "publicKey" in opts


def test_frozen_openapi_and_golden_fixtures_exist():
    openapi_path = CONTRACT_DIR / "openapi-v1.json"
    fixtures_path = CONTRACT_DIR / "fixtures" / "golden_compat.json"
    compat_doc = CONTRACT_DIR / "compat.md"

    assert openapi_path.is_file(), "Missing contract/openapi-v1.json"
    assert fixtures_path.is_file(), "Missing contract/fixtures/golden_compat.json"
    assert compat_doc.is_file(), "Missing contract/compat.md"

    schema = json.loads(openapi_path.read_text(encoding="utf-8"))
    for core_path in (
        "/auth/register",
        "/auth/login",
        "/auth/refresh",
        "/auth/logout",
        "/auth/me",
        "/auth/mfa/setup",
        "/auth/mfa/verify-setup",
        "/auth/mfa/complete",
        "/auth/webauthn/register/options",
        "/auth/webauthn/authenticate/verify",
        "/auth/trusted-devices",
        "/auth/oauth/providers",
        "/workspaces",
        "/auth/workspaces/switch",
        "/audit/logs",
        "/admin/policies",
        "/health/live",
        "/health/ready",
        "/metrics",
    ):
        assert core_path in schema["paths"], f"Core path missing from frozen OpenAPI: {core_path}"

    fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    assert fixtures["schema_version"] == 1
    assert len(fixtures["passwords"]["cases"]) >= 4
    assert len(fixtures["webauthn"]["credentials"]) == 3
    assert len(fixtures["mfa"]["totp_vectors"]) >= 5
