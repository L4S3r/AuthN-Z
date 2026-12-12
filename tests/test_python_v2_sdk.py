"""
Tests for the lean Python v2.0 SDK (`auth_nz` / `l4s3r-authnz` 2.0.0):
- Linked-identity SQLAlchemy `Base` + `AuthNZUserMixin`
- RFC 7807 `AuthNZException` + `register_exception_handlers`
- Standard Webhooks signing & verification via Rust `auth_nz._core`
- JWKSVerifier, AuthNZClient, and FastAPI `require_auth` / `require_role` guards
"""

import os
from typing import Optional
import uuid

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from auth_nz import (
    AuthNZClient,
    AuthNZUserMixin,
    Base,
    CurrentUser,
    JWKSVerifier,
    PermissionDeniedException,
    RUST_CORE_AVAILABLE,
    has_role,
    has_workspace_role,
    register_exception_handlers,
    require_auth,
    require_role,
    require_workspace_role,
    sign_webhook,
    verify_webhook_signature,
)


def test_fail_closed_role_and_workspace_guards():
    assert has_role(["developer"], "viewer") is True
    assert has_role(["developer"], "admin") is False
    # Unknown required role MUST fail closed even for superadmin
    assert has_role(["superadmin"], "admn") is False
    assert has_role(["viewer"], "") is False
    # Unknown caller role MUST fail closed
    assert has_role(["guest"], "viewer") is False

    # Workspace role isolation
    claims = {
        "roles": ["viewer"],
        "workspace_id": "ws-alpha",
        "workspace_role": "admin",
    }
    assert has_role(claims["roles"], "admin") is False
    assert has_workspace_role(claims, "ws-alpha", "admin") is True
    assert has_workspace_role(claims, "ws-alpha", "editor") is True
    assert has_workspace_role(claims, "ws-beta", "viewer") is False
    assert has_workspace_role(claims, "ws-alpha", "admn") is False
    assert has_workspace_role(claims, "", "viewer") is False

    # Global superadmin overrides workspace check for non-empty workspace IDs
    super_claims = {"roles": ["superadmin"], "workspace_id": None, "workspace_role": None}
    assert has_workspace_role(super_claims, "ws-beta", "admin") is True
    assert has_workspace_role(super_claims, "", "admin") is False

    user = CurrentUser(id="u-1", roles=["viewer"], workspace_id="ws-alpha", workspace_role="editor")
    assert user.has_role("admin") is False
    assert user.has_role("admn") is False
    assert user.has_workspace_role("ws-alpha", "editor") is True
    assert user.has_workspace_role("ws-alpha", "admin") is False

    # Middleware builders fail fast on unknown required roles
    with pytest.raises(ValueError, match="Unknown required_role"):
        require_role(None, "admn")
    with pytest.raises(ValueError, match="Unknown workspace required_role"):
        require_workspace_role(None, "superadmin")


def test_linked_identity_user_mixin_and_rfc7807_handlers():
    class CustomHostUser(Base, AuthNZUserMixin):
        __tablename__ = "users_v2_test_host"
        stripe_customer_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    cols = set(CustomHostUser.__table__.columns.keys())
    for core_col in ("id", "username", "email", "hashed_password", "is_active", "roles", "metadata", "stripe_customer_id"):
        assert core_col in cols

    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/denied")
    async def denied():
        raise PermissionDeniedException("Insufficient clearance", required_role="admin")

    import asyncio

    async def _call():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            resp = await c.get("/denied")
            assert resp.status_code == 403
            body = resp.json()
            assert body["code"] == "PERMISSION_DENIED"
            assert body["required_role"] == "admin"

    asyncio.run(_call())


def test_standard_webhook_verification_rust_and_python():
    secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    msg_id = "msg_py_sdk_test"
    ts = 1700000000
    payload = '{"type":"user.created","data":{"id":"u-1"}}'

    if RUST_CORE_AVAILABLE:
        sig = sign_webhook(secret, msg_id, ts, payload)
        assert sig.startswith("v1,")
        assert verify_webhook_signature(secret, msg_id, ts, payload, sig, 300, ts + 5) is True
        assert verify_webhook_signature(secret, msg_id, ts, payload, sig, 300, ts + 500) is False
        assert verify_webhook_signature(secret, msg_id, ts, '{"tampered":1}', sig, 300, ts) is False


@pytest.mark.asyncio
async def test_wave4_python_sdk_https_jwks_throttle_iss_aud_and_replay_cache():
    import asyncio
    import base64
    import time

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    import jwt as pyjwt

    from auth_nz import WebhookReplayCache

    # 1. HTTPS enforced for non-loopback hosts unless allow_insecure_http=True
    with pytest.raises(ValueError, match="Insecure HTTP"):
        JWKSVerifier("http://auth.remote.example")
    with pytest.raises(ValueError, match="Insecure HTTP"):
        AuthNZClient("http://auth.remote.example")
    assert JWKSVerifier("http://auth.remote.example", allow_insecure_http=True).base_url == "http://auth.remote.example"
    assert JWKSVerifier("http://localhost:8000").base_url == "http://localhost:8000"

    # 2. introspect=True requires client
    with pytest.raises(ValueError, match="introspect=True"):
        require_auth(JWKSVerifier("https://auth.example.test"), client=None, introspect=True)

    # 3. Single-flight + unknown-kid cooldown + negative cache + iss/aud + required exp
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
    jwks_doc = {
        "keys": [
            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": x_b64}
        ]
    }
    fetch_count = 0

    async def fake_fetch(_url: str):
        nonlocal fetch_count
        fetch_count += 1
        await asyncio.sleep(0.02)
        return jwks_doc

    verifier = JWKSVerifier(
        "https://auth.example.test",
        issuer="https://auth.example.test",
        audience="https://svc-a.example.test",
        min_refresh_interval_seconds=60.0,
        fetcher=fake_fetch,
    )
    now = int(time.time())
    good_tok = pyjwt.encode(
        {
            "sub": "u-1",
            "jti": "j-1",
            "iat": now,
            "exp": now + 300,
            "type": "access",
            "iss": "https://auth.example.test",
            "aud": "https://svc-a.example.test",
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "k1"},
    )
    # 5 concurrent initial verifications coalesce into strictly 1 JWKS fetch
    results = await asyncio.gather(*(verifier.verify_access_token(good_tok) for _ in range(5)))
    assert len(results) == 5
    assert fetch_count == 1

    # Random unknown kids within cooldown MUST NOT trigger additional fetches
    for i in range(5):
        bad_kid_tok = pyjwt.encode(
            {"sub": "u-1", "jti": f"j-u-{i}", "iat": now, "exp": now + 300, "type": "access"},
            priv,
            algorithm="EdDSA",
            headers={"kid": f"random-attacker-kid-{i}"},
        )
        with pytest.raises(ValueError, match="not found in JWKS"):
            await verifier.verify_access_token(bad_kid_tok)
    assert fetch_count == 1

    # Wrong audience & missing exp MUST be rejected
    wrong_aud_tok = pyjwt.encode(
        {
            "sub": "u-1",
            "jti": "j-aud",
            "iat": now,
            "exp": now + 300,
            "type": "access",
            "iss": "https://auth.example.test",
            "aud": "https://svc-b.example.test",
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "k1"},
    )
    with pytest.raises(ValueError):
        await verifier.verify_access_token(wrong_aud_tok)

    no_exp_tok = pyjwt.encode(
        {
            "sub": "u-1",
            "jti": "j-noexp",
            "iat": now,
            "type": "access",
            "iss": "https://auth.example.test",
            "aud": "https://svc-a.example.test",
        },
        priv,
        algorithm="EdDSA",
        headers={"kid": "k1"},
    )
    with pytest.raises(Exception):
        await verifier.verify_access_token(no_exp_tok)

    # 4. Webhook replay cache blocks duplicate delivery and tolerance<=0 defaults to 300s
    secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    ts = 1700000000
    payload = '{"event":"ok"}'
    import hashlib
    import hmac

    raw_key = base64.b64decode(secret[6:])
    sig = "v1," + base64.b64encode(
        hmac.new(raw_key, f"msg_replay_1.{ts}.{payload}".encode(), hashlib.sha256).digest()
    ).decode()
    replay_cache = WebhookReplayCache()
    assert verify_webhook_signature(secret, "msg_replay_1", ts, payload, sig, 300, ts + 5, replay_cache=replay_cache) is True
    assert verify_webhook_signature(secret, "msg_replay_1", ts, payload, sig, 300, ts + 6, replay_cache=replay_cache) is False
    # tolerance_secs=0 defaults to 300s (never disables replay window)
    assert verify_webhook_signature(secret, "msg_replay_old", ts, payload, sig, 0, ts + 999) is False


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AUTHNZ_BASE_URL"),
    reason="Set AUTHNZ_BASE_URL to run live Python v2.0 SDK tests against Rust server.",
)
async def test_python_v2_remote_guards_against_live_rust_server():
    base_url = os.environ["AUTHNZ_BASE_URL"]
    suffix = uuid.uuid4().hex[:8]
    email = f"py_sdk_{suffix}@example.com"
    password = "PySdkPassword!2026"

    async with httpx.AsyncClient(base_url=base_url) as client:
        reg = await client.post(
            "/auth/register",
            json={"username": f"py_{suffix}", "email": email, "password": password},
        )
        assert reg.status_code == 201
        login = await client.post("/auth/login", json={"identifier": email, "password": password})
        assert login.status_code == 200
        access_token = login.json()["access_token"]
        user_id = login.json()["user_id"]

    verifier = JWKSVerifier(base_url)
    sdk_client = AuthNZClient(base_url)

    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/protected")
    async def protected(claims=Depends(require_auth(verifier, sdk_client))):
        return {"sub": claims["sub"]}

    @app.get("/admin-only")
    async def admin_only(claims=Depends(require_role(verifier, "admin", sdk_client))):
        return {"sub": claims["sub"]}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as app_client:
        r_unauth = await app_client.get("/protected")
        assert r_unauth.status_code == 401

        r_ok = await app_client.get(
            "/protected", headers={"Authorization": f"Bearer {access_token}"}
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["sub"] == user_id

        r_forbid = await app_client.get(
            "/admin-only", headers={"Authorization": f"Bearer {access_token}"}
        )
        assert r_forbid.status_code == 403
