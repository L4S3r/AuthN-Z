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
    JWKSVerifier,
    PermissionDeniedException,
    RUST_CORE_AVAILABLE,
    register_exception_handlers,
    require_auth,
    require_role,
    sign_webhook,
    verify_webhook_signature,
)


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
