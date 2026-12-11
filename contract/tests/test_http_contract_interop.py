"""
Phase 4 language-agnostic interop contract tests:
- OIDC Discovery (`/.well-known/openid-configuration`) & JWKS (`/.well-known/jwks.json`)
- Cross-language EdDSA JWT verification (Rust -> Python PyJWT/cryptography & Node.js native crypto)
- RFC 7662 Token Introspection (`POST /oauth/introspect` in JSON and form-urlencoded)
- Reverse-Proxy Forward-Auth (`GET /authz/forward` with `policies/routes.yaml` rules)
- Language-neutral Authorization API (`POST /authz/check` & `POST /authz/check/batch`)
- OpenAPI schema (`GET /openapi.json`) & Swagger UI (`GET /docs`)
"""

import json
import shutil
import subprocess
import uuid

import jwt as pyjwt
from jwt.algorithms import OKPAlgorithm


async def _register_and_login(client):
    suffix = uuid.uuid4().hex[:8]
    username = f"interop_{suffix}"
    email = f"{username}@example.com"
    password = "InteropPassword!2026"

    reg = await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg.status_code == 201, reg.text

    login = await client.post(
        "/auth/login",
        json={"identifier": email, "password": password},
    )
    assert login.status_code == 200, login.text
    body = login.json()
    return body["access_token"], body["refresh_token"], body["user_id"], email


async def test_openid_discovery_jwks_and_cross_language_eddsa(contract_client):
    disc = await contract_client.get("/.well-known/openid-configuration")
    assert disc.status_code == 200
    d = disc.json()
    assert d["jwks_uri"].endswith("/.well-known/jwks.json")
    assert d["introspection_endpoint"].endswith("/oauth/introspect")
    assert "EdDSA" in d["id_token_signing_alg_values_supported"]

    jwks_resp = await contract_client.get("/.well-known/jwks.json")
    assert jwks_resp.status_code == 200
    jwks = jwks_resp.json()
    assert "keys" in jwks and isinstance(jwks["keys"], list)

    access_token, _, user_id, _ = await _register_and_login(contract_client)
    header = pyjwt.get_unverified_header(access_token)

    if header.get("alg") == "EdDSA":
        assert len(jwks["keys"]) >= 1
        matching = [k for k in jwks["keys"] if k["kid"] == header["kid"]]
        assert len(matching) == 1
        jwk = matching[0]
        assert jwk["kty"] == "OKP"
        assert jwk["crv"] == "Ed25519"
        assert jwk["alg"] == "EdDSA"

        # Cross-language verification #1: Python PyJWT + cryptography
        pub_key = OKPAlgorithm.from_jwk(json.dumps(jwk))
        decoded = pyjwt.decode(access_token, pub_key, algorithms=["EdDSA"])
        assert decoded["sub"] == user_id
        assert decoded["type"] == "access"

        # Cross-language verification #2: Node.js native crypto Ed25519 JWK verify
        if shutil.which("node"):
            js = (
                "const crypto = require('node:crypto');"
                "const [token, jwkRaw] = process.argv.slice(1);"
                "const [h, p, s] = token.split('.');"
                "const key = crypto.createPublicKey({ key: JSON.parse(jwkRaw), format: 'jwk' });"
                "const ok = crypto.verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s, 'base64url'));"
                "if (!ok) process.exit(2);"
                "const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));"
                "console.log(claims.sub);"
            )
            proc = subprocess.run(
                ["node", "-e", js, access_token, json.dumps(jwk)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"Node EdDSA verification failed: {proc.stderr}"
            assert proc.stdout.strip() == user_id


async def test_introspect_forward_auth_and_authz_api(contract_client):
    access_token, refresh_token, user_id, email = await _register_and_login(contract_client)

    # 1. RFC 7662 JSON introspect -> active
    r_json = await contract_client.post("/oauth/introspect", json={"token": access_token})
    assert r_json.status_code == 200
    assert r_json.json()["active"] is True
    assert r_json.json()["sub"] == user_id

    # 2. RFC 7662 application/x-www-form-urlencoded introspect -> active
    r_form = await contract_client.post(
        "/oauth/introspect",
        data={"token": access_token},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r_form.status_code == 200
    assert r_form.json()["active"] is True

    # 3. Forward-auth: public route (policies/routes.yaml) succeeds anonymously (no cookies/Bearer)
    contract_client.cookies.clear()
    r_pub = await contract_client.get(
        "/authz/forward",
        headers={
            "X-Forwarded-Method": "GET",
            "X-Forwarded-Uri": "/public/assets/logo.svg",
        },
    )
    assert r_pub.status_code == 200

    # 4. Forward-auth: protected route without token or cookie -> 401 RFC 7807
    r_unauth = await contract_client.get(
        "/authz/forward",
        headers={"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/tasks"},
    )
    assert r_unauth.status_code == 401
    assert r_unauth.json()["code"] == "UNAUTHORIZED"

    # 5. Forward-auth: valid token -> 200 + trusted identity headers
    r_ok = await contract_client.get(
        "/authz/forward",
        headers={
            "Authorization": f"Bearer {access_token}",
            "X-Forwarded-Method": "GET",
            "X-Forwarded-Uri": "/api/tasks",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.headers["x-auth-user-id"] == user_id
    assert r_ok.headers["x-auth-email"] == email

    # 6. Forward-auth: admin route via policies/routes.yaml -> 403 for regular user
    r_admin_denied = await contract_client.get(
        "/authz/forward",
        headers={
            "Authorization": f"Bearer {access_token}",
            "X-Forwarded-Method": "GET",
            "X-Forwarded-Uri": "/api/admin/settings",
        },
    )
    assert r_admin_denied.status_code == 403
    assert r_admin_denied.json()["code"] == "FORBIDDEN"

    # 7. Authorization check API (single + batch)
    chk_deny = await contract_client.post(
        "/authz/check",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "action": "delete",
            "resource_type": "documents",
            "resource_id": "doc-1",
            "resource_attributes": {"required_clearance": 5, "department": "Engineering"},
        },
    )
    assert chk_deny.status_code == 200
    assert chk_deny.json()["allowed"] is False

    chk_allow = await contract_client.post(
        "/authz/check",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "action": "read",
            "resource_type": "documents",
            "resource_id": "doc-2",
            "resource_attributes": {"is_public": True},
        },
    )
    assert chk_allow.status_code == 200
    assert chk_allow.json()["allowed"] is True

    batch = await contract_client.post(
        "/authz/check/batch",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "checks": [
                {"action": "read", "resource_type": "tasks", "resource_id": "t-1"},
                {"action": "delete", "resource_type": "workspaces", "resource_id": "ws-1"},
            ]
        },
    )
    assert batch.status_code == 200
    results = batch.json()["results"]
    assert len(results) == 2
    assert results[1]["allowed"] is False

    # 8. Logout revokes token -> introspection immediately flips to active=False
    await contract_client.post(
        "/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"refresh_token": refresh_token},
    )
    r_revoked = await contract_client.post("/oauth/introspect", json={"token": access_token})
    assert r_revoked.status_code == 200
    assert r_revoked.json()["active"] is False

    # 9. OpenAPI JSON + Swagger Docs
    oa = await contract_client.get("/openapi.json")
    assert oa.status_code == 200
    assert "paths" in oa.json()
    docs = await contract_client.get("/docs")
    assert docs.status_code == 200
    assert "SwaggerUIBundle" in docs.text
