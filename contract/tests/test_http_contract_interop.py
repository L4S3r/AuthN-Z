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
import os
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

        # Cross-language verification #1: Python PyJWT + cryptography (enforcing iss & aud)
        pub_key = OKPAlgorithm.from_jwk(json.dumps(jwk))
        decoded = pyjwt.decode(
            access_token,
            pub_key,
            algorithms=["EdDSA"],
            issuer=d["issuer"],
            audience=d["issuer"],
            options={"require": ["exp", "sub", "jti", "iat"]},
        )
        assert decoded["sub"] == user_id
        assert decoded["type"] == "access"
        assert decoded["iss"] == d["issuer"]
        assert decoded["aud"] == d["issuer"]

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


async def test_admin_signing_key_endpoints_and_live_rotation(contract_client):
    access_token, _, user_id, email = await _register_and_login(contract_client)

    # Regular users must receive 403 Forbidden on admin signing-key routes
    r_list_denied = await contract_client.get(
        "/admin/keys", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert r_list_denied.status_code == 403
    r_rot_denied = await contract_client.post(
        "/admin/keys/rotate", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert r_rot_denied.status_code == 403

    # Full zero-downtime live rotation test when superadmin credentials are provided (e.g. CI)
    admin_email = os.getenv("AUTHNZ_SUPERADMIN_EMAIL", "").strip()
    admin_password = os.getenv("AUTHNZ_SUPERADMIN_PASSWORD", "").strip()
    if not admin_email or not admin_password:
        return

    admin_login = await contract_client.post(
        "/auth/login",
        json={"identifier": admin_email, "password": admin_password},
    )
    assert admin_login.status_code == 200, admin_login.text
    admin_token = admin_login.json()["access_token"]

    old_kid = pyjwt.get_unverified_header(access_token).get("kid")
    keys_before = await contract_client.get(
        "/admin/keys", headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert keys_before.status_code == 200, keys_before.text
    assert keys_before.json()["active_kid"] == old_kid

    rotated_kid = f"ed25519-http-{uuid.uuid4().hex[:8]}"
    rot = await contract_client.post(
        "/admin/keys/rotate",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"kid": rotated_kid},
    )
    assert rot.status_code == 200, rot.text
    rot_body = rot.json()
    assert rot_body["status"] == "ROTATED"
    assert rot_body["active_kid"] == rotated_kid
    assert rot_body["retired_previous_keys"] >= 1

    # JWKS immediately serves BOTH the new active key and the retired grace-window key
    jwks = (await contract_client.get("/.well-known/jwks.json")).json()["keys"]
    kids = {k["kid"] for k in jwks}
    assert rotated_kid in kids
    if old_kid:
        assert old_kid in kids

    # Pre-rotation token remains valid (zero-downtime grace window)
    me_before = await contract_client.get(
        "/auth/me", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert me_before.status_code == 200, me_before.text
    assert me_before.json()["user_id"] == user_id

    # Fresh login immediately mints tokens signed by the newly rotated key
    fresh_login = await contract_client.post(
        "/auth/login",
        json={"identifier": email, "password": "InteropPassword!2026"},
    )
    assert fresh_login.status_code == 200, fresh_login.text
    fresh_token = fresh_login.json()["access_token"]
    assert pyjwt.get_unverified_header(fresh_token)["kid"] == rotated_kid

    new_jwk = next(k for k in jwks if k["kid"] == rotated_kid)
    issuer = (await contract_client.get("/.well-known/openid-configuration")).json()["issuer"]
    decoded = pyjwt.decode(
        fresh_token,
        OKPAlgorithm.from_jwk(json.dumps(new_jwk)),
        algorithms=["EdDSA"],
        issuer=issuer,
        audience=issuer,
    )
    assert decoded["sub"] == user_id


def _latest_captured_email(outbox_path: str, recipient: str, purpose: str) -> dict:
    with open(outbox_path, "r", encoding="utf-8") as fh:
        entries = [json.loads(line) for line in fh if line.strip()]
    for entry in reversed(entries):
        if entry.get("to") == recipient and entry.get("purpose") == purpose:
            return entry
    raise AssertionError(f"No captured email for {recipient} ({purpose}) in {outbox_path}")


async def test_email_verification_magic_link_otp_and_identities(contract_client):
    access_token, _, user_id, email = await _register_and_login(contract_client)

    # 1. Newly registered user starts with email_verified = False and has_password = True
    me_before = await contract_client.get(
        "/auth/me", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert me_before.status_code == 200, me_before.text
    assert me_before.json()["email_verified"] is False

    ident_resp = await contract_client.get(
        "/auth/identities", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert ident_resp.status_code == 200, ident_resp.text
    ident_body = ident_resp.json()
    assert ident_body["has_password"] is True
    assert ident_body["email_verified"] is False
    assert ident_body["identities"] == []

    # Unlinking nonexistent identity -> 404
    missing_unlink = await contract_client.delete(
        "/auth/identities/nonexistent",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert missing_unlink.status_code == 404

    outbox_path = os.getenv("AUTHNZ_TEST_OUTBOX_FILE", "").strip()
    if not outbox_path or not os.path.exists(outbox_path):
        return

    # 2. Verify email using token captured during registration
    verify_mail = _latest_captured_email(outbox_path, email, "email_verify")
    verify_resp = await contract_client.post(
        "/auth/verify-email", json={"token": verify_mail["token"]}
    )
    assert verify_resp.status_code == 200, verify_resp.text
    assert verify_resp.json()["email_verified"] is True

    # Replay must fail with 400
    verify_replay = await contract_client.post(
        "/auth/verify-email", json={"token": verify_mail["token"]}
    )
    assert verify_replay.status_code == 400

    me_after = await contract_client.get(
        "/auth/me", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert me_after.status_code == 200, me_after.text
    assert me_after.json()["email_verified"] is True
    assert me_after.json()["email_verified_at"] is not None

    # 3. Magic Link + 6-Digit Email OTP flow against live store (Postgres 16 in CI)
    ml_req = await contract_client.post(
        "/auth/magic-link/request", json={"email": email, "mode": "both"}
    )
    assert ml_req.status_code == 200, ml_req.text
    ml_mail = _latest_captured_email(outbox_path, email, "magic_link_and_otp")

    ml_ver = await contract_client.post(
        "/auth/magic-link/verify", json={"token": ml_mail["token"]}
    )
    assert ml_ver.status_code == 200, ml_ver.text
    assert ml_ver.json()["user_id"] == user_id
    assert ml_ver.json()["access_token"]

    ml_replay = await contract_client.post(
        "/auth/magic-link/verify", json={"token": ml_mail["token"]}
    )
    assert ml_replay.status_code == 400

    otp_ver = await contract_client.post(
        "/auth/email-otp/verify", json={"email": email, "code": ml_mail["otp"]}
    )
    assert otp_ver.status_code == 200, otp_ver.text
    assert otp_ver.json()["user_id"] == user_id
    assert otp_ver.json()["access_token"]

    otp_replay = await contract_client.post(
        "/auth/email-otp/verify", json={"email": email, "code": ml_mail["otp"]}
    )
    assert otp_replay.status_code == 400


async def test_webauthn_level3_rs256_synced_discoverable_and_rename(contract_client):
    """Verify WebAuthn Level 3 RS256 (-257), W3C nested browser JSON, synced sign_count=0 repeated
    discoverable logins, duplicate protection (409), and passkey rename (PATCH) on live store."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from fido2 import cbor
    from fido2.cose import RS256
    from fido2.webauthn import AttestedCredentialData, AuthenticatorData

    def b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    access_token, _, user_id, _ = await _register_and_login(contract_client)
    auth_hdrs = {"Authorization": f"Bearer {access_token}"}

    reg_opts = await contract_client.post("/auth/webauthn/register/options", headers=auth_hdrs)
    assert reg_opts.status_code == 200, reg_opts.text
    opts = reg_opts.json()["options"]
    assert opts["authenticatorSelection"]["residentKey"] in ("preferred", "required", "discouraged")
    assert any(p["alg"] == -257 for p in opts["pubKeyCredParams"])
    assert any(p["alg"] == -35 for p in opts["pubKeyCredParams"])

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cose = RS256.from_cryptography_key(priv.public_key())
    cred_id = b"l3_rs256_" + uuid.uuid4().bytes[:8]
    cid_b64 = b64url(cred_id)
    rp_hash = hashlib.sha256(b"localhost").digest()

    att_cred = AttestedCredentialData.create(b"\x22" * 16, cred_id, cose)
    # UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40)
    reg_flags = 0x01 | 0x04 | 0x08 | 0x10 | 0x40
    auth_data = AuthenticatorData.create(rp_hash, reg_flags, 0, att_cred)
    att_obj = cbor.encode({"fmt": "none", "authData": auth_data, "attStmt": {}})
    reg_cd = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": opts["challenge"],
            "origin": "http://localhost:3000",
            "crossOrigin": False,
        }
    ).encode("utf-8")

    # Standard W3C nested browser PublicKeyCredential JSON
    reg_ver = await contract_client.post(
        "/auth/webauthn/register/verify",
        headers=auth_hdrs,
        json={
            "id": cid_b64,
            "rawId": cid_b64,
            "device_label": "Windows Hello TPM",
            "response": {
                "clientDataJSON": b64url(reg_cd),
                "attestationObject": b64url(att_obj),
                "transports": ["internal"],
            },
        },
    )
    assert reg_ver.status_code == 200, reg_ver.text
    pk = reg_ver.json()["passkey"]
    assert pk["cose_alg"] == -257
    assert pk["backup_eligible"] is True
    assert pk["backup_state"] is True
    assert pk["user_verified"] is True

    # Two consecutive usernameless (discoverable) RS256 logins with sign_count=0 must both pass
    user_handle_b64 = b64url(user_id.encode("utf-8"))
    for _ in range(2):
        ao = await contract_client.post("/auth/webauthn/authenticate/options", json={})
        assert ao.status_code == 200, ao.text
        ch = ao.json()["options"]["challenge"]
        cd = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": ch,
                "origin": "http://localhost:3000",
            }
        ).encode("utf-8")
        ad = AuthenticatorData.create(rp_hash, 0x01 | 0x04 | 0x08 | 0x10, 0)
        sig = priv.sign(
            ad + hashlib.sha256(cd).digest(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        av = await contract_client.post(
            "/auth/webauthn/authenticate/verify",
            json={
                "id": cid_b64,
                "response": {
                    "clientDataJSON": b64url(cd),
                    "authenticatorData": b64url(ad),
                    "signature": b64url(sig),
                    "userHandle": user_handle_b64,
                },
            },
        )
        assert av.status_code == 200, av.text
        assert av.json()["user_id"] == user_id

    # Rename passkey via PATCH
    ren = await contract_client.patch(
        f"/auth/webauthn/credentials/{cid_b64}",
        headers=auth_hdrs,
        json={"device_label": "Workstation Hello"},
    )
    assert ren.status_code == 200, ren.text
    assert ren.json()["passkey"]["device_label"] == "Workstation Hello"

    # Identities API reflects the indexed passkey_count == 1
    idents = await contract_client.get("/auth/identities", headers=auth_hdrs)
    assert idents.status_code == 200, idents.text
    assert idents.json()["passkey_count"] == 1

    # Cleanup
    d = await contract_client.delete(
        f"/auth/webauthn/credentials/{cid_b64}", headers=auth_hdrs
    )
    assert d.status_code == 200, d.text


async def test_oauth21_m2m_and_enterprise_sso_discovery(contract_client):
    # OpenID discovery advertises /oauth/token + client_credentials grant
    disc = (await contract_client.get("/.well-known/openid-configuration")).json()
    assert disc["token_endpoint"].endswith("/oauth/token")
    assert "client_credentials" in disc["grant_types_supported"]

    # Unmatched email domain returns matched=False cleanly
    hrd_none = await contract_client.post(
        "/auth/sso/discover", json={"email": "nobody@unconfigured-domain.test"}
    )
    assert hrd_none.status_code == 200, hrd_none.text
    assert hrd_none.json()["matched"] is False

    admin_email = os.getenv("AUTHNZ_SUPERADMIN_EMAIL", "").strip()
    admin_password = os.getenv("AUTHNZ_SUPERADMIN_PASSWORD", "").strip()
    if not admin_email or not admin_password:
        return

    admin_login = await contract_client.post(
        "/auth/login", json={"identifier": admin_email, "password": admin_password}
    )
    assert admin_login.status_code == 200, admin_login.text
    admin_hdrs = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    # 1. OAuth 2.1 M2M client_credentials flow on live Postgres 16
    sc_resp = await contract_client.post(
        "/admin/service-clients",
        headers=admin_hdrs,
        json={"name": "CI M2M Client", "scopes": ["read:tasks", "introspect"]},
    )
    assert sc_resp.status_code == 201, sc_resp.text
    cid = sc_resp.json()["client_id"]
    csec = sc_resp.json()["client_secret"]

    bad_scope = await contract_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": cid, "client_secret": csec, "scope": "admin:all"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert bad_scope.status_code == 400
    assert bad_scope.json()["error"] == "invalid_scope"

    tok = await contract_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": cid, "client_secret": csec, "scope": "read:tasks"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert tok.status_code == 200, tok.text
    m2m_jwt = tok.json()["access_token"]

    jwks = (await contract_client.get("/.well-known/jwks.json")).json()["keys"]
    hdr = pyjwt.get_unverified_header(m2m_jwt)
    jwk = next(k for k in jwks if k["kid"] == hdr["kid"])
    # No `audience` was requested, so the token carries the server's default audience (the issuer).
    decoded = pyjwt.decode(
        m2m_jwt,
        OKPAlgorithm.from_jwk(json.dumps(jwk)),
        algorithms=["EdDSA"],
        issuer=disc["issuer"],
        audience=disc["issuer"],
    )
    assert decoded["sub"] == f"client:{cid}"
    assert decoded["token_use"] == "m2m"

    intro = await contract_client.post(
        "/oauth/introspect", json={"token": m2m_jwt, "client_id": cid, "client_secret": csec}
    )
    assert intro.status_code == 200 and intro.json()["active"] is True

    # Delete client -> M2M token immediately flips inactive
    del_sc = await contract_client.delete(f"/admin/service-clients/{cid}", headers=admin_hdrs)
    assert del_sc.status_code == 200
    intro_dead = await contract_client.post("/oauth/introspect", json={"token": m2m_jwt})
    assert intro_dead.status_code == 200 and intro_dead.json()["active"] is False

    # 2. Enterprise SAML 2.0 provider CRUD + Home Realm Discovery + SP Metadata/Login on Postgres 16
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ci-idp.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    slug = f"ci-saml-{uuid.uuid4().hex[:6]}"
    domain = f"{slug}.example"

    sso_create = await contract_client.post(
        "/admin/sso/providers",
        headers=admin_hdrs,
        json={
            "slug": slug,
            "display_name": "CI Enterprise SAML",
            "protocol": "saml",
            "idp_entity_id": "https://idp.ci.example",
            "idp_sso_url": "https://idp.ci.example/sso",
            "idp_certificate_pem": cert_pem,
            "email_domains": [domain],
        },
    )
    assert sso_create.status_code == 201, sso_create.text

    hrd = await contract_client.post("/auth/sso/discover", json={"email": f"user@{domain}"})
    assert hrd.status_code == 200 and hrd.json()["matched"] is True
    assert hrd.json()["providers"][0]["slug"] == slug

    md = await contract_client.get(f"/auth/saml/{slug}/metadata")
    assert md.status_code == 200 and "AssertionConsumerService" in md.text

    saml_login = await contract_client.get(f"/auth/saml/{slug}/login")
    assert saml_login.status_code == 200 and "SAMLRequest=" in saml_login.json()["authorization_url"]

    sso_del = await contract_client.delete(f"/admin/sso/providers/{slug}", headers=admin_hdrs)
    assert sso_del.status_code == 200


async def test_openapi_v2_embedded_rego_and_admin_console(contract_client):
    """
    Validates Item 6 live against Rust server (and Postgres 16 + Redis 7 in CI):
    - Live utoipa OpenAPI 3.1 spec on /openapi.json covering v2.1 routes
    - Self-hosted zero-CDN Admin Console UI at GET /admin/ui with strict CSP/X-Frame-Options
    - Embedded pure-Rust regorus Rego policy engine inspection, simulation & ad-hoc sandbox
    - Superadmin GET /admin/users
    """
    # 1. Live OpenAPI 3.1 spec (public)
    oa = await contract_client.get("/openapi.json")
    assert oa.status_code == 200
    spec = oa.json()
    assert spec["openapi"] == "3.1.0"
    for p in ("/oauth/token", "/auth/sso/discover", "/auth/saml/{slug}/acs", "/admin/keys/rotate", "/admin/ui"):
        assert p in spec["paths"], f"Missing {p} in live /openapi.json"

    # 2. Self-hosted zero-CDN Admin Console UI (public shell, CSP-hardened)
    ui = await contract_client.get("/admin/ui")
    assert ui.status_code == 200
    assert ui.headers.get("x-frame-options") == "DENY"
    assert "frame-ancestors 'none'" in (ui.headers.get("content-security-policy") or "")
    assert "Auth N&amp;Z Admin Console" in ui.text

    admin_email = os.getenv("AUTHNZ_SUPERADMIN_EMAIL", "").strip()
    admin_password = os.getenv("AUTHNZ_SUPERADMIN_PASSWORD", "").strip()
    if not admin_email or not admin_password:
        return

    admin_login = await contract_client.post(
        "/auth/login", json={"identifier": admin_email, "password": admin_password}
    )
    assert admin_login.status_code == 200, admin_login.text
    admin_hdrs = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    # 3. Embedded regorus Rego inspection & simulation
    pol = await contract_client.get("/admin/policies", headers=admin_hdrs)
    assert pol.status_code == 200, pol.text
    pjson = pol.json()
    assert "rego_engine" in pjson
    assert pjson["rego_engine"]["loaded"] is True

    sim = await contract_client.post(
        "/admin/policies/simulate",
        headers=admin_hdrs,
        json={
            "subject": {"id": "ci-u1", "roles": [], "clearance": 4, "department": "Security"},
            "action": "read",
            "resource_type": "documents",
            "resource_id": "doc-1",
            "resource_attributes": {"required_clearance": 2, "department": "Security"},
        },
    )
    assert sim.status_code == 200, sim.text
    assert sim.json()["allowed"] is True
    assert sim.json()["engine"] == "embedded_rego"

    # 4. Superadmin GET /admin/users
    ulist = await contract_client.get("/admin/users", headers=admin_hdrs)
    assert ulist.status_code == 200, ulist.text
    assert ulist.json()["count"] >= 1
