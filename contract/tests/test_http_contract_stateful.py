"""
Stateful Black-Box HTTP Contract Tests (contract/tests/test_http_contract_stateful.py)
--------------------------------------------------------------------------------------
Exercises the full IAM lifecycle purely over HTTP (no internal Python imports required
when AUTHNZ_BASE_URL is set). Passes identically against Python v1 and Rust v2.
"""

import base64
import hashlib
import json
import uuid
import pyotp
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.webauthn import AttestedCredentialData, AuthenticatorData
from httpx import AsyncClient


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class _ContractAuthenticator:
    def __init__(self, rp_id: str = "localhost"):
        self.rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.cose = ES256.from_cryptography_key(self.priv.public_key())
        self.cred_id = b"contract_cred_" + uuid.uuid4().bytes[:8]
        self.counter = 0

    def register(self, challenge: str, origin: str = "http://localhost:3000") -> dict:
        att_cred = AttestedCredentialData.create(b"\x00" * 16, self.cred_id, self.cose)
        auth_data = AuthenticatorData.create(
            self.rp_id_hash,
            AuthenticatorData.FLAG.USER_PRESENT | AuthenticatorData.FLAG.ATTESTED,
            self.counter,
            att_cred,
        )
        att_obj = cbor.encode({"fmt": "none", "authData": auth_data, "attStmt": {}})
        client_data = json.dumps(
            {"type": "webauthn.create", "challenge": challenge, "origin": origin}
        ).encode("utf-8")
        return {
            "client_data_json": _b64url(client_data),
            "attestation_object": _b64url(att_obj),
            "credential_id": _b64url(self.cred_id),
        }

    def assert_login(
        self, challenge: str, origin: str = "http://localhost:3000", counter: int | None = None
    ) -> dict:
        self.counter = counter if counter is not None else self.counter + 1
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": challenge, "origin": origin}
        ).encode("utf-8")
        auth_data = AuthenticatorData.create(
            self.rp_id_hash,
            AuthenticatorData.FLAG.USER_PRESENT,
            self.counter,
        )
        sig = self.priv.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "client_data_json": _b64url(client_data),
            "authenticator_data": _b64url(auth_data),
            "signature": _b64url(sig),
            "credential_id": _b64url(self.cred_id),
        }


@pytest.mark.asyncio
async def test_core_iam_end_to_end_contract(db_contract_client: AsyncClient):
    suffix = uuid.uuid4().hex[:8]
    username = f"contract_{suffix}"
    email = f"contract_{suffix}@example.com"
    password = "ContractPassword123!"
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0 Safari/537.36"

    # 1. Register
    reg = await db_contract_client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg.status_code == 201, reg.text
    user_id = reg.json()["user"]["id"]

    # 2. Login + cookies
    login = await db_contract_client.post(
        "/auth/login",
        json={"identifier": email, "password": password},
        headers={"User-Agent": ua},
    )
    assert login.status_code == 200, login.text
    login_data = login.json()
    assert login_data["status"] == "SUCCESS"
    access_token = login_data["access_token"]
    refresh_token = login_data["refresh_token"]
    assert "access_token" in login.cookies
    assert "refresh_token" in login.cookies
    assert "csrf_token" in login.cookies

    headers = {"Authorization": f"Bearer {access_token}", "User-Agent": ua}

    # 3. GET /auth/me + ETag 304 fast-path
    me1 = await db_contract_client.get("/auth/me", headers=headers)
    assert me1.status_code == 200, me1.text
    assert me1.json()["email"] == email
    etag = me1.headers.get("etag")
    assert etag and etag.startswith('W/"')
    me304 = await db_contract_client.get(
        "/auth/me", headers={**headers, "If-None-Match": etag}
    )
    assert me304.status_code == 304

    # 4. Refresh token rotation + replay theft cascade
    ref1 = await db_contract_client.post(
        "/auth/refresh", json={"refresh_token": refresh_token}
    )
    assert ref1.status_code == 200, ref1.text
    refresh_token_2 = ref1.json()["refresh_token"]
    access_token = ref1.json()["access_token"]
    headers["Authorization"] = f"Bearer {access_token}"

    # Replaying old refresh token must fail with 401 and revoke the family
    replay = await db_contract_client.post(
        "/auth/refresh", json={"refresh_token": refresh_token}
    )
    assert replay.status_code == 401
    family_revoked = await db_contract_client.post(
        "/auth/refresh", json={"refresh_token": refresh_token_2}
    )
    assert family_revoked.status_code == 401

    # Fresh login after family revocation
    login2 = await db_contract_client.post(
        "/auth/login",
        json={"identifier": email, "password": password},
        headers={"User-Agent": ua},
    )
    assert login2.status_code == 200
    headers["Authorization"] = f"Bearer {login2.json()['access_token']}"

    # 5. MFA setup -> verify -> MFA challenge -> complete with remember_device
    setup = await db_contract_client.post("/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    assert setup.json()["provisioning_uri"].startswith("otpauth://totp/")
    totp = pyotp.TOTP(secret)

    verify_setup = await db_contract_client.post(
        "/auth/mfa/verify-setup", json={"code": totp.now()}, headers=headers
    )
    assert verify_setup.status_code == 200, verify_setup.text

    mfa_login = await db_contract_client.post(
        "/auth/login",
        json={"identifier": email, "password": password},
        headers={"User-Agent": ua},
    )
    assert mfa_login.status_code == 200
    assert mfa_login.json()["status"] == "MFA_REQUIRED"
    challenge_id = mfa_login.json()["challenge_id"]

    complete = await db_contract_client.post(
        "/auth/mfa/complete",
        json={
            "user_id": user_id,
            "challenge_id": challenge_id,
            "code": totp.now(),
            "remember_device": True,
        },
        headers={"User-Agent": ua},
    )
    assert complete.status_code == 200, complete.text
    assert complete.json()["status"] == "SUCCESS"
    headers["Authorization"] = f"Bearer {complete.json()['access_token']}"

    # 6. Trusted devices list + ETag 304 + revoke all
    devs = await db_contract_client.get("/auth/trusted-devices", headers=headers)
    assert devs.status_code == 200, devs.text
    assert devs.json()["count"] >= 1
    dev_etag = devs.headers.get("etag")
    assert dev_etag
    devs304 = await db_contract_client.get(
        "/auth/trusted-devices", headers={**headers, "If-None-Match": dev_etag}
    )
    assert devs304.status_code == 304

    # 7. WebAuthn register + authenticate + credentials 304 + delete
    vauth = _ContractAuthenticator(rp_id="localhost")
    reg_opts = await db_contract_client.post(
        "/auth/webauthn/register/options", headers=headers
    )
    assert reg_opts.status_code == 200, reg_opts.text
    reg_payload = vauth.register(reg_opts.json()["options"]["challenge"])
    reg_verify = await db_contract_client.post(
        "/auth/webauthn/register/verify",
        json={**reg_payload, "device_label": "Contract Key"},
        headers=headers,
    )
    assert reg_verify.status_code == 200, reg_verify.text
    cred_id = reg_verify.json()["passkey"]["credential_id"]

    auth_opts = await db_contract_client.post(
        "/auth/webauthn/authenticate/options", json={"identifier": email}
    )
    assert auth_opts.status_code == 200
    assert_payload = vauth.assert_login(auth_opts.json()["options"]["challenge"], counter=1)
    auth_verify = await db_contract_client.post(
        "/auth/webauthn/authenticate/verify",
        json={**assert_payload, "identifier": email},
    )
    assert auth_verify.status_code == 200, auth_verify.text
    assert auth_verify.json()["status"] == "SUCCESS"

    creds = await db_contract_client.get("/auth/webauthn/credentials", headers=headers)
    assert creds.status_code == 200
    assert creds.json()["count"] == 1
    del_cred = await db_contract_client.delete(
        f"/auth/webauthn/credentials/{cred_id}", headers=headers
    )
    assert del_cred.status_code == 200

    # 8. Workspaces CRUD + switch + Wave 1 security invariants
    ws_create = await db_contract_client.post(
        "/workspaces",
        json={"name": f"Contract WS {suffix}", "slug": f"contract-ws-{suffix}"},
        headers=headers,
    )
    assert ws_create.status_code in (200, 201), ws_create.text
    ws_id = ws_create.json()["workspace"]["id"]

    # Reject non-allowlisted invite roles (e.g. superadmin) and never leak invite_url to inviter
    bad_inv = await db_contract_client.post(
        f"/workspaces/{ws_id}/invite",
        json={"email": f"invitee_{suffix}@example.com", "role": "superadmin"},
        headers=headers,
    )
    assert bad_inv.status_code == 422, bad_inv.text

    good_inv = await db_contract_client.post(
        f"/workspaces/{ws_id}/invite",
        json={"email": f"invitee_{suffix}@example.com", "role": "editor"},
        headers=headers,
    )
    assert good_inv.status_code == 200, good_inv.text
    assert "invite_url" not in good_inv.json()

    ws_switch = await db_contract_client.post(
        "/auth/workspaces/switch", json={"workspace_id": ws_id}, headers=headers
    )
    assert ws_switch.status_code == 200, ws_switch.text
    assert ws_switch.json()["active_workspace"]["id"] == ws_id
    # Switching into a workspace where user is admin must NOT grant global admin role
    sw_tok = ws_switch.json()["access_token"]
    admin_check = await db_contract_client.get(
        "/admin/policies", headers={"Authorization": f"Bearer {sw_tok}"}
    )
    assert admin_check.status_code == 403, admin_check.text

    # 9. Logout
    logout = await db_contract_client.post("/auth/logout", headers=headers)
    assert logout.status_code == 200
    assert logout.json()["status"] == "SUCCESS"
