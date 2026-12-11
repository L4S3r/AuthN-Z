"""
Generate Python Golden Compatibility Fixtures (contract/scripts/generate_golden_fixtures.py)
--------------------------------------------------------------------------------------------
Produces contract/fixtures/golden_compat.json using the authoritative Python v1.2.2
cryptography, WebAuthn, ETag, device-trust, and policy implementations.

The Rust core crate (Phase 2+) loads this exact JSON file in its unit/integration tests
to verify byte-for-byte compatibility with existing Python deployments.
"""

import base64
import hashlib
import json
import os
import pathlib
import sys
from datetime import datetime, timezone

# Ensure repo root is importable
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

os.environ["ENVIRONMENT"] = "testing"
os.environ["REQUIRE_REDIS"] = "false"

import jwt
import pyotp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fido2 import cbor
from fido2.cose import ES256, EdDSA, RS256
from fido2.webauthn import AttestedCredentialData, AuthenticatorData

from api.dependencies import generate_etag
from device_trust_service import DeviceTrustService, parse_device_label
from mfa_provider import MFAProvider
from password_hasher import PasswordHasher
from policy_engine import DeclarativePolicyEngine, DistributedPolicyManager
from webauthn_service import _b64url_encode


def build_password_fixtures() -> dict:
    hasher = PasswordHasher(
        default_algorithm="argon2id",
        bcrypt_rounds=12,
        argon2_time_cost=3,
        argon2_memory_cost=65536,
        argon2_parallelism=4,
    )
    ascii_pw = "CorrectHorseBatteryStaple!2026"
    unicode_pw = "Pässwörd🔐123"
    bcrypt_ascii = hasher.hash(ascii_pw, algorithm="bcrypt")
    argon2_ascii = hasher.hash(ascii_pw, algorithm="argon2id")
    argon2_unicode = hasher.hash(unicode_pw, algorithm="argon2id")
    bcrypt_unicode = hasher.hash(unicode_pw, algorithm="bcrypt")

    # Sanity check before saving
    assert hasher.verify(ascii_pw, bcrypt_ascii)
    assert hasher.verify(ascii_pw, argon2_ascii)
    assert hasher.verify(unicode_pw, argon2_unicode)
    assert hasher.verify(unicode_pw, bcrypt_unicode)
    assert not hasher.verify("wrong-password", argon2_ascii)

    return {
        "argon2_params": {
            "time_cost": 3,
            "memory_cost_kib": 65536,
            "parallelism": 4,
        },
        "bcrypt_work_factor": 12,
        "cases": [
            {
                "name": "bcrypt_ascii",
                "algorithm": "bcrypt",
                "password": ascii_pw,
                "wrong_password": "WrongPassword!2026",
                "hash": bcrypt_ascii,
                "needs_rehash_for_argon2id": hasher.needs_rehash(bcrypt_ascii, "argon2id"),
                "needs_rehash_for_bcrypt": hasher.needs_rehash(bcrypt_ascii, "bcrypt"),
            },
            {
                "name": "argon2id_ascii",
                "algorithm": "argon2id",
                "password": ascii_pw,
                "wrong_password": "WrongPassword!2026",
                "hash": argon2_ascii,
                "needs_rehash_for_argon2id": hasher.needs_rehash(argon2_ascii, "argon2id"),
                "needs_rehash_for_bcrypt": hasher.needs_rehash(argon2_ascii, "bcrypt"),
            },
            {
                "name": "argon2id_unicode",
                "algorithm": "argon2id",
                "password": unicode_pw,
                "wrong_password": "Pässwörd🔐124",
                "hash": argon2_unicode,
                "needs_rehash_for_argon2id": hasher.needs_rehash(argon2_unicode, "argon2id"),
                "needs_rehash_for_bcrypt": hasher.needs_rehash(argon2_unicode, "bcrypt"),
            },
            {
                "name": "bcrypt_unicode",
                "algorithm": "bcrypt",
                "password": unicode_pw,
                "wrong_password": "Pässwörd🔐124",
                "hash": bcrypt_unicode,
                "needs_rehash_for_argon2id": hasher.needs_rehash(bcrypt_unicode, "argon2id"),
                "needs_rehash_for_bcrypt": hasher.needs_rehash(bcrypt_unicode, "bcrypt"),
            },
        ],
    }


def build_jwt_fixtures() -> dict:
    secret = "authnz-golden-compat-secret-32-bytes-minimum-key"
    iat = 1765450000
    exp_future = 4102444800  # 2100-01-01T00:00:00Z
    exp_past = 1577836800    # 2020-01-01T00:00:00Z

    access_payload = {
        "sub": "11111111-2222-4333-8444-555555555555",
        "iat": iat,
        "exp": exp_future,
        "jti": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "type": "access",
        "roles": ["admin", "developer"],
        "workspace_id": "99999999-8888-4777-8666-555555555555",
        "workspace_role": "admin",
    }
    refresh_payload = {
        "sub": "11111111-2222-4333-8444-555555555555",
        "iat": iat,
        "exp": exp_future,
        "jti": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        "family_id": "ffffffff-0000-4111-8222-333333333333",
        "type": "refresh",
        "roles": ["admin", "developer"],
    }
    expired_payload = {
        "sub": "11111111-2222-4333-8444-555555555555",
        "iat": exp_past - 900,
        "exp": exp_past,
        "jti": "cccccccc-dddd-4eee-8fff-000000000000",
        "type": "access",
        "roles": ["viewer"],
    }

    return {
        "algorithm": "HS256",
        "secret": secret,
        "valid_access_token": {
            "token": jwt.encode(access_payload, secret, algorithm="HS256"),
            "expected_claims": access_payload,
        },
        "valid_refresh_token": {
            "token": jwt.encode(refresh_payload, secret, algorithm="HS256"),
            "expected_claims": refresh_payload,
        },
        "expired_access_token": {
            "token": jwt.encode(expired_payload, secret, algorithm="HS256"),
            "expected_claims": expired_payload,
        },
    }


def build_mfa_fixtures() -> dict:
    mfa = MFAProvider()
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    totp = pyotp.TOTP(secret)
    timestamps = [0, 59, 1111111109, 1700000000, 1765450000]
    codes = [{"unix_timestamp": ts, "code": totp.at(ts)} for ts in timestamps]

    backup_plain = ["AbCd2345Ef", "XyZ98765Mn", "QwErTyUiOp"]
    backup_hashed = [mfa._hash_backup_code(c) for c in backup_plain]

    return {
        "secret_base32": secret,
        "issuer": "Auth N&Z",
        "account_name": "alice@example.com",
        "provisioning_uri": mfa.get_provisioning_uri(secret, "alice@example.com", "Auth N&Z"),
        "totp_vectors": codes,
        "backup_codes": [
            {"plaintext": p, "sha256_hex": h} for p, h in zip(backup_plain, backup_hashed)
        ],
    }


def build_webauthn_fixtures() -> dict:
    rp_id = "localhost"
    origin = "http://localhost:3000"
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()

    # 1. ES256 (P-256) full credential + registration + assertion ceremony
    es256_priv = ec.generate_private_key(ec.SECP256R1())
    es256_cose = ES256.from_cryptography_key(es256_priv.public_key())
    es256_cred_id = b"golden_es256_cred_id_0001"
    es256_aaguid = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    es256_att_cred = AttestedCredentialData.create(es256_aaguid, es256_cred_id, es256_cose)

    challenge = "golden-webauthn-challenge-1234567890"
    client_data_get = json.dumps({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
    }).encode("utf-8")
    client_data_hash = hashlib.sha256(client_data_get).digest()
    auth_data_get = AuthenticatorData.create(
        rp_id_hash,
        AuthenticatorData.FLAG.USER_PRESENT | AuthenticatorData.FLAG.USER_VERIFIED,
        1,
    )
    signature = es256_priv.sign(auth_data_get + client_data_hash, ec.ECDSA(hashes.SHA256()))

    # 2. EdDSA (Ed25519) AttestedCredentialData blob
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_cose = EdDSA.from_cryptography_key(ed_priv.public_key())
    ed_cred_id = b"golden_eddsa_cred_id_0002"
    ed_aaguid = bytes.fromhex("1112131415161718191a1b1c1d1e1f20")
    ed_att_cred = AttestedCredentialData.create(ed_aaguid, ed_cred_id, ed_cose)

    # 3. RS256 (RSA 2048) AttestedCredentialData blob
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cose = RS256.from_cryptography_key(rsa_priv.public_key())
    rsa_cred_id = b"golden_rs256_cred_id_0003"
    rsa_aaguid = bytes.fromhex("2122232425262728292a2b2c2d2e2f30")
    rsa_att_cred = AttestedCredentialData.create(rsa_aaguid, rsa_cred_id, rsa_cose)

    return {
        "rp_id": rp_id,
        "origin": origin,
        "credentials": [
            {
                "alg_name": "ES256",
                "cose_alg": -7,
                "aaguid_hex": es256_aaguid.hex(),
                "credential_id_b64url": _b64url_encode(es256_cred_id),
                "public_key_b64url": _b64url_encode(bytes(es256_att_cred)),
                "sign_count": 0,
                "assertion": {
                    "challenge": challenge,
                    "client_data_json_b64url": _b64url_encode(client_data_get),
                    "authenticator_data_b64url": _b64url_encode(auth_data_get),
                    "signature_b64url": _b64url_encode(signature),
                    "incoming_sign_count": 1,
                },
            },
            {
                "alg_name": "EdDSA",
                "cose_alg": -8,
                "aaguid_hex": ed_aaguid.hex(),
                "credential_id_b64url": _b64url_encode(ed_cred_id),
                "public_key_b64url": _b64url_encode(bytes(ed_att_cred)),
                "sign_count": 0,
            },
            {
                "alg_name": "RS256",
                "cose_alg": -257,
                "aaguid_hex": rsa_aaguid.hex(),
                "credential_id_b64url": _b64url_encode(rsa_cred_id),
                "public_key_b64url": _b64url_encode(bytes(rsa_att_cred)),
                "sign_count": 0,
            },
        ],
    }


def build_etag_and_device_fixtures() -> dict:
    etag_payloads = [
        {"status": "SUCCESS", "count": 0, "passkeys": []},
        {
            "id": "11111111-2222-4333-8444-555555555555",
            "email": "alice@example.com",
            "roles": ["viewer"],
            "metadata": {"clearance": 2, "department": "Engineering"},
        },
    ]
    user_agents = [
        None,
        "",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36",
    ]
    raw_device_token = "golden_trusted_device_token_abcdefghijklmnopqrstuvwxyz"

    return {
        "etags": [
            {"payload": p, "etag": generate_etag(p)} for p in etag_payloads
        ],
        "device_labels": [
            {"user_agent": ua, "expected_label": parse_device_label(ua)} for ua in user_agents
        ],
        "device_token_hash": {
            "raw_token": raw_device_token,
            "sha256_hex": DeviceTrustService._hash_token(raw_device_token),
        },
    }


def build_policy_fixtures() -> dict:
    engine = DeclarativePolicyEngine(policy_file_path=str(REPO_ROOT / "policies" / "rules.json"))
    mgr = DistributedPolicyManager(redis_client=None, policy_engine=engine)

    role_cases = [
        ("superadmin", "admin", engine.has_role("superadmin", "admin")),
        ("admin", "developer", engine.has_role("admin", "developer")),
        ("viewer", "editor", engine.has_role("viewer", "editor")),
        ("developer", "developer", engine.has_role("developer", "developer")),
        ("unknown", "viewer", engine.has_role("unknown", "viewer")),
    ]
    perm_cases = [
        (["superadmin"], "anything:delete", engine.has_permission(["superadmin"], "anything:delete")),
        (["admin"], "workspaces:manage_members", engine.has_permission(["admin"], "workspaces:manage_members")),
        (["developer"], "workspaces:delete", engine.has_permission(["developer"], "workspaces:delete")),
        (["viewer"], "workspaces:read", engine.has_permission(["viewer"], "workspaces:read")),
        (["viewer"], "workspaces:update", engine.has_permission(["viewer"], "workspaces:update")),
    ]
    abac_cases = [
        {
            "name": "owner_read_allowed",
            "subject": {"id": "u-1", "email": "u1@example.com", "roles": ["viewer"], "clearance": 1, "department": "General"},
            "action": "read",
            "resource_type": "documents",
            "resource_attributes": {"owner_id": "u-1", "required_clearance": 5, "department": "Secret"},
        },
        {
            "name": "public_read_allowed",
            "subject": {"id": "u-2", "email": "u2@example.com", "roles": ["viewer"], "clearance": 1, "department": "General"},
            "action": "read",
            "resource_type": "documents",
            "resource_attributes": {"owner_id": "u-1", "is_public": True},
        },
        {
            "name": "public_write_denied",
            "subject": {"id": "u-2", "email": "u2@example.com", "roles": ["viewer"], "clearance": 1, "department": "General"},
            "action": "write",
            "resource_type": "documents",
            "resource_attributes": {"owner_id": "u-1", "is_public": True},
        },
        {
            "name": "clearance_and_dept_allowed",
            "subject": {"id": "u-3", "email": "u3@example.com", "roles": ["viewer"], "clearance": 3, "department": "Security"},
            "action": "read",
            "resource_type": "documents",
            "resource_attributes": {"owner_id": "u-1", "required_clearance": 3, "department": "security"},
        },
        {
            "name": "clearance_insufficient_denied",
            "subject": {"id": "u-3", "email": "u3@example.com", "roles": ["viewer"], "clearance": 2, "department": "Security"},
            "action": "read",
            "resource_type": "documents",
            "resource_attributes": {"owner_id": "u-1", "required_clearance": 3, "department": "Security"},
        },
    ]
    for case in abac_cases:
        case["expected"] = engine.evaluate_abac(
            case["subject"],
            case["action"],
            case["resource_type"],
            case["resource_attributes"],
        )

    cache_keys = [
        {
            "subject_id": "11111111-2222-4333-8444-555555555555",
            "action": "read",
            "resource": "workspaces/ws-1",
            "scope": None,
            "expected_key": mgr._cache_key("11111111-2222-4333-8444-555555555555", "read", "workspaces/ws-1", None),
        },
        {
            "subject_id": "11111111-2222-4333-8444-555555555555",
            "action": "update",
            "resource": "workspaces/ws-1",
            "scope": "ws-1",
            "expected_key": mgr._cache_key("11111111-2222-4333-8444-555555555555", "update", "workspaces/ws-1", "ws-1"),
        },
    ]

    return {
        "policy_hash": engine.policy_hash,
        "has_role": [
            {"caller": c, "required": r, "expected": e} for c, r, e in role_cases
        ],
        "has_permission": [
            {"roles": rs, "permission": p, "expected": e} for rs, p, e in perm_cases
        ],
        "abac": abac_cases,
        "cache_keys": cache_keys,
    }


def main() -> None:
    fixtures = {
        "schema_version": 1,
        "generated_by": "python-v1.2.2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passwords": build_password_fixtures(),
        "jwt": build_jwt_fixtures(),
        "mfa": build_mfa_fixtures(),
        "webauthn": build_webauthn_fixtures(),
        "etag_and_device": build_etag_and_device_fixtures(),
        "policy": build_policy_fixtures(),
    }

    out_path = REPO_ROOT / "contract" / "fixtures" / "golden_compat.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fixtures, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote golden fixtures to {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
