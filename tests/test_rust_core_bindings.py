"""
Tests for the compiled Rust PyO3 native extension (`auth_nz._core` / `auth_nz.core`).
Verifies parity with golden fixtures across password hashing, TOTP/backup codes,
ETag generation, device trust helpers, Standard Webhooks, and RBAC/ABAC policy evaluation.
"""

import json
from pathlib import Path
import pytest

import auth_nz
from auth_nz import (
    RUST_CORE_AVAILABLE,
    PolicyEngine,
    generate_backup_codes,
    generate_etag,
    generate_totp_secret,
    hash_password,
    hash_token_sha256,
    needs_rehash,
    parse_device_label,
    policy_cache_key,
    sign_webhook,
    totp_provisioning_uri,
    verify_and_consume_backup_code,
    verify_password,
    verify_webhook_signature,
)

FIXTURES_PATH = Path(__file__).resolve().parents[1] / "contract" / "fixtures" / "golden_compat.json"


pytestmark = pytest.mark.skipif(
    not RUST_CORE_AVAILABLE,
    reason="Compiled auth_nz._core Rust extension not present in this environment.",
)


def test_rust_core_password_hashing_and_golden_compat():
    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    for case in fixtures["passwords"]["cases"]:
        assert verify_password(case["password"], case["hash"]) is True, case["name"]
        assert verify_password(case["wrong_password"], case["hash"]) is False, case["name"]
        assert (
            needs_rehash(case["hash"], target_algorithm="argon2id")
            is case["needs_rehash_for_argon2id"]
        )
        assert (
            needs_rehash(case["hash"], target_algorithm="bcrypt")
            is case["needs_rehash_for_bcrypt"]
        )

    fresh = hash_password("MyFreshPassword!2026", algorithm="argon2id")
    assert fresh.startswith("$argon2id$")
    assert verify_password("MyFreshPassword!2026", fresh) is True


def test_rust_core_mfa_device_etag_and_webhooks():
    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))

    secret = generate_totp_secret()
    assert len(secret) == 32
    uri = totp_provisioning_uri(secret, "alice@example.com", "Auth N&Z")
    assert uri.startswith("otpauth://totp/")

    codes = generate_backup_codes(count=4, code_length=10)
    assert len(codes) == 4
    hashed = [auth_nz.rust_core.hash_backup_code(c) for c in codes]
    ok, remaining = verify_and_consume_backup_code(codes[1], hashed)
    assert ok is True
    assert len(remaining) == 3
    ok_again, _ = verify_and_consume_backup_code(codes[1], remaining)
    assert ok_again is False

    # Golden ETag & Device Trust parity
    ed = fixtures["etag_and_device"]
    for item in ed["etags"]:
        assert generate_etag(item["payload"]) == item["etag"]
    assert hash_token_sha256(ed["device_token_hash"]["raw_token"]) == ed["device_token_hash"]["sha256_hex"]
    for item in ed["device_labels"]:
        assert parse_device_label(item["user_agent"]) == item["expected_label"]

    # Standard Webhooks HMAC-SHA256
    wh_secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    sig = sign_webhook(wh_secret, "msg_1", 1700000000, '{"ok":true}')
    assert verify_webhook_signature(wh_secret, "msg_1", 1700000000, '{"ok":true}', sig, 300, 1700000010) is True
    assert verify_webhook_signature(wh_secret, "msg_1", 1700000000, '{"ok":false}', sig, 300, 1700000010) is False


def test_rust_core_policy_engine_and_cache_keys():
    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    rules_raw = (Path(__file__).resolve().parents[1] / "policies" / "rules.json").read_text(encoding="utf-8")
    engine = PolicyEngine.from_json_str(rules_raw)

    pk = fixtures["policy"]
    for case in pk["has_role"]:
        assert engine.has_role(case["caller"], case["required"]) is case["expected"]
    for case in pk["has_permission"]:
        assert engine.has_permission(case["roles"], case["permission"]) is case["expected"]
    for case in pk["abac"]:
        assert (
            engine.evaluate_abac(
                json.dumps(case["subject"]),
                case["action"],
                case["resource_type"],
                json.dumps(case["resource_attributes"]),
            )
            is case["expected"]
        ), case["name"]
    for ck in pk["cache_keys"]:
        assert (
            policy_cache_key(ck["subject_id"], ck["action"], ck["resource"], ck["scope"])
            == ck["expected_key"]
        )
