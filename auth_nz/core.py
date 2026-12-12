"""
Typed Python Facade over the Native Rust Core (`auth_nz._core` PyO3 extension).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from auth_nz._bridge import RUST_CORE_AVAILABLE, rust_core


def _require_core() -> Any:
    if rust_core is None:
        raise RuntimeError(
            "Native Rust core (`auth_nz._core`) is not compiled in this environment. "
            "Build via `cargo build --manifest-path bindings/python/Cargo.toml --release` or install a prebuilt wheel."
        )
    return rust_core


def hash_password(
    plain_password: str,
    algorithm: str = "argon2id",
    bcrypt_rounds: int = 12,
    argon2_time_cost: int = 3,
    argon2_memory_cost: int = 65536,
    argon2_parallelism: int = 4,
) -> str:
    return _require_core().hash_password(
        plain_password,
        algorithm,
        bcrypt_rounds,
        argon2_time_cost,
        argon2_memory_cost,
        argon2_parallelism,
    )


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bool(_require_core().verify_password(plain_password, hashed_password))


def needs_rehash(
    hashed_password: str,
    target_algorithm: str = "argon2id",
    bcrypt_rounds: int = 12,
    argon2_time_cost: int = 3,
    argon2_memory_cost: int = 65536,
    argon2_parallelism: int = 4,
) -> bool:
    return bool(
        _require_core().needs_rehash(
            hashed_password,
            target_algorithm,
            bcrypt_rounds,
            argon2_time_cost,
            argon2_memory_cost,
            argon2_parallelism,
        )
    )


def verify_jwt_with_jwks(
    token: str,
    jwks: Dict[str, Any] | str,
    expected_issuer: Optional[str] = None,
    expected_audience: Optional[str] = None,
) -> Dict[str, Any]:
    raw = jwks if isinstance(jwks, str) else json.dumps(jwks)
    try:
        return json.loads(_require_core().verify_jwt_with_jwks(token, raw, expected_issuer, expected_audience))
    except TypeError:
        return json.loads(_require_core().verify_jwt_with_jwks(token, raw))


def generate_totp_secret() -> str:
    return str(_require_core().generate_totp_secret())


def totp_provisioning_uri(secret: str, account_name: str, issuer: str = "Auth N&Z") -> str:
    return str(_require_core().totp_provisioning_uri(secret, account_name, issuer))


def verify_totp_code(secret: str, code: str, tolerance_steps: int = 1) -> bool:
    return bool(_require_core().verify_totp_code(secret, code, tolerance_steps))


def generate_backup_codes(count: int = 8, code_length: int = 10) -> List[str]:
    return list(_require_core().generate_backup_codes(count, code_length))


def verify_and_consume_backup_code(
    provided_code: str,
    stored_hashed_codes: List[str],
) -> Tuple[bool, List[str]]:
    ok, remaining = _require_core().verify_and_consume_backup_code(
        provided_code, stored_hashed_codes
    )
    return bool(ok), list(remaining)


def sign_webhook(secret: str, msg_id: str, timestamp_secs: int, payload: str) -> str:
    return str(_require_core().py_sign_webhook(secret, msg_id, timestamp_secs, payload))


def generate_etag(payload: Any) -> str:
    return str(_require_core().py_generate_etag(json.dumps(payload, default=str)))


def parse_device_label(user_agent: Optional[str] = None) -> str:
    return str(_require_core().py_parse_device_label(user_agent))


def hash_token_sha256(raw_token: str) -> str:
    return str(_require_core().py_hash_token_sha256(raw_token))


def policy_cache_key(
    subject_id: str,
    action: str,
    resource: str,
    scope: Optional[str] = None,
) -> str:
    return str(_require_core().py_policy_cache_key(subject_id, action, resource, scope))


PolicyEngine = rust_core.PolicyEngine if rust_core is not None else None

__all__ = [
    "RUST_CORE_AVAILABLE",
    "PolicyEngine",
    "hash_password",
    "verify_password",
    "needs_rehash",
    "verify_jwt_with_jwks",
    "generate_totp_secret",
    "totp_provisioning_uri",
    "verify_totp_code",
    "generate_backup_codes",
    "verify_and_consume_backup_code",
    "sign_webhook",
    "generate_etag",
    "parse_device_label",
    "hash_token_sha256",
    "policy_cache_key",
]
