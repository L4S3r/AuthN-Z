"""
Auth N&Z v2.0 — Python SDK, FastAPI Guards, Linked-Identity Mixin & Native Rust Core (`l4s3r-authnz`)
-----------------------------------------------------------------------------------------------------
In v2.0, the IAM server runs as the standalone Rust `authnz` binary (`crates/authnz-server`),
while `l4s3r-authnz` provides:
- `auth_nz._core` / `auth_nz.core`: Native Rust PyO3 crypto, JWT/JWKS, TOTP, webhooks & policy engine
- `JWKSVerifier`, `AuthNZClient`, `verify_webhook_signature`
- FastAPI guards (`require_auth`, `require_role`, `require_permission`)
- SQLAlchemy linked-identity mixin (`Base`, `AuthNZUserMixin`)
- RFC 7807 Problem Details exception handlers (`AuthNZException`, `register_exception_handlers`)
"""

from __future__ import annotations

from pathlib import Path
import re


def _resolve_version() -> str:
    try:
        pyproject_file = Path(__file__).parent.parent / "pyproject.toml"
        if pyproject_file.exists():
            match = re.search(
                r'^version\s*=\s*"([^"]+)"',
                pyproject_file.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
            if match:
                return match.group(1)
    except Exception:
        pass
    try:
        from importlib.metadata import version as _pkg_version

        return _pkg_version("l4s3r-authnz")
    except Exception:
        pass
    return "2.0.0"


__version__ = _resolve_version()

from auth_nz._bridge import RUST_CORE_AVAILABLE, rust_core
from auth_nz.client import AuthNZClient
from auth_nz.core import (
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
    verify_jwt_with_jwks,
    verify_password,
    verify_totp_code,
)
from auth_nz.exceptions import (
    AccountLockedException,
    AuthNZException,
    ConflictException,
    InvalidCredentialsException,
    InvalidTokenException,
    PermissionDeniedException,
    RateLimitExceededException,
    ResourceNotFoundException,
    TokenExpiredException,
    TokenRevokedException,
    register_exception_handlers,
)
from auth_nz.guards import (
    CurrentUser,
    extract_bearer_or_cookie,
    has_role,
    has_workspace_role,
    remote_require_auth,
    remote_require_permission,
    remote_require_role,
    require_auth,
    require_permission,
    require_role,
    require_workspace_role,
)
from auth_nz.jwks import JWKSVerifier, WebhookReplayCache, verify_webhook_signature
from auth_nz.models import AuthNZUserMixin, Base

__all__ = [
    "__version__",
    "RUST_CORE_AVAILABLE",
    "rust_core",
    # Client, JWKS & Webhooks
    "AuthNZClient",
    "JWKSVerifier",
    "WebhookReplayCache",
    "verify_webhook_signature",
    "sign_webhook",
    # FastAPI Guards
    "CurrentUser",
    "extract_bearer_or_cookie",
    "has_role",
    "has_workspace_role",
    "require_auth",
    "require_role",
    "require_workspace_role",
    "require_permission",
    "remote_require_auth",
    "remote_require_role",
    "remote_require_permission",
    # Linked-Identity SQLAlchemy Models
    "Base",
    "AuthNZUserMixin",
    # Native Rust Core Helpers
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
    "generate_etag",
    "parse_device_label",
    "hash_token_sha256",
    "policy_cache_key",
    # RFC 7807 Exceptions
    "AuthNZException",
    "InvalidCredentialsException",
    "AccountLockedException",
    "TokenRevokedException",
    "TokenExpiredException",
    "InvalidTokenException",
    "PermissionDeniedException",
    "ResourceNotFoundException",
    "ConflictException",
    "RateLimitExceededException",
    "register_exception_handlers",
]
