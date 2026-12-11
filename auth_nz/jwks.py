"""
Stateless JWKS EdDSA/RS256 verifier & Standard Webhooks verifier for Auth N&Z v2.0.
Delegates cryptographic verification to the Rust `auth_nz._core` PyO3 extension when compiled,
falling back cleanly to PyJWT + cryptography / stdlib hmac.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Optional

import httpx
import jwt as pyjwt
from jwt.algorithms import OKPAlgorithm

from auth_nz._bridge import rust_core


class JWKSVerifier:
    """Fetches, caches, and verifies asymmetric tokens against `/.well-known/jwks.json`."""

    def __init__(self, base_url: str, cache_ttl_seconds: int = 300, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.jwks_url = f"{self.base_url}/.well-known/jwks.json"
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout = timeout
        self._jwks_raw: Optional[str] = None
        self._jwks_dict: Dict[str, Any] = {"keys": []}
        self._expires_at: float = 0.0

    async def refresh(self) -> Dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(self.jwks_url, headers={"Accept": "application/json"})
            resp.raise_for_status()
            self._jwks_dict = resp.json()
            self._jwks_raw = json.dumps(self._jwks_dict)
            self._expires_at = time.monotonic() + self.cache_ttl_seconds
            return self._jwks_dict

    async def _ensure_jwks(self, kid: Optional[str]) -> str:
        expired = time.monotonic() >= self._expires_at or self._jwks_raw is None
        missing_kid = bool(
            kid and not any(k.get("kid") == kid for k in self._jwks_dict.get("keys", []))
        )
        if expired or missing_kid:
            await self.refresh()
        assert self._jwks_raw is not None
        return self._jwks_raw

    async def verify_access_token(self, token: str) -> Dict[str, Any]:
        header = pyjwt.get_unverified_header(token)
        kid = header.get("kid")
        jwks_raw = await self._ensure_jwks(kid)

        if rust_core is not None and hasattr(rust_core, "verify_jwt_with_jwks"):
            claims = json.loads(rust_core.verify_jwt_with_jwks(token, jwks_raw))
        else:
            key_entry = next(
                (k for k in self._jwks_dict.get("keys", []) if not kid or k.get("kid") == kid),
                None,
            )
            if key_entry is None:
                raise ValueError(f"Signing key kid={kid!r} not found in JWKS.")
            pub_key = OKPAlgorithm.from_jwk(json.dumps(key_entry))
            claims = pyjwt.decode(token, pub_key, algorithms=[key_entry.get("alg", "EdDSA")])

        if claims.get("type") != "access":
            raise ValueError(f"Invalid token type {claims.get('type')!r} (expected 'access').")
        return claims


def verify_webhook_signature(
    secret: str,
    msg_id: str,
    timestamp_secs: int,
    payload: str,
    signature_header: str,
    tolerance_secs: int = 300,
    now_secs: Optional[int] = None,
) -> bool:
    """Verify Standard Webhooks `webhook-signature` header via Rust core (or stdlib HMAC fallback)."""
    if rust_core is not None and hasattr(rust_core, "py_verify_webhook_signature"):
        return bool(
            rust_core.py_verify_webhook_signature(
                secret,
                msg_id,
                timestamp_secs,
                payload,
                signature_header,
                tolerance_secs,
                now_secs,
            )
        )

    now = int(time.time()) if now_secs is None else now_secs
    if tolerance_secs > 0 and abs(now - timestamp_secs) > tolerance_secs:
        return False
    raw_key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode("utf-8")
    digest = hmac.new(
        raw_key,
        f"{msg_id}.{timestamp_secs}.{payload}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    expected = base64.b64encode(digest).decode("ascii")
    for part in signature_header.split():
        if part.startswith("v1,") and hmac.compare_digest(part[3:], expected):
            return True
    return False
