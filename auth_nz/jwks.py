"""
Stateless JWKS EdDSA verifier & Standard Webhooks verifier for Auth N&Z v2.1.
Delegates cryptographic verification to the Rust `auth_nz._core` PyO3 extension when compiled,
falling back cleanly to PyJWT + cryptography / stdlib hmac.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

import httpx
import jwt as pyjwt
from jwt.algorithms import OKPAlgorithm

from auth_nz._bridge import rust_core

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_MAX_NEGATIVE_CACHE_ENTRIES = 1000
_MAX_REPLAY_CACHE_ENTRIES = 10000


def validate_base_url(base_url: str, *, allow_insecure_http: bool = False) -> str:
    """Require `https://` for remote Auth N&Z endpoints (plain `http://` only for loopback or explicit opt-in)."""
    cleaned = (base_url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme == "https":
        if not parsed.netloc:
            raise ValueError(f"Invalid Auth N&Z base URL: {base_url!r}")
        return cleaned
    if parsed.scheme == "http":
        host = (parsed.hostname or "").lower()
        if allow_insecure_http or host in _LOOPBACK_HOSTS:
            return cleaned
        raise ValueError(
            f"Insecure HTTP base URL {base_url!r} is rejected for non-loopback hosts. "
            "Use https:// or pass allow_insecure_http=True explicitly for trusted private networks."
        )
    raise ValueError(f"Unsupported Auth N&Z base URL scheme in {base_url!r} (expected https://).")


def _validate_issuer_and_audience(
    claims: Dict[str, Any],
    expected_issuer: Optional[str],
    expected_audience: Optional[str],
) -> None:
    if expected_issuer:
        exp_iss = expected_issuer.strip().rstrip("/")
        actual_iss = str(claims.get("iss") or "").strip().rstrip("/")
        if actual_iss != exp_iss:
            raise ValueError(f"JWT issuer mismatch: expected {exp_iss!r}, got {actual_iss!r}.")
    if expected_audience:
        exp_aud = expected_audience.strip()
        actual_aud = claims.get("aud")
        if isinstance(actual_aud, str):
            aud_ok = actual_aud == exp_aud
        elif isinstance(actual_aud, list):
            aud_ok = any(isinstance(a, str) and a == exp_aud for a in actual_aud)
        else:
            aud_ok = False
        if not aud_ok:
            raise ValueError(f"JWT audience mismatch: expected {exp_aud!r}.")


class WebhookReplayCache:
    """In-memory bounded `webhook-id` deduplication cache to prevent replay within the signature tolerance window."""

    def __init__(self, max_entries: int = _MAX_REPLAY_CACHE_ENTRIES) -> None:
        self._seen: Dict[str, float] = {}
        self._max_entries = max(16, max_entries)

    def check_and_record(self, msg_id: str, ttl_seconds: int = 300, now: Optional[float] = None) -> bool:
        """Return `True` if `msg_id` has NOT been seen within TTL (and record it); `False` if replayed."""
        now_ts = time.monotonic() if now is None else now
        if len(self._seen) >= self._max_entries:
            self._seen = {k: exp for k, exp in self._seen.items() if exp > now_ts}
            if len(self._seen) >= self._max_entries:
                evict = sorted(self._seen.items(), key=lambda kv: kv[1])[: max(1, self._max_entries // 10)]
                for k, _ in evict:
                    self._seen.pop(k, None)
        exp = self._seen.get(msg_id)
        if exp is not None and exp > now_ts:
            return False
        self._seen[msg_id] = now_ts + max(1, ttl_seconds)
        return True


class JWKSVerifier:
    """Fetches, caches, and verifies asymmetric EdDSA access tokens against `/.well-known/jwks.json`.

    Includes:
    - Single-flight refresh lock preventing concurrent unknown-`kid` fan-out
    - Forced-refresh cooldown (`min_refresh_interval_seconds`, default 30s) + unknown-`kid` negative cache
    - Strict `https://` enforcement (loopback allowed by default; opt-in `allow_insecure_http=True`)
    - Optional `issuer` (`iss`) and `audience` (`aud`) claim pinning
    """

    def __init__(
        self,
        base_url: str,
        cache_ttl_seconds: int = 300,
        timeout: float = 5.0,
        *,
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        min_refresh_interval_seconds: float = 30.0,
        allow_insecure_http: bool = False,
        fetcher: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.base_url = validate_base_url(base_url, allow_insecure_http=allow_insecure_http)
        self.jwks_url = f"{self.base_url}/.well-known/jwks.json"
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout = timeout
        self.issuer = issuer.strip().rstrip("/") if issuer else None
        self.audience = audience.strip() if audience else None
        self.min_refresh_interval_seconds = max(0.0, float(min_refresh_interval_seconds))
        self._fetcher = fetcher
        self._jwks_raw: Optional[str] = None
        self._jwks_dict: Dict[str, Any] = {"keys": []}
        self._expires_at: float = 0.0
        self._last_refresh_at: float = 0.0
        self._unknown_kids: Dict[str, float] = {}
        self._refresh_lock: Optional[asyncio.Lock] = None

    def _get_lock(self) -> asyncio.Lock:
        if self._refresh_lock is None:
            self._refresh_lock = asyncio.Lock()
        return self._refresh_lock

    def _has_kid(self, kid: str) -> bool:
        return any(k.get("kid") == kid for k in self._jwks_dict.get("keys", []))

    def _record_unknown_kid(self, kid: str, now: float) -> None:
        if len(self._unknown_kids) >= _MAX_NEGATIVE_CACHE_ENTRIES:
            self._unknown_kids = {k: exp for k, exp in self._unknown_kids.items() if exp > now}
            if len(self._unknown_kids) >= _MAX_NEGATIVE_CACHE_ENTRIES:
                self._unknown_kids.clear()
        self._unknown_kids[kid] = now + max(1.0, self.min_refresh_interval_seconds)

    async def refresh(self) -> Dict[str, Any]:
        if self._fetcher is not None:
            data = await self._fetcher(self.jwks_url)
        else:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                resp = await client.get(self.jwks_url, headers={"Accept": "application/json"})
                resp.raise_for_status()
                data = resp.json()
        raw_keys = data.get("keys", []) if isinstance(data, dict) else []
        filtered_keys = [
            k
            for k in raw_keys
            if isinstance(k, dict)
            and k.get("kty") == "OKP"
            and k.get("crv") == "Ed25519"
            and k.get("alg", "EdDSA") == "EdDSA"
        ]
        now = time.monotonic()
        self._jwks_dict = {"keys": filtered_keys}
        self._jwks_raw = json.dumps(self._jwks_dict)
        self._last_refresh_at = now
        self._expires_at = now + self.cache_ttl_seconds
        self._unknown_kids.clear()
        return self._jwks_dict

    async def _ensure_jwks(self, kid: Optional[str]) -> str:
        now = time.monotonic()
        if self._jwks_raw is not None and now < self._expires_at:
            if not kid or self._has_kid(kid):
                return self._jwks_raw
            neg_exp = self._unknown_kids.get(kid)
            if neg_exp is not None and now < neg_exp:
                raise ValueError(f"Signing key kid={kid!r} not found in JWKS.")

        async with self._get_lock():
            now = time.monotonic()
            expired = self._jwks_raw is None or now >= self._expires_at
            missing_kid = bool(kid and not self._has_kid(kid))

            if expired:
                await self.refresh()
            elif missing_kid:
                neg_exp = self._unknown_kids.get(kid or "")
                if neg_exp is not None and now < neg_exp:
                    raise ValueError(f"Signing key kid={kid!r} not found in JWKS.")
                can_force_refresh = (
                    self._last_refresh_at == 0.0
                    or (now - self._last_refresh_at) >= self.min_refresh_interval_seconds
                )
                if can_force_refresh:
                    await self.refresh()
                if kid and not self._has_kid(kid):
                    self._record_unknown_kid(kid, time.monotonic())
                    raise ValueError(f"Signing key kid={kid!r} not found in JWKS.")

            assert self._jwks_raw is not None
            return self._jwks_raw

    async def verify_access_token(self, token: str) -> Dict[str, Any]:
        header = pyjwt.get_unverified_header(token)
        if header.get("alg") != "EdDSA":
            raise ValueError(f"Unsupported JWT algorithm {header.get('alg')!r} (expected 'EdDSA').")
        kid = header.get("kid")
        jwks_raw = await self._ensure_jwks(kid)

        claims: Optional[Dict[str, Any]] = None
        if rust_core is not None and hasattr(rust_core, "verify_jwt_with_jwks"):
            try:
                claims = json.loads(
                    rust_core.verify_jwt_with_jwks(token, jwks_raw, self.issuer, self.audience)
                )
            except TypeError:
                # Pre-2.1 compiled extension only accepts 2 args and rejects `aud` claims; fall back to PyJWT.
                claims = None

        if claims is None:
            key_entry = next(
                (
                    k
                    for k in self._jwks_dict.get("keys", [])
                    if k.get("kty") == "OKP"
                    and k.get("crv") == "Ed25519"
                    and (not kid or k.get("kid") == kid)
                ),
                None,
            )
            if key_entry is None:
                raise ValueError(f"Signing key kid={kid!r} not found in JWKS.")
            pub_key = OKPAlgorithm.from_jwk(json.dumps(key_entry))
            claims = pyjwt.decode(
                token,
                pub_key,
                algorithms=["EdDSA"],
                options={
                    "require": ["exp", "sub", "jti", "iat"],
                    "verify_aud": False,
                },
            )

        if claims.get("type") != "access":
            raise ValueError(f"Invalid token type {claims.get('type')!r} (expected 'access').")
        _validate_issuer_and_audience(claims, self.issuer, self.audience)
        return claims


def verify_webhook_signature(
    secret: str,
    msg_id: str,
    timestamp_secs: int,
    payload: str,
    signature_header: str,
    tolerance_secs: int = 300,
    now_secs: Optional[int] = None,
    replay_cache: Optional[WebhookReplayCache] = None,
) -> bool:
    """Verify Standard Webhooks `webhook-signature` header via Rust core (or stdlib HMAC fallback).

    Defaults `tolerance_secs` to `300` when `<= 0`. Pass a `WebhookReplayCache` instance to reject
    replayed `webhook-id` deliveries within the tolerance window.
    """
    effective_tolerance = tolerance_secs if tolerance_secs > 0 else 300

    if rust_core is not None and hasattr(rust_core, "py_verify_webhook_signature"):
        valid = bool(
            rust_core.py_verify_webhook_signature(
                secret,
                msg_id,
                timestamp_secs,
                payload,
                signature_header,
                effective_tolerance,
                now_secs,
            )
        )
    else:
        now = int(time.time()) if now_secs is None else now_secs
        if abs(now - timestamp_secs) > effective_tolerance:
            return False
        raw_key = base64.b64decode(secret[6:]) if secret.startswith("whsec_") else secret.encode("utf-8")
        digest = hmac.new(
            raw_key,
            f"{msg_id}.{timestamp_secs}.{payload}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        expected = base64.b64encode(digest).decode("ascii")
        valid = any(
            part.startswith("v1,") and hmac.compare_digest(part[3:], expected)
            for part in signature_header.split()
        )

    if not valid:
        return False
    if replay_cache is not None and not replay_cache.check_and_record(msg_id, effective_tolerance):
        return False
    return True
