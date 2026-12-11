"""
Auth N&Z v2.0 FastAPI Security Guards (auth_nz/guards.py)
---------------------------------------------------------
Stateless JWKS + optional RFC 7662 introspection & `/authz/check` FastAPI dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Any, Callable, Dict, List, Optional

from fastapi import Depends, HTTPException, Request

from auth_nz.client import AuthNZClient
from auth_nz.jwks import JWKSVerifier

_ROLE_LEVELS = {
    "superadmin": 5,
    "admin": 4,
    "developer": 3,
    "editor": 2,
    "viewer": 1,
}

_default_verifier: Optional[JWKSVerifier] = None


def _get_default_verifier() -> JWKSVerifier:
    global _default_verifier
    if _default_verifier is None:
        base_url = os.getenv("AUTHNZ_BASE_URL", "http://127.0.0.1:8000")
        _default_verifier = JWKSVerifier(base_url)
    return _default_verifier


@dataclass
class CurrentUser:
    """Verified principal extracted from an Auth N&Z access token."""

    id: str
    roles: List[str] = field(default_factory=list)
    workspace_id: Optional[str] = None
    email: Optional[str] = None
    jti: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict)

    @property
    def user_id(self) -> str:
        return self.id

    def has_role(self, required_role: str) -> bool:
        req_level = _ROLE_LEVELS.get(required_role.lower(), 0)
        return any(_ROLE_LEVELS.get(str(r).lower(), 0) >= req_level for r in self.roles)


def extract_bearer_or_cookie(request: Request) -> Optional[str]:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            return tok
    return request.cookies.get("access_token")


def require_auth(
    verifier: Optional[JWKSVerifier] = None,
    client: Optional[AuthNZClient] = None,
) -> Callable[..., Any]:
    """FastAPI dependency verifying EdDSA JWT via JWKS (+ optional RFC 7662 revocation check)."""

    async def _dependency(request: Request) -> Dict[str, Any]:
        token = extract_bearer_or_cookie(request)
        if not token:
            raise HTTPException(
                status_code=401,
                detail="Missing Authorization token (access_token cookie or Bearer token required).",
            )
        active_verifier = verifier or _get_default_verifier()
        try:
            claims = await active_verifier.verify_access_token(token)
        except Exception as exc:
            raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc

        if client is not None:
            intro = await client.introspect(token)
            if not intro.get("active"):
                raise HTTPException(status_code=401, detail="Token has been revoked.")

        request.state.authnz_token = token
        request.state.authnz_claims = claims
        return claims

    return _dependency


def require_role(
    verifier: Optional[JWKSVerifier] = None,
    required_role: str = "viewer",
    client: Optional[AuthNZClient] = None,
) -> Callable[..., Any]:
    """FastAPI dependency requiring a minimum hierarchical role from verified JWKS claims."""
    auth_dep = require_auth(verifier, client)
    req_level = _ROLE_LEVELS.get(required_role.lower(), 0)

    async def _dependency(claims: Dict[str, Any] = Depends(auth_dep)) -> Dict[str, Any]:
        roles = claims.get("roles") or []
        if not any(_ROLE_LEVELS.get(str(r).lower(), 0) >= req_level for r in roles):
            raise HTTPException(
                status_code=403,
                detail=f"Missing required role '{required_role}'.",
            )
        return claims

    return _dependency


def require_permission(
    verifier: Optional[JWKSVerifier],
    client: AuthNZClient,
    action: str,
    resource_type: str,
) -> Callable[..., Any]:
    """FastAPI dependency delegating fine-grained RBAC/ABAC/OPA checks to `POST /authz/check`."""
    auth_dep = require_auth(verifier, client)

    async def _dependency(
        request: Request,
        claims: Dict[str, Any] = Depends(auth_dep),
    ) -> Dict[str, Any]:
        token = getattr(request.state, "authnz_token", "")
        allowed = await client.check_permission(token, action=action, resource_type=resource_type)
        if not allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Permission denied for {resource_type}:{action}.",
            )
        return claims

    return _dependency


# Explicit aliases for clarity when migrating from v1
remote_require_auth = require_auth
remote_require_role = require_role
remote_require_permission = require_permission

__all__ = [
    "CurrentUser",
    "extract_bearer_or_cookie",
    "require_auth",
    "require_role",
    "require_permission",
    "remote_require_auth",
    "remote_require_role",
    "remote_require_permission",
]
