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

_WORKSPACE_ROLE_LEVELS = {
    "admin": 3,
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


def has_role(roles: List[str], required_role: str) -> bool:
    """Fail-closed global role hierarchy check. Unknown required or caller roles always return False."""
    req_level = _ROLE_LEVELS.get((required_role or "").strip().lower())
    if req_level is None:
        return False
    for role in roles or []:
        cur_level = _ROLE_LEVELS.get(str(role).strip().lower())
        if cur_level is not None and cur_level >= req_level:
            return True
    return False


def has_workspace_role(
    claims: Dict[str, Any],
    workspace_id: str,
    required_role: str,
) -> bool:
    """Fail-closed workspace role check against `workspace_id` + `workspace_role` claims."""
    req_level = _WORKSPACE_ROLE_LEVELS.get((required_role or "").strip().lower())
    if req_level is None or not workspace_id or not str(workspace_id).strip():
        return False
    if has_role(list(claims.get("roles") or []), "superadmin"):
        return True
    if str(claims.get("workspace_id") or "") != str(workspace_id):
        return False
    ws_role = str(claims.get("workspace_role") or "").strip().lower()
    cur_level = _WORKSPACE_ROLE_LEVELS.get(ws_role)
    return cur_level is not None and cur_level >= req_level


@dataclass
class CurrentUser:
    """Verified principal extracted from an Auth N&Z access token."""

    id: str
    roles: List[str] = field(default_factory=list)
    workspace_id: Optional[str] = None
    workspace_role: Optional[str] = None
    email: Optional[str] = None
    jti: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict)

    @property
    def user_id(self) -> str:
        return self.id

    def has_role(self, required_role: str) -> bool:
        return has_role(self.roles, required_role)

    def has_workspace_role(self, workspace_id: str, required_role: str) -> bool:
        return has_workspace_role(
            {
                "roles": self.roles,
                "workspace_id": self.workspace_id,
                "workspace_role": self.workspace_role,
            },
            workspace_id,
            required_role,
        )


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
    *,
    introspect: bool = False,
) -> Callable[..., Any]:
    """FastAPI dependency verifying EdDSA JWT via JWKS (+ optional RFC 7662 revocation check).

    Note on stateless verification: JWKS verification alone cannot observe immediate logout,
    password reset, or role changes until access-token `exp`. Pass `client=AuthNZClient(...)`
    (or `introspect=True, client=...`) on high-sensitivity routes to enforce real-time revocation.
    """
    if introspect and client is None:
        raise ValueError("introspect=True requires a configured AuthNZClient instance.")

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
            raise HTTPException(status_code=401, detail="Invalid or expired token.") from exc

        if client is not None and (introspect or True):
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
    *,
    introspect: bool = False,
) -> Callable[..., Any]:
    """FastAPI dependency requiring a minimum global hierarchical role from verified JWKS claims."""
    normalized = (required_role or "").strip().lower()
    if normalized not in _ROLE_LEVELS:
        raise ValueError(
            f"Unknown required_role '{required_role}'. Must be one of: {', '.join(sorted(_ROLE_LEVELS))}."
        )
    auth_dep = require_auth(verifier, client, introspect=introspect)

    async def _dependency(claims: Dict[str, Any] = Depends(auth_dep)) -> Dict[str, Any]:
        roles = list(claims.get("roles") or [])
        if not has_role(roles, normalized):
            raise HTTPException(
                status_code=403,
                detail=f"Missing required role '{required_role}'.",
            )
        return claims

    return _dependency


def require_workspace_role(
    verifier: Optional[JWKSVerifier] = None,
    required_role: str = "viewer",
    workspace_id: Optional[str] = None,
    workspace_id_param: str = "workspace_id",
    client: Optional[AuthNZClient] = None,
    *,
    introspect: bool = False,
) -> Callable[..., Any]:
    """FastAPI dependency requiring workspace membership (`workspace_id` + `workspace_role`)."""
    normalized = (required_role or "").strip().lower()
    if normalized not in _WORKSPACE_ROLE_LEVELS:
        raise ValueError(
            f"Unknown workspace required_role '{required_role}'. Must be one of: {', '.join(sorted(_WORKSPACE_ROLE_LEVELS))}."
        )
    auth_dep = require_auth(verifier, client, introspect=introspect)

    async def _dependency(
        request: Request,
        claims: Dict[str, Any] = Depends(auth_dep),
    ) -> Dict[str, Any]:
        target_ws = (
            workspace_id
            or request.path_params.get(workspace_id_param)
            or request.query_params.get(workspace_id_param)
        )
        if not target_ws or not has_workspace_role(claims, str(target_ws), normalized):
            raise HTTPException(
                status_code=403,
                detail=f"Missing required workspace role '{required_role}'.",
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
    "has_role",
    "has_workspace_role",
    "require_auth",
    "require_role",
    "require_workspace_role",
    "require_permission",
    "remote_require_auth",
    "remote_require_role",
    "remote_require_permission",
]
