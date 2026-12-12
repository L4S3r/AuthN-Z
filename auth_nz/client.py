"""
Async HTTP client for integrating Python services with the standalone Rust Auth N&Z service.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx


from auth_nz.jwks import validate_base_url


class AuthNZClient:
    """Async client for Auth N&Z RFC 7662 introspection, `/authz/check`, and identity APIs."""

    def __init__(
        self,
        base_url: str,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        timeout: float = 5.0,
        *,
        allow_insecure_http: bool = False,
    ) -> None:
        self.base_url = validate_base_url(base_url, allow_insecure_http=allow_insecure_http)
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout

    async def introspect(self, token: str) -> Dict[str, Any]:
        auth = (self.client_id, self.client_secret) if self.client_id and self.client_secret else None
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                f"{self.base_url}/oauth/introspect",
                data={"token": token},
                auth=auth,
            )
            resp.raise_for_status()
            return resp.json()

    async def check_permission(
        self,
        access_token: str,
        action: str,
        resource_type: str,
        resource_id: str = "*",
        resource_attributes: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                f"{self.base_url}/authz/check",
                headers={"Authorization": f"Bearer {access_token}"},
                json={
                    "action": action,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "resource_attributes": resource_attributes or {},
                    "context": context or {},
                },
            )
            resp.raise_for_status()
            return bool(resp.json().get("allowed", False))

    async def check_batch(
        self,
        access_token: str,
        checks: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(
                f"{self.base_url}/authz/check/batch",
                headers={"Authorization": f"Bearer {access_token}"},
                json={"checks": checks},
            )
            resp.raise_for_status()
            return list(resp.json().get("results", []))

    async def get_me(self, access_token: str) -> Dict[str, Any]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(
                f"{self.base_url}/auth/me",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            resp.raise_for_status()
            return resp.json()

    async def list_workspaces(self, access_token: str) -> List[Dict[str, Any]]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(
                f"{self.base_url}/workspaces",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            resp.raise_for_status()
            data = resp.json()
            return list(data.get("workspaces", []))

    async def list_workspace_members(
        self, access_token: str, workspace_id: str
    ) -> List[Dict[str, Any]]:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(
                f"{self.base_url}/workspaces/{workspace_id}/members",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            resp.raise_for_status()
            data = resp.json()
            return list(data.get("members", []))
