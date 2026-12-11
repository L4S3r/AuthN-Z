"""
TaskTracker - Protected Document ABAC Demo Router (apps/tasktracker/documents_router.py)
Delegates fine-grained RBAC/ABAC/OPA policy evaluation to Auth N&Z `POST /authz/check`.
"""

from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, status

from apps.tasktracker.deps import authnz_client, get_current_user

router = APIRouter(tags=["Protected Resources"])


@router.get("/documents/{doc_id}")
async def get_protected_document(
    doc_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Protected resource evaluation delegated to Auth N&Z `/authz/check`."""
    doc_attributes = {
        "owner_id": "u_bob",
        "is_public": False,
        "department": "Finance",
        "required_clearance": 2,
    }

    has_access = await authnz_client.check_permission(
        access_token=current_user.get("access_token", ""),
        action="read",
        resource_type="documents",
        resource_id=doc_id,
        resource_attributes=doc_attributes,
    )

    if not has_access:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: You do not possess the required permissions or ownership.",
        )

    return {
        "status": "SUCCESS",
        "document_id": doc_id,
        "content": "Confidential financial intelligence report.",
    }
