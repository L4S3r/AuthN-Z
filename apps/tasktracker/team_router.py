"""
TaskTracker - Workspace-Scoped Team Directory Router (apps/tasktracker/team_router.py)
Secured by Auth N&Z v2.0 (`auth_nz.JWKSVerifier` + workspace membership checks).
"""

from typing import Any, Dict, Optional
import secrets
from fastapi import APIRouter, Depends, HTTPException, Query, status

from apps.tasktracker.deps import (
    WORKSPACE_ROLE_LEVELS,
    email_svc,
    get_current_user,
    outbound_email_limiter,
    require_workspace_member,
    resolve_actor_label,
)
from apps.tasktracker.repository import task_repo
from apps.tasktracker.schemas import TeamInviteRequest

router = APIRouter(tags=["Team Management"])


@router.get("/team/members")
async def list_team_members(
    workspace_id: Optional[str] = Query(None, description="Target workspace UUID"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    ws_id = workspace_id or current_user.get("workspace_id")
    await require_workspace_member(current_user, ws_id, min_role="viewer")
    members = await task_repo.list_team_members(workspace_id=str(ws_id))
    return {"status": "SUCCESS", "workspace_id": str(ws_id), "count": len(members), "members": members}


@router.post("/team/invite")
async def invite_team_member(
    req: TeamInviteRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    ws_id = req.workspace_id or current_user.get("workspace_id")
    await require_workspace_member(current_user, ws_id, min_role="admin")

    clean_role = (req.role or "viewer").strip().lower()
    if clean_role not in WORKSPACE_ROLE_LEVELS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Role must be one of: admin, editor, viewer.",
        )

    if not outbound_email_limiter.check_and_consume(current_user["user_id"], 1):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Outbound email rate limit exceeded. Please retry later.",
        )

    actor_label = await resolve_actor_label(current_user)
    token = secrets.token_urlsafe(32)
    invite = await task_repo.create_team_invite(
        workspace_id=str(ws_id),
        email=req.email,
        name=req.name,
        role=clean_role,
        department=req.department or "General",
        invited_by=actor_label,
        invite_token=token,
    )
    invite_url = f"{email_svc.frontend_url}/accept-invite?token={token}"
    email_svc.dispatch_mime_email(
        recipient_email=req.email,
        subject="TaskTracker Team Invitation",
        text_content=f"You have been invited to join TaskTracker as {clean_role}: {invite_url}",
        html_content=f'<p>You have been invited to TaskTracker. <a href="{invite_url}">Accept Invitation</a></p>',
    )
    safe_member = {k: v for k, v in invite.items() if k != "invite_token"}
    return {
        "status": "SUCCESS",
        "message": f"Invitation dispatched to {req.email}.",
        "member": safe_member,
    }


@router.delete("/team/members/{email}")
async def remove_team_member(
    email: str,
    workspace_id: Optional[str] = Query(None, description="Target workspace UUID"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    ws_id = workspace_id or current_user.get("workspace_id")
    await require_workspace_member(current_user, ws_id, min_role="admin")
    deleted = await task_repo.delete_team_member(email=email, workspace_id=str(ws_id))
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team member not found.")
    return {"status": "SUCCESS", "message": f"Removed team member {email}."}
