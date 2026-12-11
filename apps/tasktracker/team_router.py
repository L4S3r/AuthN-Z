"""
TaskTracker - Legacy Team Directory Router (apps/tasktracker/team_router.py)
Secured by Auth N&Z v2.0 (`auth_nz.JWKSVerifier`).
"""

from typing import Any, Dict
import secrets
from fastapi import APIRouter, Depends, HTTPException, status

from apps.tasktracker.deps import email_svc, get_current_user, has_role
from apps.tasktracker.repository import task_repo
from apps.tasktracker.schemas import TeamInviteRequest

router = APIRouter(tags=["Team Management"])


@router.get("/team/members")
async def list_team_members(
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if not has_role(current_user.get("roles") or [], "viewer"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Viewer role required.")
    members = await task_repo.list_team_members()
    return {"status": "SUCCESS", "count": len(members), "members": members}


@router.post("/team/invite")
async def invite_team_member(
    req: TeamInviteRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if not has_role(current_user.get("roles") or [], "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required.")

    token = secrets.token_urlsafe(32)
    invite = await task_repo.create_team_invite(
        email=req.email,
        name=req.name,
        role=req.role,
        department=req.department,
        invited_by=current_user.get("email") or current_user["user_id"],
        invite_token=token,
    )
    invite_url = f"{email_svc.frontend_url}/accept-invite?token={token}"
    email_svc.dispatch_mime_email(
        recipient_email=req.email,
        subject="TaskTracker Team Invitation",
        text_content=f"You have been invited to join TaskTracker as {req.role}: {invite_url}",
        html_content=f'<p>You have been invited to TaskTracker. <a href="{invite_url}">Accept Invitation</a></p>',
    )
    return {
        "status": "SUCCESS",
        "message": f"Invitation dispatched to {req.email}.",
        "invite_url": invite_url,
        "member": invite,
    }


@router.delete("/team/members/{email}")
async def remove_team_member(
    email: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if not has_role(current_user.get("roles") or [], "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required.")
    deleted = await task_repo.delete_team_member(email)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team member not found.")
    return {"status": "SUCCESS", "message": f"Removed team member {email}."}
