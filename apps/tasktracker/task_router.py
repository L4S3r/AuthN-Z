"""
TaskTracker - Task Management Router (apps/tasktracker/task_router.py)
----------------------------------------------------------------------
Secured by Auth N&Z v2.0 (`auth_nz.JWKSVerifier` + `auth_nz.AuthNZClient`).
"""

from typing import Any, Dict, Optional
import logging
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, status

from apps.tasktracker.deps import (
    authnz_client,
    email_svc,
    get_current_user,
    has_role,
)
from apps.tasktracker.emails import send_task_assignment_email
from apps.tasktracker.repository import task_repo
from apps.tasktracker.schemas import TaskCreateRequest, TaskUpdateRequest
from apps.tasktracker.websocket_router import ws_manager

logger = logging.getLogger("tasktracker.task_router")

router = APIRouter(tags=["Task Tracker"])


@router.get("/tasks")
async def get_tasks(
    workspace_id: Optional[str] = None,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assignee_email: Optional[str] = None,
    limit: Optional[int] = Query(None, ge=1, le=200, description="Max records to return per page"),
    offset: int = Query(0, ge=0, description="Offset index for pagination"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieve workspace sprint tasks with strict tenant membership verification via Auth N&Z."""
    roles = current_user.get("roles") or []
    is_superadmin = has_role(roles, "superadmin")
    token = current_user.get("access_token", "")

    if workspace_id:
        if not is_superadmin:
            workspaces = await authnz_client.list_workspaces(token)
            if not any(str(w.get("id")) == str(workspace_id) for w in workspaces):
                raise HTTPException(
                    status_code=403,
                    detail="Access denied: You are not an active member of this workspace.",
                )
        result = await task_repo.list_tasks(
            workspace_id=workspace_id,
            status=status,
            priority=priority,
            assignee_email=assignee_email,
            limit=limit,
            offset=offset,
        )
    elif is_superadmin:
        result = await task_repo.list_tasks(
            status=status,
            priority=priority,
            assignee_email=assignee_email,
            limit=limit,
            offset=offset,
        )
    else:
        workspaces = await authnz_client.list_workspaces(token)
        ws_ids = sorted(
            [uuid.UUID(str(w["id"])) for w in workspaces if w.get("id")],
            key=str,
        )
        if not ws_ids:
            return {"status": "SUCCESS", "count": 0, "total": 0, "tasks": []}
        result = await task_repo.list_tasks(
            workspace_ids=ws_ids,
            status=status,
            priority=priority,
            assignee_email=assignee_email,
            limit=limit,
            offset=offset,
        )

    tasks = result["tasks"]
    return {
        "status": "SUCCESS",
        "count": len(tasks),
        "total": result["total"],
        "tasks": tasks,
    }


@router.get("/tasks/{task_id}")
async def get_task(
    task_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    task = await task_repo.get_task(task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    if not has_role(current_user.get("roles") or [], "superadmin"):
        workspaces = await authnz_client.list_workspaces(current_user.get("access_token", ""))
        if not any(str(w.get("id")) == str(task["workspace_id"]) for w in workspaces):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
    return {"status": "SUCCESS", "task": task}


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
async def create_task(
    req: TaskCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    ws_id = req.workspace_id or current_user.get("workspace_id")
    if not ws_id:
        raise HTTPException(status_code=400, detail="workspace_id is required.")

    allowed = await authnz_client.check_permission(
        access_token=current_user.get("access_token", ""),
        action="create",
        resource_type="tasks",
        resource_id=str(ws_id),
        context={"workspace_id": str(ws_id)},
    )
    if not allowed and not has_role(current_user.get("roles") or [], "editor"):
        raise HTTPException(status_code=403, detail="Editor role or tasks:create permission required.")

    payload = req.model_dump()
    payload["workspace_id"] = str(ws_id)
    payload["created_by"] = current_user.get("email") or current_user["user_id"]
    task = await task_repo.create_task(payload)

    for assignee in task.get("assignees") or []:
        target_email = assignee.get("email")
        if target_email:
            send_task_assignment_email(
                email_svc=email_svc,
                recipient_email=target_email,
                recipient_name=assignee.get("name"),
                task_title=task["title"],
                task_description=task.get("description"),
                priority=task.get("priority"),
                due_date=task.get("due_date"),
                assigned_by=payload["created_by"],
                task_id=task["id"],
            )

    await ws_manager.broadcast_to_workspace(
        str(task["workspace_id"]),
        {"event": "task.created", "task": task},
    )
    return {"status": "SUCCESS", "task": task}


@router.patch("/tasks/{task_id}")
async def update_task(
    task_id: str,
    req: TaskUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    existing = await task_repo.get_task(task_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Task not found.")
    if not has_role(current_user.get("roles") or [], "editor"):
        raise HTTPException(status_code=403, detail="Editor role required to update tasks.")

    updates = {k: v for k, v in req.model_dump(exclude_unset=True).items()}
    updated = await task_repo.update_task(task_id, updates)
    await ws_manager.broadcast_to_workspace(
        str(existing["workspace_id"]),
        {"event": "task.updated", "task": updated},
    )
    return {"status": "SUCCESS", "task": updated}


@router.delete("/tasks/{task_id}")
async def delete_task(
    task_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    existing = await task_repo.get_task(task_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Task not found.")
    if not has_role(current_user.get("roles") or [], "admin"):
        raise HTTPException(status_code=403, detail="Admin role required to delete tasks.")

    await task_repo.delete_task(task_id)
    await ws_manager.broadcast_to_workspace(
        str(existing["workspace_id"]),
        {"event": "task.deleted", "task_id": task_id},
    )
    return {"status": "SUCCESS", "message": "Task deleted.", "task_id": task_id}
