"""
TaskTracker Request & Response Schemas (apps/tasktracker/schemas.py)
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, EmailStr, Field


class TeamInviteRequest(BaseModel):
    email: EmailStr = Field(..., min_length=5, max_length=100)
    name: Optional[str] = None
    role: Optional[str] = "viewer"
    department: Optional[str] = "General"
    provision_password: Optional[str] = None


class TeamAcceptInviteRequest(BaseModel):
    token: str = Field(..., min_length=10)
    password: str = Field(..., min_length=8)
    name: Optional[str] = None


class TaskCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = ""
    status: Optional[str] = "todo"
    priority: Optional[str] = "medium"
    workspace_id: Optional[str] = "ws_default"
    assignee_email: Optional[str] = None
    assignee_name: Optional[str] = None
    assignees: Optional[List[Dict[str, Any]]] = None
    tags: Optional[List[str]] = []
    due_date: Optional[str] = None


class TaskUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    workspace_id: Optional[str] = None
    assignee_email: Optional[str] = None
    assignee_name: Optional[str] = None
    assignees: Optional[List[Dict[str, Any]]] = None
    tags: Optional[List[str]] = None
    due_date: Optional[str] = None
