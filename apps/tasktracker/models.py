"""
TaskTracker Domain SQLAlchemy Models (apps/tasktracker/models.py)
-----------------------------------------------------------------
Decoupled linked-identity models using `auth_nz.Base`. `workspace_id` and `user_id`
store Auth N&Z UUIDs without requiring Python ORM copies of IAM tables.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from auth_nz.models import Base


class Task(Base):
    """Sprint deliverables, action items, and task cards scoped to Auth N&Z workspace UUIDs."""

    __tablename__ = "tasks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="todo", server_default="todo")
    priority: Mapped[str] = mapped_column(String(50), nullable=False, default="medium", server_default="medium")
    assignee_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    assignee_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    assignees: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    tags: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    due_date: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    notifications: Mapped[List["Notification"]] = relationship("Notification", back_populates="task")

    def __repr__(self) -> str:
        return f"<Task(id={self.id}, workspace_id={self.workspace_id}, title='{self.title[:30]}', status='{self.status}')>"


class TeamMember(Base):
    """Workspace-scoped team member and invitation registry."""

    __tablename__ = "team_members"
    __table_args__ = (
        Index("idx_tm_invite_token", "invite_token"),
        Index("idx_tm_workspace_id", "workspace_id"),
        UniqueConstraint("workspace_id", "email", name="uq_team_members_workspace_email"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), nullable=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(50), nullable=False, default="viewer", server_default="viewer")
    department: Mapped[str] = mapped_column(String(100), nullable=False, default="General", server_default="General")
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="active", server_default="active")
    invited_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    invite_token: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    invited_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    def __repr__(self) -> str:
        return f"<TeamMember(id={self.id}, email='{self.email}', role='{self.role}')>"


class Notification(Base):
    """In-app user notifications for tasks, mentions, and workspace events."""

    __tablename__ = "notifications"
    __table_args__ = (
        Index("idx_notif_user", "user_id"),
        Index("idx_notif_read", "user_id", "is_read"),
        Index("idx_notif_created", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    workspace_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), nullable=True)
    task_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tasks.id", ondelete="SET NULL"), nullable=True
    )
    type: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    task: Mapped[Optional["Task"]] = relationship("Task", back_populates="notifications")

    def __repr__(self) -> str:
        return f"<Notification(id={self.id}, user_id={self.user_id}, type='{self.type}', read={self.is_read})>"
