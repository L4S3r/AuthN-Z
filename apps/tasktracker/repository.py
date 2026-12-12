"""
TaskTracker - Task and Team Repository (apps/tasktracker/repository.py)
-----------------------------------------------------------------------
Persistent PostgreSQL storage for team tasks, sprints, members, and invitations using
async SQLAlchemy (asyncpg). Extracted from core task_repository.py in Phase 1.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import logging
import secrets
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import Text, delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.tasktracker.deps import get_session_factory
from apps.tasktracker.models import Task, TeamMember

logger = logging.getLogger("tasktracker.repository")


class TaskRepository:
    def __init__(
        self,
        db_url: Optional[str] = None,
        session_factory: Optional[async_sessionmaker[AsyncSession]] = None,
    ):
        self._custom_session_factory = session_factory
        self._db_url = db_url

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        if self._custom_session_factory is not None:
            return self._custom_session_factory
        return get_session_factory(self._db_url)

    @session_factory.setter
    def session_factory(self, val: async_sessionmaker[AsyncSession]):
        self._custom_session_factory = val

    @asynccontextmanager
    async def _use_session(self, session: Optional[AsyncSession] = None):
        """Yield caller-provided session without auto-committing, or self-owned session with auto-commit."""
        if session is not None:
            yield session, False
        else:
            async with self.session_factory() as new_session:
                yield new_session, True

    async def _resolve_workspace_id(
        self, session: AsyncSession, ws_input: Optional[str]
    ) -> uuid.UUID:
        """Validate workspace UUID supplied by the authenticated Auth N&Z context."""
        if ws_input:
            try:
                return uuid.UUID(str(ws_input).strip())
            except (ValueError, AttributeError) as exc:
                raise ValueError(f"Invalid workspace UUID '{ws_input}'.") from exc
        raise ValueError("Workspace UUID is required before managing tasks.")

    @staticmethod
    def _format_task(task: Task) -> Dict[str, Any]:
        tags = task.tags if isinstance(task.tags, list) else []
        assignees = task.assignees if isinstance(task.assignees, list) else []

        if not assignees and task.assignee_email:
            assignees = [
                {
                    "email": task.assignee_email,
                    "name": task.assignee_name or task.assignee_email.split("@")[0],
                }
            ]

        primary_email = task.assignee_email or (assignees[0]["email"] if assignees else None)
        primary_name = task.assignee_name or (assignees[0]["name"] if assignees else None)

        created_str = task.created_at.isoformat() if isinstance(task.created_at, datetime) else str(task.created_at)
        updated_str = task.updated_at.isoformat() if isinstance(task.updated_at, datetime) else str(task.updated_at)

        return {
            "id": str(task.id),
            "workspace_id": str(task.workspace_id),
            "title": task.title,
            "description": task.description or "",
            "status": task.status,
            "priority": task.priority,
            "assignee_email": primary_email,
            "assignee_name": primary_name,
            "assignees": assignees,
            "created_by": task.created_by,
            "tags": tags,
            "due_date": task.due_date,
            "created_at": created_str,
            "updated_at": updated_str,
        }

    async def list_tasks(
        self,
        workspace_id: Optional[str] = None,
        workspace_ids: Optional[List[uuid.UUID]] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        assignee_email: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        session: Optional[AsyncSession] = None,
    ) -> Dict[str, Any]:
        if workspace_id is not None and workspace_ids is not None:
            raise ValueError("Cannot provide both 'workspace_id' and 'workspace_ids'.")

        async with self._use_session(session) as (sess, _):
            stmt = select(Task)

            if workspace_id:
                try:
                    ws_uid = uuid.UUID(str(workspace_id).strip())
                    stmt = stmt.where(Task.workspace_id == ws_uid)
                except (ValueError, AttributeError):
                    return {"tasks": [], "total": 0}
            elif workspace_ids is not None:
                stmt = stmt.where(Task.workspace_id.in_(workspace_ids))

            if status:
                stmt = stmt.where(Task.status == status.strip())
            if priority:
                stmt = stmt.where(Task.priority == priority.strip())
            if assignee_email:
                target_email = assignee_email.strip().lower()
                escaped_email = (
                    target_email.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                stmt = stmt.where(
                    or_(
                        func.lower(Task.assignee_email) == target_email,
                        Task.assignees.cast(Text).ilike(f'%"{escaped_email}"%', escape="\\"),
                    )
                )

            count_stmt = select(func.count()).select_from(stmt.subquery())
            total_count = (await sess.execute(count_stmt)).scalar() or 0

            stmt = stmt.order_by(Task.created_at.desc(), Task.id.asc()).offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)

            result = await sess.execute(stmt)
            tasks = result.scalars().all()

        formatted = [self._format_task(t) for t in tasks]
        return {"tasks": formatted, "total": total_count}

    async def get_task(
        self, task_id: str, session: Optional[AsyncSession] = None
    ) -> Optional[Dict[str, Any]]:
        if not task_id:
            return None
        try:
            tid = uuid.UUID(str(task_id).strip())
        except (ValueError, AttributeError):
            return None

        async with self._use_session(session) as (sess, _):
            stmt = select(Task).where(Task.id == tid)
            result = await sess.execute(stmt)
            task = result.scalars().first()
            return self._format_task(task) if task else None

    async def create_task(
        self, data: Dict[str, Any], session: Optional[AsyncSession] = None
    ) -> Dict[str, Any]:
        task_id_raw = data.get("id")
        if task_id_raw:
            try:
                task_id = uuid.UUID(str(task_id_raw).strip())
            except (ValueError, AttributeError):
                task_id = uuid.uuid4()
        else:
            task_id = uuid.uuid4()

        tags_raw = data.get("tags", [])
        if isinstance(tags_raw, str):
            try:
                tags = json.loads(tags_raw)
            except Exception:
                tags = []
        else:
            tags = list(tags_raw or [])

        assignees_raw = data.get("assignees") or []
        if isinstance(assignees_raw, str):
            try:
                assignees = json.loads(assignees_raw)
            except Exception:
                assignees = []
        else:
            assignees = list(assignees_raw or [])

        if not assignees and data.get("assignee_email"):
            assignees = [
                {
                    "email": data["assignee_email"],
                    "name": data.get("assignee_name") or data["assignee_email"].split("@")[0],
                    "avatar_url": data.get("assignee_avatar"),
                }
            ]

        primary_email = data.get("assignee_email") or (assignees[0]["email"] if assignees else None)
        primary_name = data.get("assignee_name") or (assignees[0]["name"] if assignees else None)

        async with self._use_session(session) as (sess, should_commit):
            ws_id = await self._resolve_workspace_id(sess, data.get("workspace_id"))
            new_task = Task(
                id=task_id,
                workspace_id=ws_id,
                title=data.get("title", "").strip(),
                description=(data.get("description") or "").strip() or None,
                status=data.get("status", "todo"),
                priority=data.get("priority", "medium"),
                assignee_email=primary_email,
                assignee_name=primary_name,
                assignees=assignees,
                created_by=data.get("created_by", "system"),
                tags=tags,
                due_date=data.get("due_date"),
            )
            sess.add(new_task)
            if should_commit:
                await sess.commit()

        return await self.get_task(str(task_id), session=session)  # type: ignore

    async def update_task(
        self,
        task_id: str,
        updates: Dict[str, Any],
        session: Optional[AsyncSession] = None,
    ) -> Optional[Dict[str, Any]]:
        if not task_id:
            return None
        try:
            tid = uuid.UUID(str(task_id).strip())
        except (ValueError, AttributeError):
            return None

        allowed_fields = {
            "title",
            "description",
            "status",
            "priority",
            "assignee_email",
            "assignee_name",
            "due_date",
            "tags",
            "assignees",
        }
        filtered: Dict[str, Any] = {}

        for key, value in updates.items():
            if key in allowed_fields:
                if key == "tags":
                    if isinstance(value, str):
                        try:
                            filtered["tags"] = json.loads(value)
                        except Exception:
                            filtered["tags"] = []
                    else:
                        filtered["tags"] = list(value or [])
                elif key == "assignees":
                    if isinstance(value, str):
                        try:
                            assignees_data = json.loads(value)
                        except Exception:
                            assignees_data = []
                    else:
                        assignees_data = list(value or [])
                    filtered["assignees"] = assignees_data
                    if assignees_data:
                        if "assignee_email" not in updates:
                            filtered["assignee_email"] = assignees_data[0].get("email")
                        if "assignee_name" not in updates:
                            filtered["assignee_name"] = assignees_data[0].get("name")
                else:
                    filtered[key] = value

        if not filtered:
            return await self.get_task(task_id, session=session)

        async with self._use_session(session) as (sess, should_commit):
            stmt = (
                update(Task)
                .where(Task.id == tid)
                .values(**filtered, updated_at=func.now())
            )
            result = await sess.execute(stmt)
            if should_commit:
                await sess.commit()
            if (result.rowcount or 0) == 0:
                return None

        return await self.get_task(task_id, session=session)

    async def delete_task(
        self, task_id: str, session: Optional[AsyncSession] = None
    ) -> bool:
        if not task_id:
            return False
        try:
            tid = uuid.UUID(str(task_id).strip())
        except (ValueError, AttributeError):
            return False

        async with self._use_session(session) as (sess, should_commit):
            stmt = delete(Task).where(Task.id == tid)
            result = await sess.execute(stmt)
            if should_commit:
                await sess.commit()
            return (result.rowcount or 0) > 0

    async def list_team_members(
        self,
        workspace_id: Optional[str] = None,
        session: Optional[AsyncSession] = None,
    ) -> List[Dict[str, Any]]:
        if not workspace_id:
            return []
        try:
            ws_uuid = uuid.UUID(str(workspace_id).strip())
        except (ValueError, AttributeError):
            return []

        async with self._use_session(session) as (sess, _):
            tm_res = await sess.execute(
                select(TeamMember).where(TeamMember.workspace_id == ws_uuid)
            )
            invites = tm_res.scalars().all()

        members: List[Dict[str, Any]] = []
        for inv in invites:
            email = inv.email.lower()
            inv_created = inv.invited_at.isoformat() if isinstance(inv.invited_at, datetime) else str(inv.invited_at)
            exp_str = inv.expires_at.isoformat() if inv.expires_at else None
            members.append({
                "id": str(inv.id),
                "workspace_id": str(inv.workspace_id) if inv.workspace_id else None,
                "email": inv.email,
                "name": inv.name or email.split("@")[0],
                "role": inv.role,
                "department": inv.department,
                "avatar_url": None,
                "status": inv.status,
                "invited_at": inv_created,
                "expires_at": exp_str,
            })
        return members

    async def create_team_invite(
        self,
        workspace_id: str,
        email: str,
        name: Optional[str] = None,
        role: str = "viewer",
        department: str = "General",
        invited_by: str = "admin",
        invite_token: Optional[str] = None,
        expires_days: int = 7,
        session: Optional[AsyncSession] = None,
    ) -> Dict[str, Any]:
        ws_uuid = uuid.UUID(str(workspace_id).strip())
        clean_email = email.strip().lower()
        clean_name = (name or "").strip() or clean_email.split("@")[0]
        member_id = uuid.uuid4()
        token = invite_token or secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=expires_days)

        stmt = pg_insert(TeamMember).values(
            id=member_id,
            workspace_id=ws_uuid,
            email=clean_email,
            name=clean_name,
            role=role,
            department=department,
            status="invited",
            invited_by=invited_by,
            invite_token=token,
            expires_at=expires_at,
            invited_at=now,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[TeamMember.workspace_id, TeamMember.email],
            set_={
                "name": stmt.excluded.name,
                "role": stmt.excluded.role,
                "department": stmt.excluded.department,
                "invite_token": stmt.excluded.invite_token,
                "expires_at": stmt.excluded.expires_at,
                "invited_at": stmt.excluded.invited_at,
                "status": "invited",
            },
        )

        async with self._use_session(session) as (sess, should_commit):
            await sess.execute(stmt)
            if should_commit:
                await sess.commit()

        return {
            "id": str(member_id),
            "workspace_id": str(ws_uuid),
            "email": clean_email,
            "name": clean_name,
            "role": role,
            "department": department,
            "status": "invited",
            "invited_by": invited_by,
            "expires_at": expires_at.isoformat(),
            "invited_at": now.isoformat(),
        }

    async def invite_member(
        self,
        email: str,
        name: str,
        role: str = "viewer",
        department: str = "General",
        invited_by: str = "admin",
        expires_days: int = 7,
        workspace_id: Optional[str] = None,
        session: Optional[AsyncSession] = None,
    ) -> Dict[str, Any]:
        if not workspace_id:
            raise ValueError("workspace_id is required to invite a team member.")
        return await self.create_team_invite(
            workspace_id=workspace_id,
            email=email,
            name=name,
            role=role,
            department=department,
            invited_by=invited_by,
            expires_days=expires_days,
            session=session,
        )

    async def get_invitation_by_token(
        self, token: str, session: Optional[AsyncSession] = None
    ) -> Optional[Dict[str, Any]]:
        clean_token = (token or "").strip()
        if not clean_token:
            return None

        async with self._use_session(session) as (sess, _):
            stmt = select(TeamMember).where(TeamMember.invite_token == clean_token)
            result = await sess.execute(stmt)
            inv = result.scalars().first()
            if not inv:
                return None

            inv_created = inv.invited_at.isoformat() if isinstance(inv.invited_at, datetime) else str(inv.invited_at)
            exp_str = inv.expires_at.isoformat() if inv.expires_at else None

            data: Dict[str, Any] = {
                "id": str(inv.id),
                "email": inv.email,
                "name": inv.name,
                "role": inv.role,
                "department": inv.department,
                "status": inv.status,
                "invited_by": inv.invited_by,
                "invite_token": inv.invite_token,
                "expires_at": exp_str,
                "invited_at": inv_created,
            }

            if inv.expires_at:
                exp_dt = inv.expires_at if inv.expires_at.tzinfo else inv.expires_at.replace(tzinfo=timezone.utc)
                data["is_expired"] = datetime.now(timezone.utc) > exp_dt
            else:
                data["is_expired"] = False

            return data

    async def accept_invitation(
        self, token: str, session: Optional[AsyncSession] = None
    ) -> bool:
        clean_token = (token or "").strip()
        if not clean_token:
            return False

        async with self._use_session(session) as (sess, should_commit):
            stmt = (
                update(TeamMember)
                .where(TeamMember.invite_token == clean_token)
                .values(status="active", invite_token=None)
            )
            result = await sess.execute(stmt)
            if should_commit:
                await sess.commit()
            return (result.rowcount or 0) > 0

    async def delete_team_member(
        self,
        email: str,
        workspace_id: Optional[str] = None,
        session: Optional[AsyncSession] = None,
    ) -> bool:
        clean_email = (email or "").strip().lower()
        if not clean_email or not workspace_id:
            return False
        try:
            ws_uuid = uuid.UUID(str(workspace_id).strip())
        except (ValueError, AttributeError):
            return False

        async with self._use_session(session) as (sess, should_commit):
            stmt = delete(TeamMember).where(
                TeamMember.workspace_id == ws_uuid,
                func.lower(TeamMember.email) == clean_email,
            )
            result = await sess.execute(stmt)
            if should_commit:
                await sess.commit()
            return (result.rowcount or 0) > 0

    async def remove_member(
        self,
        email: str,
        workspace_id: Optional[str] = None,
        session: Optional[AsyncSession] = None,
    ) -> bool:
        return await self.delete_team_member(email=email, workspace_id=workspace_id, session=session)


task_repo = TaskRepository()
