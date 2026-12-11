"""
TaskTracker Extracted Application Test Suite (apps/tasktracker/tests/test_tasktracker.py)
-----------------------------------------------------------------------------------------
Verifies the decoupled TaskTracker app secured via Auth N&Z v2.0 (`auth_nz`):
- App boot, liveness probe, and route registration (/tasks, /team, /notifications, /documents, /ws)
- Auth guard enforcement (401 on unauthenticated /tasks via auth_nz.require_auth)
- WebSocket ConnectionManager node ID & Redis pub/sub loopback envelope
- TaskRepository multi-workspace SQL IN pagination, validation, UoW commit ownership, and ILIKE wildcard escaping
- task_router.get_tasks multi-workspace and zero-membership behavior via AuthNZClient
"""

import uuid
from unittest.mock import AsyncMock, patch
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy.dialects import postgresql

from apps.tasktracker.main import app as tasktracker_app
from apps.tasktracker.models import Task, TeamMember, Notification
from apps.tasktracker.repository import TaskRepository
from apps.tasktracker.task_router import get_tasks
from apps.tasktracker.websocket_router import ConnectionManager


def test_tasktracker_app_routes_and_models():
    openapi = tasktracker_app.openapi()
    paths = set(openapi.get("paths", {}).keys())
    for expected in (
        "/health/live",
        "/tasks",
        "/tasks/{task_id}",
        "/team/members",
        "/team/invite",
        "/notifications",
        "/notifications/read-all",
        "/documents/{doc_id}",
    ):
        assert expected in paths, f"Expected TaskTracker path '{expected}' missing: {paths}"

    assert Task.__tablename__ == "tasks"
    assert TeamMember.__tablename__ == "team_members"
    assert Notification.__tablename__ == "notifications"


@pytest.mark.asyncio
async def test_tasktracker_liveness_and_auth_guard():
    transport = ASGITransport(app=tasktracker_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        live = await client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "ALIVE"

        res = await client.get("/tasks?limit=10&offset=0")
        assert res.status_code == 401
        assert "access_token cookie or Bearer token required" in res.json()["detail"]


@pytest.mark.asyncio
async def test_websocket_connection_manager_node_id_and_envelope():
    published = []

    class MockRedis:
        def publish(self, channel, message):
            published.append((channel, message))

    mgr = ConnectionManager(redis_client=MockRedis(), node_id="node-test-alpha")
    await mgr.broadcast_to_workspace("ws_test", {"event": "task.created", "title": "Test Task"})
    assert len(published) == 1
    channel, raw_msg = published[0]
    assert channel == "ws:workspace:ws_test"
    assert '"_origin_node_id": "node-test-alpha"' in raw_msg


@pytest.mark.asyncio
async def test_task_repository_uow_commit_ownership():
    class MockSession:
        def __init__(self):
            self.committed = False
            self.rolled_back = False

        async def execute(self, stmt):
            class MockResult:
                rowcount = 1
                def scalars(self): return self
                def first(self): return None
            return MockResult()

        async def commit(self):
            self.committed = True

        async def rollback(self):
            self.rolled_back = True

    mock_sess = MockSession()
    repo = TaskRepository()
    await repo.update_task("11111111-1111-1111-1111-111111111111", {"title": "UoW Updated"}, session=mock_sess)
    assert mock_sess.committed is False


@pytest.mark.asyncio
async def test_task_repository_multi_workspace_sql_pagination_and_validation():
    class CapturingSession:
        def __init__(self):
            self.statements = []

        async def execute(self, stmt):
            self.statements.append(stmt)

            class MockResult:
                def scalars(self): return self
                def all(self): return []
                def scalar(self): return 5

            return MockResult()

    mock_sess = CapturingSession()
    repo = TaskRepository()
    ws_1 = uuid.uuid4()
    ws_2 = uuid.uuid4()

    res = await repo.list_tasks(
        workspace_ids=[ws_1, ws_2],
        status="in_progress",
        priority="high",
        limit=3,
        offset=2,
        session=mock_sess,
    )
    assert res["total"] == 5
    assert len(mock_sess.statements) == 2

    compiled_sql = str(
        mock_sess.statements[1].compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert f"'{ws_1}'" in compiled_sql
    assert f"'{ws_2}'" in compiled_sql
    assert "LIMIT 3" in compiled_sql
    assert "OFFSET 2" in compiled_sql
    assert "status = 'in_progress'" in compiled_sql
    assert "priority = 'high'" in compiled_sql
    assert "ORDER BY tasks.created_at DESC, tasks.id ASC" in compiled_sql

    with pytest.raises(ValueError, match="Cannot provide both 'workspace_id' and 'workspace_ids'"):
        await repo.list_tasks(workspace_id=str(ws_1), workspace_ids=[ws_2], session=mock_sess)


@pytest.mark.asyncio
async def test_task_router_get_tasks_multi_workspace_and_zero_membership():
    user_id = str(uuid.uuid4())
    ws_1 = str(uuid.uuid4())
    ws_2 = str(uuid.uuid4())
    current_user = {"user_id": user_id, "roles": ["viewer"], "access_token": "tok"}
    mock_tasks = [
        {"id": "t1", "workspace_id": ws_1, "title": "Task 1"},
        {"id": "t2", "workspace_id": ws_2, "title": "Task 2"},
        {"id": "t3", "workspace_id": ws_1, "title": "Task 3"},
    ]

    with patch(
        "apps.tasktracker.task_router.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": ws_1}, {"id": ws_2}]),
    ), patch(
        "apps.tasktracker.task_router.task_repo.list_tasks",
        new=AsyncMock(return_value={"tasks": mock_tasks, "total": 7}),
    ) as mock_list:
        res = await get_tasks(limit=3, offset=0, current_user=current_user)
        assert res["status"] == "SUCCESS"
        assert res["count"] == 3
        assert res["total"] == 7
        mock_list.assert_awaited_once_with(
            workspace_ids=[uuid.UUID(wid) for wid in sorted([ws_1, ws_2])],
            status=None,
            priority=None,
            assignee_email=None,
            limit=3,
            offset=0,
        )

    with patch(
        "apps.tasktracker.task_router.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[]),
    ), patch(
        "apps.tasktracker.task_router.task_repo.list_tasks",
        new=AsyncMock(),
    ) as mock_empty:
        res_zero = await get_tasks(limit=5, offset=0, current_user=current_user)
        assert res_zero["count"] == 0
        assert res_zero["total"] == 0
        assert res_zero["tasks"] == []
        mock_empty.assert_not_awaited()


@pytest.mark.asyncio
async def test_task_repository_assignee_email_wildcard_escaping():
    class CapturingSession:
        def __init__(self):
            self.statements = []

        async def execute(self, stmt):
            self.statements.append(stmt)

            class MockResult:
                def scalars(self): return self
                def all(self): return []
                def scalar(self): return 0

            return MockResult()

    repo = TaskRepository()
    mock_sess = CapturingSession()
    await repo.list_tasks(assignee_email="alice_smith@co.com", session=mock_sess)
    compiled = mock_sess.statements[1].compile(dialect=postgresql.dialect())
    compiled_sql = str(
        mock_sess.statements[1].compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "lower(tasks.assignee_email) = 'alice_smith@co.com'" in compiled_sql
    assert any(v == r'%"alice\_smith@co.com"%' for v in compiled.params.values())
    assert "ESCAPE '\\'" in compiled_sql or "ESCAPE '\\\\'" in compiled_sql

    mock_sess2 = CapturingSession()
    await repo.list_tasks(assignee_email=r"100%_val\id@co.com", session=mock_sess2)
    compiled2 = mock_sess2.statements[1].compile(dialect=postgresql.dialect())
    compiled_sql2 = str(
        mock_sess2.statements[1].compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert any(v == r'%"100\%\_val\\id@co.com"%' for v in compiled2.params.values())
    assert "ESCAPE" in compiled_sql2
