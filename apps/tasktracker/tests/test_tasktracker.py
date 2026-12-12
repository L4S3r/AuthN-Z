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


@pytest.mark.asyncio
async def test_wave1_tasktracker_cross_tenant_and_team_isolation():
    from fastapi import HTTPException
    from apps.tasktracker.deps import has_role
    from apps.tasktracker.schemas import TaskCreateRequest, TaskUpdateRequest, TeamInviteRequest
    from apps.tasktracker.task_router import create_task, delete_task, update_task
    from apps.tasktracker.team_router import invite_team_member, list_team_members, remove_team_member

    # 1. Fail-closed role check in TaskTracker deps
    assert has_role(["superadmin"], "admn") is False
    assert has_role(["guest"], "viewer") is False
    assert "workspace_id" not in TaskUpdateRequest.model_fields

    ws_a = str(uuid.uuid4())
    ws_b = str(uuid.uuid4())
    task_in_b = {"id": str(uuid.uuid4()), "workspace_id": ws_b, "title": "Secret B Task"}

    # Global admin who is only a member of ws_a MUST NOT create/update/delete in ws_b
    user_a_only = {
        "user_id": str(uuid.uuid4()),
        "roles": ["admin"],
        "workspace_id": ws_a,
        "workspace_role": "admin",
        "access_token": "tok-a",
    }

    with patch(
        "apps.tasktracker.deps.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": ws_a, "role": "admin", "member_role": "admin", "member_status": "active"}]),
    ), patch(
        "apps.tasktracker.task_router.task_repo.get_task",
        new=AsyncMock(return_value=task_in_b),
    ):
        with pytest.raises(HTTPException) as exc_create:
            await create_task(TaskCreateRequest(title="Inject", workspace_id=ws_b), current_user=user_a_only)
        assert exc_create.value.status_code == 403

        with pytest.raises(HTTPException) as exc_upd:
            await update_task(task_in_b["id"], TaskUpdateRequest(title="Hacked"), current_user=user_a_only)
        assert exc_upd.value.status_code == 403

        with pytest.raises(HTTPException) as exc_del:
            await delete_task(task_in_b["id"], current_user=user_a_only)
        assert exc_del.value.status_code == 403

    # Workspace editor in ws_b cannot delete a task in ws_b (requires workspace admin)
    user_b_editor = {
        "user_id": str(uuid.uuid4()),
        "roles": ["viewer"],
        "workspace_id": ws_b,
        "workspace_role": "editor",
        "access_token": "tok-b-ed",
    }
    with patch(
        "apps.tasktracker.deps.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": ws_b, "role": "editor", "member_role": "editor", "member_status": "active"}]),
    ), patch(
        "apps.tasktracker.task_router.task_repo.get_task",
        new=AsyncMock(return_value=task_in_b),
    ):
        with pytest.raises(HTTPException) as exc_ed_del:
            await delete_task(task_in_b["id"], current_user=user_b_editor)
        assert exc_ed_del.value.status_code == 403

    # Team directory is workspace-scoped; cross-tenant list/invite/remove blocked; invite response leaks no token/url
    with patch(
        "apps.tasktracker.deps.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": ws_a, "role": "admin", "member_role": "admin", "member_status": "active"}]),
    ):
        with pytest.raises(HTTPException) as exc_team_list:
            await list_team_members(workspace_id=ws_b, current_user=user_a_only)
        assert exc_team_list.value.status_code == 403

        with pytest.raises(HTTPException) as exc_team_inv:
            await invite_team_member(
                TeamInviteRequest(email="someone@example.com", role="viewer", workspace_id=ws_b),
                current_user=user_a_only,
            )
        assert exc_team_inv.value.status_code == 403

        with pytest.raises(HTTPException) as exc_team_rm:
            await remove_team_member("someone@example.com", workspace_id=ws_b, current_user=user_a_only)
        assert exc_team_rm.value.status_code == 403

        # Invalid role rejected even in own workspace
        with pytest.raises(HTTPException) as exc_bad_role:
            await invite_team_member(
                TeamInviteRequest(email="someone@example.com", role="superadmin", workspace_id=ws_a),
                current_user=user_a_only,
            )
        assert exc_bad_role.value.status_code == 422

        # Valid invite in ws_a succeeds and does NOT leak invite_url or invite_token
        with patch(
            "apps.tasktracker.team_router.task_repo.create_team_invite",
            new=AsyncMock(
                return_value={
                    "id": str(uuid.uuid4()),
                    "workspace_id": ws_a,
                    "email": "member@example.com",
                    "role": "editor",
                    "status": "invited",
                }
            ),
        ), patch("apps.tasktracker.team_router.email_svc.dispatch_mime_email"):
            inv_res = await invite_team_member(
                TeamInviteRequest(email="member@example.com", role="editor", workspace_id=ws_a),
                current_user=user_a_only,
            )
            assert inv_res["status"] == "SUCCESS"
            assert "invite_url" not in inv_res
            assert "invite_token" not in inv_res["member"]

    # Repository update_task strips workspace_id even if passed directly
    class NoopSession:
        async def execute(self, stmt):
            raise AssertionError("Should not execute SQL when only workspace_id was supplied")

    repo = TaskRepository()
    with patch.object(repo, "get_task", new=AsyncMock(return_value=task_in_b)):
        unchanged = await repo.update_task(task_in_b["id"], {"workspace_id": ws_a}, session=NoopSession())
        assert unchanged == task_in_b


@pytest.mark.asyncio
async def test_wave5_assignee_validation_and_outbound_email_rate_limit():
    from fastapi import HTTPException
    from apps.tasktracker.deps import OutboundEmailRateLimiter, outbound_email_limiter
    from apps.tasktracker.schemas import TaskCreateRequest, TaskUpdateRequest
    from apps.tasktracker.task_router import create_task, update_task

    ws_id = str(uuid.uuid4())
    user = {
        "user_id": str(uuid.uuid4()),
        "roles": ["viewer"],
        "workspace_id": ws_id,
        "workspace_role": "editor",
        "access_token": "tok-ws",
        "claims": {"sub": "u-1"},
    }
    active_members = [
        {"email": "alice@team.test", "status": "active"},
        {"email": "pending@team.test", "status": "invited"},
    ]

    with patch(
        "apps.tasktracker.deps.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": ws_id, "member_role": "editor", "member_status": "active"}]),
    ), patch(
        "apps.tasktracker.deps.authnz_client.list_workspace_members",
        new=AsyncMock(return_value=active_members),
    ), patch(
        "apps.tasktracker.deps.authnz_client.get_me",
        new=AsyncMock(return_value={"user": {"email": "creator@team.test"}}),
    ), patch(
        "apps.tasktracker.task_router.send_task_assignment_email",
    ) as mock_send, patch(
        "apps.tasktracker.task_router.task_repo.create_task",
        new=AsyncMock(
            side_effect=lambda p: {
                "id": str(uuid.uuid4()),
                "workspace_id": p["workspace_id"],
                "title": p["title"],
                "assignees": p.get("assignees") or [],
                "created_by": p["created_by"],
            }
        ),
    ):
        # 1. Arbitrary external email (phishing relay attempt) rejected with 400 and ZERO emails sent
        with pytest.raises(HTTPException) as exc_ext:
            await create_task(
                TaskCreateRequest(
                    title="Phishing Test",
                    workspace_id=ws_id,
                    assignees=[{"email": "victim@external.evil"}],
                ),
                current_user=user,
            )
        assert exc_ext.value.status_code == 400
        mock_send.assert_not_called()

        # 2. Pending (non-active) invitee also rejected with 400
        with pytest.raises(HTTPException) as exc_pend:
            await create_task(
                TaskCreateRequest(
                    title="Pending Test",
                    workspace_id=ws_id,
                    assignees=[{"email": "pending@team.test"}],
                ),
                current_user=user,
            )
        assert exc_pend.value.status_code == 400
        mock_send.assert_not_called()

        # 3. Active workspace member succeeds and resolves creator actor label via /auth/me
        outbound_email_limiter.reset()
        res = await create_task(
            TaskCreateRequest(
                title="Legit Sprint Task",
                workspace_id=ws_id,
                assignees=[{"email": "alice@team.test"}],
            ),
            current_user=user,
        )
        assert res["status"] == "SUCCESS"
        assert res["task"]["created_by"] == "creator@team.test"
        assert mock_send.call_count == 1

        # 4. Outbound email rate limit triggers 429
        tight_limiter = OutboundEmailRateLimiter(max_per_window=1, window_seconds=60.0)
        assert tight_limiter.check_and_consume(user["user_id"], 1) is True
        assert tight_limiter.check_and_consume(user["user_id"], 1) is False
        with patch("apps.tasktracker.task_router.outbound_email_limiter", tight_limiter):
            with pytest.raises(HTTPException) as exc_rl:
                await create_task(
                    TaskCreateRequest(
                        title="Spam Task",
                        workspace_id=ws_id,
                        assignees=[{"email": "alice@team.test"}],
                    ),
                    current_user=user,
                )
            assert exc_rl.value.status_code == 429

        # 5. update_task also validates assignees against workspace members
        with patch(
            "apps.tasktracker.task_router.task_repo.get_task",
            new=AsyncMock(return_value={"id": "t-1", "workspace_id": ws_id, "title": "Existing"}),
        ):
            with pytest.raises(HTTPException) as exc_upd_ext:
                await update_task(
                    "t-1",
                    TaskUpdateRequest(assignees=[{"email": "stranger@evil.test"}]),
                    current_user=user,
                )
            assert exc_upd_ext.value.status_code == 400


@pytest.mark.asyncio
async def test_wave5_cors_smtp_tls_prod_db_guard_and_websocket_hardening(monkeypatch):
    import asyncio
    import ssl
    import time
    from unittest.mock import MagicMock
    from apps.tasktracker.deps import TaskTrackerMailer, TaskTrackerSettings, settings as global_settings
    from apps.tasktracker.websocket_router import workspace_websocket

    # 1. Production settings reject unset DATABASE_URL and omit localhost / Vercel wildcard
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("FRONTEND_URL", "https://tasks.company.example")
    monkeypatch.delenv("TASKTRACKER_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("CORS_ORIGIN_REGEX", raising=False)
    prod_settings = TaskTrackerSettings()
    assert prod_settings.CORS_ALLOWED_ORIGINS == ["https://tasks.company.example"]
    assert prod_settings.CORS_ORIGIN_REGEX is None
    assert prod_settings.is_origin_allowed("https://tasks.company.example") is True
    assert prod_settings.is_origin_allowed("http://localhost:3000") is False
    assert prod_settings.is_origin_allowed("https://l4s3r-attacker.vercel.app") is False
    with pytest.raises(RuntimeError, match="TASKTRACKER_DATABASE_URL"):
        prod_settings.validate_security()

    # Live CORS middleware rejects hard-coded Vercel origin
    transport = ASGITransport(app=tasktracker_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        preflight = await client.options(
            "/health/live",
            headers={
                "Origin": "https://l4s3r-attacker.vercel.app",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in {k.lower() for k in preflight.headers}

    # 2. SMTP uses explicit ssl.SSLContext and never leaks raw exception text in return dict
    mailer = TaskTrackerMailer()
    captured_ctx = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def starttls(self, context=None):
            captured_ctx["ctx"] = context

        def login(self, user, pw):
            raise RuntimeError("sensitive internal smtp auth failure secret-host-10.0.0.9")

        def quit(self):
            pass

    monkeypatch.setattr(global_settings, "SMTP_HOST", "smtp.example.test")
    monkeypatch.setattr(global_settings, "SMTP_PORT", 587)
    monkeypatch.setattr(global_settings, "SMTP_USER", "mailer")
    monkeypatch.setattr(global_settings, "SMTP_PASSWORD", "secret")
    with patch("apps.tasktracker.deps.smtplib.SMTP", FakeSMTP):
        out = mailer.dispatch_mime_email("u@example.test", "Subj", "Text", "<p>Html</p>")
    assert isinstance(captured_ctx.get("ctx"), ssl.SSLContext)
    assert out["sent"] is False
    assert out["error"] == "SMTP_DELIVERY_FAILED"
    assert "10.0.0.9" not in str(out)

    # 3. WebSocket rejects disallowed Origin, rejects ?token= in prod, and closes on token expiry
    class FakeWebSocket:
        def __init__(self, headers=None, cookies=None):
            self.headers = {k.lower(): v for k, v in (headers or {}).items()}
            self.cookies = dict(cookies or {})
            self.accepted = False
            self.closed = []

        async def accept(self, subprotocol=None):
            self.accepted = True

        async def close(self, code=1000, reason=None):
            self.closed.append((code, reason))

        async def receive_text(self):
            await asyncio.sleep(5)
            return "ping"

    # Disallowed origin -> closed with 1008 before accept
    ws_bad_origin = FakeWebSocket(
        headers={"origin": "https://evil.attacker.example"},
        cookies={"access_token": "tok"},
    )
    await workspace_websocket(ws_bad_origin, "ws-1", token=None)
    assert ws_bad_origin.accepted is False
    assert ws_bad_origin.closed and ws_bad_origin.closed[0][0] == 1008

    # Production ?token= query param -> rejected with 1008
    monkeypatch.setattr(global_settings, "ENVIRONMENT", "production")
    ws_query_prod = FakeWebSocket(headers={"origin": "http://localhost:3000"})
    await workspace_websocket(ws_query_prod, "ws-1", token="secret-in-url")
    assert ws_query_prod.accepted is False
    assert ws_query_prod.closed and ws_query_prod.closed[0][0] == 1008

    # Active socket closes promptly when token exp is reached
    monkeypatch.setattr(global_settings, "ENVIRONMENT", "development")
    ws_expiring = FakeWebSocket(
        headers={"origin": "http://localhost:3000", "authorization": "Bearer short-tok"},
    )
    soon_exp = int(time.time()) + 1
    with patch(
        "apps.tasktracker.websocket_router.jwks_verifier.verify_access_token",
        new=AsyncMock(return_value={"sub": "u-ws", "roles": ["viewer"], "exp": soon_exp}),
    ), patch(
        "apps.tasktracker.websocket_router.authnz_client.list_workspaces",
        new=AsyncMock(return_value=[{"id": "ws-1"}]),
    ):
        await asyncio.wait_for(workspace_websocket(ws_expiring, "ws-1", token=None), timeout=4.0)
    assert ws_expiring.accepted is True
    assert any(code == 1008 and reason == "Token expired" for code, reason in ws_expiring.closed)
