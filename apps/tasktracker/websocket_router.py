"""
TaskTracker - Real-Time WebSocket Router & Event Gateway (apps/tasktracker/websocket_router.py)
-----------------------------------------------------------------------------------------------
Authenticates WebSocket connections via Auth N&Z v2.0 (`auth_nz.JWKSVerifier`),
persists in-app notifications, and fans out workspace/user events over Redis Pub/Sub.
"""

import asyncio
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, Dict, Optional, Set, Tuple
import urllib.parse
import uuid

try:
    import redis.asyncio as aioredis
except ImportError:
    aioredis = None

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect, status

from apps.tasktracker.deps import (
    authnz_client,
    get_session_factory,
    has_role,
    jwks_verifier,
    settings,
)
from apps.tasktracker.models import Notification

logger = logging.getLogger("tasktracker.websocket")

router = APIRouter(tags=["Realtime WebSockets"])

NODE_ID = str(uuid.uuid4())


class ConnectionManager:
    """Manages active WebSocket connections grouped by workspace and user channels."""

    def __init__(self, redis_client: Optional[Any] = None, node_id: Optional[str] = None):
        self.active_workspace_connections: Dict[str, Set[WebSocket]] = {}
        self.active_user_connections: Dict[str, Set[WebSocket]] = {}
        self.redis_client = redis_client
        self.node_id = node_id or NODE_ID

    async def connect(
        self,
        websocket: WebSocket,
        workspace_id: str,
        user_id: str,
        subprotocol: Optional[str] = None,
    ):
        await websocket.accept(subprotocol=subprotocol)
        self.active_workspace_connections.setdefault(workspace_id, set()).add(websocket)
        self.active_user_connections.setdefault(user_id, set()).add(websocket)

    def disconnect(self, websocket: WebSocket, workspace_id: str, user_id: str):
        if workspace_id in self.active_workspace_connections:
            self.active_workspace_connections[workspace_id].discard(websocket)
            if not self.active_workspace_connections[workspace_id]:
                self.active_workspace_connections.pop(workspace_id, None)
        if user_id in self.active_user_connections:
            self.active_user_connections[user_id].discard(websocket)
            if not self.active_user_connections[user_id]:
                self.active_user_connections.pop(user_id, None)

    async def _send_to_local_sockets(self, sockets: Set[WebSocket], payload: Dict[str, Any]):
        dead: Set[WebSocket] = set()
        for ws in list(sockets):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.add(ws)
        for ws in dead:
            sockets.discard(ws)

    async def broadcast_to_workspace(self, workspace_id: str, event_payload: Dict[str, Any]):
        local_sockets = self.active_workspace_connections.get(workspace_id, set())
        if local_sockets:
            await self._send_to_local_sockets(local_sockets, event_payload)

        if self.redis_client is not None:
            envelope = dict(event_payload)
            envelope["_origin_node_id"] = self.node_id
            try:
                self.redis_client.publish(f"ws:workspace:{workspace_id}", json.dumps(envelope))
            except Exception as exc:
                logger.debug("Redis publish failed for workspace %s: %s", workspace_id, exc)

    async def send_to_user(self, user_id: str, event_payload: Dict[str, Any]):
        local_sockets = self.active_user_connections.get(user_id, set())
        if local_sockets:
            await self._send_to_local_sockets(local_sockets, event_payload)

        if self.redis_client is not None:
            envelope = dict(event_payload)
            envelope["_origin_node_id"] = self.node_id
            try:
                self.redis_client.publish(f"ws:user:{user_id}", json.dumps(envelope))
            except Exception as exc:
                logger.debug("Redis publish failed for user %s: %s", user_id, exc)


ws_manager = ConnectionManager(redis_client=None, node_id=NODE_ID)

_pubsub_task: Optional[asyncio.Task] = None


async def _redis_pubsub_loop(redis_url: Optional[str] = None):
    if aioredis is None:
        return
    target_url = redis_url or settings.get_redis_url()
    try:
        client = aioredis.from_url(target_url, decode_responses=True)
        pubsub = client.pubsub()
        await pubsub.psubscribe("ws:workspace:*", "ws:user:*")
        async for message in pubsub.listen():
            if message.get("type") != "pmessage":
                continue
            channel = str(message.get("channel", ""))
            raw = message.get("data")
            if not isinstance(raw, str):
                continue
            try:
                payload = json.loads(raw)
            except Exception:
                continue
            if payload.pop("_origin_node_id", None) == ws_manager.node_id:
                continue
            if channel.startswith("ws:workspace:"):
                ws_id = channel.split("ws:workspace:", 1)[1]
                await ws_manager._send_to_local_sockets(
                    ws_manager.active_workspace_connections.get(ws_id, set()), payload
                )
            elif channel.startswith("ws:user:"):
                uid = channel.split("ws:user:", 1)[1]
                await ws_manager._send_to_local_sockets(
                    ws_manager.active_user_connections.get(uid, set()), payload
                )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("TaskTracker Redis pubsub listener stopped: %s", exc)


def start_redis_pubsub_listener():
    global _pubsub_task
    if _pubsub_task is None or _pubsub_task.done():
        try:
            loop = asyncio.get_running_loop()
            _pubsub_task = loop.create_task(_redis_pubsub_loop())
        except RuntimeError:
            pass


async def stop_redis_pubsub_listener():
    global _pubsub_task
    if _pubsub_task and not _pubsub_task.done():
        _pubsub_task.cancel()
        try:
            await _pubsub_task
        except asyncio.CancelledError:
            pass
    _pubsub_task = None


async def create_and_push_notification(
    user_id: str,
    notification_type: str,
    title: str,
    message: str,
    workspace_id: Optional[str] = None,
    task_id: Optional[str] = None,
    link: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    try:
        uid = uuid.UUID(str(user_id).strip())
        ws_uid = uuid.UUID(str(workspace_id).strip()) if workspace_id else None
        task_uid = uuid.UUID(str(task_id).strip()) if task_id else None
    except Exception:
        return None

    session_factory = get_session_factory()
    async with session_factory() as session:
        notif = Notification(
            user_id=uid,
            workspace_id=ws_uid,
            task_id=task_uid,
            type=notification_type,
            title=title,
            message=message,
            link=link,
            is_read=False,
        )
        session.add(notif)
        await session.commit()
        await session.refresh(notif)
        payload = {
            "id": str(notif.id),
            "user_id": str(notif.user_id),
            "workspace_id": str(notif.workspace_id) if notif.workspace_id else None,
            "task_id": str(notif.task_id) if notif.task_id else None,
            "type": notif.type,
            "title": notif.title,
            "message": notif.message,
            "link": notif.link,
            "is_read": 0,
            "created_at": notif.created_at.isoformat() if notif.created_at else datetime.now(timezone.utc).isoformat(),
        }

    await ws_manager.send_to_user(str(uid), {"event": "notification.received", "notification": payload})
    return payload


WS_RECHECK_INTERVAL_SECONDS = 60.0


def _extract_ws_token(
    websocket: WebSocket, query_token: Optional[str]
) -> Tuple[Optional[str], Optional[str], bool]:
    """Extract WebSocket access token from Authorization header, Sec-WebSocket-Protocol, cookie, or (non-prod only) query.

    Returns `(token, accepted_subprotocol, used_cookie)`.
    """
    auth_hdr = websocket.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok, None, False

    proto_hdr = websocket.headers.get("sec-websocket-protocol") or ""
    if proto_hdr:
        parts = [p.strip() for p in proto_hdr.split(",") if p.strip()]
        if len(parts) >= 2 and parts[0].lower() == "bearer":
            return parts[1], parts[0], False

    cookie_tok = websocket.cookies.get("access_token")
    if cookie_tok:
        return cookie_tok, None, True

    if query_token:
        if settings.is_production:
            logger.warning("Rejected WebSocket ?token= query parameter in production.")
            return None, None, False
        logger.warning("Deprecated WebSocket ?token= query parameter used in non-production mode.")
        return query_token, None, False

    return None, None, False


def _is_ws_origin_permitted(websocket: WebSocket, used_cookie: bool) -> bool:
    """Validate WebSocket `Origin` header against TaskTracker's configured CORS allowlist."""
    origin = websocket.headers.get("origin")
    if origin:
        return settings.is_origin_allowed(origin)
    # Browsers always send Origin; reject missing Origin for cookie-authenticated sockets in production.
    if used_cookie and settings.is_production:
        return False
    return True


@router.websocket("/ws/workspaces/{workspace_id}")
async def workspace_websocket(
    websocket: WebSocket,
    workspace_id: str,
    token: Optional[str] = Query(None),
):
    raw_token, accepted_subprotocol, used_cookie = _extract_ws_token(websocket, token)
    if not raw_token or not _is_ws_origin_permitted(websocket, used_cookie):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    clean_token = urllib.parse.unquote(raw_token).strip()
    try:
        claims = await jwks_verifier.verify_access_token(clean_token)
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    user_id = claims["sub"]
    is_superadmin = has_role(claims.get("roles") or [], "superadmin")
    if not is_superadmin:
        try:
            workspaces = await authnz_client.list_workspaces(clean_token)
            if not any(str(w.get("id")) == str(workspace_id) for w in workspaces):
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
        except Exception:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    exp_ts = int(claims.get("exp") or 0)
    await ws_manager.connect(websocket, workspace_id, user_id, subprotocol=accepted_subprotocol)
    try:
        while True:
            now_ts = time.time()
            remaining = exp_ts - now_ts
            if remaining <= 0:
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Token expired")
                return
            wait_secs = min(remaining, WS_RECHECK_INTERVAL_SECONDS)
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=wait_secs)
            except asyncio.TimeoutError:
                if time.time() >= exp_ts:
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Token expired")
                    return
                if not is_superadmin:
                    try:
                        workspaces = await authnz_client.list_workspaces(clean_token)
                        if not any(str(w.get("id")) == str(workspace_id) for w in workspaces):
                            await websocket.close(
                                code=status.WS_1008_POLICY_VIOLATION,
                                reason="Workspace access revoked",
                            )
                            return
                    except Exception:
                        await websocket.close(
                            code=status.WS_1008_POLICY_VIOLATION,
                            reason="Session revalidation failed",
                        )
                        return
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(websocket, workspace_id, user_id)
