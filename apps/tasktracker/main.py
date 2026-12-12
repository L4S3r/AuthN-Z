"""
TaskTracker Standalone Application (apps/tasktracker/main.py)
-------------------------------------------------------------
Secured via Auth N&Z v2.0 (`auth_nz` JWKS verifier + `AuthNZClient`).
Run locally:
    uvicorn apps.tasktracker.main:app --host 0.0.0.0 --port 8080 --reload
"""

from contextlib import asynccontextmanager
import logging
from typing import Dict
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from auth_nz import Base, register_exception_handlers
from apps.tasktracker.deps import get_engine, settings
import apps.tasktracker.models  # noqa: F401 - register Task/TeamMember/Notification tables
from apps.tasktracker.task_router import router as task_router
from apps.tasktracker.team_router import router as team_router
from apps.tasktracker.notification_router import router as notification_router
from apps.tasktracker.websocket_router import (
    router as websocket_router,
    start_redis_pubsub_listener,
    stop_redis_pubsub_listener,
)
from apps.tasktracker.documents_router import router as documents_router

logger = logging.getLogger("tasktracker.server")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_security()
    if not settings.is_production:
        try:
            engine = get_engine()
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        except Exception as exc:
            logger.warning("TaskTracker local table auto-creation skipped: %s", exc)

    start_redis_pubsub_listener()
    yield
    await stop_redis_pubsub_listener()


app = FastAPI(
    lifespan=lifespan,
    title="TaskTracker Application Service",
    description="Sprint task tracker, notifications, and realtime WebSocket service secured by Auth N&Z v2.0.",
    version="2.0.0",
    docs_url="/docs" if settings.docs_enabled else None,
    redoc_url="/redoc" if settings.docs_enabled else None,
    openapi_url="/openapi.json" if settings.docs_enabled else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOWED_ORIGINS,
    allow_origin_regex=settings.CORS_ORIGIN_REGEX,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
        "X-CSRF-Token",
        "X-Request-ID",
        "If-None-Match",
    ],
)

register_exception_handlers(app)

app.include_router(task_router)
app.include_router(team_router)
app.include_router(notification_router)
app.include_router(websocket_router)
app.include_router(documents_router)


@app.get("/health/live", tags=["Health"])
async def liveness_probe() -> Dict[str, str]:
    return {"status": "ALIVE", "service": "TaskTracker"}
