"""
Example FastAPI Consumer App Secured by Auth N&Z v2.0 (Rust Service + Python SDK)
Run:
    AUTHNZ_BASE_URL=http://127.0.0.1:8000 uvicorn examples.task_tracker_app.main:app --port 8081
"""

import os
from fastapi import Depends, FastAPI

from auth_nz import (
    AuthNZClient,
    JWKSVerifier,
    register_exception_handlers,
    require_auth,
    require_permission,
    require_role,
)

AUTHNZ_URL = os.getenv("AUTHNZ_BASE_URL", "http://127.0.0.1:8000")
verifier = JWKSVerifier(AUTHNZ_URL)
client = AuthNZClient(AUTHNZ_URL)

app = FastAPI(title="TaskTracker Showcase (Auth N&Z v2.0)")
register_exception_handlers(app)


@app.get("/health")
async def health():
    return {"status": "ok", "authnz": AUTHNZ_URL}


@app.get("/api/me")
async def me(claims=Depends(require_auth(verifier, client))):
    return {"sub": claims["sub"], "roles": claims.get("roles", [])}


@app.post("/api/tasks")
async def create_task(claims=Depends(require_permission(verifier, client, "create", "tasks"))):
    return {"status": "created", "created_by": claims["sub"]}


@app.delete("/api/admin/purge")
async def admin_purge(claims=Depends(require_role(verifier, "admin", client))):
    return {"status": "purged", "actor": claims["sub"]}
