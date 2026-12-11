# Task Tracker App (Example Auth N&Z v2.0 Consumer Showcase)

This standalone example demonstrates how an external Python/FastAPI microservice integrates the **Auth N&Z v2.0** SDK (`l4s3r-authnz`) to protect its endpoints via stateless EdDSA JWKS verification, RFC 7662 token introspection, and `/authz/check`.

---

## Quickstart

### 1. Start the Rust Auth N&Z Server
```bash
JWT_USE_ED25519=true cargo run --bin authnz -- serve --port 8000 --memory-store
```

### 2. Install `l4s3r-authnz` & Run the Example Service
```bash
pip install -e ../..
AUTHNZ_BASE_URL=http://127.0.0.1:8000 uvicorn examples.task_tracker_app.main:app --port 8081 --reload
```

---

## Integration Patterns

```python
from fastapi import Depends, FastAPI
from auth_nz import (
    AuthNZClient,
    JWKSVerifier,
    register_exception_handlers,
    require_auth,
    require_permission,
    require_role,
)

verifier = JWKSVerifier("http://127.0.0.1:8000")
client = AuthNZClient("http://127.0.0.1:8000")

app = FastAPI()
register_exception_handlers(app)

@app.get("/api/me")
async def me(claims=Depends(require_auth(verifier, client))):
    return {"sub": claims["sub"], "roles": claims.get("roles", [])}

@app.post("/api/tasks")
async def create_task(claims=Depends(require_permission(verifier, client, "create", "tasks"))):
    return {"status": "created", "created_by": claims["sub"]}

@app.delete("/api/admin/purge")
async def admin_purge(claims=Depends(require_role(verifier, "admin", client))):
    return {"status": "purged", "actor": claims["sub"]}
```
