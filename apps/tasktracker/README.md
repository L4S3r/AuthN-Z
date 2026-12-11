# TaskTracker Application (`apps/tasktracker`)

Extracted domain application decoupled onto the **Auth N&Z v2.0** Python SDK (`auth_nz.JWKSVerifier`, `auth_nz.AuthNZClient`, `auth_nz.Base`), containing:
- Sprint tasks (`/tasks`, `/tasks/{task_id}`)
- Legacy team directory (`/team/*`)
- In-app notifications (`/notifications/*`)
- Real-time workspace WebSocket hub (`/ws/workspaces/{workspace_id}`)
- ABAC protected document demo (`/documents/{doc_id}` delegated to `POST /authz/check`)

## Running Locally

```bash
# Terminal 1: Auth N&Z Rust IAM server (port 8000)
JWT_USE_ED25519=true cargo run --bin authnz -- serve --port 8000 --memory-store

# Terminal 2: TaskTracker app service (port 8080)
AUTHNZ_BASE_URL=http://127.0.0.1:8000 uvicorn apps.tasktracker.main:app --host 0.0.0.0 --port 8080 --reload
```

## Reverse Proxy Routing (Caddy Example)

To keep existing frontend URLs (such as `tasks.l4s3r.site`) unchanged when the Rust `authnz` gateway and TaskTracker run as separate processes:

```caddy
auth-api.l4s3r.site {
    @tasktracker path /tasks* /team* /notifications* /ws/* /documents/*
    handle @tasktracker {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        reverse_proxy 127.0.0.1:8000
    }
}
```
