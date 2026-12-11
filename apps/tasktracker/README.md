# TaskTracker Application (`apps/tasktracker`)

Extracted domain application containing:
- Sprint tasks (`/tasks`, `/tasks/{task_id}`)
- Legacy team invitations (`/team/*`)
- In-app notifications (`/notifications/*`)
- Real-time workspace WebSocket hub (`/ws/workspaces/{workspace_id}`)
- ABAC protected document demo (`/documents/{doc_id}`)

## Running Locally

```bash
# Terminal 1: Auth N&Z core IAM gateway (port 8000)
uvicorn server:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2: TaskTracker app service (port 8080)
uvicorn apps.tasktracker.main:app --host 0.0.0.0 --port 8080 --reload
```

## Reverse Proxy Routing (Caddy Example)

To keep existing frontend URLs (such as `tasks.l4s3r.site`) unchanged when Auth N&Z and TaskTracker run as separate processes:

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
