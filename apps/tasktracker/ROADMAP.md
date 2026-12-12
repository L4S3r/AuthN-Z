# TaskTracker — Production & QoL Hardening Roadmap (`tasks.l4s3r.site`)

This document tracks production optimization and quality-of-life improvements specific to the decoupled **TaskTracker** showcase service ([`apps/tasktracker`](README.md)), separate from the core **Auth N&Z** IAM roadmap in [`docs/FUTURE_DEVELOPMENT.md`](../../docs/FUTURE_DEVELOPMENT.md).

---

## 1. Vercel Edge Hosting & Decoupled Frontend Optimization
- **Topology:** Host the Next.js frontend (`tasks.l4s3r.site`) on Vercel Edge CDN with zero frontend RAM overhead on the backend VPS, talking to `api.l4s3r.site` over HTTPS and `wss://api.l4s3r.site/ws/...`.
- **Subdomain Authentication Bridge:** Issue Auth N&Z cookies (`access_token`, `refresh_token`, `trusted_device`) with `Domain=.l4s3r.site; SameSite=Lax; Secure=true` so SSR and client requests authenticate seamlessly across subdomains.

## 2. Composite Database Indexing for High-Volume Workspaces
Add composite B-Tree and GIN indexes for active Kanban boards and notification queries:

```sql
CREATE INDEX IF NOT EXISTS idx_tasks_ws_status_created
ON tasks (workspace_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_notifications_user_unread
ON notifications (user_id, is_read, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_tasks_assignee
ON tasks USING gin (assignee_emails);
```

## 3. Resilient WebSocket Auto-Reconnection & Cache Re-Sync
Use exponential backoff with jitter (`min(1000 * 2^retry + jitter, 30000)`) in `useWorkspaceSocket` and invalidate TanStack Query caches on `ws.onopen` so cards/notifications missed during sleep or network drops re-sync immediately.

## 4. Soft Deletion, Sprint Archival & 30-Day Trash Bin
Add `is_archived: bool` and `deleted_at: datetime | None` to the `Task` model, filter active sprint queries by `is_archived = false AND deleted_at IS NULL`, and provide a 30-day restore view before background vacuum pruning.

## 5. Static Asset Edge Caching
Serve immutable `/_next/static/*` assets with `Cache-Control: public, max-age=31536000, immutable` at the reverse proxy (Caddy/Nginx).

## 6. Task Activity Timeline & Audit Feed
Persist lightweight domain timeline entries (`TaskActivity(task_id, actor_id, action, from_state, to_state, timestamp)`) rendered inside the Task Detail Modal.
