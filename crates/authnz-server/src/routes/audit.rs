use authnz_store::AuditQuery;
use axum::{
    extract::{Path, Query, State},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::{extractors::AuthPrincipal, http_error::ApiError, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/audit/logs", get(get_audit_trail))
        .route(
            "/workspaces/{workspace_id}/audit-logs",
            get(get_workspace_audit_logs),
        )
}

#[derive(Debug, Deserialize)]
struct AuditLogsQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    event_type: Option<String>,
    severity: Option<String>,
    workspace_id: Option<String>,
    subject_id: Option<String>,
    #[serde(default = "default_true")]
    include_global: bool,
}

fn default_limit() -> i64 {
    50
}
fn default_true() -> bool {
    true
}

async fn get_audit_trail(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(q): Query<AuditLogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let is_super = state.has_global_role(&principal.user, "superadmin").await;
    let is_global_admin = state.has_global_role(&principal.user, "admin").await;

    let ws_uuid = if let Some(ref ws_ref) = q.workspace_id {
        let ws = state
            .store
            .get_workspace(ws_ref)
            .await?
            .map(|w| w.id)
            .or_else(|| Uuid::parse_str(ws_ref).ok());
        let Some(wid) = ws else {
            return Err(ApiError::not_found("Workspace not found."));
        };
        if !(is_super
            || is_global_admin
            || state
                .has_workspace_role(&principal.user, wid, "admin")
                .await)
        {
            return Err(ApiError::forbidden(
                "Access denied: Admin role required for this workspace's audit telemetry.",
            ));
        }
        Some(wid)
    } else {
        if !(is_super || is_global_admin) {
            return Err(ApiError::forbidden(
                "Access denied: Global Admin or Superadmin role required to query global audit logs.",
            ));
        }
        None
    };

    let logs = state
        .store
        .query_audit(AuditQuery {
            workspace_id: ws_uuid,
            include_global: false,
            event_type: q.event_type,
            severity: q.severity,
            subject_id: q.subject_id,
            limit: q.limit,
            offset: q.offset,
        })
        .await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "count": logs.len(),
        "logs": logs,
        "audit_logs": logs,
    })))
}

async fn get_workspace_audit_logs(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
    Query(q): Query<AuditLogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let ws = state
        .store
        .get_workspace(&workspace_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Workspace not found."))?;
    if !state
        .has_workspace_role(&principal.user, ws.id, "admin")
        .await
    {
        return Err(ApiError::forbidden(
            "Access denied: Workspace Admin or Superadmin role required to view audit logs.",
        ));
    }

    let logs = state
        .store
        .query_audit(AuditQuery {
            workspace_id: Some(ws.id),
            include_global: q.include_global,
            event_type: q.event_type,
            severity: q.severity,
            subject_id: None,
            limit: q.limit,
            offset: q.offset,
        })
        .await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "workspace_id": ws.id.to_string(),
        "count": logs.len(),
        "audit_logs": logs,
        "logs": logs,
    })))
}
