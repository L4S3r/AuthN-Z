use authnz_store::{CreateUserInput, NewAuditEvent};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;

use crate::{
    cookies::append_auth_cookies,
    extractors::{client_ip_from_headers, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/workspaces", post(create_workspace).get(list_workspaces))
        .route("/workspaces/invite/verify", get(verify_invite))
        .route("/workspaces/invite/accept", post(accept_invite))
        .route(
            "/workspaces/{workspace_id}",
            get(get_workspace)
                .patch(update_workspace)
                .delete(delete_workspace),
        )
        .route("/workspaces/{workspace_id}/members", get(list_members))
        .route("/workspaces/{workspace_id}/invite", post(invite_member))
        .route(
            "/workspaces/{workspace_id}/members/{member_ref}/role",
            patch(update_member_role),
        )
        .route(
            "/workspaces/{workspace_id}/members/{member_ref}",
            delete(remove_member),
        )
        .route("/auth/workspaces/switch", post(switch_workspace))
}

#[derive(Debug, Deserialize)]
struct WorkspaceCreateRequest {
    name: String,
    slug: Option<String>,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceUpdateRequest {
    name: Option<String>,
    slug: Option<String>,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceInviteRequest {
    email: String,
    name: Option<String>,
    #[serde(default = "default_viewer")]
    role: String,
    #[serde(default = "default_general")]
    department: String,
}

fn default_viewer() -> String {
    "viewer".to_string()
}
fn default_general() -> String {
    "General".to_string()
}

#[derive(Debug, Deserialize)]
struct RoleUpdateRequest {
    role: String,
}

#[derive(Debug, Deserialize)]
struct InviteVerifyQuery {
    token: String,
}

#[derive(Debug, Deserialize)]
struct AcceptInviteRequest {
    token: String,
    #[serde(default)]
    password: Option<String>,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SwitchWorkspaceRequest {
    workspace_id: String,
}

fn slugify(name: &str) -> String {
    let base: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = base.trim_matches('-');
    if trimmed.is_empty() {
        format!("ws-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
    } else {
        trimmed.to_string()
    }
}

async fn create_workspace(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<WorkspaceCreateRequest>,
) -> Result<Response, ApiError> {
    if req.name.trim().len() < 2 {
        return Err(ApiError::validation(vec![json!({
            "field": "body -> name",
            "message": "Workspace name must be at least 2 characters.",
            "type": "string_too_short"
        })]));
    }
    let slug = req
        .slug
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(slugify)
        .unwrap_or_else(|| slugify(&req.name));

    let ws = state
        .store
        .create_workspace(
            &req.name,
            &slug,
            req.description.as_deref(),
            &principal.user,
        )
        .await?;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: Some(ws.id),
            event_type: "WORKSPACE_CREATED".into(),
            severity: "INFO".into(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("create_workspace".into()),
            resource: Some(format!("workspaces/{}", ws.id)),
            reason: None,
            ip_address: None,
            user_agent: None,
            metadata: json!({"name": ws.name, "slug": ws.slug}),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "workspace": ws.to_json(),
        })),
    )
        .into_response())
}

async fn list_workspaces(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    let is_super = state.has_global_role(&principal.user, "superadmin").await;
    let items = state
        .store
        .list_workspaces_for_user(principal.user.id, &principal.user.email, is_super)
        .await?;

    let workspaces: Vec<Value> = items
        .into_iter()
        .map(|(ws, role)| {
            let mut obj = ws.to_json();
            obj["role"] = json!(role);
            obj["member_role"] = json!(role);
            obj["member_status"] = json!("active");
            obj
        })
        .collect();

    Ok(Json(json!({
        "status": "SUCCESS",
        "count": workspaces.len(),
        "workspaces": workspaces,
    })))
}

async fn get_workspace(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ws = state
        .store
        .get_workspace(&workspace_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Workspace not found."))?;
    if !state
        .has_workspace_role(&principal.user, ws.id, "viewer")
        .await
    {
        return Err(ApiError::forbidden(
            "Access denied: You are not a member of this workspace.",
        ));
    }
    let members = state.store.list_workspace_members(ws.id).await?;
    let active_count = members.iter().filter(|m| m.status == "active").count();
    let invited_count = members.iter().filter(|m| m.status == "invited").count();

    Ok(Json(json!({
        "status": "SUCCESS",
        "workspace": ws.to_json(),
        "metrics": {
            "total_members": members.len(),
            "active_members": active_count,
            "pending_invites": invited_count,
        },
    })))
}

async fn update_workspace(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
    ValidatedJson(req): ValidatedJson<WorkspaceUpdateRequest>,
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
            "Access denied: Workspace Admin or Superadmin role required.",
        ));
    }

    let updated = state
        .store
        .update_workspace(
            ws.id,
            req.name.as_deref(),
            req.slug.as_deref(),
            req.description.as_deref(),
        )
        .await?
        .ok_or_else(|| ApiError::not_found("Workspace not found."))?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "workspace": updated.to_json(),
    })))
}

async fn delete_workspace(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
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
            "Access denied: Workspace Admin or Superadmin role required.",
        ));
    }
    state.store.delete_workspace(ws.id).await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "deleted_workspace_id": ws.id.to_string(),
    })))
}

async fn list_members(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ws = state
        .store
        .get_workspace(&workspace_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Workspace not found."))?;
    if !state
        .has_workspace_role(&principal.user, ws.id, "viewer")
        .await
    {
        return Err(ApiError::forbidden(
            "Access denied: Workspace membership required.",
        ));
    }
    let members: Vec<Value> = state
        .store
        .list_workspace_members(ws.id)
        .await?
        .iter()
        .map(|m| m.to_json())
        .collect();

    Ok(Json(json!({
        "status": "SUCCESS",
        "count": members.len(),
        "members": members,
    })))
}

async fn invite_member(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(workspace_id): Path<String>,
    ValidatedJson(req): ValidatedJson<WorkspaceInviteRequest>,
) -> Result<Json<Value>, ApiError> {
    let clean_role = req.role.trim().to_lowercase();
    if !matches!(clean_role.as_str(), "admin" | "editor" | "viewer") {
        return Err(ApiError::validation(vec![json!({
            "field": "body -> role",
            "message": "Role must be one of: admin, editor, viewer.",
            "type": "value_error"
        })]));
    }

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
            "Access denied: Workspace Admin or Superadmin role required to invite members.",
        ));
    }

    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let invite_token = URL_SAFE_NO_PAD.encode(raw);
    let expires_at = Utc::now() + Duration::days(7);

    let member = state
        .store
        .invite_workspace_member(
            ws.id,
            &req.email,
            req.name.as_deref(),
            &clean_role,
            &req.department,
            &principal.user.username,
            &invite_token,
            expires_at,
        )
        .await?;

    let invite_url = format!(
        "{}/accept-invite?token={}&workspace={}",
        state.config.frontend_url.trim_end_matches('/'),
        invite_token,
        ws.slug
    );
    state.email.spawn_workspace_invite(
        req.email.clone(),
        ws.name.clone(),
        principal.user.username.clone(),
        member.role.clone(),
        invite_url,
        invite_token,
    );

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": format!("Invitation notification dispatched to {} for {}.", req.email, ws.name),
        "member": member.to_json(),
    })))
}

async fn verify_invite(
    State(state): State<Arc<AppState>>,
    Query(q): Query<InviteVerifyQuery>,
) -> Result<Json<Value>, ApiError> {
    let Some((invite, ws)) = state.store.get_workspace_invite_by_token(&q.token).await? else {
        return Err(ApiError::not_found(
            "Invitation token not found or already consumed.",
        ));
    };
    if invite.expires_at.is_some_and(|exp| Utc::now() > exp) {
        return Err(ApiError::gone(
            "This invitation link has expired. Please request a new invitation.",
        ));
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "email": invite.email,
        "name": invite.name,
        "role": invite.role,
        "department": invite.department,
        "workspace_id": ws.id.to_string(),
        "workspace_name": ws.name,
        "invited_by": invite.invited_by,
        "expires_at": invite.expires_at.map(|d| d.to_rfc3339()),
    })))
}

async fn accept_invite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<AcceptInviteRequest>,
) -> Result<Response, ApiError> {
    let Some((invite, ws)) = state
        .store
        .get_workspace_invite_by_token(&req.token)
        .await?
    else {
        return Err(ApiError::not_found(
            "Invitation token not found or already consumed.",
        ));
    };
    if invite.expires_at.is_some_and(|exp| Utc::now() > exp) {
        return Err(ApiError::gone("This invitation link has expired."));
    }
    if !matches!(invite.role.as_str(), "admin" | "editor" | "viewer") {
        return Err(ApiError::bad_request(
            "Invitation contains an invalid workspace role.",
        ));
    }

    let user = if let Some(existing) = state.get_user_by_identifier_cached(&invite.email).await? {
        // Existing user: require caller to be authenticated as the invited email.
        // Never overwrite password, never append workspace role to global `users.roles`,
        // and never flip `is_active` from a workspace invite.
        let principal = AuthPrincipal::from_headers(&headers, &state).await?;
        if principal.user.id != existing.id
            || !principal.user.email.eq_ignore_ascii_case(&invite.email)
        {
            return Err(ApiError::forbidden(
                "You must be signed in as the invited email address to accept this invitation.",
            ));
        }
        if !existing.is_active {
            return Err(ApiError::unauthorized("User account is inactive."));
        }
        existing
    } else {
        let raw_password = req.password.as_deref().unwrap_or("");
        if raw_password.len() < 8 {
            return Err(ApiError::bad_request(
                "Password must be at least 8 characters.",
            ));
        }
        let hashed_pw = state
            .hash_password_blocking(raw_password.to_string())
            .await?;

        let base_uname: String = invite
            .email
            .split('@')
            .next()
            .unwrap_or("member")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let mut rand_hex = [0u8; 3];
        OsRng.fill_bytes(&mut rand_hex);
        let username = if base_uname.len() < 3
            || state
                .get_user_by_identifier_cached(&base_uname)
                .await?
                .is_some()
        {
            format!(
                "{}_{}",
                if base_uname.is_empty() {
                    "member"
                } else {
                    &base_uname
                },
                hex::encode(rand_hex)
            )
        } else {
            base_uname
        };

        // Keep workspace roles strictly in `workspace_members`; new invitees receive the
        // default global `viewer` role and baseline clearance.
        let created = state
            .store
            .create_user(CreateUserInput {
                username,
                email: invite.email.clone(),
                hashed_password: hashed_pw,
                is_active: true,
                roles: vec!["viewer".to_string()],
                metadata: json!({
                    "department": invite.department,
                    "clearance": 1,
                    "name": req.name.as_deref().or(invite.name.as_deref()),
                }),
            })
            .await?;
        let _ = state.store.mark_user_email_verified(created.id).await;
        state.cache.invalidate_user_cache(created.id, true).await;
        let created = state
            .store
            .get_user_by_id(created.id)
            .await?
            .unwrap_or(created);
        state.cache.cache_user(&created).await;
        created
    };

    let accepted = state
        .store
        .accept_workspace_invite(&req.token, user.id)
        .await?;
    if !accepted {
        return Err(ApiError::not_found(
            "Invitation token not found or already consumed.",
        ));
    }

    let uid_str = user.id.to_string();
    let ws_id_str = ws.id.to_string();
    let mut claims = Map::new();
    claims.insert("roles".into(), json!(user.roles));
    claims.insert("tv".into(), json!(user.token_version));
    claims.insert("workspace_id".into(), json!(ws_id_str));
    claims.insert("workspace_role".into(), json!(invite.role));
    let (at, rt) = {
        let jwt = state.jwt.read().await;
        jwt.create_token_pair(
            &uid_str,
            Some(claims),
            state.config.access_token_expire_minutes * 60,
            state.config.refresh_token_expire_days * 86400,
            None,
        )?
    };
    let sid = state
        .cache
        .create_session(
            &uid_str,
            json!({"roles": user.roles, "workspace_id": ws_id_str}),
            3600,
        )
        .await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: Some(ws.id),
            event_type: "WORKSPACE_INVITE_ACCEPTED".into(),
            severity: "INFO".into(),
            subject_id: Some(uid_str.clone()),
            action: Some("accept_invite".into()),
            resource: Some(format!("workspaces/{}", ws.id)),
            reason: None,
            ip_address: Some(client_ip_from_headers(&headers)),
            user_agent: None,
            metadata: json!({"role": invite.role}),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "workspace.member.added",
        json!({
            "workspace_id": ws_id_str,
            "user_id": uid_str,
            "email": user.email,
            "role": invite.role,
        }),
    )
    .await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": format!("Invitation accepted. Welcome to {}!", ws.name),
            "user_id": uid_str,
            "workspace_id": ws_id_str,
            "access_token": at,
            "refresh_token": rt,
            "session_id": sid,
            "user": user.to_public_json(),
        })),
    )
        .into_response();
    append_auth_cookies(resp.headers_mut(), &state.config, &headers, &at, Some(&rt));
    Ok(resp)
}

async fn update_member_role(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path((workspace_id, member_ref)): Path<(String, String)>,
    ValidatedJson(req): ValidatedJson<RoleUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    if !matches!(req.role.as_str(), "admin" | "editor" | "viewer") {
        return Err(ApiError::validation(vec![json!({
            "field": "body -> role",
            "message": "Role must be one of: admin, editor, viewer.",
            "type": "value_error"
        })]));
    }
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
            "Access denied: Workspace Admin or Superadmin role required.",
        ));
    }
    let updated = state
        .store
        .update_workspace_member_role(ws.id, &member_ref, &req.role)
        .await?;
    if !updated {
        return Err(ApiError::not_found("Workspace member not found."));
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": format!("Role updated to '{}' for {member_ref}.", req.role),
    })))
}

async fn remove_member(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path((workspace_id, member_ref)): Path<(String, String)>,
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
            "Access denied: Workspace Admin or Superadmin role required.",
        ));
    }
    let removed = state
        .store
        .remove_workspace_member(ws.id, &member_ref)
        .await?;
    if !removed {
        return Err(ApiError::not_found("Workspace member not found."));
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": format!("Member {member_ref} removed from workspace."),
    })))
}

async fn switch_workspace(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<SwitchWorkspaceRequest>,
) -> Result<Response, ApiError> {
    let ws = state
        .store
        .get_workspace(&req.workspace_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Target workspace not found."))?;

    let is_super = state.has_global_role(&principal.user, "superadmin").await;
    let member = state
        .store
        .get_workspace_member(ws.id, Some(principal.user.id), Some(&principal.user.email))
        .await?;
    let active_member = member.filter(|m| m.status == "active");

    if active_member.is_none() && !is_super {
        return Err(ApiError::forbidden(
            "Access denied: You are not an active member of this workspace.",
        ));
    }

    let workspace_role = active_member.map(|m| m.role).unwrap_or_else(|| {
        if is_super {
            "superadmin".into()
        } else {
            "viewer".into()
        }
    });
    // Keep JWT `roles` strictly scoped to the user's global roles; workspace membership
    // belongs exclusively in `workspace_id` + `workspace_role`.
    let global_roles = principal.user.roles.clone();

    let uid_str = principal.user.id.to_string();
    let ws_id_str = ws.id.to_string();
    let mut claims = Map::new();
    claims.insert("roles".into(), json!(global_roles));
    claims.insert("tv".into(), json!(principal.user.token_version));
    claims.insert("workspace_id".into(), json!(ws_id_str));
    claims.insert("workspace_role".into(), json!(workspace_role));

    let (at, rt) = {
        let jwt = state.jwt.read().await;
        jwt.create_token_pair(
            &uid_str,
            Some(claims),
            state.config.access_token_expire_minutes * 60,
            state.config.refresh_token_expire_days * 86400,
            None,
        )?
    };
    let sid = state
        .cache
        .create_session(
            &uid_str,
            json!({
                "roles": global_roles,
                "workspace_id": ws_id_str,
                "workspace_role": workspace_role,
            }),
            3600,
        )
        .await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: Some(ws.id),
            event_type: "WORKSPACE_SWITCHED".into(),
            severity: "INFO".into(),
            subject_id: Some(uid_str),
            action: Some("switch_workspace".into()),
            resource: Some(format!("workspaces/{}", ws.id)),
            reason: None,
            ip_address: Some(client_ip_from_headers(&headers)),
            user_agent: None,
            metadata: json!({"workspace_name": ws.name, "role": workspace_role}),
        })
        .await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": format!("Active workspace switched to '{}'.", ws.name),
            "active_workspace": {
                "id": ws_id_str,
                "name": ws.name,
                "slug": ws.slug,
                "role": workspace_role,
            },
            "access_token": at,
            "refresh_token": rt,
            "session_id": sid,
        })),
    )
        .into_response();
    append_auth_cookies(resp.headers_mut(), &state.config, &headers, &at, Some(&rt));
    Ok(resp)
}
