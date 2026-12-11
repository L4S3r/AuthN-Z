use authnz_core::{device::hash_token_sha256, AuthNZError, TokenType};
use authnz_store::{CreateUserInput, NewAuditEvent, UpdateUserInput, UserRecord};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    cookies::{
        append_auth_cookies, append_clear_auth_cookies, append_clear_trusted_device_cookie,
        append_trusted_device_cookie, extract_cookie,
    },
    extractors::{client_ip_from_headers, conditional_json_response, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    AppState,
};

const DUMMY_BCRYPT_HASH: &str = "$2b$12$e8YkZ7G4t9I1mPqLwK9ZCe8YkZ7G4t9I1mPqLwK9ZCe8YkZ7G4t9I";

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/register", post(register))
        .route(
            "/admin/users",
            get(admin_list_users).post(admin_create_user),
        )
        .route("/admin/users/{user_id}", patch(admin_update_user))
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh_tokens))
        .route("/auth/logout", post(logout))
        .route("/auth/forgot-password", post(forgot_password))
        .route("/auth/verify-reset-token", get(verify_reset_token))
        .route("/auth/reset-password", post(reset_password))
        .route("/auth/me", get(get_my_profile))
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct AdminCreateUserRequest {
    username: String,
    email: String,
    password: String,
    #[serde(default = "default_viewer_roles")]
    roles: Vec<String>,
    #[serde(default = "default_department")]
    department: String,
    #[serde(default = "default_clearance")]
    clearance: i64,
}

fn default_viewer_roles() -> Vec<String> {
    vec!["viewer".to_string()]
}
fn default_department() -> String {
    "General".to_string()
}
fn default_clearance() -> i64 {
    1
}

#[derive(Debug, Default, Deserialize)]
struct AdminListUsersQuery {
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AdminUpdateUserRequest {
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    roles: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    identifier: String,
    password: String,
}

#[derive(Debug, Deserialize, Default)]
struct RefreshRequest {
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct LogoutRequest {
    session_id: Option<String>,
    #[serde(default)]
    logout_all_devices: bool,
}

#[derive(Debug, Deserialize)]
struct ForgotPasswordRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
struct VerifyResetQuery {
    token: String,
}

#[derive(Debug, Deserialize)]
struct ResetPasswordRequest {
    token: String,
    new_password: String,
}

fn validate_registration_fields(
    username: &str,
    email: &str,
    password: &str,
) -> Result<(), ApiError> {
    let mut errs = Vec::new();
    let u = username.trim();
    if u.len() < 3 || u.len() > 50 {
        errs.push(json!({"field": "body -> username", "message": "Username must be between 3 and 50 characters.", "type": "string_length"}));
    }
    let e = email.trim();
    if e.len() < 5
        || e.len() > 100
        || !e.contains('@')
        || !e.split('@').nth(1).is_some_and(|d| d.contains('.'))
    {
        errs.push(json!({"field": "body -> email", "message": "Invalid email address.", "type": "value_error"}));
    }
    if password.len() < 8 {
        errs.push(json!({"field": "body -> password", "message": "Password must be at least 8 characters.", "type": "string_too_short"}));
    }
    if !errs.is_empty() {
        return Err(ApiError::validation(errs));
    }
    Ok(())
}

async fn register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<RegisterRequest>,
) -> Result<Response, ApiError> {
    validate_registration_fields(&req.username, &req.email, &req.password)?;

    let hashed_password = state.hash_password_blocking(req.password.clone()).await?;
    let user = state
        .store
        .create_user(CreateUserInput {
            username: req.username,
            email: req.email,
            hashed_password,
            is_active: true,
            roles: vec!["viewer".to_string()],
            metadata: json!({
                "department": "General",
                "clearance": 1,
            }),
        })
        .await
        .map_err(|e| match e {
            AuthNZError::Conflict(msg) => ApiError::bad_request(msg),
            other => ApiError::from_core(other),
        })?;

    state.cache.cache_user(&user).await;
    let client_ip = client_ip_from_headers(&headers);

    if state.config.email_verification_send_on_register {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let raw_token = URL_SAFE_NO_PAD.encode(raw);
        let token_hash = hash_token_sha256(&raw_token);
        let ttl_mins = state.config.email_verification_ttl_minutes.max(5);
        let expires_at = Utc::now() + Duration::minutes(ttl_mins);
        if state
            .store
            .create_verification_token(
                Some(user.id),
                &user.email,
                "email_verify",
                &token_hash,
                Some(&client_ip),
                expires_at,
            )
            .await
            .is_ok()
        {
            state.email.spawn_email_verification(
                user.email.clone(),
                user.username.clone(),
                raw_token,
                ttl_mins,
            );
        }
    }

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "USER_REGISTERED".to_string(),
            severity: "INFO".to_string(),
            subject_id: Some(user.id.to_string()),
            action: Some("register".to_string()),
            resource: Some("users".to_string()),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({"user_id": user.id.to_string(), "username": user.username}),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "user.created",
        json!({
            "user_id": user.id.to_string(),
            "username": user.username,
            "email": user.email,
            "roles": user.roles,
        }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "user": user.to_public_json(),
        })),
    )
        .into_response())
}

async fn admin_create_user(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<AdminCreateUserRequest>,
) -> Result<Response, ApiError> {
    validate_registration_fields(&req.username, &req.email, &req.password)?;

    if !state.has_global_role(&principal.user, "admin").await {
        return Err(ApiError::forbidden(
            "Access denied: Admin privileges required to provision custom roles.",
        ));
    }

    let wants_super = req.roles.iter().any(|r| {
        matches!(
            r.trim().to_lowercase().as_str(),
            "superadmin" | "super-admin" | "super_admin"
        )
    });
    if wants_super && !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden(
            "Access denied: Superadmin privileges required to grant superadmin role.",
        ));
    }

    let hashed_password = state.hash_password_blocking(req.password.clone()).await?;
    let user = state
        .store
        .create_user(CreateUserInput {
            username: req.username,
            email: req.email,
            hashed_password,
            is_active: true,
            roles: req.roles.clone(),
            metadata: json!({
                "department": req.department,
                "clearance": req.clearance,
            }),
        })
        .await
        .map_err(|e| match e {
            AuthNZError::Conflict(msg) => ApiError::bad_request(msg),
            other => ApiError::from_core(other),
        })?;

    state.cache.cache_user(&user).await;
    let client_ip = client_ip_from_headers(&headers);
    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "ADMIN_USER_PROVISIONED".to_string(),
            severity: "INFO".to_string(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("admin_create_user".to_string()),
            resource: Some("admin/users".to_string()),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({"new_user_id": user.id.to_string(), "roles": req.roles}),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "user": user.to_public_json(),
        })),
    )
        .into_response())
}

async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Query(q): Query<AdminListUsersQuery>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "admin").await {
        return Err(ApiError::forbidden(
            "Access denied: Admin or Superadmin role required to list users.",
        ));
    }
    let role_filter = q.role.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let users = state.store.list_users(q.is_active, role_filter).await?;
    let items: Vec<Value> = users
        .iter()
        .map(|u| {
            let mut obj = u.to_public_json();
            if let Some(map) = obj.as_object_mut() {
                map.insert("is_active".into(), json!(u.is_active));
            }
            obj
        })
        .collect();
    Ok(Json(json!({
        "status": "SUCCESS",
        "count": items.len(),
        "users": items,
    })))
}

async fn admin_update_user(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<AdminUpdateUserRequest>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden(
            "Access denied: Superadmin role required to update user status or roles.",
        ));
    }
    let target_id = Uuid::parse_str(user_id.trim())
        .map_err(|_| ApiError::bad_request("Invalid user_id UUID."))?;
    let target = state
        .store
        .get_user_by_id(target_id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found."))?;

    if target.id == principal.user.id {
        if req.is_active == Some(false) {
            return Err(ApiError::bad_request(
                "Superadmin cannot deactivate their own account.",
            ));
        }
        if let Some(ref roles) = req.roles {
            if !roles.iter().any(|r| r.eq_ignore_ascii_case("superadmin")) {
                return Err(ApiError::bad_request(
                    "Superadmin cannot remove the superadmin role from their own account.",
                ));
            }
        }
    }

    let cleaned_roles = req.roles.map(|roles| {
        roles
            .into_iter()
            .map(|r| r.trim().to_lowercase())
            .filter(|r| !r.is_empty())
            .collect::<Vec<_>>()
    });
    if let Some(ref roles) = cleaned_roles {
        if roles.is_empty() {
            return Err(ApiError::bad_request(
                "roles must contain at least one role.",
            ));
        }
    }

    state
        .store
        .update_user(
            target.id,
            UpdateUserInput {
                is_active: req.is_active,
                roles: cleaned_roles.clone(),
                ..Default::default()
            },
        )
        .await?;

    state.cache.invalidate_user_cache(target.id, true).await;
    if req.is_active == Some(false) {
        state
            .cache
            .delete_all_user_sessions(&target.id.to_string())
            .await;
    }

    let updated = state
        .store
        .get_user_by_id(target.id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found after update."))?;

    let client_ip = client_ip_from_headers(&headers);
    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "ADMIN_USER_UPDATED".to_string(),
            severity: "WARNING".to_string(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("admin_update_user".to_string()),
            resource: Some(format!("admin/users/{}", target.id)),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({
                "target_user_id": target.id.to_string(),
                "is_active": updated.is_active,
                "roles": updated.roles,
            }),
        })
        .await;

    let mut public_user = updated.to_public_json();
    if let Some(map) = public_user.as_object_mut() {
        map.insert("is_active".into(), json!(updated.is_active));
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "user": public_user,
    })))
}

async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<LoginRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let clean_ident = req.identifier.trim().to_lowercase();

    if !state
        .cache
        .check_rate_limit(&format!("login_ip:{client_ip}"), 30, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("login_user:{clean_ident}"), 10, 60)
            .await
    {
        state
            .metrics
            .record_security_event("WARNING", "LOGIN_RATE_LIMITED");
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    let user_opt = state.get_user_by_identifier_cached(&clean_ident).await?;
    let Some(user) = user_opt else {
        // Timing-pad dummy check
        let _ = state
            .verify_password_blocking(req.password.clone(), DUMMY_BCRYPT_HASH.to_string())
            .await;
        state.metrics.record_auth_attempt("failed", "password");
        return Err(ApiError::unauthorized("Invalid credentials provided."));
    };

    if !user.is_active {
        state.metrics.record_auth_attempt("failed", "password");
        return Err(ApiError::unauthorized("Invalid credentials provided."));
    }

    let uid_str = user.id.to_string();
    if let Some(lock_secs) = state.cache.is_account_locked(&uid_str).await {
        state.metrics.record_auth_attempt("locked", "password");
        return Err(ApiError::from_core(AuthNZError::AccountLocked {
            retry_after_seconds: lock_secs,
            detail: format!(
                "Account is temporarily locked due to excessive failed login attempts. Try again in {} minute(s).",
                (lock_secs / 60).max(1)
            ),
        }));
    }

    let verified = state
        .verify_password_blocking(req.password.clone(), user.hashed_password.clone())
        .await;
    if !verified {
        let (attempts, _) = state.cache.record_failed_login(&uid_str, 5, 900).await;
        if attempts >= 5 {
            state.metrics.record_auth_attempt("locked", "password");
            state
                .metrics
                .record_security_event("CRITICAL", "ACCOUNT_LOCKOUT");
            return Err(ApiError::from_core(AuthNZError::AccountLocked {
                retry_after_seconds: 900,
                detail: "Account is temporarily locked due to excessive failed login attempts. Try again in 15 minute(s).".into(),
            }));
        }
        state.metrics.record_auth_attempt("failed", "password");
        let remaining = 5u32.saturating_sub(attempts);
        let detail = if remaining <= 3 && remaining > 0 {
            format!("Invalid credentials provided. Warning: {remaining} attempt(s) remaining before temporary account lockout.")
        } else {
            "Invalid credentials provided.".to_string()
        };
        return Err(ApiError::unauthorized(detail));
    }

    state.cache.clear_login_failures(&uid_str).await;

    // Email verification enforcement (checked AFTER password verification to prevent enumeration)
    if state.config.require_email_verification && !user.is_email_verified() {
        state
            .metrics
            .record_auth_attempt("email_unverified", "password");
        return Err(ApiError::custom(
            StatusCode::FORBIDDEN,
            "EMAIL_NOT_VERIFIED",
            "Email Verification Required",
            "Please verify your email address before signing in.",
        ));
    }

    // Transparent zero-downtime password rehash upgrade if needed
    if state.hasher.needs_rehash(&user.hashed_password, None) {
        if let Ok(upgraded) = state.hash_password_blocking(req.password.clone()).await {
            let _ = state
                .store
                .update_user(
                    user.id,
                    UpdateUserInput {
                        hashed_password: Some(upgraded),
                        ..Default::default()
                    },
                )
                .await;
            state.cache.invalidate_user_cache(user.id, true).await;
        }
    }

    issue_login_or_mfa_response(&state, &user, &headers, "password").await
}

/// Shared MFA check, trusted-device evaluation, JWT/session minting, audit, and cookie helper
/// used by password login, Magic Link verification, and Email OTP verification.
pub(crate) async fn issue_login_or_mfa_response(
    state: &Arc<AppState>,
    user: &UserRecord,
    headers: &HeaderMap,
    auth_method: &str,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(headers);
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let uid_str = user.id.to_string();

    // Check MFA & Trusted Device bypass
    let mfa_enabled = user
        .metadata
        .get("mfa_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && user
            .metadata
            .get("mfa_secret")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());

    let mut mfa_skipped = false;
    let mut trusted_dev_json: Option<Value> = None;
    let presented_dev_token = extract_cookie(headers, "trusted_device");

    if mfa_enabled {
        if let Some(ref raw_dev) = presented_dev_token {
            let token_hash = hash_token_sha256(raw_dev);
            if let Ok(Some(dev)) = state
                .store
                .verify_trusted_device(user.id, &token_hash, Some(&user_agent), Some(&client_ip))
                .await
            {
                mfa_skipped = true;
                trusted_dev_json = Some(dev.to_public_json(true));
            }
        }

        if !mfa_skipped {
            let challenge_id = Uuid::new_v4().to_string();
            let now = Utc::now();
            let exp = now + Duration::seconds(300);
            state
                .cache
                .set_json(
                    &format!("mfa_challenge:{challenge_id}"),
                    &json!({
                        "user_id": uid_str,
                        "created_at": now.to_rfc3339(),
                        "expires_at": exp.timestamp(),
                        "attempts": 0,
                    }),
                    300,
                )
                .await;
            state
                .metrics
                .record_auth_attempt("mfa_required", auth_method);
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "status": "MFA_REQUIRED",
                    "challenge_id": challenge_id,
                    "user_id": uid_str,
                    "message": "Two-factor authentication code required.",
                })),
            )
                .into_response());
        }
    }

    let mut claims = Map::new();
    claims.insert("roles".into(), json!(user.roles));
    let (access_token, refresh_token) = {
        let jwt = state.jwt.read().await;
        (
            jwt.create_access_token(
                &uid_str,
                Some(claims.clone()),
                state.config.access_token_expire_minutes * 60,
            )?,
            jwt.create_refresh_token(
                &uid_str,
                Some(claims),
                state.config.refresh_token_expire_days * 86400,
                None,
            )?,
        )
    };
    let session_id = state
        .cache
        .create_session(&uid_str, json!({"roles": user.roles}), 3600)
        .await;

    state.metrics.record_auth_attempt("success", auth_method);
    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: if mfa_skipped {
                "MFA_SKIPPED_TRUSTED_DEVICE".into()
            } else {
                "AUTH_SUCCESS".into()
            },
            severity: "INFO".into(),
            subject_id: Some(uid_str.clone()),
            action: Some("login".into()),
            resource: Some(format!("auth/{auth_method}")),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: Some(user_agent),
            metadata: json!({"method": auth_method, "mfa_skipped": mfa_skipped}),
        })
        .await;

    crate::webhooks::emit_event(
        state,
        "user.login",
        json!({
            "user_id": uid_str,
            "email": user.email,
            "method": auth_method,
            "mfa_skipped": mfa_skipped,
        }),
    )
    .await;

    let mut body = json!({
        "status": "SUCCESS",
        "user_id": uid_str,
        "name": user.display_name(),
        "username": user.username,
        "email": user.email,
        "email_verified": user.is_email_verified(),
        "avatar_url": user.avatar_url(),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "session_id": session_id,
        "user": user.to_public_json(),
    });
    if mfa_skipped {
        body["mfa_skipped"] = json!(true);
        if let Some(dev) = trusted_dev_json {
            body["trusted_device"] = dev;
        }
    }

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    append_auth_cookies(
        resp.headers_mut(),
        &state.config,
        headers,
        &access_token,
        Some(&refresh_token),
    );
    if mfa_skipped {
        if let Some(raw_dev) = presented_dev_token {
            append_trusted_device_cookie(resp.headers_mut(), &state.config, headers, &raw_dev);
        }
    }
    Ok(resp)
}

async fn refresh_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RefreshRequest>>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let raw_token = body
        .and_then(|Json(r)| r.refresh_token)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| extract_cookie(&headers, "refresh_token"))
        .ok_or_else(|| {
            ApiError::unauthorized(
                "Missing refresh token (refresh_token cookie or payload required).",
            )
        })?;

    let clean = raw_token.trim().trim_matches('"').trim_matches('\'');
    let claims = match state.jwt.read().await.decode_and_verify(clean) {
        Ok(c) => c,
        Err(e) => {
            let mut resp =
                ApiError::unauthorized(format!("Invalid refresh token: {e}")).into_response();
            append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
            return Ok(resp);
        }
    };

    if claims.token_type != TokenType::Refresh {
        let mut resp =
            ApiError::unauthorized("Provided token is not a refresh token.").into_response();
        append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
        return Ok(resp);
    }

    if let Some(ref fid) = claims.family_id {
        if state.cache.is_family_revoked(fid).await {
            state
                .metrics
                .record_security_event("CRITICAL", "REVOKED_TOKEN_FAMILY_ATTEMPT");
            let mut resp =
                ApiError::unauthorized("Token family revoked due to previous security violation.")
                    .into_response();
            append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
            return Ok(resp);
        }
    }

    // Refresh token replay detection -> cascade revoke entire token family & all sessions!
    if state.cache.is_token_revoked(&claims.jti).await {
        if let Some(ref fid) = claims.family_id {
            state
                .cache
                .revoke_family(fid, (state.config.refresh_token_expire_days * 86400) as u64)
                .await;
        }
        state.cache.delete_all_user_sessions(&claims.sub).await;
        state
            .metrics
            .record_security_event("CRITICAL", "REFRESH_TOKEN_REUSE_DETECTED");
        let _ = state
            .store
            .record_audit(NewAuditEvent {
                workspace_id: None,
                event_type: "REFRESH_TOKEN_REUSE_DETECTED".into(),
                severity: "CRITICAL".into(),
                subject_id: Some(claims.sub.clone()),
                action: Some("refresh".into()),
                resource: Some("auth/refresh".into()),
                reason: Some("REFRESH_TOKEN_REPLAY".into()),
                ip_address: Some(client_ip),
                user_agent: None,
                metadata: json!({"jti": claims.jti, "family_id": claims.family_id}),
            })
            .await;

        crate::webhooks::emit_event(
            &state,
            "security.token_theft",
            json!({
                "user_id": claims.sub,
                "jti": claims.jti,
                "family_id": claims.family_id,
            }),
        )
        .await;
        let mut resp = ApiError::unauthorized(
            "Security violation: Refresh token reuse detected. All tokens in this family have been revoked.",
        )
        .into_response();
        append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
        return Ok(resp);
    }

    let uid = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::unauthorized("User account is inactive or no longer exists."))?;
    let Some(user) = state.get_user_cached(uid).await? else {
        let mut resp =
            ApiError::unauthorized("User account is inactive or no longer exists.").into_response();
        append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
        return Ok(resp);
    };
    if !user.is_active {
        let mut resp =
            ApiError::unauthorized("User account is inactive or no longer exists.").into_response();
        append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
        return Ok(resp);
    }

    // Rotate: revoke consumed refresh jti, mint fresh pair preserving family_id
    let remaining_ttl = (claims.exp - Utc::now().timestamp()).max(1) as u64;
    state.cache.revoke_token(&claims.jti, remaining_ttl).await;

    let mut new_claims = Map::new();
    new_claims.insert("roles".into(), json!(user.roles));
    let (new_access, new_refresh) = {
        let jwt = state.jwt.read().await;
        (
            jwt.create_access_token(
                &claims.sub,
                Some(new_claims.clone()),
                state.config.access_token_expire_minutes * 60,
            )?,
            jwt.create_refresh_token(
                &claims.sub,
                Some(new_claims),
                state.config.refresh_token_expire_days * 86400,
                claims.family_id.clone(),
            )?,
        )
    };

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "access_token": new_access,
            "refresh_token": new_refresh,
            "user_id": claims.sub,
        })),
    )
        .into_response();
    append_auth_cookies(
        resp.headers_mut(),
        &state.config,
        &headers,
        &new_access,
        Some(&new_refresh),
    );
    Ok(resp)
}

async fn logout(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
    body: Option<Json<LogoutRequest>>,
) -> Result<Response, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let uid_str = principal.user.id.to_string();
    let ttl = (principal.claims.exp - Utc::now().timestamp()).max(1) as u64;
    state.cache.revoke_token(&principal.claims.jti, ttl).await;

    let mut sessions_deleted = 0u64;
    if req.logout_all_devices {
        sessions_deleted = state.cache.delete_all_user_sessions(&uid_str).await;
        let _ = state
            .store
            .revoke_all_trusted_devices(principal.user.id)
            .await;
    } else if let Some(sid) = req.session_id.as_deref() {
        if state.cache.delete_session(sid).await {
            sessions_deleted = 1;
        }
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": "Successfully logged out.",
            "jti_revoked": principal.claims.jti,
            "logout_all_devices": req.logout_all_devices,
            "sessions_deleted": sessions_deleted,
        })),
    )
        .into_response();
    append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
    if req.logout_all_devices {
        append_clear_trusted_device_cookie(resp.headers_mut(), &state.config, &headers);
    }
    Ok(resp)
}

async fn forgot_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<ForgotPasswordRequest>,
) -> Result<Json<Value>, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let clean_email = req.email.trim().to_lowercase();

    if !state
        .cache
        .check_rate_limit(&format!("forgot_pw_ip:{client_ip}"), 5, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("forgot_pw_email:{clean_email}"), 3, 60)
            .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    if let Some(user) = state.get_user_by_identifier_cached(&clean_email).await? {
        if user.is_active {
            let mut raw = [0u8; 32];
            OsRng.fill_bytes(&mut raw);
            let raw_token = URL_SAFE_NO_PAD.encode(raw);
            let token_hash = hash_token_sha256(&raw_token);
            let expires_at = Utc::now() + Duration::minutes(15);
            let _ = state
                .store
                .create_password_reset_token(user.id, &token_hash, Some(&client_ip), expires_at)
                .await;
            state
                .email
                .spawn_password_reset(user.email.clone(), user.username.clone(), raw_token);
        }
    } else {
        let _ = state
            .verify_password_blocking("dummy_timing_pad".into(), DUMMY_BCRYPT_HASH.into())
            .await;
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "If an account matching that email address exists, password reset instructions have been sent.",
    })))
}

async fn verify_reset_token(
    State(state): State<Arc<AppState>>,
    Query(q): Query<VerifyResetQuery>,
) -> Result<Json<Value>, ApiError> {
    let token_hash = hash_token_sha256(&q.token);
    let Some(rec) = state.store.verify_password_reset_token(&token_hash).await? else {
        return Err(ApiError::bad_request(
            "Password reset link is invalid, expired, or has already been used.",
        ));
    };

    let masked_email = match rec.email.split_once('@') {
        Some((local, domain)) => {
            let prefix = if local.len() > 2 {
                format!("{}***", &local[..2])
            } else {
                "***".to_string()
            };
            format!("{prefix}@{domain}")
        }
        None => "***".to_string(),
    };

    Ok(Json(json!({
        "status": "SUCCESS",
        "valid": true,
        "username": rec.username,
        "masked_email": masked_email,
    })))
}

async fn reset_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<ResetPasswordRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    if !state
        .cache
        .check_rate_limit(&format!("reset_pw_ip:{client_ip}"), 10, 60)
        .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }
    if req.new_password.len() < 8 {
        return Err(ApiError::bad_request(
            "Password must be at least 8 characters long.",
        ));
    }

    let token_hash = hash_token_sha256(&req.token);
    let new_hash = state.hash_password_blocking(req.new_password).await?;
    let Some(uid) = state
        .store
        .consume_password_reset_token(&token_hash, &new_hash)
        .await?
    else {
        return Err(ApiError::bad_request(
            "Password reset link is invalid, expired, or has already been used.",
        ));
    };

    let uid_str = uid.to_string();
    // Ensure passwordless / OAuth-provisioned accounts now record `password_set: true`
    if let Ok(Some(u)) = state.store.get_user_by_id(uid).await {
        if !u.has_password() {
            let mut meta = u.metadata.as_object().cloned().unwrap_or_default();
            meta.insert("password_set".into(), json!(true));
            let _ = state
                .store
                .update_user(
                    uid,
                    UpdateUserInput {
                        metadata: Some(Value::Object(meta)),
                        ..Default::default()
                    },
                )
                .await;
        }
    }
    state.cache.invalidate_user_cache(uid, true).await;
    state.cache.delete_all_user_sessions(&uid_str).await;
    state.cache.clear_login_failures(&uid_str).await;
    let _ = state.store.revoke_all_trusted_devices(uid).await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": "Your password has been successfully reset. Please sign in with your new credentials.",
        })),
    )
        .into_response();
    append_clear_trusted_device_cookie(resp.headers_mut(), &state.config, &headers);
    append_clear_auth_cookies(resp.headers_mut(), &state.config, &headers);
    Ok(resp)
}

async fn get_my_profile(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let user = principal.user;
    let safe_meta = user.safe_metadata();
    let safe_name = user.display_name();
    let safe_avatar = user.avatar_url();

    let safe_user = json!({
        "id": user.id.to_string(),
        "name": safe_name,
        "username": user.username,
        "email": user.email,
        "email_verified": user.is_email_verified(),
        "email_verified_at": user.email_verified_at.map(|d| d.to_rfc3339()),
        "avatar_url": safe_avatar,
        "roles": user.roles,
        "metadata": safe_meta,
        "created_at": user.created_at.to_rfc3339(),
    });
    let payload = json!({
        "status": "SUCCESS",
        "user_id": user.id.to_string(),
        "name": safe_name,
        "username": user.username,
        "email": user.email,
        "email_verified": user.is_email_verified(),
        "email_verified_at": user.email_verified_at.map(|d| d.to_rfc3339()),
        "avatar_url": safe_avatar,
        "roles": user.roles,
        "metadata": safe_meta,
        "user": safe_user,
    });

    Ok(conditional_json_response(
        &headers,
        payload,
        state.config.http_cache_max_age,
        state.config.http_cache_stale_while_revalidate,
    ))
}
