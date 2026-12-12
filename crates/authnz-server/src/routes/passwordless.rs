//! Email Verification & Passwordless Authentication (Magic Link + 6-Digit Email OTP)
//! - `POST /auth/verify-email/request`
//! - `POST /auth/verify-email` & `GET /auth/verify-email?token=...`
//! - `POST /auth/magic-link/request`
//! - `POST /auth/magic-link/verify` & `GET /auth/magic-link/verify?token=...`
//! - `POST /auth/email-otp/verify`

use std::sync::Arc;

use authnz_core::{device::hash_token_sha256, AuthNZError};
use authnz_store::{CreateUserInput, NewAuditEvent, OtpVerifyOutcome, UserRecord};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    extractors::client_ip_from_headers,
    http_error::{ApiError, ValidatedJson},
    routes::{
        auth::issue_login_or_mfa_response_with_notice, oauth::UNVERIFIED_IDENTITIES_PURGED_NOTICE,
    },
    AppState,
};

const MAX_EMAIL_OTP_ATTEMPTS: i32 = 5;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/auth/verify-email/request",
            post(request_email_verification),
        )
        .route(
            "/auth/verify-email",
            get(verify_email_get).post(verify_email_post),
        )
        .route("/auth/magic-link/request", post(request_magic_link))
        .route(
            "/auth/magic-link/verify",
            get(verify_magic_link_get).post(verify_magic_link_post),
        )
        .route("/auth/email-otp/verify", post(verify_email_otp))
}

#[derive(Debug, Deserialize)]
struct EmailOnlyRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
struct TokenPayload {
    token: String,
}

#[derive(Debug, Deserialize)]
struct MagicLinkRequest {
    email: String,
    #[serde(default = "default_magic_mode")]
    mode: String,
}

fn default_magic_mode() -> String {
    "both".to_string()
}

#[derive(Debug, Deserialize)]
struct EmailOtpVerifyRequest {
    email: String,
    code: String,
}

fn is_valid_email(raw: &str) -> bool {
    let e = raw.trim();
    e.len() >= 5
        && e.len() <= 254
        && e.contains('@')
        && e.split('@').nth(1).is_some_and(|d| d.contains('.'))
}

fn generate_raw_token() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Cryptographically uniform 6-digit numeric OTP using rejection sampling.
fn generate_six_digit_otp() -> String {
    let limit = u32::MAX - (u32::MAX % 1_000_000);
    loop {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let n = u32::from_le_bytes(buf);
        if n < limit {
            return format!("{:06}", n % 1_000_000);
        }
    }
}

fn hash_email_otp(clean_email: &str, code: &str) -> String {
    hash_token_sha256(&format!("otp:{clean_email}:{}", code.trim()))
}

async fn request_email_verification(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<EmailOnlyRequest>,
) -> Result<Json<Value>, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let clean_email = req.email.trim().to_lowercase();
    if !is_valid_email(&clean_email) {
        return Err(ApiError::bad_request("Invalid email address."));
    }

    if !state
        .cache
        .check_rate_limit(&format!("verify_email_ip:{client_ip}"), 5, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("verify_email_addr:{clean_email}"), 3, 60)
            .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    if let Some(user) = state.get_user_by_identifier_cached(&clean_email).await? {
        if user.is_active && !user.is_email_verified() {
            let raw_token = generate_raw_token();
            let token_hash = hash_token_sha256(&raw_token);
            let ttl_mins = state.config.email_verification_ttl_minutes.max(5);
            let expires_at = Utc::now() + Duration::minutes(ttl_mins);
            state
                .store
                .create_verification_token(
                    Some(user.id),
                    &user.email,
                    "email_verify",
                    &token_hash,
                    Some(&client_ip),
                    expires_at,
                )
                .await?;
            state.email.spawn_email_verification(
                user.email.clone(),
                user.username.clone(),
                raw_token,
                ttl_mins,
            );
        }
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "If an unverified account matching that email exists, a verification link has been sent.",
    })))
}

async fn verify_email_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenPayload>,
) -> Result<Response, ApiError> {
    verify_email_inner(&state, &headers, &q.token).await
}

async fn verify_email_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<TokenPayload>,
) -> Result<Response, ApiError> {
    verify_email_inner(&state, &headers, &req.token).await
}

async fn verify_email_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    raw_token: &str,
) -> Result<Response, ApiError> {
    let clean = raw_token.trim();
    if clean.is_empty() {
        return Err(ApiError::bad_request("Verification token is required."));
    }

    let token_hash = hash_token_sha256(clean);
    let Some(rec) = state
        .store
        .consume_verification_token("email_verify", &token_hash)
        .await?
    else {
        return Err(ApiError::bad_request(
            "Email verification link is invalid, expired, or has already been used.",
        ));
    };

    let user = if let Some(uid) = rec.user_id {
        state.store.get_user_by_id(uid).await?
    } else {
        state.store.get_user_by_identifier(&rec.email).await?
    }
    .ok_or_else(|| ApiError::not_found("Associated user account not found."))?;

    let client_ip = client_ip_from_headers(headers);
    let identities_purged = crate::routes::oauth::purge_unverified_identities_and_verify_email(
        state,
        &user,
        &client_ip,
        "verify_email",
    )
    .await?;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "EMAIL_VERIFIED".into(),
            severity: "INFO".into(),
            subject_id: Some(user.id.to_string()),
            action: Some("verify_email".into()),
            resource: Some("users".into()),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({"email": user.email}),
        })
        .await;

    crate::webhooks::emit_event(
        state,
        "user.email_verified",
        json!({
            "user_id": user.id.to_string(),
            "email": user.email,
        }),
    )
    .await;

    let mut payload = json!({
        "status": "SUCCESS",
        "email_verified": true,
        "user_id": user.id.to_string(),
        "email": user.email,
    });
    if identities_purged {
        payload["identities_purged"] = json!(true);
        payload["notice"] = json!(UNVERIFIED_IDENTITIES_PURGED_NOTICE);
    }

    Ok((StatusCode::OK, Json(payload)).into_response())
}

async fn request_magic_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<MagicLinkRequest>,
) -> Result<Json<Value>, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let clean_email = req.email.trim().to_lowercase();
    if !is_valid_email(&clean_email) {
        return Err(ApiError::bad_request("Invalid email address."));
    }

    let mode = req.mode.trim().to_lowercase();
    if !matches!(mode.as_str(), "both" | "link" | "otp") {
        return Err(ApiError::bad_request(
            "Invalid mode. Allowed values are 'both', 'link', or 'otp'.",
        ));
    }

    if !state
        .cache
        .check_rate_limit(&format!("magic_link_ip:{client_ip}"), 5, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("magic_link_email:{clean_email}"), 3, 60)
            .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    let existing = state.get_user_by_identifier_cached(&clean_email).await?;
    let can_issue = match &existing {
        Some(u) => u.is_active,
        None => state.config.magic_link_allow_signup,
    };

    if can_issue {
        let user_id = existing.as_ref().map(|u| u.id);
        let display_name = existing
            .as_ref()
            .map(|u| u.username.clone())
            .unwrap_or_else(|| clean_email.split('@').next().unwrap_or("there").to_string());
        let ttl_mins = state.config.magic_link_ttl_minutes.max(1);
        let expires_at = Utc::now() + Duration::minutes(ttl_mins);

        let raw_link = if mode == "both" || mode == "link" {
            let tok = generate_raw_token();
            let hash = hash_token_sha256(&tok);
            state
                .store
                .create_verification_token(
                    user_id,
                    &clean_email,
                    "magic_link",
                    &hash,
                    Some(&client_ip),
                    expires_at,
                )
                .await?;
            Some(tok)
        } else {
            None
        };

        let raw_otp = if mode == "both" || mode == "otp" {
            let otp = generate_six_digit_otp();
            let hash = hash_email_otp(&clean_email, &otp);
            state
                .store
                .create_verification_token(
                    user_id,
                    &clean_email,
                    "email_otp",
                    &hash,
                    Some(&client_ip),
                    expires_at,
                )
                .await?;
            Some(otp)
        } else {
            None
        };

        state
            .email
            .spawn_magic_link_or_otp(clean_email, display_name, raw_link, raw_otp, ttl_mins);
    }

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "If an eligible account matching that email exists, sign-in instructions have been sent.",
    })))
}

async fn verify_magic_link_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenPayload>,
) -> Result<Response, ApiError> {
    verify_magic_link_inner(&state, &headers, &q.token).await
}

async fn verify_magic_link_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<TokenPayload>,
) -> Result<Response, ApiError> {
    verify_magic_link_inner(&state, &headers, &req.token).await
}

async fn verify_magic_link_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    raw_token: &str,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(headers);
    if !state
        .cache
        .check_rate_limit(&format!("magic_verify_ip:{client_ip}"), 20, 60)
        .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    let clean = raw_token.trim();
    if clean.is_empty() {
        return Err(ApiError::bad_request("Magic link token is required."));
    }

    let token_hash = hash_token_sha256(clean);
    let Some(rec) = state
        .store
        .consume_verification_token("magic_link", &token_hash)
        .await?
    else {
        state.metrics.record_auth_attempt("failed", "magic_link");
        return Err(ApiError::bad_request(
            "Magic link is invalid, expired, or has already been used.",
        ));
    };

    let (user, identities_purged) = resolve_or_provision_passwordless_user(
        state,
        rec.user_id,
        &rec.email,
        &client_ip,
        "magic_link",
    )
    .await?;

    issue_login_or_mfa_response_with_notice(
        state,
        &user,
        headers,
        "magic_link",
        identities_purged.then_some(UNVERIFIED_IDENTITIES_PURGED_NOTICE),
    )
    .await
}

async fn verify_email_otp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<EmailOtpVerifyRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let clean_email = req.email.trim().to_lowercase();
    let clean_code = req.code.trim();
    if !is_valid_email(&clean_email)
        || clean_code.len() != 6
        || !clean_code.chars().all(|c| c.is_ascii_digit())
    {
        return Err(ApiError::bad_request(
            "Valid email and 6-digit verification code are required.",
        ));
    }

    if !state
        .cache
        .check_rate_limit(&format!("email_otp_verify_ip:{client_ip}"), 15, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("email_otp_verify_addr:{clean_email}"), 10, 60)
            .await
    {
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    let token_hash = hash_email_otp(&clean_email, clean_code);
    match state
        .store
        .verify_and_consume_email_otp(&clean_email, &token_hash, MAX_EMAIL_OTP_ATTEMPTS)
        .await?
    {
        OtpVerifyOutcome::Verified(rec) => {
            let (user, identities_purged) = resolve_or_provision_passwordless_user(
                &state,
                rec.user_id,
                &rec.email,
                &client_ip,
                "email_otp",
            )
            .await?;
            issue_login_or_mfa_response_with_notice(
                &state,
                &user,
                &headers,
                "email_otp",
                identities_purged.then_some(UNVERIFIED_IDENTITIES_PURGED_NOTICE),
            )
            .await
        }
        OtpVerifyOutcome::Invalid { remaining_attempts } => {
            state.metrics.record_auth_attempt("failed", "email_otp");
            Err(ApiError::unauthorized(format!(
                "Invalid verification code. {remaining_attempts} attempt(s) remaining."
            )))
        }
        OtpVerifyOutcome::ExhaustedOrExpired => {
            state.metrics.record_auth_attempt("failed", "email_otp");
            Err(ApiError::bad_request(
                "Verification code is invalid, expired, or has exceeded maximum attempts. Please request a new code.",
            ))
        }
    }
}

async fn resolve_or_provision_passwordless_user(
    state: &Arc<AppState>,
    token_user_id: Option<uuid::Uuid>,
    email: &str,
    client_ip: &str,
    method: &str,
) -> Result<(UserRecord, bool), ApiError> {
    let existing = if let Some(uid) = token_user_id {
        state.store.get_user_by_id(uid).await?
    } else {
        state.store.get_user_by_identifier(email).await?
    };

    if let Some(u) = existing {
        if !u.is_active {
            return Err(ApiError::unauthorized("Account is inactive."));
        }
        if !u.is_email_verified() {
            let purged = crate::routes::oauth::purge_unverified_identities_and_verify_email(
                state, &u, client_ip, method,
            )
            .await?;
            return Ok((state.store.get_user_by_id(u.id).await?.unwrap_or(u), purged));
        }
        return Ok((u, false));
    }

    if !state.config.magic_link_allow_signup {
        return Err(ApiError::unauthorized("Account not found."));
    }

    let mut rand_pw = [0u8; 32];
    OsRng.fill_bytes(&mut rand_pw);
    let hashed_pw = state
        .hash_password_blocking(URL_SAFE_NO_PAD.encode(rand_pw))
        .await?;

    let base_uname: String = email
        .split('@')
        .next()
        .unwrap_or("user")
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
                "user"
            } else {
                &base_uname
            },
            hex::encode(rand_hex)
        )
    } else {
        base_uname
    };

    let created = state
        .store
        .create_user(CreateUserInput {
            username,
            email: email.to_string(),
            hashed_password: hashed_pw,
            is_active: true,
            roles: vec!["viewer".to_string()],
            metadata: json!({
                "department": "General",
                "clearance": 1,
                "password_set": false,
            }),
        })
        .await?;
    state.store.mark_user_email_verified(created.id).await?;
    state.cache.invalidate_user_cache(created.id, true).await;
    let refreshed = state
        .store
        .get_user_by_id(created.id)
        .await?
        .unwrap_or(created);
    state.cache.cache_user(&refreshed).await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "USER_PASSWORDLESS_PROVISIONED".into(),
            severity: "INFO".into(),
            subject_id: Some(refreshed.id.to_string()),
            action: Some("passwordless_signup".into()),
            resource: Some(format!("auth/{method}")),
            reason: None,
            ip_address: Some(client_ip.to_string()),
            user_agent: None,
            metadata: json!({"email": refreshed.email, "method": method}),
        })
        .await;

    crate::webhooks::emit_event(
        state,
        "user.created",
        json!({
            "user_id": refreshed.id.to_string(),
            "username": refreshed.username,
            "email": refreshed.email,
            "roles": refreshed.roles,
            "provider": method,
        }),
    )
    .await;

    Ok((refreshed, false))
}
