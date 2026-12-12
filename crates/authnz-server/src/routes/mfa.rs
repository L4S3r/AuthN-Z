use authnz_core::{
    device::{hash_token_sha256, parse_device_label},
    AuthNZError,
};
use authnz_store::{NewAuditEvent, UpdateUserInput};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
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
        append_auth_cookies, append_clear_trusted_device_cookie, append_trusted_device_cookie,
    },
    extractors::{client_ip_from_headers, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/mfa/setup", post(setup_mfa))
        .route("/auth/mfa/verify-setup", post(verify_mfa_setup))
        .route("/auth/mfa/disable", post(disable_mfa))
        .route("/auth/mfa/complete", post(complete_mfa))
}

#[derive(Debug, Deserialize)]
struct MfaVerifySetupRequest {
    code: String,
}

#[derive(Debug, Deserialize, Default)]
struct MfaDisableRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MfaCompleteRequest {
    user_id: String,
    challenge_id: String,
    code: String,
    #[serde(default)]
    remember_device: bool,
}

async fn setup_mfa(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    let secret = state.mfa.generate_secret();
    let backup_codes = state.mfa.generate_backup_codes(8, 10);
    let hashed_backups: Vec<String> = backup_codes
        .iter()
        .map(|c| state.mfa.hash_backup_code(c))
        .collect();

    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();
    meta.insert("pending_mfa_secret".into(), json!(secret));
    meta.insert("pending_backup_codes".into(), json!(hashed_backups));

    state
        .store
        .update_user(
            principal.user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await?;
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;

    let uri = state
        .mfa
        .provisioning_uri(&secret, &principal.user.email, "Auth N&Z");

    Ok(Json(json!({
        "status": "SUCCESS",
        "secret": secret,
        "provisioning_uri": uri,
        "backup_codes": backup_codes,
    })))
}

async fn verify_mfa_setup(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<MfaVerifySetupRequest>,
) -> Result<Json<Value>, ApiError> {
    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();

    let pending_secret = meta
        .get("pending_mfa_secret")
        .or_else(|| meta.get("mfa_secret"))
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| {
            ApiError::bad_request("No pending MFA enrollment found. Please restart MFA setup.")
        })?;

    if !state
        .mfa
        .verify_totp_now(&pending_secret, req.code.trim(), 1)
    {
        return Err(ApiError::bad_request(
            "Invalid 6-digit verification code. Please check your authenticator clock and try again.",
        ));
    }

    meta.insert("mfa_enabled".into(), json!(true));
    meta.insert("mfa_secret".into(), json!(pending_secret));
    let pending_hashes: Vec<String> = meta
        .remove("pending_backup_codes")
        .and_then(|v| v.as_array().cloned())
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    meta.remove("backup_codes");
    meta.remove("pending_mfa_secret");

    state
        .store
        .replace_mfa_backup_codes(principal.user.id, &pending_hashes)
        .await?;
    state.store.reset_mfa_totp_step(principal.user.id).await?;

    state
        .store
        .update_user(
            principal.user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await?;
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "MFA_ACTIVATED".into(),
            severity: "INFO".into(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("mfa_verify_setup".into()),
            resource: Some("auth/mfa".into()),
            reason: None,
            ip_address: None,
            user_agent: None,
            metadata: json!({"user_id": principal.user.id.to_string()}),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "mfa.enabled",
        json!({
            "user_id": principal.user.id.to_string(),
            "email": principal.user.email,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "Two-factor authentication has been successfully verified and activated.",
    })))
}

async fn disable_mfa(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
    body: Option<Json<MfaDisableRequest>>,
) -> Result<Response, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();

    // Require step-up re-authentication (current password or valid TOTP/backup code)
    // before disabling two-factor authentication.
    let mut reauthenticated = false;
    if let Some(code) = req.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(secret) = meta.get("mfa_secret").and_then(Value::as_str) {
            if let Some(step) = state.mfa.verify_totp_step_now(secret, code, 1) {
                if state
                    .store
                    .record_mfa_totp_step(principal.user.id, step as i64)
                    .await?
                {
                    reauthenticated = true;
                }
            }
        }
        if !reauthenticated {
            ensure_legacy_backup_codes_migrated(&state, principal.user.id, &mut meta).await?;
            let hash = state.mfa.hash_backup_code(code);
            if state
                .store
                .consume_mfa_backup_code(principal.user.id, &hash)
                .await?
            {
                reauthenticated = true;
            }
        }
    } else if principal.user.has_password() {
        if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
            if state
                .verify_password_blocking(pw.to_string(), principal.user.hashed_password.clone())
                .await
            {
                reauthenticated = true;
            }
        }
    }

    if !reauthenticated {
        return Err(ApiError::unauthorized(
            "Re-authentication required: provide your current password or a valid MFA code to disable two-factor authentication.",
        ));
    }

    meta.insert("mfa_enabled".into(), json!(false));
    meta.remove("mfa_secret");
    meta.remove("backup_codes");
    meta.remove("pending_mfa_secret");
    meta.remove("pending_backup_codes");

    state
        .store
        .replace_mfa_backup_codes(principal.user.id, &[])
        .await?;
    state.store.reset_mfa_totp_step(principal.user.id).await?;
    state
        .store
        .update_user(
            principal.user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await?;
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;
    let _ = state
        .store
        .revoke_all_trusted_devices(principal.user.id)
        .await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": "Two-factor authentication has been disabled.",
        })),
    )
        .into_response();
    append_clear_trusted_device_cookie(resp.headers_mut(), &state.config, &headers);
    Ok(resp)
}

async fn ensure_legacy_backup_codes_migrated(
    state: &AppState,
    user_id: Uuid,
    meta: &mut Map<String, Value>,
) -> Result<(), ApiError> {
    let Some(legacy_codes) = meta
        .get("backup_codes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
    else {
        return Ok(());
    };
    let migrated = state
        .store
        .migrate_legacy_mfa_backup_codes(user_id, &legacy_codes)
        .await?;
    meta.remove("backup_codes");
    if migrated {
        state.cache.invalidate_user_cache(user_id, true).await;
    }
    Ok(())
}

async fn complete_mfa(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<MfaCompleteRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip_from_headers(&headers);
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if !state
        .cache
        .check_rate_limit(&format!("mfa_complete_ip:{client_ip}"), 15, 60)
        .await
        || !state
            .cache
            .check_rate_limit(&format!("mfa_complete_user:{}", req.user_id.trim()), 10, 60)
            .await
    {
        state
            .metrics
            .record_security_event("WARNING", "MFA_RATE_LIMITED");
        return Err(ApiError::from_core(AuthNZError::RateLimitExceeded {
            retry_after_seconds: 60,
        }));
    }

    let uid = Uuid::parse_str(req.user_id.trim())
        .map_err(|_| ApiError::unauthorized("MFA verification failed: USER_NOT_FOUND"))?;
    let Some(user) = state.get_user_cached(uid).await? else {
        return Err(ApiError::unauthorized(
            "MFA verification failed: USER_NOT_FOUND",
        ));
    };
    if !user.is_active {
        return Err(ApiError::unauthorized(
            "MFA verification failed: ACCOUNT_INACTIVE",
        ));
    }

    let ch_key = format!("mfa_challenge:{}", req.challenge_id);
    let attempts_key = format!("mfa_attempts:{}", req.challenge_id);
    let Some(challenge) = state.cache.get_json(&ch_key).await else {
        return Err(ApiError::unauthorized(
            "MFA verification failed: MFA_CHALLENGE_DOES_NOT_EXIST",
        ));
    };

    if challenge.get("user_id").and_then(Value::as_str) != Some(req.user_id.trim()) {
        return Err(ApiError::unauthorized(
            "MFA verification failed: CHALLENGE_USER_MISMATCH",
        ));
    }
    let exp = challenge
        .get("expires_at")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let rem_ttl = (exp - Utc::now().timestamp()).max(1) as u64;
    if Utc::now().timestamp() > exp {
        let _ = state.cache.consume_json(&ch_key).await;
        state.cache.delete_key(&attempts_key).await;
        return Err(ApiError::unauthorized(
            "MFA verification failed: MFA_CHALLENGE_EXPIRED",
        ));
    }

    // Atomic attempt cap (`INCR` / write lock): prevents parallel brute-force bypasses.
    let attempt_num = state.cache.increment_counter(&attempts_key, rem_ttl).await;
    if attempt_num > 5 {
        let _ = state.cache.consume_json(&ch_key).await;
        state.cache.delete_key(&attempts_key).await;
        return Err(ApiError::unauthorized(
            "MFA verification failed: MFA_ATTEMPTS_EXCEEDED",
        ));
    }

    let mut meta = user.metadata.as_object().cloned().unwrap_or_default();
    let Some(secret) = meta
        .get("mfa_secret")
        .and_then(Value::as_str)
        .map(String::from)
    else {
        return Err(ApiError::unauthorized(
            "MFA verification failed: MFA_NOT_CONFIGURED",
        ));
    };

    let mut verified = false;
    let mut totp_replayed = false;
    if let Some(step) = state.mfa.verify_totp_step_now(&secret, &req.code, 1) {
        if state.store.record_mfa_totp_step(uid, step as i64).await? {
            state.cache.invalidate_user_cache(uid, true).await;
            verified = true;
        } else {
            totp_replayed = true;
            state
                .metrics
                .record_security_event("WARNING", "MFA_TOTP_REPLAY_ATTEMPT");
        }
    }

    if !verified && !totp_replayed {
        ensure_legacy_backup_codes_migrated(&state, uid, &mut meta).await?;
        let code_hash = state.mfa.hash_backup_code(&req.code);
        if state.store.consume_mfa_backup_code(uid, &code_hash).await? {
            verified = true;
        }
    }

    if !verified {
        if attempt_num >= 5 {
            let _ = state.cache.consume_json(&ch_key).await;
            state.cache.delete_key(&attempts_key).await;
            return Err(ApiError::unauthorized(
                "MFA verification failed: MFA_ATTEMPTS_EXCEEDED",
            ));
        }
        return Err(ApiError::unauthorized(if totp_replayed {
            "MFA verification failed: MFA_CODE_ALREADY_USED"
        } else {
            "MFA verification failed: INVALID_MFA_CODE"
        }));
    }

    // Atomically consume the challenge BEFORE minting tokens so parallel winners cannot
    // mint multiple token pairs from one MFA challenge.
    let Some(consumed) = state.cache.consume_json(&ch_key).await else {
        return Err(ApiError::unauthorized(
            "MFA verification failed: MFA_CHALLENGE_DOES_NOT_EXIST",
        ));
    };
    state.cache.delete_key(&attempts_key).await;
    if consumed.get("user_id").and_then(Value::as_str) != Some(req.user_id.trim()) {
        return Err(ApiError::unauthorized(
            "MFA verification failed: CHALLENGE_USER_MISMATCH",
        ));
    }

    let uid_str = user.id.to_string();
    let mut claims = Map::new();
    claims.insert("roles".into(), json!(user.roles));
    claims.insert("tv".into(), json!(user.token_version));
    let (access_token, refresh_token) = {
        let jwt = state.jwt.read().await;
        jwt.create_token_pair(
            &uid_str,
            Some(claims),
            state.config.access_token_expire_minutes * 60,
            state.config.refresh_token_expire_days * 86400,
            None,
        )?
    };
    let session_id = state
        .cache
        .create_session(&uid_str, json!({"roles": user.roles}), 3600)
        .await;

    let mut raw_dev_token: Option<String> = None;
    let mut trusted_device_obj: Option<Value> = None;
    if req.remember_device {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let tok = URL_SAFE_NO_PAD.encode(raw);
        let tok_hash = hash_token_sha256(&tok);
        let label = parse_device_label(Some(&user_agent));
        let expires_at = Utc::now() + Duration::days(30);
        if let Ok(rec) = state
            .store
            .create_trusted_device(
                user.id,
                &tok_hash,
                &label,
                Some(&user_agent),
                Some(&client_ip),
                expires_at,
            )
            .await
        {
            trusted_device_obj = Some(rec.to_public_json(true));
            raw_dev_token = Some(tok);
        }
    }

    let mut body = json!({
        "status": "SUCCESS",
        "user_id": uid_str,
        "name": user.display_name(),
        "username": user.username,
        "email": user.email,
        "avatar_url": user.avatar_url(),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "session_id": session_id,
        "user": user.to_public_json(),
    });
    if let Some(dev) = trusted_device_obj {
        body["trusted_device"] = dev;
    }

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    append_auth_cookies(
        resp.headers_mut(),
        &state.config,
        &headers,
        &access_token,
        Some(&refresh_token),
    );
    if let Some(tok) = raw_dev_token {
        append_trusted_device_cookie(resp.headers_mut(), &state.config, &headers, &tok);
    }
    Ok(resp)
}
