//! Account Linking & Connected Identities API (`routes/identities.rs`)
//! - `GET /auth/identities` — list connected external identities + local sign-in capabilities
//! - `POST /auth/identities/link/{provider}` — start authenticated OAuth PKCE linking flow
//! - `POST /auth/identities/link/{provider}/exchange` — exchange OAuth code to link identity directly
//! - `DELETE /auth/identities/{id_or_provider}` — unlink identity with lockout protection

use std::sync::Arc;

use authnz_core::AuthNZError;
use authnz_store::{NewAuditEvent, UpdateUserInput, UserIdentityRecord, UserRecord};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    extractors::{client_ip_from_headers, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    routes::oauth,
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/identities", get(list_identities))
        .route(
            "/auth/identities/link/{provider}",
            post(start_link_identity),
        )
        .route(
            "/auth/identities/link/{provider}/exchange",
            post(exchange_link_identity),
        )
        .route("/auth/identities/{id_or_provider}", delete(unlink_identity))
}

#[derive(Debug, Default, Deserialize)]
struct StartLinkRequest {
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    target_app_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExchangeLinkRequest {
    code: String,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
}

async fn list_identities(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    let user = &principal.user;
    let identities = state.store.list_user_identities(user.id).await?;
    let passkeys = crate::routes::webauthn::sync_legacy_passkeys_for_user(&state, user).await?;
    let items: Vec<Value> = identities.iter().map(|i| i.to_public_json()).collect();

    Ok(Json(json!({
        "status": "SUCCESS",
        "user_id": user.id.to_string(),
        "email": user.email,
        "email_verified": user.is_email_verified(),
        "has_password": user.has_password(),
        "passkey_count": passkeys.len(),
        "identities": items,
    })))
}

async fn start_link_identity(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let prov = provider.trim().to_lowercase();
    let available = oauth::all_configured_oauth_providers(&state).await;
    if !available.iter().any(|p| p == &prov) {
        return Err(ApiError::not_found(format!(
            "OAuth provider '{prov}' is not configured on this server."
        )));
    }

    let req: StartLinkRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        StartLinkRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("Invalid JSON payload: {e}")))?
    };

    let (verifier, challenge) = oauth::generate_pkce();
    let oauth_state = oauth::random_state();
    let nonce = oauth::random_state();
    let redirect_uri = req.redirect_uri.unwrap_or_else(|| {
        format!(
            "{}/api/v1/auth/oauth/{prov}/callback",
            state.config.public_issuer_url.trim_end_matches('/')
        )
    });
    let origin_hdr = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let target_app_url =
        oauth::resolve_target_origin(&state, req.target_app_url.as_deref().or(origin_hdr));

    state
        .cache
        .set_json(
            &format!("oauth_state:{oauth_state}"),
            &json!({
                "mode": "link",
                "link_user_id": principal.user.id.to_string(),
                "provider": prov,
                "code_verifier": verifier,
                "nonce": nonce,
                "redirect_uri": redirect_uri,
                "target_app_url": target_app_url,
            }),
            600,
        )
        .await;

    let auth_url = oauth::build_provider_auth_url(
        &state,
        &prov,
        &redirect_uri,
        &oauth_state,
        &challenge,
        Some(&nonce),
    )
    .await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "mode": "link",
        "provider": prov,
        "authorization_url": auth_url,
        "state": oauth_state,
    })))
}

async fn exchange_link_identity(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(provider): Path<String>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<ExchangeLinkRequest>,
) -> Result<Json<Value>, ApiError> {
    let verifier = req
        .code_verifier
        .as_deref()
        .map(str::trim)
        .filter(|v| v.len() >= 43)
        .ok_or_else(|| {
            ApiError::bad_request(
                "PKCE code_verifier (>= 43 characters per RFC 7636) is required for /exchange.",
            )
        })?;
    let prov = provider.trim().to_lowercase();
    let redirect_uri = req.redirect_uri.unwrap_or_else(|| {
        format!(
            "{}/api/v1/auth/oauth/{prov}/callback",
            state.config.public_issuer_url.trim_end_matches('/')
        )
    });
    let profile = oauth::exchange_provider_code(
        &state,
        &prov,
        &req.code,
        &redirect_uri,
        Some(verifier),
        None,
    )
    .await?;

    let client_ip = client_ip_from_headers(&headers);
    let rec = link_provider_profile(&state, &principal.user, profile, &client_ip).await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "linked": true,
        "identity": rec.to_public_json(),
    })))
}

/// Persist a verified external provider profile onto `user` with cross-account conflict protection.
pub(crate) async fn link_provider_profile(
    state: &Arc<AppState>,
    user: &UserRecord,
    profile: Value,
    client_ip: &str,
) -> Result<UserIdentityRecord, ApiError> {
    let provider = profile
        .get("provider")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing provider name in OAuth profile."))?;
    let provider_uid = profile
        .get("provider_user_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("OAuth provider did not return a stable user identifier.")
        })?;
    let email = profile
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let rec = state
        .store
        .upsert_user_identity(
            user.id,
            &provider,
            provider_uid,
            email.as_deref(),
            profile.clone(),
        )
        .await
        .map_err(|e| match e {
            AuthNZError::Conflict(msg) => ApiError::custom(
                StatusCode::CONFLICT,
                "IDENTITY_ALREADY_LINKED",
                "Identity Already Linked",
                msg,
            ),
            other => ApiError::from_core(other),
        })?;

    // Keep legacy `metadata.oauth_providers` synchronized for v1 consumers
    let mut meta = user.metadata.as_object().cloned().unwrap_or_default();
    let mut providers_map = meta
        .get("oauth_providers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    providers_map.insert(provider.clone(), json!(provider_uid));
    meta.insert("oauth_providers".into(), Value::Object(providers_map));
    let _ = state
        .store
        .update_user(
            user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await;
    state.cache.invalidate_user_cache(user.id, true).await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "IDENTITY_LINKED".into(),
            severity: "INFO".into(),
            subject_id: Some(user.id.to_string()),
            action: Some("link_identity".into()),
            resource: Some(format!("identities/{provider}")),
            reason: None,
            ip_address: Some(client_ip.to_string()),
            user_agent: None,
            metadata: json!({
                "provider": provider,
                "provider_user_id": provider_uid,
                "email": email,
            }),
        })
        .await;

    crate::webhooks::emit_event(
        state,
        "user.identity_linked",
        json!({
            "user_id": user.id.to_string(),
            "provider": provider,
            "provider_user_id": provider_uid,
            "email": email,
        }),
    )
    .await;

    Ok(rec)
}

async fn unlink_identity(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(id_or_provider): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = &principal.user;
    let identities = state.store.list_user_identities(user.id).await?;
    let trimmed = id_or_provider.trim();

    let target = if let Ok(uid) = uuid::Uuid::parse_str(trimmed) {
        identities.iter().find(|i| i.id == uid)
    } else {
        let lower = trimmed.to_lowercase();
        identities.iter().find(|i| i.provider == lower)
    };

    let Some(target) = target.cloned() else {
        return Err(ApiError::not_found(format!(
            "Linked identity '{trimmed}' was not found on your account."
        )));
    };

    // Lockout protection: refuse to remove the user's last authentication method
    let remaining_identities = identities.len().saturating_sub(1);
    let passkey_count = crate::routes::webauthn::sync_legacy_passkeys_for_user(&state, user)
        .await?
        .len();
    if remaining_identities == 0 && !user.has_password() && passkey_count == 0 {
        return Err(ApiError::custom(
            StatusCode::BAD_REQUEST,
            "CANNOT_UNLINK_LAST_IDENTITY",
            "Cannot Unlink Last Identity",
            "Cannot unlink your only sign-in method. Set a password, register a passkey, or link another provider first.",
        ));
    }

    let Some(deleted) = state
        .store
        .delete_user_identity(user.id, &target.id.to_string())
        .await?
    else {
        return Err(ApiError::not_found("Linked identity no longer exists."));
    };

    // Sync legacy `metadata.oauth_providers`
    let mut meta = user.metadata.as_object().cloned().unwrap_or_default();
    if let Some(providers_map) = meta
        .get_mut("oauth_providers")
        .and_then(Value::as_object_mut)
    {
        providers_map.remove(&deleted.provider);
    }
    let _ = state
        .store
        .update_user(
            user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await;
    state.cache.invalidate_user_cache(user.id, true).await;

    let client_ip = client_ip_from_headers(&headers);
    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "IDENTITY_UNLINKED".into(),
            severity: "WARNING".into(),
            subject_id: Some(user.id.to_string()),
            action: Some("unlink_identity".into()),
            resource: Some(format!("identities/{}", deleted.provider)),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({
                "provider": deleted.provider,
                "provider_user_id": deleted.provider_user_id,
            }),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "user.identity_unlinked",
        json!({
            "user_id": user.id.to_string(),
            "provider": deleted.provider,
            "provider_user_id": deleted.provider_user_id,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "unlinked": true,
        "identity": deleted.to_public_json(),
    })))
}
