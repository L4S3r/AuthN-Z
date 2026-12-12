//! Full W3C WebAuthn Level 3 Passkey Router (`routes/webauthn.rs`)
//! - Supports ES256 (-7), EdDSA (-8), RS256 (-257), and ES384 (-35)
//! - Accepts BOTH v1 flat JSON payloads AND standard W3C browser `PublicKeyCredential` nested JSON
//! - O(1) indexed `webauthn_credentials` lookup for discoverable (usernameless) passkey login
//! - Zero-downtime lazy backfill from legacy v1 `users.metadata.passkeys`
//! - `PATCH /auth/webauthn/credentials/{credential_id}` rename + last-method delete lockout guard

use std::sync::Arc;

use authnz_core::{
    webauthn_compat::{
        b64url_decode, parse_fido2_attested_credential_data, verify_assertion,
        verify_registration_attestation, LegacyAssertionInput, RegistrationVerifyInput,
    },
    AuthNZError,
};
use authnz_store::{NewAuditEvent, UpdateUserInput, UserRecord, WebAuthnCredentialRecord};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::{
    cookies::append_auth_cookies,
    extractors::{client_ip_from_headers, conditional_json_response, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/webauthn/register/options", post(register_options))
        .route("/auth/webauthn/register/verify", post(register_verify))
        .route("/auth/webauthn/authenticate/options", post(auth_options))
        .route("/auth/webauthn/authenticate/verify", post(auth_verify))
        .route("/auth/webauthn/credentials", get(list_credentials))
        .route(
            "/auth/webauthn/credentials/{credential_id}",
            patch(rename_credential).delete(delete_credential),
        )
}

/// Accepts either v1 flat registration payload OR standard W3C browser `PublicKeyCredential` JSON.
#[derive(Debug, Deserialize)]
struct RegisterVerifyRequest {
    // v1 flat fields
    #[serde(default)]
    client_data_json: Option<String>,
    #[serde(default)]
    attestation_object: Option<String>,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    device_label: Option<String>,
    #[serde(default)]
    transports: Option<Vec<String>>,
    // Standard W3C browser fields
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "rawId")]
    raw_id: Option<String>,
    #[serde(default)]
    response: Option<BrowserRegistrationResponse>,
}

#[derive(Debug, Deserialize)]
struct BrowserRegistrationResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
    #[serde(default)]
    transports: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct AuthOptionsRequest {
    identifier: Option<String>,
}

/// Accepts either v1 flat assertion payload OR standard W3C browser `PublicKeyCredential` JSON.
#[derive(Debug, Deserialize)]
struct AuthVerifyRequest {
    // v1 flat fields
    #[serde(default)]
    client_data_json: Option<String>,
    #[serde(default)]
    authenticator_data: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    user_handle: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    // Standard W3C browser fields
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "rawId")]
    raw_id: Option<String>,
    #[serde(default)]
    response: Option<BrowserAssertionResponse>,
}

#[derive(Debug, Deserialize)]
struct BrowserAssertionResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(default, rename = "userHandle")]
    user_handle: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RenameCredentialRequest {
    device_label: String,
}

fn ensure_webauthn_enabled(state: &AppState) -> Result<(), ApiError> {
    if !state.config.webauthn_enabled {
        return Err(ApiError::service_unavailable(
            "WebAuthn / Passkey service is currently disabled.",
        ));
    }
    Ok(())
}

/// Validate WebAuthn origin using strict `url::Url` parsing (N9):
/// - Native app origins (`android:apk-key-hash:...`, `ios:bundle-id:...`) are permitted ONLY via
///   exact match against `WEBAUTHN_ALLOWED_ORIGINS`.
/// - Web origins must parse cleanly with no embedded credentials, query, fragment, or non-root path,
///   must use `https` in production (`http` on loopback hosts is allowed only outside production),
///   and must match canonical `WEBAUTHN_ALLOWED_ORIGINS`, `FRONTEND_URL`, `CORS_ALLOWED_ORIGINS`,
///   or the exact `WEBAUTHN_RP_ID` (or a subdomain thereof).
fn verify_origin(state: &AppState, origin: &str) -> bool {
    verify_origin_for_config(&state.config, origin)
}

fn canonical_web_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    let ser = parsed.origin().ascii_serialization();
    if ser == "null" {
        None
    } else {
        Some(ser)
    }
}

pub(crate) fn verify_origin_for_config(config: &crate::config::AppConfig, origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Native mobile app origins: exact match against explicit WEBAUTHN_ALLOWED_ORIGINS only.
    if trimmed.starts_with("android:apk-key-hash:") || trimmed.starts_with("ios:bundle-id:") {
        return config
            .webauthn_allowed_origins
            .iter()
            .any(|o| o.trim() == trimmed);
    }

    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }

    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_lowercase();
    let is_loopback = matches!(
        host_lower.as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    );

    match parsed.scheme() {
        "https" => {}
        "http" if !config.is_production() && is_loopback => {}
        _ => return false,
    }

    let canonical = parsed.origin().ascii_serialization();
    if canonical == "null" {
        return false;
    }

    if config
        .webauthn_allowed_origins
        .iter()
        .filter_map(|o| canonical_web_origin(o))
        .any(|o| o == canonical)
    {
        return true;
    }
    if canonical_web_origin(&config.frontend_url).as_deref() == Some(canonical.as_str()) {
        return true;
    }
    if config
        .cors_allowed_origins
        .iter()
        .filter_map(|o| canonical_web_origin(o))
        .any(|o| o == canonical)
    {
        return true;
    }

    let rp = config.webauthn_rp_id.trim().to_lowercase();
    !rp.is_empty() && (host_lower == rp || host_lower.ends_with(&format!(".{rp}")))
}

fn random_challenge() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Parse a `userHandle` (either base64url-encoded UTF-8 UUID string, plain UUID string, or raw 16-byte UUID).
fn parse_user_handle_uuid(raw_handle: &str) -> Option<Uuid> {
    let clean = raw_handle.trim();
    if clean.is_empty() {
        return None;
    }
    if let Ok(u) = Uuid::parse_str(clean) {
        return Some(u);
    }
    if let Ok(bytes) = b64url_decode(clean) {
        if let Ok(s) = std::str::from_utf8(&bytes) {
            if let Ok(u) = Uuid::parse_str(s.trim()) {
                return Some(u);
            }
        }
        if bytes.len() == 16 {
            if let Ok(u) = Uuid::from_slice(&bytes) {
                return Some(u);
            }
        }
    }
    None
}

/// Lazily backfill legacy v1 `users.metadata.passkeys` entries into the indexed `webauthn_credentials` table.
pub(crate) async fn sync_legacy_passkeys_for_user(
    state: &AppState,
    user: &UserRecord,
) -> Result<Vec<WebAuthnCredentialRecord>, ApiError> {
    let mut creds = state.store.list_webauthn_credentials(user.id).await?;
    let Some(legacy_arr) = user.metadata.get("passkeys").and_then(Value::as_array) else {
        return Ok(creds);
    };

    for item in legacy_arr {
        let Some(cid) = item.get("credential_id").and_then(Value::as_str) else {
            continue;
        };
        if creds.iter().any(|c| c.credential_id == cid) {
            continue;
        }
        let Some(pk_b64) = item.get("public_key").and_then(Value::as_str) else {
            continue;
        };
        let (cose_alg, aaguid) = match parse_fido2_attested_credential_data(pk_b64) {
            Ok(parsed) => (parsed.public_key.cose_alg_id() as i32, parsed.aaguid_uuid()),
            Err(_) => (
                -7,
                item.get("aaguid")
                    .and_then(Value::as_str)
                    .unwrap_or("00000000-0000-0000-0000-000000000000")
                    .to_string(),
            ),
        };
        let sign_count = item.get("sign_count").and_then(Value::as_u64).unwrap_or(0) as u32;
        let device_label = item
            .get("device_label")
            .and_then(Value::as_str)
            .unwrap_or("Biometric Passkey / Security Key")
            .to_string();
        let transports = item
            .get("transports")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let created_at = item
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);
        let last_used_at = item
            .get("last_used_at")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or(created_at);

        let rec = WebAuthnCredentialRecord {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_id: cid.to_string(),
            public_key: pk_b64.to_string(),
            cose_alg,
            aaguid,
            sign_count,
            device_label,
            transports,
            backup_eligible: false,
            backup_state: false,
            user_verified: false,
            attestation_format: "none".to_string(),
            created_at,
            last_used_at,
        };
        if let Ok(saved) = state.store.create_webauthn_credential(rec).await {
            creds.push(saved);
        }
    }
    Ok(creds)
}

async fn register_options(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    ensure_webauthn_enabled(&state)?;

    let existing_creds = sync_legacy_passkeys_for_user(&state, &principal.user).await?;
    let challenge = random_challenge();
    let uid_str = principal.user.id.to_string();
    state
        .cache
        .set_json(
            &format!("webauthn_challenge:{challenge}"),
            &json!({
                "type": "registration",
                "user_id": uid_str,
                "challenge": challenge,
            }),
            300,
        )
        .await;

    let exclude: Vec<Value> = existing_creds
        .iter()
        .map(|c| {
            let mut desc = json!({"type": "public-key", "id": c.credential_id});
            if !c.transports.is_empty() {
                desc["transports"] = json!(c.transports);
            }
            desc
        })
        .collect();

    let resident_key = state.config.webauthn_resident_key.as_str();
    let require_rk = resident_key == "required";
    let pk = json!({
        "rp": {
            "id": state.config.webauthn_rp_id,
            "name": state.config.webauthn_rp_name,
        },
        "user": {
            "id": URL_SAFE_NO_PAD.encode(uid_str.as_bytes()),
            "name": principal.user.email,
            "displayName": principal.user.display_name(),
        },
        "challenge": challenge,
        "timeout": 60000,
        "attestation": state.config.webauthn_attestation,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -8},
            {"type": "public-key", "alg": -257},
            {"type": "public-key", "alg": -35},
        ],
        "excludeCredentials": exclude,
        "authenticatorSelection": {
            "residentKey": resident_key,
            "requireResidentKey": require_rk,
            "userVerification": state.config.webauthn_user_verification,
        },
    });

    let mut options = pk.as_object().cloned().unwrap_or_default();
    options.insert("publicKey".into(), pk);

    Ok(Json(json!({
        "status": "SUCCESS",
        "options": Value::Object(options),
    })))
}

async fn register_verify(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<RegisterVerifyRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_webauthn_enabled(&state)?;

    let (cd_b64, att_b64, transports_opt, supplied_cid) = if let Some(resp) = req.response {
        (
            resp.client_data_json,
            resp.attestation_object,
            resp.transports.or(req.transports),
            req.id.or(req.raw_id).or(req.credential_id),
        )
    } else {
        let cd = req
            .client_data_json
            .ok_or_else(|| ApiError::bad_request("Missing client_data_json."))?;
        let att = req
            .attestation_object
            .ok_or_else(|| ApiError::bad_request("Missing attestation_object."))?;
        (cd, att, req.transports, req.credential_id.or(req.id))
    };

    let client_data_raw = b64url_decode(&cd_b64)
        .map_err(|e| ApiError::bad_request(format!("Invalid clientDataJSON: {e}")))?;
    let client_data: Value = serde_json::from_slice(&client_data_raw)
        .map_err(|e| ApiError::bad_request(format!("Invalid clientDataJSON JSON: {e}")))?;
    let challenge = client_data
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("Missing challenge in clientDataJSON."))?;
    let origin = client_data
        .get("origin")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("Missing origin in clientDataJSON."))?;
    if !verify_origin(&state, origin) {
        return Err(ApiError::bad_request(format!(
            "Origin '{origin}' is not allowed."
        )));
    }

    let session = state
        .cache
        .consume_json(&format!("webauthn_challenge:{challenge}"))
        .await
        .ok_or_else(|| {
            ApiError::bad_request("Invalid or expired WebAuthn registration challenge.")
        })?;
    let uid_str = principal.user.id.to_string();
    if session.get("type").and_then(Value::as_str) != Some("registration")
        || session.get("user_id").and_then(Value::as_str) != Some(uid_str.as_str())
    {
        return Err(ApiError::bad_request(
            "Invalid or expired WebAuthn registration challenge.",
        ));
    }

    let require_uv = state.config.webauthn_user_verification == "required";
    let verified = verify_registration_attestation(&RegistrationVerifyInput {
        expected_rp_id: &state.config.webauthn_rp_id,
        expected_challenge: challenge,
        expected_origin: origin,
        client_data_json_b64url: &cd_b64,
        attestation_object_b64url: &att_b64,
        require_user_verification: require_uv,
        allow_cross_origin: state.config.webauthn_allow_cross_origin,
    })
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let effective_cid = supplied_cid
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| verified.parsed.credential_id_b64url());

    let now = Utc::now();
    let transports = transports_opt
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| vec!["internal".into(), "hybrid".into(), "usb".into()]);
    let device_label = req
        .device_label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Biometric Passkey / Security Key".to_string());

    let record = state
        .store
        .create_webauthn_credential(WebAuthnCredentialRecord {
            id: Uuid::new_v4(),
            user_id: principal.user.id,
            credential_id: effective_cid.clone(),
            public_key: verified.public_key_b64url.clone(),
            cose_alg: verified.parsed.public_key.cose_alg_id() as i32,
            aaguid: verified.parsed.aaguid_uuid(),
            sign_count: verified.sign_count,
            device_label,
            transports,
            backup_eligible: verified.flags.be,
            backup_state: verified.flags.bs,
            user_verified: verified.flags.uv,
            attestation_format: verified.attestation_format.clone(),
            created_at: now,
            last_used_at: now,
        })
        .await
        .map_err(|e| match e {
            AuthNZError::Conflict(msg) => ApiError::custom(
                StatusCode::CONFLICT,
                "CREDENTIAL_ALREADY_REGISTERED",
                "Credential Already Registered",
                msg,
            ),
            other => ApiError::from_core(other),
        })?;

    // Keep legacy `metadata.passkeys` synchronized for v1 consumers
    let passkey_json = record.to_public_json();
    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut passkeys = meta
        .get("passkeys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    passkeys
        .retain(|p| p.get("credential_id").and_then(Value::as_str) != Some(effective_cid.as_str()));
    passkeys.push(passkey_json.clone());
    meta.insert("passkeys".into(), Value::Array(passkeys));

    let _ = state
        .store
        .update_user(
            principal.user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await;
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "WEBAUTHN_PASSKEY_REGISTERED".into(),
            severity: "INFO".into(),
            subject_id: Some(uid_str.clone()),
            action: Some("webauthn_register".into()),
            resource: Some("auth/webauthn".into()),
            reason: None,
            ip_address: Some(client_ip_from_headers(&headers)),
            user_agent: None,
            metadata: json!({
                "credential_id": effective_cid,
                "cose_alg": record.cose_alg,
                "backup_eligible": record.backup_eligible,
                "attestation_format": record.attestation_format,
            }),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "user.passkey_registered",
        json!({
            "user_id": uid_str,
            "credential_id": record.credential_id,
            "cose_alg": record.cose_alg,
            "device_label": record.device_label,
            "backup_eligible": record.backup_eligible,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "Passkey registered successfully.",
        "passkey": passkey_json,
    })))
}

async fn auth_options(
    State(state): State<Arc<AppState>>,
    body: Option<Json<AuthOptionsRequest>>,
) -> Result<Json<Value>, ApiError> {
    ensure_webauthn_enabled(&state)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();

    let mut user_id: Option<String> = None;
    let mut allow_creds: Vec<Value> = Vec::new();
    if let Some(ident) = req.identifier.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Some(user) = state.get_user_by_identifier_cached(ident).await? {
            user_id = Some(user.id.to_string());
            let creds = sync_legacy_passkeys_for_user(&state, &user).await?;
            for c in creds {
                let mut desc = json!({"type": "public-key", "id": c.credential_id});
                if !c.transports.is_empty() {
                    desc["transports"] = json!(c.transports);
                }
                allow_creds.push(desc);
            }
        }
    }

    let challenge = random_challenge();
    state
        .cache
        .set_json(
            &format!("webauthn_challenge:{challenge}"),
            &json!({
                "type": "authentication",
                "user_id": user_id,
                "challenge": challenge,
            }),
            300,
        )
        .await;

    let pk = json!({
        "challenge": challenge,
        "timeout": 60000,
        "rpId": state.config.webauthn_rp_id,
        "allowCredentials": allow_creds,
        "userVerification": state.config.webauthn_user_verification,
    });
    let mut options = pk.as_object().cloned().unwrap_or_default();
    options.insert("publicKey".into(), pk);

    Ok(Json(json!({
        "status": "SUCCESS",
        "options": Value::Object(options),
    })))
}

async fn auth_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<AuthVerifyRequest>,
) -> Result<Response, ApiError> {
    ensure_webauthn_enabled(&state)?;
    let client_ip = client_ip_from_headers(&headers);

    let (cd_b64, ad_b64, sig_b64, credential_id, user_handle) = if let Some(resp) = req.response {
        let cid = req
            .id
            .or(req.raw_id)
            .or(req.credential_id)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ApiError::unauthorized("Missing credential id."))?;
        (
            resp.client_data_json,
            resp.authenticator_data,
            resp.signature,
            cid,
            resp.user_handle.or(req.user_handle),
        )
    } else {
        let cd = req
            .client_data_json
            .ok_or_else(|| ApiError::unauthorized("Missing client_data_json."))?;
        let ad = req
            .authenticator_data
            .ok_or_else(|| ApiError::unauthorized("Missing authenticator_data."))?;
        let sig = req
            .signature
            .ok_or_else(|| ApiError::unauthorized("Missing signature."))?;
        let cid = req
            .credential_id
            .or(req.id)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ApiError::unauthorized("Missing credential_id."))?;
        (cd, ad, sig, cid, req.user_handle)
    };

    // 1. Parse clientDataJSON & consume challenge BEFORE user/credential lookup
    let cd_raw = b64url_decode(&cd_b64)
        .map_err(|e| ApiError::unauthorized(format!("Invalid clientDataJSON: {e}")))?;
    let cd: Value = serde_json::from_slice(&cd_raw)
        .map_err(|e| ApiError::unauthorized(format!("Invalid clientDataJSON: {e}")))?;
    let challenge = cd
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::unauthorized("Missing challenge in clientDataJSON."))?;
    let origin = cd
        .get("origin")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::unauthorized("Missing origin in clientDataJSON."))?;
    if !verify_origin(&state, origin) {
        return Err(ApiError::unauthorized(format!(
            "Origin '{origin}' is not allowed."
        )));
    }

    let session = state
        .cache
        .consume_json(&format!("webauthn_challenge:{challenge}"))
        .await
        .ok_or_else(|| {
            ApiError::unauthorized("Invalid or expired WebAuthn authentication challenge.")
        })?;
    if session.get("type").and_then(Value::as_str) != Some("authentication") {
        return Err(ApiError::unauthorized(
            "Invalid or expired WebAuthn authentication challenge.",
        ));
    }
    let expected_session_uid = session
        .get("user_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());

    // 2. O(1) indexed credential lookup with transparent v1 metadata backfill fallback
    let mut cred_opt = state
        .store
        .get_webauthn_credential_by_id(&credential_id)
        .await?;

    if cred_opt.is_none() {
        // Fallback for unmigrated v1 legacy passkeys when user_handle, session uid, or identifier is available
        let candidate_user = if let Some(uid) = expected_session_uid {
            state.get_user_cached(uid).await?
        } else if let Some(uh) = user_handle.as_deref().and_then(parse_user_handle_uuid) {
            state.get_user_cached(uh).await?
        } else if let Some(ident) = req.identifier.as_deref().filter(|s| !s.trim().is_empty()) {
            state.get_user_by_identifier_cached(ident).await?
        } else {
            None
        };
        if let Some(u) = candidate_user {
            let migrated = sync_legacy_passkeys_for_user(&state, &u).await?;
            cred_opt = migrated
                .into_iter()
                .find(|c| c.credential_id == credential_id);
        }
    }

    let Some(cred) = cred_opt else {
        return Err(ApiError::unauthorized(
            "No account found matching this passkey.",
        ));
    };

    // Enforce challenge user_id and userHandle bindings if present
    if let Some(sess_uid) = expected_session_uid {
        if cred.user_id != sess_uid {
            return Err(ApiError::unauthorized(
                "Passkey credential does not match the challenged account.",
            ));
        }
    }
    if let Some(ref raw_uh) = user_handle {
        if let Some(uh_uid) = parse_user_handle_uuid(raw_uh) {
            if uh_uid != cred.user_id {
                return Err(ApiError::unauthorized(
                    "Passkey userHandle does not match the registered credential owner.",
                ));
            }
        }
    }

    let Some(user) = state.get_user_cached(cred.user_id).await? else {
        return Err(ApiError::unauthorized(
            "No account found matching this passkey.",
        ));
    };
    if !user.is_active {
        return Err(ApiError::unauthorized("User account is inactive."));
    }

    // 3. Cryptographically verify WebAuthn Level 3 assertion (ES256 / EdDSA / RS256 / ES384)
    let parsed =
        parse_fido2_attested_credential_data(&cred.public_key).map_err(ApiError::from_core)?;
    let require_uv = state.config.webauthn_user_verification == "required";

    let verified = verify_assertion(
        &parsed,
        &LegacyAssertionInput {
            stored_counter: cred.sign_count,
            expected_rp_id: &state.config.webauthn_rp_id,
            expected_challenge: challenge,
            expected_origin: origin,
            client_data_json_b64url: &cd_b64,
            authenticator_data_b64url: &ad_b64,
            signature_b64url: &sig_b64,
        },
        require_uv,
        state.config.webauthn_allow_cross_origin,
    )
    .map_err(|e| {
        if matches!(e, AuthNZError::WebAuthnCloneDetected(_)) {
            state
                .metrics
                .record_security_event("CRITICAL", "WEBAUTHN_CLONE_DETECTED");
        }
        ApiError::from_core(e)
    })?;

    state
        .store
        .update_webauthn_credential_usage(
            &cred.credential_id,
            verified.new_counter,
            verified.flags.bs,
            verified.flags.uv,
        )
        .await?;

    // Sync counter in legacy metadata.passkeys if present
    if let Some(mut meta) = user.metadata.as_object().cloned() {
        if let Some(pks) = meta.get_mut("passkeys").and_then(Value::as_array_mut) {
            if let Some(entry) = pks.iter_mut().find(|p| {
                p.get("credential_id").and_then(Value::as_str) == Some(credential_id.as_str())
            }) {
                entry["sign_count"] = json!(verified.new_counter);
                entry["backup_state"] = json!(verified.flags.bs);
                entry["user_verified"] = json!(verified.flags.uv);
                entry["last_used_at"] = json!(Utc::now().to_rfc3339());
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
            }
        }
    }
    state.cache.invalidate_user_cache(user.id, true).await;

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

    state
        .metrics
        .record_auth_attempt("success", "webauthn_passkey");
    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "AUTH_SUCCESS".into(),
            severity: "INFO".into(),
            subject_id: Some(uid_str.clone()),
            action: Some("webauthn_login".into()),
            resource: Some("auth/webauthn".into()),
            reason: None,
            ip_address: Some(client_ip),
            user_agent: None,
            metadata: json!({
                "method": "webauthn_passkey",
                "credential_id": credential_id,
                "user_verified": verified.flags.uv,
                "backup_state": verified.flags.bs,
            }),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "user.login",
        json!({
            "user_id": uid_str,
            "email": user.email,
            "method": "webauthn_passkey",
            "credential_id": credential_id,
            "user_verified": verified.flags.uv,
        }),
    )
    .await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": "Passkey authentication successful.",
            "user_id": uid_str,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "session_id": session_id,
            "user": user.to_public_json(),
        })),
    )
        .into_response();
    append_auth_cookies(
        resp.headers_mut(),
        &state.config,
        &headers,
        &access_token,
        Some(&refresh_token),
    );
    Ok(resp)
}

async fn list_credentials(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let creds = sync_legacy_passkeys_for_user(&state, &principal.user).await?;
    let passkeys: Vec<Value> = creds.iter().map(|c| c.to_public_json()).collect();
    let payload = json!({
        "status": "SUCCESS",
        "count": passkeys.len(),
        "passkeys": passkeys,
    });
    Ok(conditional_json_response(
        &headers,
        payload,
        state.config.http_cache_max_age,
        state.config.http_cache_stale_while_revalidate,
    ))
}

async fn rename_credential(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(credential_id): Path<String>,
    ValidatedJson(req): ValidatedJson<RenameCredentialRequest>,
) -> Result<Json<Value>, ApiError> {
    let label = req.device_label.trim();
    if label.is_empty() || label.len() > 255 {
        return Err(ApiError::bad_request(
            "device_label must be between 1 and 255 characters.",
        ));
    }

    let _ = sync_legacy_passkeys_for_user(&state, &principal.user).await?;
    let Some(updated) = state
        .store
        .rename_webauthn_credential(principal.user.id, &credential_id, label)
        .await?
    else {
        return Err(ApiError::not_found("Passkey not found."));
    };

    if let Some(mut meta) = principal.user.metadata.as_object().cloned() {
        if let Some(pks) = meta.get_mut("passkeys").and_then(Value::as_array_mut) {
            if let Some(entry) = pks.iter_mut().find(|p| {
                p.get("credential_id").and_then(Value::as_str) == Some(credential_id.as_str())
            }) {
                entry["device_label"] = json!(label);
                let _ = state
                    .store
                    .update_user(
                        principal.user.id,
                        UpdateUserInput {
                            metadata: Some(Value::Object(meta)),
                            ..Default::default()
                        },
                    )
                    .await;
            }
        }
    }
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "passkey": updated.to_public_json(),
    })))
}

async fn delete_credential(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(credential_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let creds = sync_legacy_passkeys_for_user(&state, &principal.user).await?;
    if !creds.iter().any(|c| c.credential_id == credential_id) {
        return Err(ApiError::not_found("Passkey not found."));
    }

    // Lockout protection: refuse to remove a passwordless user's sole remaining sign-in method
    let remaining_passkeys = creds.len().saturating_sub(1);
    if remaining_passkeys == 0 && !principal.user.has_password() {
        let linked_identities = state.store.list_user_identities(principal.user.id).await?;
        if linked_identities.is_empty() {
            return Err(ApiError::custom(
                StatusCode::BAD_REQUEST,
                "CANNOT_UNLINK_LAST_IDENTITY",
                "Cannot Remove Last Passkey",
                "Cannot remove your only sign-in method. Set a password, link an OAuth provider, or register another passkey first.",
            ));
        }
    }

    state
        .store
        .delete_webauthn_credential(principal.user.id, &credential_id)
        .await?;

    // Clean up legacy metadata.passkeys
    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();
    if let Some(pks) = meta.get_mut("passkeys").and_then(Value::as_array_mut) {
        pks.retain(|p| {
            p.get("credential_id").and_then(Value::as_str) != Some(credential_id.as_str())
        });
        let _ = state
            .store
            .update_user(
                principal.user.id,
                UpdateUserInput {
                    metadata: Some(Value::Object(meta)),
                    ..Default::default()
                },
            )
            .await;
    }
    state
        .cache
        .invalidate_user_cache(principal.user.id, true)
        .await;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "WEBAUTHN_PASSKEY_REMOVED".into(),
            severity: "WARNING".into(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("webauthn_delete".into()),
            resource: Some("auth/webauthn".into()),
            reason: None,
            ip_address: Some(client_ip_from_headers(&headers)),
            user_agent: None,
            metadata: json!({"credential_id": credential_id}),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "user.passkey_removed",
        json!({
            "user_id": principal.user.id.to_string(),
            "credential_id": credential_id,
        }),
    )
    .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "Passkey removed successfully.",
    })))
}
