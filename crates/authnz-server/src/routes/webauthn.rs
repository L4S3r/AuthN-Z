use authnz_core::{
    webauthn_compat::{
        b64url_decode, parse_fido2_attested_credential_data, verify_legacy_assertion,
        LegacyAssertionInput,
    },
    AuthNZError,
};
use authnz_store::{NewAuditEvent, UpdateUserInput};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ciborium::Value as CborValue;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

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
            delete(delete_credential),
        )
}

#[derive(Debug, Deserialize)]
struct RegisterVerifyRequest {
    client_data_json: String,
    attestation_object: String,
    credential_id: Option<String>,
    device_label: Option<String>,
    transports: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct AuthOptionsRequest {
    identifier: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthVerifyRequest {
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    credential_id: String,
    #[allow(dead_code)]
    user_handle: Option<String>,
    identifier: Option<String>,
}

fn ensure_webauthn_enabled(state: &AppState) -> Result<(), ApiError> {
    if !state.config.webauthn_enabled {
        return Err(ApiError::service_unavailable(
            "WebAuthn / Passkey service is currently disabled.",
        ));
    }
    Ok(())
}

fn verify_origin(state: &AppState, origin: &str) -> bool {
    let trimmed = origin.trim_end_matches('/');
    if state
        .config
        .cors_allowed_origins
        .iter()
        .any(|o| o.trim_end_matches('/') == trimmed)
    {
        return true;
    }
    if let Some(host) = trimmed
        .split("://")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.split(':').next())
    {
        let rp = state.config.webauthn_rp_id.as_str();
        if host == rp || host.ends_with(&format!(".{rp}")) {
            return true;
        }
    }
    false
}

fn random_challenge() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn register_options(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    ensure_webauthn_enabled(&state)?;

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

    let exclude: Vec<Value> = principal
        .user
        .metadata
        .get("passkeys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|pk| pk.get("credential_id").and_then(Value::as_str))
                .map(|cid| json!({"type": "public-key", "id": cid}))
                .collect()
        })
        .unwrap_or_default();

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
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -8},
            {"type": "public-key", "alg": -257},
        ],
        "excludeCredentials": exclude,
        "authenticatorSelection": {
            "userVerification": "preferred",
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

    let client_data_raw = b64url_decode(&req.client_data_json)
        .map_err(|e| ApiError::bad_request(format!("Invalid clientDataJSON: {e}")))?;
    let client_data: Value = serde_json::from_slice(&client_data_raw)
        .map_err(|e| ApiError::bad_request(format!("Invalid clientDataJSON JSON: {e}")))?;

    if client_data.get("type").and_then(Value::as_str) != Some("webauthn.create") {
        return Err(ApiError::bad_request(
            "clientDataJSON.type must be 'webauthn.create'.",
        ));
    }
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

    // Parse CBOR attestationObject -> extract authData -> verify rpIdHash + flags -> extract AttestedCredentialData
    let att_bytes = b64url_decode(&req.attestation_object)
        .map_err(|e| ApiError::bad_request(format!("Invalid attestationObject: {e}")))?;
    let cbor_val: CborValue = ciborium::from_reader(att_bytes.as_slice())
        .map_err(|e| ApiError::bad_request(format!("Invalid CBOR attestationObject: {e}")))?;
    let auth_data = extract_cbor_auth_data(&cbor_val)
        .ok_or_else(|| ApiError::bad_request("Missing authData in attestationObject."))?;
    if auth_data.len() <= 37 {
        return Err(ApiError::bad_request(
            "authData does not contain attested credential data.",
        ));
    }

    let expected_rp_hash = Sha256::digest(state.config.webauthn_rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err(ApiError::bad_request(
            "RP ID hash mismatch in attestationObject.",
        ));
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 || (flags & 0x40) == 0 {
        return Err(ApiError::bad_request(
            "Authenticator did not assert UP and AT flags.",
        ));
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let att_cred_bytes = &auth_data[37..];
    let public_key_b64 = URL_SAFE_NO_PAD.encode(att_cred_bytes);

    // Validate the embedded COSE key right away using our shared compat parser
    let parsed = parse_fido2_attested_credential_data(&public_key_b64)
        .map_err(|e| ApiError::bad_request(format!("Unsupported or malformed COSE key: {e}")))?;

    let effective_cid = req
        .credential_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| parsed.credential_id_b64url());

    let now_iso = Utc::now().to_rfc3339();
    let passkey_record = json!({
        "credential_id": effective_cid,
        "public_key": public_key_b64,
        "device_label": req.device_label.unwrap_or_else(|| "Biometric Passkey / Security Key".to_string()),
        "created_at": now_iso,
        "last_used_at": now_iso,
        "sign_count": sign_count,
        "transports": req.transports.unwrap_or_else(|| vec!["internal".into(), "hybrid".into(), "usb".into()]),
        "aaguid": format_aaguid_uuid(&parsed.aaguid),
    });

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
    passkeys.push(passkey_record.clone());
    meta.insert("passkeys".into(), Value::Array(passkeys));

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
            event_type: "WEBAUTHN_PASSKEY_REGISTERED".into(),
            severity: "INFO".into(),
            subject_id: Some(uid_str),
            action: Some("webauthn_register".into()),
            resource: Some("auth/webauthn".into()),
            reason: None,
            ip_address: Some(client_ip_from_headers(&headers)),
            user_agent: None,
            metadata: json!({"credential_id": effective_cid}),
        })
        .await;

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "Passkey registered successfully.",
        "passkey": passkey_record,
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
            if let Some(pks) = user.metadata.get("passkeys").and_then(Value::as_array) {
                for pk in pks {
                    if let Some(cid) = pk.get("credential_id").and_then(Value::as_str) {
                        let mut desc = json!({"type": "public-key", "id": cid});
                        if let Some(transports) = pk.get("transports") {
                            desc["transports"] = transports.clone();
                        }
                        allow_creds.push(desc);
                    }
                }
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
        "rpId": state.config.webauthn_rp_id,
        "allowCredentials": allow_creds,
        "userVerification": "preferred",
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

    // 1. Resolve user by identifier or credential_id scan
    let mut user_opt =
        if let Some(ident) = req.identifier.as_deref().filter(|s| !s.trim().is_empty()) {
            state.get_user_by_identifier_cached(ident).await?
        } else {
            None
        };

    if user_opt.is_none() {
        let all_users = state.store.list_users(Some(true), None).await?;
        for u in all_users {
            if u.metadata
                .get("passkeys")
                .and_then(Value::as_array)
                .is_some_and(|pks| {
                    pks.iter().any(|pk| {
                        pk.get("credential_id").and_then(Value::as_str)
                            == Some(req.credential_id.as_str())
                    })
                })
            {
                user_opt = Some(u);
                break;
            }
        }
    }

    let Some(user) = user_opt else {
        return Err(ApiError::unauthorized(
            "No account found matching this passkey.",
        ));
    };
    if !user.is_active {
        return Err(ApiError::unauthorized("User account is inactive."));
    }

    // 2. Parse clientDataJSON & consume challenge
    let cd_raw = b64url_decode(&req.client_data_json)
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

    // 3. Locate matching passkey & cryptographically verify signature + sign counter
    let mut meta = user.metadata.as_object().cloned().unwrap_or_default();
    let mut passkeys = meta
        .get("passkeys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let Some(idx) = passkeys.iter().position(|pk| {
        pk.get("credential_id").and_then(Value::as_str) == Some(req.credential_id.as_str())
    }) else {
        return Err(ApiError::unauthorized(
            "Credential ID not registered for this account.",
        ));
    };

    let pk_b64 = passkeys[idx]
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::unauthorized("Missing public key on passkey record."))?;
    let stored_counter = passkeys[idx]
        .get("sign_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;

    let parsed = parse_fido2_attested_credential_data(pk_b64).map_err(ApiError::from_core)?;

    let new_counter = verify_legacy_assertion(
        &parsed,
        &LegacyAssertionInput {
            stored_counter,
            expected_rp_id: &state.config.webauthn_rp_id,
            expected_challenge: challenge,
            expected_origin: origin,
            client_data_json_b64url: &req.client_data_json,
            authenticator_data_b64url: &req.authenticator_data,
            signature_b64url: &req.signature,
        },
    )
    .map_err(|e| {
        if matches!(e, AuthNZError::WebAuthnCloneDetected(_)) {
            state
                .metrics
                .record_security_event("CRITICAL", "WEBAUTHN_CLONE_DETECTED");
        }
        ApiError::from_core(e)
    })?;

    passkeys[idx]["sign_count"] = json!(new_counter);
    passkeys[idx]["last_used_at"] = json!(Utc::now().to_rfc3339());
    meta.insert("passkeys".into(), Value::Array(passkeys));

    state
        .store
        .update_user(
            user.id,
            UpdateUserInput {
                metadata: Some(Value::Object(meta)),
                ..Default::default()
            },
        )
        .await?;
    state.cache.invalidate_user_cache(user.id, true).await;

    let uid_str = user.id.to_string();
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
            metadata: json!({"method": "webauthn_passkey", "credential_id": req.credential_id}),
        })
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
    let passkeys = principal
        .user
        .metadata
        .get("passkeys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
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

async fn delete_credential(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(credential_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let mut meta = principal
        .user
        .metadata
        .as_object()
        .cloned()
        .unwrap_or_default();
    let passkeys = meta
        .get("passkeys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let before = passkeys.len();
    let filtered: Vec<Value> = passkeys
        .into_iter()
        .filter(|p| p.get("credential_id").and_then(Value::as_str) != Some(credential_id.as_str()))
        .collect();
    if filtered.len() == before {
        return Err(ApiError::not_found("Passkey not found."));
    }
    meta.insert("passkeys".into(), Value::Array(filtered));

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

    Ok(Json(json!({
        "status": "SUCCESS",
        "message": "Passkey removed successfully.",
    })))
}

fn extract_cbor_auth_data(val: &CborValue) -> Option<Vec<u8>> {
    let CborValue::Map(entries) = val else {
        return None;
    };
    for (k, v) in entries {
        if let CborValue::Text(key) = k {
            if key == "authData" {
                if let CborValue::Bytes(bytes) = v {
                    return Some(bytes.clone());
                }
            }
        }
    }
    None
}

fn format_aaguid_uuid(bytes: &[u8; 16]) -> String {
    let h = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}
