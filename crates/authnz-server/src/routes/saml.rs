//! Enterprise SAML 2.0 Service Provider (SP) Endpoints (`routes/saml.rs`)
//! - `GET  /auth/saml/{slug}/metadata` — SP `<md:EntityDescriptor>` XML
//! - `GET  /auth/saml/{slug}/login`    — SP-initiated HTTP-Redirect `<samlp:AuthnRequest>`
//! - `POST /auth/saml/{slug}/acs`      — HTTP-POST Assertion Consumer Service with strict XML-DSig/XSW/replay verification

use std::sync::Arc;

use authnz_core::saml::{
    build_authn_request_redirect_url, build_sp_metadata_xml, verify_saml_response, SamlVerifyInput,
};
use authnz_store::SsoProviderRecord;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    extractors::client_ip_from_headers,
    http_error::ApiError,
    routes::{auth::evaluate_login_or_mfa, oauth},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/saml/{slug}/metadata", get(saml_metadata))
        .route("/auth/saml/{slug}/login", get(saml_login))
        .route("/auth/saml/{slug}/acs", post(saml_acs))
}

#[derive(Debug, Default, Deserialize)]
struct SamlLoginQuery {
    #[serde(default)]
    target_app_url: Option<String>,
    #[serde(default)]
    redirect: bool,
}

fn sp_urls(state: &AppState, rec: &SsoProviderRecord) -> (String, String) {
    let base = state.config.public_issuer_url.trim_end_matches('/');
    let acs_url = format!("{base}/auth/saml/{}/acs", rec.slug);
    let entity_id = rec
        .sp_entity_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{base}/auth/saml/{}/metadata", rec.slug));
    (entity_id, acs_url)
}

async fn load_active_saml_provider(
    state: &AppState,
    slug: &str,
) -> Result<SsoProviderRecord, ApiError> {
    let clean = slug.trim().to_lowercase();
    let Some(rec) = state.store.get_sso_provider(&clean).await? else {
        return Err(ApiError::not_found(format!(
            "SAML provider '{clean}' is not configured."
        )));
    };
    if !rec.is_active || rec.protocol != "saml" {
        return Err(ApiError::not_found(format!(
            "SAML provider '{clean}' is not active."
        )));
    }
    Ok(rec)
}

async fn saml_metadata(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    let rec = load_active_saml_provider(&state, &slug).await?;
    let (entity_id, acs_url) = sp_urls(&state, &rec);
    let xml = build_sp_metadata_xml(&entity_id, &acs_url);
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(resp)
}

async fn saml_login(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    Query(q): Query<SamlLoginQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let rec = load_active_saml_provider(&state, &slug).await?;
    let idp_sso_url = rec
        .idp_sso_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "SAML provider '{}' is missing idp_sso_url.",
                rec.slug
            ))
        })?;

    let (entity_id, acs_url) = sp_urls(&state, &rec);
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let request_id = format!("_authnz_{}", hex::encode(raw));

    let origin_hdr = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let target_app_url =
        oauth::resolve_target_origin(&state, q.target_app_url.as_deref().or(origin_hdr));

    state
        .cache
        .set_json(
            &format!("saml_req:{request_id}"),
            &json!({
                "slug": rec.slug,
                "target_app_url": target_app_url,
                "created_at": Utc::now().to_rfc3339(),
            }),
            600,
        )
        .await;

    let redirect_url = build_authn_request_redirect_url(
        idp_sso_url,
        &entity_id,
        &acs_url,
        &request_id,
        Some(&request_id),
    )?;

    if q.redirect {
        let mut resp = StatusCode::FOUND.into_response();
        if let Ok(loc) = HeaderValue::from_str(&redirect_url) {
            resp.headers_mut().insert(header::LOCATION, loc);
        }
        return Ok(resp);
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "provider": rec.slug,
            "protocol": "saml",
            "request_id": request_id,
            "authorization_url": redirect_url,
        })),
    )
        .into_response())
}

fn parse_saml_acs_form(body: &Bytes) -> Result<(String, Option<String>), ApiError> {
    let raw = std::str::from_utf8(body)
        .map_err(|_| ApiError::bad_request("Invalid UTF-8 SAML ACS payload."))?;
    let mut saml_response: Option<String> = None;
    let mut relay_state: Option<String> = None;

    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = percent_encoding::percent_decode_str(&k.replace('+', " "))
                .decode_utf8_lossy()
                .to_string();
            let val = percent_encoding::percent_decode_str(&v.replace('+', " "))
                .decode_utf8_lossy()
                .to_string();
            match key.as_str() {
                "SAMLResponse" => saml_response = Some(val),
                "RelayState" => relay_state = Some(val),
                _ => {}
            }
        }
    }

    let response_b64 = saml_response
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing SAMLResponse form field."))?;
    Ok((response_b64, relay_state))
}

async fn saml_acs(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let rec = load_active_saml_provider(&state, &slug).await?;
    let cert_pem = rec
        .idp_certificate_pem
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "SAML provider '{}' is missing idp_certificate_pem.",
                rec.slug
            ))
        })?;

    let (saml_response_b64, relay_state) = parse_saml_acs_form(&body)?;
    let (entity_id, acs_url) = sp_urls(&state, &rec);

    // Check active SP-initiated AuthnRequest (passed via RelayState)
    let mut expected_in_response_to: Option<String> = None;
    let mut target_app = state.config.frontend_url.clone();
    if let Some(ref rs) = relay_state {
        if let Some(saved) = state.cache.consume_json(&format!("saml_req:{rs}")).await {
            if saved.get("slug").and_then(Value::as_str) == Some(rec.slug.as_str()) {
                expected_in_response_to = Some(rs.clone());
                if let Some(t) = saved.get("target_app_url").and_then(Value::as_str) {
                    target_app = t.to_string();
                }
            }
        }
    }

    let verified = verify_saml_response(&SamlVerifyInput {
        saml_response_b64: &saml_response_b64,
        idp_certificate_pem: cert_pem,
        expected_sp_entity_id: &entity_id,
        expected_acs_url: &acs_url,
        expected_idp_entity_id: rec.idp_entity_id.as_deref(),
        expected_in_response_to: expected_in_response_to.as_deref(),
        allow_idp_initiated: rec.allow_idp_initiated,
        now: Utc::now(),
    })
    .map_err(|e| {
        state.metrics.record_auth_attempt("failed", "saml");
        ApiError::unauthorized(e.to_string())
    })?;

    // Assertion replay cache: reject any previously-consumed SAML assertion ID
    let replay_key = format!("saml_assertion_seen:{}:{}", rec.slug, verified.assertion_id);
    if state.cache.get_json(&replay_key).await.is_some() {
        state
            .metrics
            .record_security_event("CRITICAL", "SAML_ASSERTION_REPLAY");
        return Err(ApiError::unauthorized(
            "SAML assertion has already been consumed (replay rejected).",
        ));
    }
    let replay_ttl = verified
        .not_on_or_after
        .map(|noa| (noa - Utc::now()).num_seconds().clamp(300, 86_400) as u64)
        .unwrap_or(3600);
    state
        .cache
        .set_json(&replay_key, &json!({"seen": true}), replay_ttl)
        .await;

    // Extract email & display name from mapped SAML attributes (fallback to NameID)
    let mapping = rec.attribute_mapping.as_object();
    let attr_first = |logical: &str, fallbacks: &[&str]| -> Option<String> {
        if let Some(mapped) = mapping.and_then(|m| m.get(logical)).and_then(Value::as_str) {
            if let Some(v) = verified.attributes.get(mapped).and_then(|arr| arr.first()) {
                return Some(v.clone());
            }
        }
        for key in fallbacks {
            if let Some(v) = verified.attributes.get(*key).and_then(|arr| arr.first()) {
                return Some(v.clone());
            }
        }
        None
    };

    let email = attr_first(
        "email",
        &[
            "email",
            "mail",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
            "urn:oid:0.9.2342.19200300.100.1.3",
        ],
    )
    .or_else(|| {
        if verified.name_id.contains('@') {
            Some(verified.name_id.clone())
        } else {
            None
        }
    });

    let display_name = attr_first(
        "name",
        &[
            "displayName",
            "name",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
            "urn:oid:2.16.840.1.113730.3.1.241",
        ],
    );

    let provider_tag = format!("saml:{}", rec.slug);
    let email_domain_authorized = email
        .as_deref()
        .and_then(|e| e.rsplit_once('@').map(|(_, d)| d.trim().to_lowercase()))
        .is_some_and(|dom| {
            rec.email_domains
                .iter()
                .any(|allowed| allowed.trim().eq_ignore_ascii_case(&dom))
        });
    let trusted_email_verified = email_domain_authorized
        || rec
            .attribute_mapping
            .get("trusted_email_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let profile = json!({
        "provider": provider_tag,
        "provider_user_id": verified.name_id,
        "email": email,
        "email_verified": trusted_email_verified,
        "name": display_name,
        "picture": Value::Null,
    });

    let client_ip = client_ip_from_headers(&headers);
    let (user, is_new) = oauth::provision_sso_user(&state, profile, &client_ip).await?;
    let outcome = evaluate_login_or_mfa(&state, &user, &headers, "saml").await?;

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));

    if wants_json {
        return Ok(oauth::build_sso_json_response(
            &state, &headers, outcome, is_new,
        ));
    }

    Ok(oauth::build_sso_redirect_response(
        &state,
        &headers,
        &target_app,
        &provider_tag,
        outcome,
        is_new,
    ))
}
