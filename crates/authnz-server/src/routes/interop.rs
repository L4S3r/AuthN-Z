//! Phase 4 Language-Agnostic Interop Surface (`routes/interop.rs`)
//! - `GET /.well-known/jwks.json` (RFC 7517 public signing keys)
//! - `GET /.well-known/openid-configuration` (OIDC Discovery)
//! - `POST /oauth/introspect` (RFC 7662 token introspection — JSON or form-encoded, service_clients auth)
//! - `GET /authz/forward` (Nginx `auth_request`, Traefik ForwardAuth, Caddy `forward_auth`, Envoy `ext_authz`
//!   with `policies/routes.yaml` route-to-permission/role/public resolution)
//! - `POST /authz/check` & `POST /authz/check/batch` (language-neutral RBAC/ABAC/OPA authorization API)
//! - `GET/POST /admin/service-clients`, `GET/POST /admin/webhooks`, `GET /admin/keys`, `POST /admin/keys/rotate` (superadmin provisioning)
//! - `GET /openapi.json` & `GET /docs` (OpenAPI schema & interactive Swagger UI)

use authnz_store::{NewAuditEvent, RevocationCheck, ServiceClientRecord, WebhookEndpointRecord};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    extractors::{is_token_invalidated_for_user, AuthPrincipal},
    http_error::{ApiError, ValidatedJson},
    AppState,
};

const EMBEDDED_OPENAPI_V1: &str = include_str!("../../../../contract/openapi-v1.json");
const SWAGGER_UI_CSS: &str = include_str!("../../assets/swagger-ui/swagger-ui.css");
const SWAGGER_UI_BUNDLE_JS: &str = include_str!("../../assets/swagger-ui/swagger-ui-bundle.js");
const SWAGGER_UI_INIT_JS: &str = r##"window.addEventListener("load", function () {
  window.ui = SwaggerUIBundle({ url: "/openapi.json", dom_id: "#swagger-ui" });
});
"##;
const DOCS_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/.well-known/jwks.json", get(jwks_endpoint))
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route("/oauth/token", post(oauth_token))
        .route("/oauth/introspect", post(token_introspect))
        .route("/authz/forward", get(forward_auth))
        .route("/authz/check", post(authz_check))
        .route("/authz/check/batch", post(authz_check_batch))
        .route(
            "/admin/service-clients",
            get(list_service_clients).post(create_service_client),
        )
        .route(
            "/admin/service-clients/{client_id}",
            delete(delete_service_client),
        )
        .route("/admin/webhooks", get(list_webhooks).post(create_webhook))
        .route("/admin/keys", get(list_signing_keys))
        .route("/admin/keys/rotate", post(rotate_signing_key))
        .route("/openapi.json", get(openapi_json))
        .route("/openapi.v1.json", get(openapi_v1_json))
        .route("/docs", get(swagger_docs))
        .route("/docs/assets/swagger-ui.css", get(swagger_ui_css))
        .route(
            "/docs/assets/swagger-ui-bundle.js",
            get(swagger_ui_bundle_js),
        )
        .route("/docs/assets/swagger-init.js", get(swagger_ui_init_js))
}

async fn jwks_endpoint(State(state): State<Arc<AppState>>) -> Response {
    let jwks = state.jwt.read().await.jwks();
    let body = serde_json::to_value(jwks).unwrap_or_else(|_| json!({"keys": []}));
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

async fn openid_configuration(State(state): State<Arc<AppState>>) -> Json<Value> {
    let issuer = state.config.public_issuer_url.trim_end_matches('/');
    let role_hierarchy = state.policy_engine.read().await.role_hierarchy().clone();
    Json(json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "introspection_endpoint": format!("{issuer}/oauth/introspect"),
        "authorization_endpoint": format!("{issuer}/auth/oauth/google/login"),
        "id_token_signing_alg_values_supported": ["EdDSA", "HS256"],
        "subject_types_supported": ["public"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "authnz_role_hierarchy": role_hierarchy,
    }))
}

#[derive(Debug, Deserialize)]
struct IntrospectPayload {
    token: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let hdr = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = hdr
        .strip_prefix("Basic ")
        .or_else(|| hdr.strip_prefix("basic "))?
        .trim();
    let decoded = STANDARD.decode(encoded).ok()?;
    let raw = String::from_utf8(decoded).ok()?;
    let (id, secret) = raw.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

fn parse_introspect_body(headers: &HeaderMap, body: &Bytes) -> Result<IntrospectPayload, ApiError> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    if ct.contains("application/x-www-form-urlencoded") {
        let mut token = None;
        let mut client_id = None;
        let mut client_secret = None;
        let s = std::str::from_utf8(body)
            .map_err(|_| ApiError::bad_request("Invalid UTF-8 form body."))?;
        for pair in s.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = percent_encoding::percent_decode_str(&k.replace('+', " "))
                    .decode_utf8_lossy()
                    .to_string();
                let val = percent_encoding::percent_decode_str(&v.replace('+', " "))
                    .decode_utf8_lossy()
                    .to_string();
                match key.as_str() {
                    "token" => token = Some(val),
                    "client_id" => client_id = Some(val),
                    "client_secret" => client_secret = Some(val),
                    _ => {}
                }
            }
        }
        let token = token.filter(|t| !t.is_empty()).ok_or_else(|| {
            ApiError::validation(vec![json!({
                "field": "token",
                "message": "Missing required 'token' form field.",
                "type": "missing",
            })])
        })?;
        return Ok(IntrospectPayload {
            token,
            client_id,
            client_secret,
        });
    }

    serde_json::from_slice::<IntrospectPayload>(body).map_err(|e| {
        ApiError::validation(vec![json!({
            "field": "body",
            "message": format!("Invalid introspect JSON payload: {e}"),
            "type": "json_invalid",
        })])
    })
}

async fn verify_introspect_caller(
    state: &AppState,
    headers: &HeaderMap,
    payload: &IntrospectPayload,
) -> Result<(), ApiError> {
    let basic = parse_basic_auth(headers);
    let provided_creds = match (
        basic,
        payload.client_id.as_deref(),
        payload.client_secret.as_deref(),
    ) {
        (Some((id, sec)), _, _) => Some((id, sec)),
        (None, Some(id), Some(sec)) => Some((id.to_string(), sec.to_string())),
        _ => None,
    };

    if let Some((cid, csec)) = provided_creds {
        let client = state
            .store
            .get_service_client(&cid)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Invalid service client credentials."))?;
        if !client.is_active
            || !state
                .verify_password_blocking(csec, client.client_secret_hash)
                .await
        {
            return Err(ApiError::unauthorized(
                "Invalid service client credentials.",
            ));
        }
        if !client.scopes.iter().any(|s| s == "*" || s == "introspect") {
            return Err(ApiError::forbidden(
                "Service client lacks 'introspect' scope.",
            ));
        }
        return Ok(());
    }

    let clients = state.store.list_service_clients().await.unwrap_or_default();
    if state.config.require_introspect_client_auth || !clients.is_empty() {
        return Err(ApiError::unauthorized(
            "Service client authentication (Basic or client_id/client_secret) is required for /oauth/introspect.",
        ));
    }
    Ok(())
}

async fn token_introspect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let req = parse_introspect_body(&headers, &body)?;
    verify_introspect_caller(&state, &headers, &req).await?;

    match state.cache.check_token_revoked(&req.token).await {
        RevocationCheck::Revoked => return Ok(Json(json!({ "active": false }))),
        RevocationCheck::BackendError(_) => {
            state.metrics.record_cache_error("introspect_revocation");
            return Err(ApiError::custom(
                StatusCode::SERVICE_UNAVAILABLE,
                "REVOCATION_UNAVAILABLE",
                "Service Unavailable",
                "Token revocation store is temporarily unavailable.",
            ));
        }
        RevocationCheck::Active => {}
    }
    let Ok(claims) = state
        .jwt
        .read()
        .await
        .decode_and_verify_any_audience(&req.token)
    else {
        return Ok(Json(json!({ "active": false })));
    };
    match state.cache.check_token_revoked(&claims.jti).await {
        RevocationCheck::Revoked => return Ok(Json(json!({ "active": false }))),
        RevocationCheck::BackendError(_) => {
            state.metrics.record_cache_error("introspect_revocation");
            return Err(ApiError::custom(
                StatusCode::SERVICE_UNAVAILABLE,
                "REVOCATION_UNAVAILABLE",
                "Service Unavailable",
                "Token revocation store is temporarily unavailable.",
            ));
        }
        RevocationCheck::Active => {}
    }
    if let Some(ref fid) = claims.family_id {
        match state.cache.check_family_revoked(fid).await {
            RevocationCheck::Revoked => return Ok(Json(json!({ "active": false }))),
            RevocationCheck::BackendError(_) => {
                state
                    .metrics
                    .record_cache_error("introspect_family_revocation");
                return Err(ApiError::custom(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "REVOCATION_UNAVAILABLE",
                    "Service Unavailable",
                    "Token revocation store is temporarily unavailable.",
                ));
            }
            RevocationCheck::Active => {}
        }
    }
    if claims.extra.get("token_use").and_then(Value::as_str) == Some("m2m") {
        if let Some(cid) = claims.extra.get("client_id").and_then(Value::as_str) {
            let active_client = state
                .store
                .get_service_client(cid)
                .await?
                .is_some_and(|c| c.is_active);
            if !active_client {
                return Ok(Json(json!({ "active": false })));
            }
        }
    } else if let Ok(uid) = Uuid::parse_str(&claims.sub) {
        let Some(user) = state.get_user_cached(uid).await? else {
            return Ok(Json(json!({ "active": false })));
        };
        if !user.is_active || is_token_invalidated_for_user(&claims, &user) {
            return Ok(Json(json!({ "active": false })));
        }
    }

    let mut resp = json!({
        "active": true,
        "sub": claims.sub,
        "jti": claims.jti,
        "iat": claims.iat,
        "exp": claims.exp,
        "token_type": format!("{:?}", claims.token_type).to_lowercase(),
        "family_id": claims.family_id,
        "roles": claims.extra.get("roles").cloned().unwrap_or_else(|| json!([])),
        "workspace_id": claims.extra.get("workspace_id").cloned().unwrap_or(Value::Null),
        "workspace_role": claims.extra.get("workspace_role").cloned().unwrap_or(Value::Null),
    });
    if let Some(iss) = claims.extra.get("iss") {
        resp["iss"] = iss.clone();
    }
    if let Some(aud) = claims.extra.get("aud") {
        resp["aud"] = aud.clone();
    }
    if let Some(email) = claims.extra.get("email") {
        resp["email"] = email.clone();
    }
    if let Some(username) = claims.extra.get("username") {
        resp["username"] = username.clone();
    }
    if let Some(cid) = claims.extra.get("client_id") {
        resp["client_id"] = cid.clone();
    }
    if let Some(scope) = claims.extra.get("scope") {
        resp["scope"] = scope.clone();
    }
    if let Some(tu) = claims.extra.get("token_use") {
        resp["token_use"] = tu.clone();
    }
    Ok(Json(resp))
}

#[derive(Debug, Default, Deserialize)]
struct OAuthTokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    audience: Option<String>,
}

fn oauth_token_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": error,
            "error_description": description,
            "code": error.to_uppercase(),
        })),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
    }
    resp
}

fn parse_oauth_token_body(
    headers: &HeaderMap,
    body: &Bytes,
) -> std::result::Result<OAuthTokenRequest, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    if ct.contains("application/x-www-form-urlencoded") {
        let mut req = OAuthTokenRequest::default();
        let s = std::str::from_utf8(body).map_err(|_| "Invalid UTF-8 form body.".to_string())?;
        for pair in s.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = percent_encoding::percent_decode_str(&k.replace('+', " "))
                    .decode_utf8_lossy()
                    .to_string();
                let val = percent_encoding::percent_decode_str(&v.replace('+', " "))
                    .decode_utf8_lossy()
                    .to_string();
                match key.as_str() {
                    "grant_type" => req.grant_type = val,
                    "client_id" => req.client_id = Some(val),
                    "client_secret" => req.client_secret = Some(val),
                    "scope" => req.scope = Some(val),
                    "audience" => req.audience = Some(val),
                    _ => {}
                }
            }
        }
        return Ok(req);
    }

    serde_json::from_slice::<OAuthTokenRequest>(body)
        .map_err(|e| format!("Invalid OAuth token JSON payload: {e}"))
}

/// RFC 6749 §4.4 / OAuth 2.1 `client_credentials` M2M token endpoint (`POST /oauth/token`).
async fn oauth_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req = match parse_oauth_token_body(&headers, &body) {
        Ok(r) => r,
        Err(msg) => {
            return Ok(oauth_token_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &msg,
            ))
        }
    };

    if req.grant_type.trim() != "client_credentials" {
        return Ok(oauth_token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only 'client_credentials' grant_type is supported on /oauth/token.",
        ));
    }

    let basic = parse_basic_auth(&headers);
    let Some((client_id, client_secret)) = (match (
        basic,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
    ) {
        (Some((id, sec)), _, _) => Some((id, sec)),
        (None, Some(id), Some(sec)) => Some((id.to_string(), sec.to_string())),
        _ => None,
    }) else {
        return Ok(oauth_token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Client authentication required (HTTP Basic or client_id/client_secret).",
        ));
    };

    let Some(client) = state.store.get_service_client(&client_id).await? else {
        return Ok(oauth_token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid client credentials.",
        ));
    };

    if !client.is_active
        || !state
            .verify_password_blocking(client_secret, client.client_secret_hash)
            .await
    {
        return Ok(oauth_token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid client credentials.",
        ));
    }

    // Strict scope attenuation: every requested scope must be allowed by the service client
    let has_wildcard = client.scopes.iter().any(|s| s == "*");
    let granted_scopes: Vec<String> = match req
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let requested: Vec<String> = raw
                .split(|c: char| c.is_whitespace() || c == ',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            for s in &requested {
                if !has_wildcard && !client.scopes.iter().any(|allowed| allowed == s) {
                    return Ok(oauth_token_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_scope",
                        &format!(
                            "Client '{}' is not permitted to request scope '{s}'.",
                            client.client_id
                        ),
                    ));
                }
            }
            requested
        }
        None => client.scopes.clone(),
    };

    let scope_str = granted_scopes.join(" ");
    let ttl_secs = state.config.m2m_token_expire_seconds.max(60);
    let subject = format!("client:{}", client.client_id);

    let mut extra = Map::new();
    extra.insert("token_use".into(), json!("m2m"));
    extra.insert("client_id".into(), json!(client.client_id));
    extra.insert("scope".into(), json!(scope_str));
    extra.insert("scopes".into(), json!(granted_scopes));
    extra.insert("roles".into(), json!(["service"]));
    extra.insert(
        "iss".into(),
        json!(state.config.public_issuer_url.trim_end_matches('/')),
    );
    if let Some(aud) = req
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra.insert("aud".into(), json!(aud));
    }

    let access_token =
        state
            .jwt
            .read()
            .await
            .create_access_token(&subject, Some(extra), ttl_secs)?;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: None,
            event_type: "M2M_TOKEN_ISSUED".into(),
            severity: "INFO".into(),
            subject_id: Some(subject),
            action: Some("oauth_token".into()),
            resource: Some("oauth/token".into()),
            reason: None,
            ip_address: None,
            user_agent: None,
            metadata: json!({
                "client_id": client.client_id,
                "scopes": granted_scopes,
                "expires_in": ttl_secs,
            }),
        })
        .await;

    crate::webhooks::emit_event(
        &state,
        "client.token_issued",
        json!({
            "client_id": client.client_id,
            "scopes": granted_scopes,
            "expires_in": ttl_secs,
        }),
    )
    .await;

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ttl_secs,
            "scope": scope_str,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

/// Forward-Auth endpoint for Nginx `auth_request`, Traefik ForwardAuth, Caddy `forward_auth`, and Envoy.
/// Evaluates `X-Forwarded-Method` + `X-Forwarded-Uri` (or `X-Original-URI`) against `policies/routes.yaml`
/// and optional `X-Authz-Required-Permission` header.
async fn forward_auth(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let fwd_method = headers
        .get("x-forwarded-method")
        .or_else(|| headers.get("x-original-method"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("GET");
    let fwd_uri = headers
        .get("x-forwarded-uri")
        .or_else(|| headers.get("x-original-uri"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let matched_rule = if !fwd_uri.is_empty() {
        let policies = state.route_policies.read().await;
        policies.match_route(fwd_method, fwd_uri).cloned()
    } else {
        None
    };

    // Public route rule allows anonymous requests straight through (while still decorating headers if authenticated)
    let principal = match AuthPrincipal::from_headers(&headers, &state).await {
        Ok(p) => Some(p),
        Err(err) => {
            if matched_rule.as_ref().is_some_and(|r| r.public) {
                None
            } else {
                return Err(err);
            }
        }
    };

    let Some(principal) = principal else {
        return Ok(StatusCode::OK.into_response());
    };

    let explicit_req_perm = headers
        .get("x-authz-required-permission")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    // Enforce matched route policy (`role` / `permission`), or default-deny when configured.
    if let Some(ref rule) = matched_rule {
        if let Some(ref required_role) = rule.role {
            if !state.has_global_role(&principal.user, required_role).await {
                return Err(ApiError::forbidden(format!(
                    "Missing required role for route: {required_role}"
                )));
            }
        }
        if let Some(ref required_perm) = rule.permission {
            let engine = state.policy_engine.read().await;
            if !engine.has_permission(&principal.user.roles, required_perm) {
                return Err(ApiError::forbidden(format!(
                    "Missing required permission for route: {required_perm}"
                )));
            }
        }
    } else if state.config.forward_auth_default_deny && explicit_req_perm.is_none() {
        return Err(ApiError::forbidden(
            "Access denied: no forward-auth route rule matched this request.",
        ));
    }

    // Optional explicit permission header injected by reverse proxy rule
    if let Some(req_perm) = explicit_req_perm {
        let engine = state.policy_engine.read().await;
        if !engine.has_permission(&principal.user.roles, req_perm) {
            return Err(ApiError::forbidden(format!(
                "Missing required permission: {req_perm}"
            )));
        }
    }

    let mut resp = StatusCode::OK.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&principal.user.id.to_string()) {
        h.insert(HeaderName::from_static("x-auth-user-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&principal.user.email) {
        h.insert(HeaderName::from_static("x-auth-email"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&principal.user.roles.join(",")) {
        h.insert(HeaderName::from_static("x-auth-roles"), v);
    }
    if let Some(ws) = principal
        .claims
        .extra
        .get("workspace_id")
        .and_then(Value::as_str)
    {
        if let Ok(v) = HeaderValue::from_str(ws) {
            h.insert(HeaderName::from_static("x-auth-workspace-id"), v);
        }
    }
    if let Some(ws_role) = principal
        .claims
        .extra
        .get("workspace_role")
        .and_then(Value::as_str)
    {
        if let Ok(v) = HeaderValue::from_str(ws_role) {
            h.insert(HeaderName::from_static("x-auth-workspace-role"), v);
        }
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct AuthzCheckItem {
    #[serde(default)]
    subject: Option<Value>,
    action: String,
    resource_type: String,
    #[serde(default = "default_resource_id")]
    resource_id: String,
    #[serde(default = "default_obj")]
    resource_attributes: Value,
    #[serde(default = "default_obj")]
    context: Value,
}

#[derive(Debug, Deserialize)]
struct AuthzCheckBatchRequest {
    checks: Vec<AuthzCheckItem>,
}

fn default_resource_id() -> String {
    "*".to_string()
}
fn default_obj() -> Value {
    json!({})
}

fn principal_to_subject(principal: &AuthPrincipal) -> Value {
    json!({
        "id": principal.user.id.to_string(),
        "username": principal.user.username,
        "email": principal.user.email,
        "roles": principal.user.roles,
        "clearance": principal.user.metadata.get("clearance").and_then(Value::as_i64).unwrap_or(1),
        "department": principal.user.metadata.get("department").and_then(Value::as_str).unwrap_or("General"),
        "is_superadmin": principal.user.roles.iter().any(|r| r.eq_ignore_ascii_case("superadmin")),
    })
}

async fn authz_check(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<AuthzCheckItem>,
) -> Result<Json<Value>, ApiError> {
    let subject = req
        .subject
        .unwrap_or_else(|| principal_to_subject(&principal));
    let allowed = state
        .evaluate_policy(
            &subject,
            &req.action,
            &req.resource_type,
            &req.resource_id,
            &req.resource_attributes,
            &req.context,
        )
        .await;
    Ok(Json(json!({
        "status": "SUCCESS",
        "allowed": allowed,
    })))
}

async fn authz_check_batch(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<AuthzCheckBatchRequest>,
) -> Result<Json<Value>, ApiError> {
    let default_sub = principal_to_subject(&principal);
    let mut results = Vec::with_capacity(req.checks.len());
    for item in req.checks {
        let sub = item.subject.unwrap_or_else(|| default_sub.clone());
        let allowed = state
            .evaluate_policy(
                &sub,
                &item.action,
                &item.resource_type,
                &item.resource_id,
                &item.resource_attributes,
                &item.context,
            )
            .await;
        results.push(json!({
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": item.resource_id,
            "allowed": allowed,
        }));
    }
    Ok(Json(json!({
        "status": "SUCCESS",
        "results": results,
    })))
}

// --- Superadmin Service Clients & Webhooks Management ---

#[derive(Debug, Deserialize)]
struct CreateServiceClientRequest {
    name: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

async fn list_service_clients(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let clients = state.store.list_service_clients().await?;
    let items: Vec<Value> = clients
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id.to_string(),
                "client_id": c.client_id,
                "name": c.name,
                "scopes": c.scopes,
                "is_active": c.is_active,
                "created_at": c.created_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({ "status": "SUCCESS", "clients": items })))
}

async fn create_service_client(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<CreateServiceClientRequest>,
) -> Result<Response, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let client_id = req
        .client_id
        .unwrap_or_else(|| format!("svc_{}", &Uuid::new_v4().simple().to_string()[..16]));
    let mut secret_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let client_secret = format!("sec_{}", hex::encode(secret_bytes));
    let secret_hash = state.hash_password_blocking(client_secret.clone()).await?;

    let rec = state
        .store
        .create_service_client(ServiceClientRecord {
            id: Uuid::new_v4(),
            client_id: client_id.clone(),
            client_secret_hash: secret_hash,
            name: req.name,
            scopes: req
                .scopes
                .unwrap_or_else(|| vec!["introspect".into(), "authz:check".into()]),
            is_active: true,
            created_at: Utc::now(),
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "id": rec.id.to_string(),
            "client_id": rec.client_id,
            "client_secret": client_secret,
            "name": rec.name,
            "scopes": rec.scopes,
        })),
    )
        .into_response())
}

async fn delete_service_client(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(client_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let deleted = state.store.delete_service_client(&client_id).await?;
    if !deleted {
        return Err(ApiError::not_found(format!(
            "Service client '{client_id}' not found."
        )));
    }
    Ok(Json(json!({
        "status": "SUCCESS",
        "deleted": true,
        "client_id": client_id,
    })))
}

#[derive(Debug, Deserialize)]
struct CreateWebhookRequest {
    url: String,
    #[serde(default)]
    signing_secret: Option<String>,
    #[serde(default)]
    events: Option<Vec<String>>,
    #[serde(default)]
    is_sync: bool,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: i32,
}

fn default_timeout_ms() -> i32 {
    3000
}

async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let eps = state.store.list_active_webhook_endpoints().await?;
    let items: Vec<Value> = eps
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id.to_string(),
                "url": e.url,
                "events": e.events,
                "is_sync": e.is_sync,
                "timeout_ms": e.timeout_ms,
                "is_active": e.is_active,
                "created_at": e.created_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({ "status": "SUCCESS", "webhooks": items })))
}

async fn create_webhook(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<CreateWebhookRequest>,
) -> Result<Response, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    crate::ssrf::validate_outbound_url(
        &req.url,
        state.config.is_production(),
        state.config.allow_private_outbound_urls,
    )
    .await
    .map_err(|e| ApiError::bad_request(format!("Invalid webhook URL: {e}")))?;
    let signing_secret = req.signing_secret.unwrap_or_else(|| {
        let mut raw = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        format!("whsec_{}", STANDARD.encode(raw))
    });
    let rec = state
        .store
        .create_webhook_endpoint(WebhookEndpointRecord {
            id: Uuid::new_v4(),
            url: req.url,
            signing_secret: signing_secret.clone(),
            events: req.events.unwrap_or_else(|| vec!["*".into()]),
            is_sync: req.is_sync,
            timeout_ms: req.timeout_ms,
            is_active: true,
            created_at: Utc::now(),
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "id": rec.id.to_string(),
            "url": rec.url,
            "signing_secret": signing_secret,
            "events": rec.events,
            "is_sync": rec.is_sync,
            "timeout_ms": rec.timeout_ms,
        })),
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
struct RotateKeyRequest {
    #[serde(default)]
    kid: Option<String>,
}

async fn list_signing_keys(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let keys = state.store.list_signing_keys().await?;
    let active_in_memory = state.jwt.read().await.active_kid().map(String::from);
    let items: Vec<Value> = keys
        .into_iter()
        .map(|k| {
            json!({
                "kid": k.kid,
                "algorithm": k.algorithm,
                "is_active": k.is_active,
                "created_at": k.created_at.to_rfc3339(),
                "retired_at": k.retired_at.map(|dt| dt.to_rfc3339()),
                "public_jwk": k.public_jwk,
            })
        })
        .collect();
    Ok(Json(json!({
        "status": "SUCCESS",
        "active_kid": active_in_memory,
        "keys": items,
    })))
}

async fn rotate_signing_key(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    body: Bytes,
) -> Result<Response, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let req: RotateKeyRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        RotateKeyRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("Invalid JSON payload: {e}")))?
    };

    let outcome = state
        .rotate_signing_key(req.kid, Some(principal.user.id.to_string()))
        .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "status": "ROTATED",
            "active_kid": outcome.active_kid,
            "retired_previous_keys": outcome.retired_previous_keys,
            "public_jwk": outcome.public_jwk,
            "cluster_notified": outcome.cluster_notified,
        })),
    )
        .into_response())
}

async fn openapi_json(State(state): State<Arc<AppState>>) -> Response {
    let spec = crate::openapi::build_openapi_spec(&state.config.public_issuer_url);
    (StatusCode::OK, Json(spec)).into_response()
}

async fn openapi_v1_json() -> Response {
    let parsed: Value = serde_json::from_str(EMBEDDED_OPENAPI_V1).unwrap_or_else(|_| json!({}));
    (StatusCode::OK, Json(parsed)).into_response()
}

async fn swagger_docs(State(state): State<Arc<AppState>>) -> Response {
    if !state.config.docs_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut resp = Html(
        r##"<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Auth N&amp;Z — API Documentation</title>
    <!-- Self-hosted SwaggerUIBundle (swagger-ui-dist@5.36.0, zero external CDN) -->
    <link rel="stylesheet" href="/docs/assets/swagger-ui.css" />
    <style>
      .authnz-bar {
        display: flex; align-items: center; justify-content: space-between;
        padding: 10px 20px; background: #0f172a; color: #e2e8f0;
        font-family: system-ui, -apple-system, sans-serif; font-size: 14px;
      }
      .authnz-bar a { color: #38bdf8; text-decoration: none; font-weight: 600; margin-left: 16px; }
    </style>
  </head>
  <body>
    <div class="authnz-bar">
      <strong>Auth N&amp;Z — Live OpenAPI 3.1 Documentation</strong>
      <div>
        <a href="/admin/ui">Admin Console</a>
        <a href="/openapi.json">openapi.json</a>
        <a href="/.well-known/openid-configuration">OIDC Discovery</a>
        <a href="/.well-known/jwks.json">JWKS</a>
      </div>
    </div>
    <div id="swagger-ui"></div>
    <script src="/docs/assets/swagger-ui-bundle.js"></script>
    <script src="/docs/assets/swagger-init.js"></script>
  </body>
</html>"##,
    )
    .into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DOCS_CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn swagger_ui_css(State(state): State<Arc<AppState>>) -> Response {
    if !state.config.docs_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        SWAGGER_UI_CSS,
    )
        .into_response()
}

async fn swagger_ui_bundle_js(State(state): State<Arc<AppState>>) -> Response {
    if !state.config.docs_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        SWAGGER_UI_BUNDLE_JS,
    )
        .into_response()
}

async fn swagger_ui_init_js(State(state): State<Arc<AppState>>) -> Response {
    if !state.config.docs_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
        ],
        SWAGGER_UI_INIT_JS,
    )
        .into_response()
}
