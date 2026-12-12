use axum::{
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use regex::Regex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq;
use tower_http::cors::{AllowOrigin, CorsLayer};
use uuid::Uuid;

use crate::{
    cookies::extract_cookie,
    extractors::{resolve_client_ip, RESOLVED_CLIENT_IP_HEADER},
    http_error::ApiError,
    AppState,
};

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Strip any client-supplied internal IP header and populate the verified client IP
/// from `ConnectInfo<SocketAddr>` (and right-most untrusted `X-Forwarded-For` hop only
/// when `TRUSTED_PROXY_HEADERS=true`).
pub async fn client_ip_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let resolved = resolve_client_ip(&state.config, peer_ip, req.headers());
    req.headers_mut().remove(&RESOLVED_CLIENT_IP_HEADER);
    if let Ok(val) = HeaderValue::from_str(&resolved) {
        req.headers_mut()
            .insert(RESOLVED_CLIENT_IP_HEADER.clone(), val);
    }
    next.run(req).await
}

/// Constant-time double-submit CSRF validation (`csrf_token` cookie == `X-CSRF-Token` header).
pub(crate) fn verify_csrf_double_submit(headers: &HeaderMap) -> bool {
    let Some(cookie_tok) = extract_cookie(headers, "csrf_token") else {
        return false;
    };
    let Some(header_tok) = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    cookie_tok.len() == header_tok.len()
        && bool::from(cookie_tok.as_bytes().ct_eq(header_tok.as_bytes()))
}

fn has_bearer_authorization(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed.len() > 7 && (trimmed.starts_with("Bearer ") || trimmed.starts_with("bearer "))
        })
}

fn is_csrf_preauth_exempt(path: &str) -> bool {
    matches!(
        path,
        "/auth/login"
            | "/auth/register"
            | "/auth/forgot-password"
            | "/auth/reset-password"
            | "/auth/verify-email"
            | "/auth/verify-email/request"
            | "/auth/magic-link/request"
            | "/auth/magic-link/verify"
            | "/auth/email-otp/verify"
            | "/auth/mfa/complete"
            | "/auth/webauthn/authenticate/options"
            | "/auth/webauthn/authenticate/verify"
            | "/auth/sso/discover"
            | "/auth/refresh"
            | "/oauth/token"
            | "/oauth/introspect"
    ) || path.starts_with("/auth/oauth/")
        || path.starts_with("/auth/saml/")
}

/// Enforce double-submit CSRF protection (`csrf_token` cookie vs `X-CSRF-Token` header)
/// on state-changing HTTP methods authenticated via cookie (skipped for `Authorization: Bearer`
/// and pre-auth endpoints; `/auth/refresh` enforces CSRF specifically when reading cookie).
pub async fn csrf_middleware(req: Request, next: Next) -> Response {
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_mutating
        && !is_csrf_preauth_exempt(req.uri().path())
        && !has_bearer_authorization(req.headers())
        && extract_cookie(req.headers(), "access_token").is_some()
        && !verify_csrf_double_submit(req.headers())
    {
        return ApiError::custom(
            StatusCode::FORBIDDEN,
            "CSRF_TOKEN_INVALID",
            "Forbidden",
            "Missing or invalid X-CSRF-Token header for cookie-authenticated request.",
        )
        .into_response();
    }
    next.run(req).await
}

fn is_valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Attach or propagate a sanitized `X-Request-ID` header (`<= 64` chars, `[A-Za-z0-9._-]`) on every response.
pub async fn request_id_middleware(req: Request, next: Next) -> Response {
    let req_id = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_valid_request_id(s))
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut response = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&req_id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), val);
    }
    response
}

/// Record HTTP request counts and cumulative latency in Prometheus metrics using the matched Axum
/// route template (`MatchedPath`) rather than raw URL paths to prevent cardinality explosion.
pub async fn metrics_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|mp| mp.as_str().to_string())
        .unwrap_or_else(|| "<unmatched>".to_string());
    let t0 = Instant::now();
    let response = next.run(req).await;
    let duration = t0.elapsed().as_secs_f64();
    state
        .metrics
        .record_http_request(&method, &path, response.status().as_u16(), duration);
    response
}

/// Build CORS layer strictly from configured `CORS_ALLOWED_ORIGINS` and optional `CORS_ORIGIN_REGEX`.
pub fn build_cors_layer(
    allowed_origins: Vec<String>,
    origin_regex: Option<&str>,
) -> Result<CorsLayer, String> {
    let compiled_regex = match origin_regex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pattern) => {
            Some(Regex::new(pattern).map_err(|e| format!("Invalid CORS_ORIGIN_REGEX: {e}"))?)
        }
        None => None,
    };

    let predicate = AllowOrigin::predicate(move |origin: &HeaderValue, _| {
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        allowed_origins.iter().any(|o| o == origin_str)
            || compiled_regex
                .as_ref()
                .is_some_and(|re| re.is_match(origin_str))
    });

    Ok(CorsLayer::new()
        .allow_origin(predicate)
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
            Method::HEAD,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::ORIGIN,
            header::IF_NONE_MATCH,
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-csrf-token"),
            HeaderName::from_static("x-workspace-id"),
        ]))
}
