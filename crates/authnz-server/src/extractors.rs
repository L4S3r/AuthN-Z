use authnz_core::{
    etag::{generate_etag, if_none_match_matches},
    TokenClaims, TokenType,
};
use authnz_store::{RevocationCheck, UserRecord};
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

use crate::{config::AppConfig, cookies::extract_cookie, http_error::ApiError, AppState};

/// Internal header populated strictly by `client_ip_middleware` after stripping any client-supplied value.
pub(crate) static RESOLVED_CLIENT_IP_HEADER: axum::http::HeaderName =
    axum::http::HeaderName::from_static("x-authnz-internal-client-ip");

/// Check whether a JWT was issued before the user's `tokens_valid_after` floor or `token_version`.
pub fn is_token_invalidated_for_user(claims: &TokenClaims, user: &UserRecord) -> bool {
    if claims.iat < user.tokens_valid_after.timestamp() {
        return true;
    }
    if let Some(tv) = claims.extra.get("tv").and_then(Value::as_i64) {
        if tv < user.token_version {
            return true;
        }
    }
    false
}

/// Authenticated principal extracted from `Authorization: Bearer` or `access_token` cookie.
#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub user: UserRecord,
    pub claims: TokenClaims,
}

impl AuthPrincipal {
    pub async fn from_headers(headers: &HeaderMap, state: &AppState) -> Result<Self, ApiError> {
        let token = extract_bearer_or_cookie(headers).ok_or_else(|| {
            ApiError::unauthorized(
                "Missing Authorization token (access_token cookie or Bearer token required).",
            )
        })?;

        match state.cache.check_token_revoked(&token).await {
            RevocationCheck::Revoked => {
                state.metrics.record_token_validation("revoked");
                return Err(ApiError::unauthorized(
                    "Invalid or expired token: TOKEN_REVOKED",
                ));
            }
            RevocationCheck::BackendError(_) => {
                state.metrics.record_cache_error("revocation_check");
                state
                    .metrics
                    .record_security_event("CRITICAL", "REVOCATION_BACKEND_ERROR");
                if state.config.revocation_fail_closed {
                    return Err(ApiError::custom(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "REVOCATION_UNAVAILABLE",
                        "Service Unavailable",
                        "Token revocation store is temporarily unavailable.",
                    ));
                }
            }
            RevocationCheck::Active => {}
        }

        let claims = match state.jwt.read().await.decode_and_verify(&token) {
            Ok(c) => c,
            Err(e) => {
                let reason = match &e {
                    authnz_core::AuthNZError::TokenExpired(_) => {
                        state.metrics.record_token_validation("expired");
                        "TOKEN_EXPIRED"
                    }
                    _ => {
                        state.metrics.record_token_validation("invalid");
                        "INVALID_TOKEN"
                    }
                };
                return Err(ApiError::unauthorized(format!(
                    "Invalid or expired token: {reason}"
                )));
            }
        };

        if claims.token_type != TokenType::Access {
            state.metrics.record_token_validation("invalid");
            return Err(ApiError::unauthorized(
                "Invalid or expired token: INVALID_TOKEN_TYPE",
            ));
        }

        match state.cache.check_token_revoked(&claims.jti).await {
            RevocationCheck::Revoked => {
                state.metrics.record_token_validation("revoked");
                return Err(ApiError::unauthorized(
                    "Invalid or expired token: TOKEN_REVOKED",
                ));
            }
            RevocationCheck::BackendError(_) => {
                state.metrics.record_cache_error("revocation_check");
                state
                    .metrics
                    .record_security_event("CRITICAL", "REVOCATION_BACKEND_ERROR");
                if state.config.revocation_fail_closed {
                    return Err(ApiError::custom(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "REVOCATION_UNAVAILABLE",
                        "Service Unavailable",
                        "Token revocation store is temporarily unavailable.",
                    ));
                }
            }
            RevocationCheck::Active => {}
        }
        if let Some(ref fid) = claims.family_id {
            match state.cache.check_family_revoked(fid).await {
                RevocationCheck::Revoked => {
                    state.metrics.record_token_validation("revoked");
                    return Err(ApiError::unauthorized(
                        "Invalid or expired token: TOKEN_REVOKED",
                    ));
                }
                RevocationCheck::BackendError(_) => {
                    state.metrics.record_cache_error("revocation_family_check");
                    state
                        .metrics
                        .record_security_event("CRITICAL", "REVOCATION_BACKEND_ERROR");
                    if state.config.revocation_fail_closed {
                        return Err(ApiError::custom(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "REVOCATION_UNAVAILABLE",
                            "Service Unavailable",
                            "Token revocation store is temporarily unavailable.",
                        ));
                    }
                }
                RevocationCheck::Active => {}
            }
        }

        let uid = Uuid::parse_str(&claims.sub)
            .map_err(|_| ApiError::unauthorized("Invalid or expired token: USER_NOT_FOUND"))?;
        let user = state
            .get_user_cached(uid)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Invalid or expired token: USER_NOT_FOUND"))?;
        if !user.is_active {
            return Err(ApiError::unauthorized(
                "Invalid or expired token: ACCOUNT_INACTIVE",
            ));
        }
        if is_token_invalidated_for_user(&claims, &user) {
            state.metrics.record_token_validation("revoked");
            return Err(ApiError::unauthorized(
                "Invalid or expired token: TOKEN_REVOKED",
            ));
        }

        state.metrics.record_token_validation("valid");
        Ok(Self { user, claims })
    }
}

impl FromRequestParts<Arc<AppState>> for AuthPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Self::from_headers(&parts.headers, state).await
    }
}

pub fn extract_bearer_or_cookie(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(rest) = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
        {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    extract_cookie(headers, "access_token")
}

/// Apply deterministic ETag + Cache-Control headers and return 304 Not Modified on match.
pub fn conditional_json_response(
    req_headers: &HeaderMap,
    payload: Value,
    max_age: u64,
    swr: u64,
) -> Response {
    let etag = generate_etag(&payload);
    let cache_ctrl = format!("private, max-age={max_age}, stale-while-revalidate={swr}");
    let if_none_match = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());

    if if_none_match_matches(if_none_match, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(ev) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert(header::ETAG, ev);
        }
        if let Ok(cc) = HeaderValue::from_str(&cache_ctrl) {
            resp.headers_mut().insert(header::CACHE_CONTROL, cc);
        }
        return resp;
    }

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    if let Ok(ev) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, ev);
    }
    if let Ok(cc) = HeaderValue::from_str(&cache_ctrl) {
        resp.headers_mut().insert(header::CACHE_CONTROL, cc);
    }
    resp
}

/// Resolve the true client IP address from the socket peer address and (only when
/// `config.trusted_proxy_headers` is enabled) the right-most untrusted hop in `X-Forwarded-For`.
pub fn resolve_client_ip(
    config: &AppConfig,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> String {
    if config.trusted_proxy_headers {
        let mut xff_entries: Vec<String> = Vec::new();
        for val in headers.get_all("x-forwarded-for") {
            if let Ok(raw) = val.to_str() {
                for part in raw.split(',') {
                    let clean = part.trim();
                    if !clean.is_empty() {
                        xff_entries.push(clean.to_string());
                    }
                }
            }
        }
        if !xff_entries.is_empty() {
            let hops = config.trusted_proxy_hops.max(1);
            let idx = xff_entries.len().saturating_sub(hops);
            return xff_entries[idx].clone();
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return real_ip.to_string();
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Read the middleware-verified client IP (never reads raw spoofable `X-Forwarded-For`).
pub fn client_ip_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(&RESOLVED_CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| "127.0.0.1".to_string())
}
