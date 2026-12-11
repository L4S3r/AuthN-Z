use authnz_core::{
    etag::{generate_etag, if_none_match_matches},
    TokenClaims, TokenType,
};
use authnz_store::UserRecord;
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

use crate::{cookies::extract_cookie, http_error::ApiError, AppState};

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

        if state.cache.is_token_revoked(&token).await {
            state.metrics.record_token_validation("revoked");
            return Err(ApiError::unauthorized(
                "Invalid or expired token: TOKEN_REVOKED",
            ));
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

        if state.cache.is_token_revoked(&claims.jti).await {
            state.metrics.record_token_validation("revoked");
            return Err(ApiError::unauthorized(
                "Invalid or expired token: TOKEN_REVOKED",
            ));
        }
        if let Some(ref fid) = claims.family_id {
            if state.cache.is_family_revoked(fid).await {
                state.metrics.record_token_validation("revoked");
                return Err(ApiError::unauthorized(
                    "Invalid or expired token: TOKEN_REVOKED",
                ));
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

pub fn client_ip_from_headers(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}
