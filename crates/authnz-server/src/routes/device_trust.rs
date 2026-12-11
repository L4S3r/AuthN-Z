use authnz_core::device::hash_token_sha256;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    cookies::{append_clear_trusted_device_cookie, extract_cookie},
    extractors::{conditional_json_response, AuthPrincipal},
    http_error::ApiError,
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/auth/trusted-devices",
            get(list_trusted_devices).delete(revoke_all_trusted_devices),
        )
        .route(
            "/auth/trusted-devices/{device_id}",
            delete(revoke_trusted_device),
        )
}

async fn list_trusted_devices(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let current_hash = extract_cookie(&headers, "trusted_device").map(|t| hash_token_sha256(&t));
    let devices = state.store.list_trusted_devices(principal.user.id).await?;
    let json_devices: Vec<Value> = devices
        .iter()
        .map(|d| {
            let is_curr = current_hash.as_deref().is_some_and(|h| h == d.token_hash);
            d.to_public_json(is_curr)
        })
        .collect();

    let payload = json!({
        "status": "SUCCESS",
        "devices": json_devices,
        "count": json_devices.len(),
    });

    Ok(conditional_json_response(
        &headers,
        payload,
        state.config.http_cache_max_age,
        state.config.http_cache_stale_while_revalidate,
    ))
}

async fn revoke_trusted_device(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let did = Uuid::parse_str(device_id.trim())
        .map_err(|_| ApiError::not_found("Trusted device not found."))?;
    let revoked = state
        .store
        .revoke_trusted_device(principal.user.id, did)
        .await?;
    if !revoked {
        return Err(ApiError::not_found("Trusted device not found."));
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": "Device trust revoked successfully.",
        })),
    )
        .into_response();
    if extract_cookie(&headers, "trusted_device").is_some() {
        append_clear_trusted_device_cookie(resp.headers_mut(), &state.config, &headers);
    }
    Ok(resp)
}

async fn revoke_all_trusted_devices(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let count = state
        .store
        .revoke_all_trusted_devices(principal.user.id)
        .await?;
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "status": "SUCCESS",
            "message": format!("Successfully revoked {count} trusted device(s)."),
        })),
    )
        .into_response();
    append_clear_trusted_device_cookie(resp.headers_mut(), &state.config, &headers);
    Ok(resp)
}
