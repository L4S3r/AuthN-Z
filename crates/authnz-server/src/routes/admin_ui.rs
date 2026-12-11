//! Self-Hosted Zero-CDN Admin Console UI (`routes/admin_ui.rs`)
//! - `GET /admin/ui` & `GET /admin/ui/` — embedded single-file dark operational console
//! - Strictly zero external CDN dependencies (air-gap safe)
//! - Hardened with `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
//! - Disableable via `ADMIN_UI_ENABLED=false`

use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use crate::{http_error::ApiError, AppState};

const ADMIN_UI_HTML: &str = include_str!("../assets/admin_ui.html");

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/ui", get(serve_admin_ui))
        .route("/admin/ui/", get(serve_admin_ui))
}

async fn serve_admin_ui(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    if !state.config.admin_ui_enabled {
        return Err(ApiError::not_found(
            "Admin Console UI is disabled on this node (ADMIN_UI_ENABLED=false).",
        ));
    }

    let mut resp = (StatusCode::OK, ADMIN_UI_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    Ok(resp)
}
