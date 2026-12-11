use axum::{
    extract::{Request, State},
    http::{header, HeaderName, HeaderValue, Method},
    middleware::Next,
    response::Response,
};
use regex::Regex;
use std::sync::Arc;
use std::time::Instant;
use tower_http::cors::{AllowOrigin, CorsLayer};
use uuid::Uuid;

use crate::AppState;

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Attach or propagate `X-Request-ID` header on every HTTP response.
pub async fn request_id_middleware(req: Request, next: Next) -> Response {
    let req_id = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut response = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&req_id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), val);
    }
    response
}

/// Record HTTP request counts and cumulative latency in Prometheus metrics.
pub async fn metrics_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let t0 = Instant::now();
    let response = next.run(req).await;
    let duration = t0.elapsed().as_secs_f64();
    state
        .metrics
        .record_http_request(&method, &path, response.status().as_u16(), duration);
    response
}

/// Build CORS layer matching Python `server.py` allowlist + regex pattern.
pub fn build_cors_layer(allowed_origins: Vec<String>) -> CorsLayer {
    let regex =
        Regex::new(r"^https://(([a-zA-Z0-9_-]+\.)*l4s3r\.site|l4s3r-[a-zA-Z0-9_-]+\.vercel\.app)$")
            .expect("valid CORS regex");

    let predicate = AllowOrigin::predicate(move |origin: &HeaderValue, _| {
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        allowed_origins.iter().any(|o| o == origin_str) || regex.is_match(origin_str)
    });

    CorsLayer::new()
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
        ])
}
