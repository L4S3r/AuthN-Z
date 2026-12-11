use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;

use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(root_health))
        .route("/health/live", get(liveness_probe))
        .route("/health/ready", get(readiness_probe))
        .route("/health", get(comprehensive_health))
        .route("/metrics", get(prometheus_metrics))
}

async fn root_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "HEALTHY",
        "service": "Auth N&Z Gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "environment": state.config.environment,
        "message": "Authentication and Authorization Gateway is operating normally.",
    }))
}

async fn liveness_probe() -> Json<Value> {
    Json(json!({ "status": "ALIVE" }))
}

async fn readiness_probe(State(state): State<Arc<AppState>>) -> Response {
    let mut is_ready = true;

    let t0 = Instant::now();
    let (db_status, db_latency_ms) = match state.store.ping().await {
        Ok(()) => (
            "HEALTHY".to_string(),
            Some((t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0),
        ),
        Err(e) => {
            is_ready = false;
            (format!("UNHEALTHY: {e}"), None)
        }
    };

    let t1 = Instant::now();
    let (redis_status, redis_latency_ms) = match state.cache.ping_redis().await {
        Some(Ok(())) => (
            "HEALTHY".to_string(),
            Some((t1.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0),
        ),
        Some(Err(e)) => {
            if state.config.require_redis {
                is_ready = false;
            }
            (format!("UNHEALTHY: {e}"), None)
        }
        None => {
            if state.config.require_redis {
                is_ready = false;
                ("UNHEALTHY: Redis client not configured".to_string(), None)
            } else {
                ("DISABLED".to_string(), None)
            }
        }
    };

    let status = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if is_ready { "READY" } else { "NOT_READY" },
            "environment": state.config.environment,
            "database": {
                "status": db_status,
                "latency_ms": db_latency_ms,
            },
            "redis": {
                "status": redis_status,
                "latency_ms": redis_latency_ms,
            }
        })),
    )
        .into_response()
}

async fn comprehensive_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "HEALTHY",
        "service": "Auth N&Z Gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "environment": state.config.environment,
        "timestamp": Utc::now().timestamp() as f64,
        "password_hashing": {
            "algorithm": format!("{:?}", state.config.password_hasher.default_algorithm).to_lowercase(),
            "bcrypt_rounds": state.config.password_hasher.bcrypt_work_factor,
        },
        "features": {
            "mfa_totp": true,
            "device_trust": true,
            "webauthn_passkeys": state.config.webauthn_enabled,
            "multi_tenancy": true,
            "redis_shared_sessions": state.cache.is_redis_connected(),
            "embedded_rego": state.rego_engine.read().await.is_some(),
            "admin_ui": state.config.admin_ui_enabled,
        }
    }))
}

async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> Response {
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4"),
    );
    resp
}
