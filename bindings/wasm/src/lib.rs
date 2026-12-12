#![forbid(unsafe_code)]

use authnz_core::{
    etag::generate_etag,
    policy::DeclarativePolicyEngine,
    token::{verify_access_token_with_jwks, Jwks},
    webhook::verify_webhook_signature,
    AuthNZError,
};
use serde_json::Value;
use wasm_bindgen::prelude::*;

/// Verify an EdDSA access JWT (`type == "access"`, `OKP`/`Ed25519` only) against a serialized
/// JWKS JSON document, with optional `expected_issuer` and `expected_audience`.
/// Returns verified claims JSON or throws a `TOKEN_EXPIRED:` / `INVALID_TOKEN:` error string.
#[wasm_bindgen]
pub fn verify_jwt_with_jwks(
    token: &str,
    jwks_json: &str,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
) -> Result<String, JsValue> {
    let jwks: Jwks = serde_json::from_str(jwks_json)
        .map_err(|e| JsValue::from_str(&format!("INVALID_INPUT: Invalid JWKS JSON: {e}")))?;
    let claims = verify_access_token_with_jwks(
        token,
        &jwks,
        expected_issuer.as_deref(),
        expected_audience.as_deref(),
    )
    .map_err(|e| match e {
        AuthNZError::TokenExpired(msg) => JsValue::from_str(&format!("TOKEN_EXPIRED: {msg}")),
        other => JsValue::from_str(&format!("INVALID_TOKEN: {other}")),
    })?;
    serde_json::to_string(&claims)
        .map_err(|e| JsValue::from_str(&format!("Claims serialization error: {e}")))
}

/// Verify a Standard Webhooks `webhook-signature` header using constant-time HMAC-SHA256.
/// Defaults `tolerance_secs` to `300` when `<= 0` or non-finite (`NaN`/`Infinity`).
#[wasm_bindgen]
pub fn verify_standard_webhook(
    secret: &str,
    msg_id: &str,
    timestamp_secs: f64,
    payload: &str,
    signature_header: &str,
    tolerance_secs: f64,
    now_secs: f64,
) -> bool {
    if !timestamp_secs.is_finite() || !now_secs.is_finite() {
        return false;
    }
    let effective_tolerance = if tolerance_secs.is_finite() && tolerance_secs > 0.0 {
        tolerance_secs as i64
    } else {
        300
    };
    verify_webhook_signature(
        secret,
        msg_id,
        timestamp_secs as i64,
        payload,
        signature_header,
        effective_tolerance,
        Some(now_secs as i64),
    )
}

/// Generate a deterministic weak ETag matching the Auth N&Z server.
#[wasm_bindgen]
pub fn generate_weak_etag(payload_json: &str) -> Result<String, JsValue> {
    let value: Value = serde_json::from_str(payload_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid JSON payload: {e}")))?;
    Ok(generate_etag(&value))
}

/// Evaluate an RBAC/ABAC access decision against a serialized `policies/rules.json` document.
#[wasm_bindgen]
pub fn evaluate_access(
    policy_json: &str,
    subject_json: &str,
    action: &str,
    resource_type: &str,
    resource_attributes_json: &str,
) -> Result<bool, JsValue> {
    let engine = if policy_json.trim().is_empty() {
        DeclarativePolicyEngine::built_in_defaults()
    } else {
        DeclarativePolicyEngine::from_json_str(policy_json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?
    };
    let subject: Value = serde_json::from_str(subject_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid subject JSON: {e}")))?;
    let attrs: Value = serde_json::from_str(resource_attributes_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid resource attributes JSON: {e}")))?;
    Ok(engine.evaluate_access(&subject, action, resource_type, &attrs))
}
