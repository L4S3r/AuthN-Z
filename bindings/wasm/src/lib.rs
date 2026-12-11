#![forbid(unsafe_code)]

use authnz_core::{
    etag::generate_etag,
    policy::DeclarativePolicyEngine,
    token::{verify_token_with_jwks, Jwks},
    webhook::verify_webhook_signature,
};
use serde_json::Value;
use wasm_bindgen::prelude::*;

/// Verify a JWT (EdDSA/RS256) against a serialized JWKS JSON document.
/// Returns the verified claims serialized as JSON.
#[wasm_bindgen]
pub fn verify_jwt_with_jwks(token: &str, jwks_json: &str) -> Result<String, JsValue> {
    let jwks: Jwks = serde_json::from_str(jwks_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid JWKS JSON: {e}")))?;
    let claims = verify_token_with_jwks(token, &jwks)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&claims)
        .map_err(|e| JsValue::from_str(&format!("Claims serialization error: {e}")))
}

/// Verify a Standard Webhooks `webhook-signature` header using constant-time HMAC-SHA256.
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
    verify_webhook_signature(
        secret,
        msg_id,
        timestamp_secs as i64,
        payload,
        signature_header,
        tolerance_secs as i64,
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
