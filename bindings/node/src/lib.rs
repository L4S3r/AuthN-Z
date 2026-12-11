#![deny(clippy::all)]

use authnz_core::{
    etag::generate_etag,
    policy::DeclarativePolicyEngine,
    token::{verify_token_with_jwks, Jwks},
    webhook::{sign_webhook, verify_webhook_signature},
    HashAlgorithm, MfaService, PasswordHasher, PasswordHasherConfig,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use serde_json::Value;

fn to_napi_err(err: impl std::fmt::Display) -> Error {
    Error::from_reason(err.to_string())
}

#[napi]
pub fn hash_password(plain_password: String, algorithm: Option<String>) -> Result<String> {
    let algo = match algorithm.as_deref() {
        Some(a) => HashAlgorithm::parse(a).map_err(to_napi_err)?,
        None => HashAlgorithm::Argon2id,
    };
    let hasher = PasswordHasher::new(PasswordHasherConfig {
        default_algorithm: algo,
        ..Default::default()
    })
    .map_err(to_napi_err)?;
    hasher.hash(&plain_password, Some(algo)).map_err(to_napi_err)
}

#[napi]
pub fn verify_password(plain_password: String, hashed_password: String) -> Result<bool> {
    let hasher = PasswordHasher::new(PasswordHasherConfig::default()).map_err(to_napi_err)?;
    Ok(hasher.verify(&plain_password, &hashed_password))
}

#[napi]
pub fn verify_jwt_with_jwks(token: String, jwks_json: String) -> Result<String> {
    let jwks: Jwks = serde_json::from_str(&jwks_json).map_err(to_napi_err)?;
    let claims = verify_token_with_jwks(&token, &jwks).map_err(to_napi_err)?;
    serde_json::to_string(&claims).map_err(to_napi_err)
}

#[napi]
pub fn verify_totp_code(secret: String, code: String, tolerance_steps: Option<u32>) -> bool {
    MfaService::new().verify_totp_now(&secret, &code, u64::from(tolerance_steps.unwrap_or(1)))
}

#[napi]
pub fn sign_standard_webhook(
    secret: String,
    msg_id: String,
    timestamp_secs: i64,
    payload: String,
) -> Result<String> {
    sign_webhook(&secret, &msg_id, timestamp_secs, &payload).map_err(to_napi_err)
}

#[napi]
pub fn verify_standard_webhook(
    secret: String,
    msg_id: String,
    timestamp_secs: i64,
    payload: String,
    signature_header: String,
    tolerance_secs: Option<i64>,
) -> bool {
    verify_webhook_signature(
        &secret,
        &msg_id,
        timestamp_secs,
        &payload,
        &signature_header,
        tolerance_secs.unwrap_or(300),
        None,
    )
}

#[napi]
pub fn generate_weak_etag(payload_json: String) -> Result<String> {
    let value: Value = serde_json::from_str(&payload_json).map_err(to_napi_err)?;
    Ok(generate_etag(&value))
}

#[napi]
pub struct PolicyEngine {
    inner: DeclarativePolicyEngine,
}

#[napi]
impl PolicyEngine {
    #[napi(factory)]
    pub fn from_json(content: String) -> Result<Self> {
        let inner = DeclarativePolicyEngine::from_json_str(&content).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi(factory)]
    pub fn defaults() -> Self {
        Self {
            inner: DeclarativePolicyEngine::built_in_defaults(),
        }
    }

    #[napi]
    pub fn has_role(&self, caller_role: String, required_role: String) -> bool {
        self.inner.has_role(&caller_role, &required_role)
    }

    #[napi]
    pub fn has_permission(&self, caller_roles: Vec<String>, required_permission: String) -> bool {
        self.inner
            .has_permission(&caller_roles, &required_permission)
    }

    #[napi]
    pub fn evaluate_access(
        &self,
        subject_json: String,
        action: String,
        resource_type: String,
        resource_attributes_json: String,
    ) -> Result<bool> {
        let subject: Value = serde_json::from_str(&subject_json).map_err(to_napi_err)?;
        let attrs: Value = serde_json::from_str(&resource_attributes_json).map_err(to_napi_err)?;
        Ok(self
            .inner
            .evaluate_access(&subject, &action, &resource_type, &attrs))
    }
}
