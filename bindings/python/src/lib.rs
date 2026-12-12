use authnz_core::{
    device::{hash_token_sha256, parse_device_label},
    etag::generate_etag,
    policy::{policy_cache_key, DeclarativePolicyEngine},
    token::{verify_access_token_with_jwks, Ed25519KeyPair, Jwks, JwtService},
    webhook::{sign_webhook, verify_webhook_signature},
    AuthNZError, HashAlgorithm, MfaService, PasswordHasher, PasswordHasherConfig,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde_json::{Map, Value};

fn to_py_err(err: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn to_token_py_err(err: AuthNZError) -> PyErr {
    match err {
        AuthNZError::TokenExpired(msg) => PyValueError::new_err(format!("TOKEN_EXPIRED: {msg}")),
        other => PyValueError::new_err(format!("INVALID_TOKEN: {other}")),
    }
}

fn make_hasher(
    default_algo: &str,
    bcrypt_rounds: u32,
    argon2_time_cost: u32,
    argon2_memory_cost_kib: u32,
    argon2_parallelism: u32,
) -> PyResult<PasswordHasher> {
    let algo = HashAlgorithm::parse(default_algo).map_err(to_py_err)?;
    PasswordHasher::new(PasswordHasherConfig {
        default_algorithm: algo,
        bcrypt_work_factor: bcrypt_rounds,
        argon2_time_cost,
        argon2_memory_cost_kib,
        argon2_parallelism,
    })
    .map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (plain_password, algorithm="argon2id", bcrypt_rounds=12, argon2_time_cost=3, argon2_memory_cost=65536, argon2_parallelism=4))]
fn hash_password(
    py: Python<'_>,
    plain_password: &str,
    algorithm: &str,
    bcrypt_rounds: u32,
    argon2_time_cost: u32,
    argon2_memory_cost: u32,
    argon2_parallelism: u32,
) -> PyResult<String> {
    let hasher = make_hasher(
        algorithm,
        bcrypt_rounds,
        argon2_time_cost,
        argon2_memory_cost,
        argon2_parallelism,
    )?;
    let algo = HashAlgorithm::parse(algorithm).map_err(to_py_err)?;
    let pw = plain_password.to_string();
    py.detach(move || hasher.hash_owned(pw, Some(algo)).map_err(to_py_err))
}

#[pyfunction]
fn verify_password(py: Python<'_>, plain_password: &str, hashed_password: &str) -> PyResult<bool> {
    let hasher = PasswordHasher::new(PasswordHasherConfig::default()).map_err(to_py_err)?;
    let pw = plain_password.to_string();
    let hashed = hashed_password.to_string();
    Ok(py.detach(move || hasher.verify_owned(pw, &hashed)))
}

#[pyfunction]
#[pyo3(signature = (hashed_password, target_algorithm="argon2id", bcrypt_rounds=12, argon2_time_cost=3, argon2_memory_cost=65536, argon2_parallelism=4))]
fn needs_rehash(
    hashed_password: &str,
    target_algorithm: &str,
    bcrypt_rounds: u32,
    argon2_time_cost: u32,
    argon2_memory_cost: u32,
    argon2_parallelism: u32,
) -> PyResult<bool> {
    let hasher = make_hasher(
        target_algorithm,
        bcrypt_rounds,
        argon2_time_cost,
        argon2_memory_cost,
        argon2_parallelism,
    )?;
    let algo = HashAlgorithm::parse(target_algorithm).map_err(to_py_err)?;
    Ok(hasher.needs_rehash(hashed_password, Some(algo)))
}

#[pyfunction]
#[pyo3(signature = (subject_id, secret, token_type="access", lifetime_seconds=900, family_id=None, claims_json=None))]
fn create_hs256_token(
    subject_id: &str,
    secret: &str,
    token_type: &str,
    lifetime_seconds: i64,
    family_id: Option<String>,
    claims_json: Option<&str>,
) -> PyResult<String> {
    let svc = JwtService::hs256(secret);
    let extra: Option<Map<String, Value>> = match claims_json {
        Some(raw) if !raw.is_empty() => Some(serde_json::from_str(raw).map_err(to_py_err)?),
        _ => None,
    };
    match token_type {
        "access" => svc
            .create_access_token(subject_id, extra, lifetime_seconds)
            .map_err(to_py_err),
        "refresh" => svc
            .create_refresh_token(subject_id, extra, lifetime_seconds, family_id)
            .map_err(to_py_err),
        other => Err(PyValueError::new_err(format!(
            "Unsupported token_type '{other}' (expected 'access' or 'refresh')"
        ))),
    }
}

#[pyfunction]
fn verify_hs256_token(token: &str, secret: &str) -> PyResult<String> {
    let svc = JwtService::hs256(secret);
    let claims = svc.decode_and_verify(token).map_err(to_py_err)?;
    serde_json::to_string(&claims).map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (kid=None))]
fn generate_ed25519_keypair(kid: Option<String>) -> PyResult<(String, String)> {
    let kp = Ed25519KeyPair::generate(kid).map_err(to_py_err)?;
    let jwk_json = serde_json::to_string(&kp.to_jwk()).map_err(to_py_err)?;
    Ok((kp.kid, jwk_json))
}

#[pyfunction]
#[pyo3(signature = (token, jwks_json, expected_issuer=None, expected_audience=None))]
fn verify_jwt_with_jwks(
    token: &str,
    jwks_json: &str,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> PyResult<String> {
    let jwks: Jwks = serde_json::from_str(jwks_json).map_err(to_py_err)?;
    let claims = verify_access_token_with_jwks(token, &jwks, expected_issuer, expected_audience)
        .map_err(to_token_py_err)?;
    serde_json::to_string(&claims).map_err(to_py_err)
}

#[pyfunction]
fn generate_totp_secret() -> String {
    MfaService::new().generate_secret()
}

#[pyfunction]
#[pyo3(signature = (secret, account_name, issuer="Auth N&Z"))]
fn totp_provisioning_uri(secret: &str, account_name: &str, issuer: &str) -> String {
    MfaService::new().provisioning_uri(secret, account_name, issuer)
}

#[pyfunction]
#[pyo3(signature = (secret, code, tolerance_steps=1))]
fn verify_totp_code(secret: &str, code: &str, tolerance_steps: u64) -> bool {
    MfaService::new().verify_totp_now(secret, code, tolerance_steps)
}

#[pyfunction]
#[pyo3(signature = (count=8, code_length=10))]
fn generate_backup_codes(count: usize, code_length: usize) -> Vec<String> {
    MfaService::new().generate_backup_codes(count, code_length)
}

#[pyfunction]
fn hash_backup_code(code: &str) -> String {
    MfaService::new().hash_backup_code(code)
}

#[pyfunction]
fn verify_and_consume_backup_code(
    provided_code: &str,
    stored_hashed_codes: Vec<String>,
) -> (bool, Vec<String>) {
    MfaService::new().verify_and_consume_backup_code(provided_code, &stored_hashed_codes)
}

#[pyfunction]
#[pyo3(signature = (user_agent=None))]
fn py_parse_device_label(user_agent: Option<&str>) -> String {
    parse_device_label(user_agent)
}

#[pyfunction]
fn py_hash_token_sha256(raw_token: &str) -> String {
    hash_token_sha256(raw_token)
}

#[pyfunction]
fn py_generate_etag(payload_json: &str) -> PyResult<String> {
    let val: Value = serde_json::from_str(payload_json).map_err(to_py_err)?;
    Ok(generate_etag(&val))
}

#[pyfunction]
#[pyo3(signature = (subject_id, action, resource, scope=None))]
fn py_policy_cache_key(
    subject_id: &str,
    action: &str,
    resource: &str,
    scope: Option<&str>,
) -> String {
    policy_cache_key(subject_id, action, resource, scope)
}

#[pyfunction]
fn py_sign_webhook(
    secret: &str,
    msg_id: &str,
    timestamp_secs: i64,
    payload: &str,
) -> PyResult<String> {
    sign_webhook(secret, msg_id, timestamp_secs, payload).map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (secret, msg_id, timestamp_secs, payload, signature_header, tolerance_secs=300, now_secs=None))]
fn py_verify_webhook_signature(
    secret: &str,
    msg_id: &str,
    timestamp_secs: i64,
    payload: &str,
    signature_header: &str,
    tolerance_secs: i64,
    now_secs: Option<i64>,
) -> bool {
    let effective_tolerance = if tolerance_secs > 0 {
        tolerance_secs
    } else {
        300
    };
    verify_webhook_signature(
        secret,
        msg_id,
        timestamp_secs,
        payload,
        signature_header,
        effective_tolerance,
        now_secs,
    )
}

#[pyclass(name = "PolicyEngine")]
struct PyPolicyEngine {
    inner: DeclarativePolicyEngine,
}

#[pymethods]
impl PyPolicyEngine {
    #[staticmethod]
    fn from_json_str(content: &str) -> PyResult<Self> {
        let inner = DeclarativePolicyEngine::from_json_str(content).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn built_in_defaults() -> Self {
        Self {
            inner: DeclarativePolicyEngine::built_in_defaults(),
        }
    }

    #[getter]
    fn policy_hash(&self) -> String {
        self.inner.policy_hash().to_string()
    }

    fn has_role(&self, caller_role: &str, required_role: &str) -> bool {
        self.inner.has_role(caller_role, required_role)
    }

    fn has_permission(&self, caller_roles: Vec<String>, required_permission: &str) -> bool {
        self.inner
            .has_permission(&caller_roles, required_permission)
    }

    fn evaluate_abac(
        &self,
        subject_json: &str,
        action: &str,
        resource_type: &str,
        resource_attributes_json: &str,
    ) -> PyResult<bool> {
        let subject: Value = serde_json::from_str(subject_json).map_err(to_py_err)?;
        let attrs: Value = serde_json::from_str(resource_attributes_json).map_err(to_py_err)?;
        Ok(self
            .inner
            .evaluate_abac(&subject, action, resource_type, &attrs))
    }
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__rust_core_version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(hash_password, m)?)?;
    m.add_function(wrap_pyfunction!(verify_password, m)?)?;
    m.add_function(wrap_pyfunction!(needs_rehash, m)?)?;
    m.add_function(wrap_pyfunction!(create_hs256_token, m)?)?;
    m.add_function(wrap_pyfunction!(verify_hs256_token, m)?)?;
    m.add_function(wrap_pyfunction!(generate_ed25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(verify_jwt_with_jwks, m)?)?;
    m.add_function(wrap_pyfunction!(generate_totp_secret, m)?)?;
    m.add_function(wrap_pyfunction!(totp_provisioning_uri, m)?)?;
    m.add_function(wrap_pyfunction!(verify_totp_code, m)?)?;
    m.add_function(wrap_pyfunction!(generate_backup_codes, m)?)?;
    m.add_function(wrap_pyfunction!(hash_backup_code, m)?)?;
    m.add_function(wrap_pyfunction!(verify_and_consume_backup_code, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_device_label, m)?)?;
    m.add_function(wrap_pyfunction!(py_hash_token_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_etag, m)?)?;
    m.add_function(wrap_pyfunction!(py_policy_cache_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_webhook, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_webhook_signature, m)?)?;
    m.add_class::<PyPolicyEngine>()?;
    Ok(())
}
