//! C / C++ / Universal FFI shim over `authnz-core`.
//! Every pointer argument is NULL-checked before dereferencing.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use authnz_core::{
    etag::generate_etag,
    policy::DeclarativePolicyEngine,
    token::{verify_token_with_jwks, Jwks},
    webhook::{sign_webhook, verify_webhook_signature},
    HashAlgorithm, MfaService, PasswordHasher, PasswordHasherConfig,
};
use serde_json::Value;

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

fn string_to_c(s: String) -> *mut c_char {
    CString::new(s).map_or(ptr::null_mut(), CString::into_raw)
}

/// Free a string previously returned by an `authnz_*` function.
///
/// # Safety
/// `ptr` must either be NULL or a pointer previously returned by this library.
#[no_mangle]
pub unsafe extern "C" fn authnz_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Hash a password using Argon2id (default) or Bcrypt.
///
/// # Safety
/// `plain_password` must be a valid NUL-terminated UTF-8 string. `algorithm` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_hash_password(
    plain_password: *const c_char,
    algorithm: *const c_char,
) -> *mut c_char {
    let Some(pw) = cstr_to_str(plain_password) else {
        return ptr::null_mut();
    };
    let algo = match cstr_to_str(algorithm) {
        Some(a) if !a.is_empty() => match HashAlgorithm::parse(a) {
            Ok(parsed) => parsed,
            Err(_) => return ptr::null_mut(),
        },
        _ => HashAlgorithm::Argon2id,
    };
    let Ok(hasher) = PasswordHasher::new(PasswordHasherConfig {
        default_algorithm: algo,
        ..Default::default()
    }) else {
        return ptr::null_mut();
    };
    match hasher.hash(pw, Some(algo)) {
        Ok(hashed) => string_to_c(hashed),
        Err(_) => ptr::null_mut(),
    }
}

/// Verify a plaintext password against an Argon2id or Bcrypt hash.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_password(
    plain_password: *const c_char,
    hashed_password: *const c_char,
) -> i32 {
    let (Some(pw), Some(hashed)) = (cstr_to_str(plain_password), cstr_to_str(hashed_password))
    else {
        return -1;
    };
    let Ok(hasher) = PasswordHasher::new(PasswordHasherConfig::default()) else {
        return -1;
    };
    i32::from(hasher.verify(pw, hashed))
}

/// Verify a JWT against a JWKS JSON string and return verified claims JSON.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_jwt_with_jwks(
    token: *const c_char,
    jwks_json: *const c_char,
) -> *mut c_char {
    let (Some(tok), Some(raw_jwks)) = (cstr_to_str(token), cstr_to_str(jwks_json)) else {
        return ptr::null_mut();
    };
    let Ok(jwks) = serde_json::from_str::<Jwks>(raw_jwks) else {
        return ptr::null_mut();
    };
    let Ok(claims) = verify_token_with_jwks(tok, &jwks) else {
        return ptr::null_mut();
    };
    serde_json::to_string(&claims).map_or(ptr::null_mut(), string_to_c)
}

/// Verify an RFC 6238 TOTP code.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_totp_code(
    secret_base32: *const c_char,
    code: *const c_char,
    tolerance_steps: u64,
) -> i32 {
    let (Some(sec), Some(c)) = (cstr_to_str(secret_base32), cstr_to_str(code)) else {
        return -1;
    };
    i32::from(MfaService::new().verify_totp_now(sec, c, tolerance_steps))
}

/// Sign a payload according to Standard Webhooks v1.
///
/// # Safety
/// All pointer arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_sign_webhook(
    secret: *const c_char,
    msg_id: *const c_char,
    timestamp_secs: i64,
    payload: *const c_char,
) -> *mut c_char {
    let (Some(sec), Some(id), Some(body)) = (
        cstr_to_str(secret),
        cstr_to_str(msg_id),
        cstr_to_str(payload),
    ) else {
        return ptr::null_mut();
    };
    match sign_webhook(sec, id, timestamp_secs, body) {
        Ok(sig) => string_to_c(sig),
        Err(_) => ptr::null_mut(),
    }
}

/// Verify a Standard Webhooks `webhook-signature` header in constant time.
///
/// # Safety
/// All pointer arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_webhook(
    secret: *const c_char,
    msg_id: *const c_char,
    timestamp_secs: i64,
    payload: *const c_char,
    signature_header: *const c_char,
    tolerance_secs: i64,
    now_secs: i64,
) -> i32 {
    let (Some(sec), Some(id), Some(body), Some(sig)) = (
        cstr_to_str(secret),
        cstr_to_str(msg_id),
        cstr_to_str(payload),
        cstr_to_str(signature_header),
    ) else {
        return -1;
    };
    let now_opt = if now_secs > 0 { Some(now_secs) } else { None };
    i32::from(verify_webhook_signature(
        sec,
        id,
        timestamp_secs,
        body,
        sig,
        tolerance_secs,
        now_opt,
    ))
}

/// Generate a deterministic weak ETag from a JSON payload string.
///
/// # Safety
/// `payload_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn authnz_generate_etag(payload_json: *const c_char) -> *mut c_char {
    let Some(raw) = cstr_to_str(payload_json) else {
        return ptr::null_mut();
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return ptr::null_mut();
    };
    string_to_c(generate_etag(&val))
}

/// Evaluate RBAC/ABAC access against a serialized `policies/rules.json`.
///
/// # Safety
/// Non-NULL pointers must be valid NUL-terminated UTF-8 strings. `policy_json` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_evaluate_access(
    policy_json: *const c_char,
    subject_json: *const c_char,
    action: *const c_char,
    resource_type: *const c_char,
    resource_attributes_json: *const c_char,
) -> i32 {
    let (Some(sub_raw), Some(act), Some(rtype), Some(attrs_raw)) = (
        cstr_to_str(subject_json),
        cstr_to_str(action),
        cstr_to_str(resource_type),
        cstr_to_str(resource_attributes_json),
    ) else {
        return -1;
    };

    let engine = match cstr_to_str(policy_json) {
        Some(raw) if !raw.trim().is_empty() => match DeclarativePolicyEngine::from_json_str(raw) {
            Ok(e) => e,
            Err(_) => return -1,
        },
        _ => DeclarativePolicyEngine::built_in_defaults(),
    };
    let (Ok(subject), Ok(attrs)) = (
        serde_json::from_str::<Value>(sub_raw),
        serde_json::from_str::<Value>(attrs_raw),
    ) else {
        return -1;
    };
    i32::from(engine.evaluate_access(&subject, act, rtype, &attrs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn ffi_password_webhook_etag_and_policy_roundtrip() {
        unsafe {
            let pw = CString::new("FfiTestPassword!2026").unwrap();
            let algo = CString::new("argon2id").unwrap();
            let hashed = authnz_hash_password(pw.as_ptr(), algo.as_ptr());
            assert!(!hashed.is_null());
            assert_eq!(authnz_verify_password(pw.as_ptr(), hashed), 1);

            let wrong = CString::new("WrongPassword").unwrap();
            assert_eq!(authnz_verify_password(wrong.as_ptr(), hashed), 0);
            authnz_string_free(hashed);

            let sec = CString::new("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
            let id = CString::new("msg_c_ffi_test").unwrap();
            let body = CString::new(r#"{"type":"user.created"}"#).unwrap();
            let sig = authnz_sign_webhook(sec.as_ptr(), id.as_ptr(), 1_700_000_000, body.as_ptr());
            assert!(!sig.is_null());
            assert_eq!(
                authnz_verify_webhook(
                    sec.as_ptr(),
                    id.as_ptr(),
                    1_700_000_000,
                    body.as_ptr(),
                    sig,
                    300,
                    1_700_000_010
                ),
                1
            );
            authnz_string_free(sig);

            let sub = CString::new(r#"{"roles":["developer"]}"#).unwrap();
            let act = CString::new("create").unwrap();
            let rtype = CString::new("tasks").unwrap();
            let attrs = CString::new("{}").unwrap();
            assert_eq!(
                authnz_evaluate_access(
                    ptr::null(),
                    sub.as_ptr(),
                    act.as_ptr(),
                    rtype.as_ptr(),
                    attrs.as_ptr()
                ),
                1
            );
        }
    }
}
