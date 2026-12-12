//! C / C++ / Universal FFI shim over `authnz-core`.
//!
//! Safety & error conventions:
//! - Every pointer argument is NULL-checked and UTF-8 validated before dereferencing.
//! - Every `extern "C"` entry point is wrapped in `std::panic::catch_unwind` so panics never
//!   unwind across the FFI boundary.
//! - Boolean entry points return `1` ONLY on allow/valid and `0` on deny/invalid OR error
//!   (never returning truthy `-1`), reporting diagnostic error codes via optional `out_error`.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use authnz_core::{
    etag::generate_etag,
    policy::DeclarativePolicyEngine,
    token::{verify_access_token_with_jwks, Jwks},
    webhook::{sign_webhook, verify_webhook_signature},
    AuthNZError, HashAlgorithm, MfaService, PasswordHasher, PasswordHasherConfig,
};
use serde_json::Value;

pub const AUTHNZ_OK: i32 = 0;
pub const AUTHNZ_ERR_NULL: i32 = 1;
pub const AUTHNZ_ERR_UTF8: i32 = 2;
pub const AUTHNZ_ERR_INVALID_INPUT: i32 = 3;
pub const AUTHNZ_ERR_EXPIRED: i32 = 4;
pub const AUTHNZ_ERR_INVALID_TOKEN: i32 = 5;
pub const AUTHNZ_ERR_PANIC: i32 = 6;

unsafe fn set_err(out_error: *mut i32, code: i32) {
    if !out_error.is_null() {
        *out_error = code;
    }
}

unsafe fn cstr_required<'a>(ptr: *const c_char) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(AUTHNZ_ERR_NULL);
    }
    CStr::from_ptr(ptr).to_str().map_err(|_| AUTHNZ_ERR_UTF8)
}

unsafe fn cstr_optional<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(Some)
        .map_err(|_| AUTHNZ_ERR_UTF8)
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
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    }));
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
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(pw) = cstr_required(plain_password) else {
            return ptr::null_mut();
        };
        let algo = match cstr_optional(algorithm) {
            Ok(Some(a)) if !a.is_empty() => match HashAlgorithm::parse(a) {
                Ok(parsed) => parsed,
                Err(_) => return ptr::null_mut(),
            },
            Ok(_) => HashAlgorithm::Argon2id,
            Err(_) => return ptr::null_mut(),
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
    }))
    .unwrap_or(ptr::null_mut())
}

/// Verify a plaintext password against an Argon2id or Bcrypt hash (v2.1.0 ABI-compatible).
/// Returns `1` ONLY if valid, `0` if invalid or on error.
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_password(
    plain_password: *const c_char,
    hashed_password: *const c_char,
) -> i32 {
    authnz_verify_password_v2(plain_password, hashed_password, ptr::null_mut())
}

/// Verify a plaintext password against an Argon2id or Bcrypt hash (v2 diagnostic signature).
/// Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings. `out_error` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_password_v2(
    plain_password: *const c_char,
    hashed_password: *const c_char,
    out_error: *mut i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        set_err(out_error, AUTHNZ_OK);
        let pw = match cstr_required(plain_password) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let hashed = match cstr_required(hashed_password) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let Ok(hasher) = PasswordHasher::new(PasswordHasherConfig::default()) else {
            set_err(out_error, AUTHNZ_ERR_INVALID_INPUT);
            return 0;
        };
        i32::from(hasher.verify(pw, hashed))
    }))
    .unwrap_or_else(|_| {
        set_err(out_error, AUTHNZ_ERR_PANIC);
        0
    })
}

/// Verify an EdDSA access JWT (`type == "access"`, `OKP`/`Ed25519` only) against a JWKS JSON
/// string (v2.1.0 ABI-compatible). Returns verified claims JSON, or NULL on failure.
///
/// # Safety
/// `token` and `jwks_json` must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_jwt_with_jwks(
    token: *const c_char,
    jwks_json: *const c_char,
) -> *mut c_char {
    authnz_verify_jwt_with_jwks_v2(
        token,
        jwks_json,
        ptr::null(),
        ptr::null(),
        ptr::null_mut(),
    )
}

/// Verify an EdDSA access JWT (`type == "access"`, `OKP`/`Ed25519` only) against a JWKS JSON
/// string and return verified claims JSON, or NULL on failure (populating `*out_error`).
///
/// # Safety
/// `token` and `jwks_json` must be valid NUL-terminated UTF-8 strings.
/// `expected_issuer`, `expected_audience`, and `out_error` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_jwt_with_jwks_v2(
    token: *const c_char,
    jwks_json: *const c_char,
    expected_issuer: *const c_char,
    expected_audience: *const c_char,
    out_error: *mut i32,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        set_err(out_error, AUTHNZ_OK);
        let tok = match cstr_required(token) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return ptr::null_mut();
            }
        };
        let raw_jwks = match cstr_required(jwks_json) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return ptr::null_mut();
            }
        };
        let iss = match cstr_optional(expected_issuer) {
            Ok(v) => v.filter(|s| !s.trim().is_empty()),
            Err(code) => {
                set_err(out_error, code);
                return ptr::null_mut();
            }
        };
        let aud = match cstr_optional(expected_audience) {
            Ok(v) => v.filter(|s| !s.trim().is_empty()),
            Err(code) => {
                set_err(out_error, code);
                return ptr::null_mut();
            }
        };
        let Ok(jwks) = serde_json::from_str::<Jwks>(raw_jwks) else {
            set_err(out_error, AUTHNZ_ERR_INVALID_INPUT);
            return ptr::null_mut();
        };
        match verify_access_token_with_jwks(tok, &jwks, iss, aud) {
            Ok(claims) => match serde_json::to_string(&claims) {
                Ok(json_str) => string_to_c(json_str),
                Err(_) => {
                    set_err(out_error, AUTHNZ_ERR_INVALID_INPUT);
                    ptr::null_mut()
                }
            },
            Err(AuthNZError::TokenExpired(_)) => {
                set_err(out_error, AUTHNZ_ERR_EXPIRED);
                ptr::null_mut()
            }
            Err(_) => {
                set_err(out_error, AUTHNZ_ERR_INVALID_TOKEN);
                ptr::null_mut()
            }
        }
    }))
    .unwrap_or_else(|_| {
        set_err(out_error, AUTHNZ_ERR_PANIC);
        ptr::null_mut()
    })
}

/// Verify an RFC 6238 TOTP code (v2.1.0 ABI-compatible).
/// Returns `1` ONLY if valid, `0` if invalid or on error.
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_totp_code(
    secret_base32: *const c_char,
    code: *const c_char,
    tolerance_steps: u64,
) -> i32 {
    authnz_verify_totp_code_v2(secret_base32, code, tolerance_steps, ptr::null_mut())
}

/// Verify an RFC 6238 TOTP code (v2 diagnostic signature).
/// Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings. `out_error` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_totp_code_v2(
    secret_base32: *const c_char,
    code: *const c_char,
    tolerance_steps: u64,
    out_error: *mut i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        set_err(out_error, AUTHNZ_OK);
        let sec = match cstr_required(secret_base32) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let c = match cstr_required(code) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        i32::from(MfaService::new().verify_totp_now(sec, c, tolerance_steps))
    }))
    .unwrap_or_else(|_| {
        set_err(out_error, AUTHNZ_ERR_PANIC);
        0
    })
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
    catch_unwind(AssertUnwindSafe(|| {
        let (Ok(sec), Ok(id), Ok(body)) = (
            cstr_required(secret),
            cstr_required(msg_id),
            cstr_required(payload),
        ) else {
            return ptr::null_mut();
        };
        match sign_webhook(sec, id, timestamp_secs, body) {
            Ok(sig) => string_to_c(sig),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Verify a Standard Webhooks `webhook-signature` header in constant time (v2.1.0 ABI-compatible).
/// Pass `tolerance_secs <= 0` to default to 300s.
/// Returns `1` ONLY if valid, `0` if invalid or on error.
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings.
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
    authnz_verify_webhook_v2(
        secret,
        msg_id,
        timestamp_secs,
        payload,
        signature_header,
        tolerance_secs,
        now_secs,
        ptr::null_mut(),
    )
}

/// Verify a Standard Webhooks `webhook-signature` header in constant time (v2 diagnostic signature).
/// Pass `tolerance_secs <= 0` to default to 300s.
/// Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
///
/// # Safety
/// Non-NULL string arguments must be valid NUL-terminated UTF-8 strings. `out_error` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_verify_webhook_v2(
    secret: *const c_char,
    msg_id: *const c_char,
    timestamp_secs: i64,
    payload: *const c_char,
    signature_header: *const c_char,
    tolerance_secs: i64,
    now_secs: i64,
    out_error: *mut i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        set_err(out_error, AUTHNZ_OK);
        let sec = match cstr_required(secret) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let id = match cstr_required(msg_id) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let body = match cstr_required(payload) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let sig = match cstr_required(signature_header) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let effective_tolerance = if tolerance_secs > 0 {
            tolerance_secs
        } else {
            300
        };
        let now_opt = if now_secs > 0 { Some(now_secs) } else { None };
        i32::from(verify_webhook_signature(
            sec,
            id,
            timestamp_secs,
            body,
            sig,
            effective_tolerance,
            now_opt,
        ))
    }))
    .unwrap_or_else(|_| {
        set_err(out_error, AUTHNZ_ERR_PANIC);
        0
    })
}

/// Generate a deterministic weak ETag from a JSON payload string.
///
/// # Safety
/// `payload_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn authnz_generate_etag(payload_json: *const c_char) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(raw) = cstr_required(payload_json) else {
            return ptr::null_mut();
        };
        let Ok(val) = serde_json::from_str::<Value>(raw) else {
            return ptr::null_mut();
        };
        string_to_c(generate_etag(&val))
    }))
    .unwrap_or(ptr::null_mut())
}

/// Evaluate RBAC/ABAC access against a serialized `policies/rules.json` (v2.1.0 ABI-compatible).
/// Returns `1` ONLY if allowed, `0` if denied or on error.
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
    authnz_evaluate_access_v2(
        policy_json,
        subject_json,
        action,
        resource_type,
        resource_attributes_json,
        ptr::null_mut(),
    )
}

/// Evaluate RBAC/ABAC access against a serialized `policies/rules.json` (v2 diagnostic signature).
/// Returns `1` ONLY if allowed, `0` if denied or on error (sets `*out_error` when non-NULL).
///
/// # Safety
/// Non-NULL pointers must be valid NUL-terminated UTF-8 strings. `policy_json` and `out_error` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn authnz_evaluate_access_v2(
    policy_json: *const c_char,
    subject_json: *const c_char,
    action: *const c_char,
    resource_type: *const c_char,
    resource_attributes_json: *const c_char,
    out_error: *mut i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        set_err(out_error, AUTHNZ_OK);
        let sub_raw = match cstr_required(subject_json) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let act = match cstr_required(action) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let rtype = match cstr_required(resource_type) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let attrs_raw = match cstr_required(resource_attributes_json) {
            Ok(s) => s,
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };

        let engine = match cstr_optional(policy_json) {
            Ok(Some(raw)) if !raw.trim().is_empty() => {
                match DeclarativePolicyEngine::from_json_str(raw) {
                    Ok(e) => e,
                    Err(_) => {
                        set_err(out_error, AUTHNZ_ERR_INVALID_INPUT);
                        return 0;
                    }
                }
            }
            Ok(_) => DeclarativePolicyEngine::built_in_defaults(),
            Err(code) => {
                set_err(out_error, code);
                return 0;
            }
        };
        let (Ok(subject), Ok(attrs)) = (
            serde_json::from_str::<Value>(sub_raw),
            serde_json::from_str::<Value>(attrs_raw),
        ) else {
            set_err(out_error, AUTHNZ_ERR_INVALID_INPUT);
            return 0;
        };
        i32::from(engine.evaluate_access(&subject, act, rtype, &attrs))
    }))
    .unwrap_or_else(|_| {
        set_err(out_error, AUTHNZ_ERR_PANIC);
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use authnz_core::token::{Ed25519KeyPair, JwtService};
    use std::ffi::CString;

    #[test]
    fn ffi_password_webhook_etag_and_policy_roundtrip() {
        unsafe {
            let mut err: i32 = -1;
            let pw = CString::new("FfiTestPassword!2026").unwrap();
            let algo = CString::new("argon2id").unwrap();
            let hashed = authnz_hash_password(pw.as_ptr(), algo.as_ptr());
            assert!(!hashed.is_null());

            // Original 2.1.0 ABI-compatible symbols (fail-closed, no out_error param)
            assert_eq!(authnz_verify_password(pw.as_ptr(), hashed), 1);
            let wrong = CString::new("WrongPassword").unwrap();
            assert_eq!(authnz_verify_password(wrong.as_ptr(), hashed), 0);
            assert_eq!(authnz_verify_password(ptr::null(), hashed), 0);

            // v2 diagnostic symbols with out_error
            assert_eq!(authnz_verify_password_v2(pw.as_ptr(), hashed, &mut err), 1);
            assert_eq!(err, AUTHNZ_OK);
            assert_eq!(
                authnz_verify_password_v2(wrong.as_ptr(), hashed, &mut err),
                0
            );
            assert_eq!(err, AUTHNZ_OK);
            assert_eq!(authnz_verify_password_v2(ptr::null(), hashed, &mut err), 0);
            assert_eq!(err, AUTHNZ_ERR_NULL);
            authnz_string_free(hashed);

            // TOTP v1 & v2 NULL safety
            assert_eq!(authnz_verify_totp_code(ptr::null(), ptr::null(), 1), 0);
            assert_eq!(
                authnz_verify_totp_code_v2(ptr::null(), ptr::null(), 1, &mut err),
                0
            );
            assert_eq!(err, AUTHNZ_ERR_NULL);

            let sec = CString::new("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
            let id = CString::new("msg_c_ffi_test").unwrap();
            let body = CString::new(r#"{"type":"user.created"}"#).unwrap();
            let sig = authnz_sign_webhook(sec.as_ptr(), id.as_ptr(), 1_700_000_000, body.as_ptr());
            assert!(!sig.is_null());
            // v1 webhook verify
            assert_eq!(
                authnz_verify_webhook(
                    sec.as_ptr(),
                    id.as_ptr(),
                    1_700_000_000,
                    body.as_ptr(),
                    sig,
                    300,
                    1_700_000_010,
                ),
                1
            );
            assert_eq!(
                authnz_verify_webhook(
                    ptr::null(),
                    id.as_ptr(),
                    1_700_000_000,
                    body.as_ptr(),
                    sig,
                    300,
                    1_700_000_010,
                ),
                0
            );
            // v2 webhook verify
            assert_eq!(
                authnz_verify_webhook_v2(
                    sec.as_ptr(),
                    id.as_ptr(),
                    1_700_000_000,
                    body.as_ptr(),
                    sig,
                    300,
                    1_700_000_010,
                    &mut err,
                ),
                1
            );
            assert_eq!(err, AUTHNZ_OK);
            // tolerance_secs <= 0 defaults to 300s (never disables replay window)
            assert_eq!(
                authnz_verify_webhook_v2(
                    sec.as_ptr(),
                    id.as_ptr(),
                    1_700_000_000,
                    body.as_ptr(),
                    sig,
                    0,
                    1_700_000_999,
                    &mut err,
                ),
                0
            );
            authnz_string_free(sig);

            let sub = CString::new(r#"{"roles":["developer"]}"#).unwrap();
            let act = CString::new("create").unwrap();
            let rtype = CString::new("tasks").unwrap();
            let attrs = CString::new("{}").unwrap();
            let bad_json = CString::new("{not-json").unwrap();

            // v1 evaluate_access
            assert_eq!(
                authnz_evaluate_access(
                    ptr::null(),
                    sub.as_ptr(),
                    act.as_ptr(),
                    rtype.as_ptr(),
                    attrs.as_ptr(),
                ),
                1
            );
            assert_eq!(
                authnz_evaluate_access(
                    ptr::null(),
                    bad_json.as_ptr(),
                    act.as_ptr(),
                    rtype.as_ptr(),
                    attrs.as_ptr(),
                ),
                0
            );

            // v2 evaluate_access
            assert_eq!(
                authnz_evaluate_access_v2(
                    ptr::null(),
                    sub.as_ptr(),
                    act.as_ptr(),
                    rtype.as_ptr(),
                    attrs.as_ptr(),
                    &mut err,
                ),
                1
            );
            assert_eq!(err, AUTHNZ_OK);

            // Malformed JSON returns 0 (fail-closed) and sets AUTHNZ_ERR_INVALID_INPUT
            assert_eq!(
                authnz_evaluate_access_v2(
                    ptr::null(),
                    bad_json.as_ptr(),
                    act.as_ptr(),
                    rtype.as_ptr(),
                    attrs.as_ptr(),
                    &mut err,
                ),
                0
            );
            assert_eq!(err, AUTHNZ_ERR_INVALID_INPUT);
        }
    }

    #[test]
    fn ffi_verify_jwt_enforces_access_type_iss_aud_and_distinguishes_expired() {
        let kp = Ed25519KeyPair::generate(Some("ffi-k1".into())).unwrap();
        let svc = JwtService::ed25519(kp, None).with_issuer_audience(
            Some("https://auth.example.test".into()),
            Some("https://api.example.test".into()),
        );
        let jwks_c = CString::new(serde_json::to_string(&svc.jwks()).unwrap()).unwrap();
        let iss_c = CString::new("https://auth.example.test").unwrap();
        let aud_c = CString::new("https://api.example.test").unwrap();
        let wrong_aud_c = CString::new("https://other.example.test").unwrap();

        let access = CString::new(svc.create_access_token("u-1", None, 300).unwrap()).unwrap();
        let refresh =
            CString::new(svc.create_refresh_token("u-1", None, 3600, None).unwrap()).unwrap();
        let expired = CString::new(svc.create_access_token("u-1", None, -60).unwrap()).unwrap();

        unsafe {
            // Original 2.1.0 ABI-compatible symbol: accepts access token, rejects refresh & expired
            let v1_ok = authnz_verify_jwt_with_jwks(access.as_ptr(), jwks_c.as_ptr());
            assert!(!v1_ok.is_null());
            authnz_string_free(v1_ok);

            let v1_refresh = authnz_verify_jwt_with_jwks(refresh.as_ptr(), jwks_c.as_ptr());
            assert!(v1_refresh.is_null());

            let v1_expired = authnz_verify_jwt_with_jwks(expired.as_ptr(), jwks_c.as_ptr());
            assert!(v1_expired.is_null());

            // v2 diagnostic symbol with iss/aud pinning and out_error
            let mut err: i32 = -1;
            let ok = authnz_verify_jwt_with_jwks_v2(
                access.as_ptr(),
                jwks_c.as_ptr(),
                iss_c.as_ptr(),
                aud_c.as_ptr(),
                &mut err,
            );
            assert!(!ok.is_null());
            assert_eq!(err, AUTHNZ_OK);
            authnz_string_free(ok);

            // Refresh token MUST be rejected
            let rej_refresh = authnz_verify_jwt_with_jwks_v2(
                refresh.as_ptr(),
                jwks_c.as_ptr(),
                iss_c.as_ptr(),
                aud_c.as_ptr(),
                &mut err,
            );
            assert!(rej_refresh.is_null());
            assert_eq!(err, AUTHNZ_ERR_INVALID_TOKEN);

            // Wrong audience MUST be rejected
            let rej_aud = authnz_verify_jwt_with_jwks_v2(
                access.as_ptr(),
                jwks_c.as_ptr(),
                iss_c.as_ptr(),
                wrong_aud_c.as_ptr(),
                &mut err,
            );
            assert!(rej_aud.is_null());
            assert_eq!(err, AUTHNZ_ERR_INVALID_TOKEN);

            // Expired access token reports AUTHNZ_ERR_EXPIRED
            let rej_exp = authnz_verify_jwt_with_jwks_v2(
                expired.as_ptr(),
                jwks_c.as_ptr(),
                iss_c.as_ptr(),
                aud_c.as_ptr(),
                &mut err,
            );
            assert!(rej_exp.is_null());
            assert_eq!(err, AUTHNZ_ERR_EXPIRED);
        }
    }
}
