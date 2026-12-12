/*
 * Auth N&Z v2.1 — C / C++ / Universal FFI Header (authnz.h)
 * ---------------------------------------------------------
 * Memory ownership:
 *   Every `char *` returned by functions in this header MUST be freed using
 *   `authnz_string_free(ptr)`. Passing NULL to `authnz_string_free` is a no-op.
 *
 * Fail-closed boolean return convention:
 *   Boolean functions (`authnz_verify_password[_v2]`, `authnz_verify_totp_code[_v2]`,
 *   `authnz_verify_webhook[_v2]`, `authnz_evaluate_access[_v2]`) return:
 *     - `1` ONLY on allow / valid
 *     - `0` on deny / invalid OR on any error (never returning truthy `-1`, so `if (fn(...))` is
 *       always fail-closed)
 *   Use the `*_v2` functions with an optional `int32_t *out_error` (or NULL) to distinguish
 *   denial (`AUTHNZ_OK`) from input/parse/panic errors (`AUTHNZ_ERR_*`), and to pin
 *   `expected_issuer`/`expected_audience` on JWT verification.
 *
 * ABI compatibility (v2.1.0 -> v2.1.x):
 *   Original 2.1.0 symbol signatures are preserved unchanged for binary compatibility.
 *   Note two intentional security-hardening behavior changes on the original symbols:
 *     1. Boolean functions no longer return `-1` on error (they return `0`; use `*_v2` for error codes).
 *     2. `authnz_verify_jwt_with_jwks` now enforces `type == "access"` and `OKP`/`Ed25519` keys
 *        (rejecting refresh tokens and non-Ed25519 keys).
 */

#ifndef AUTHNZ_H
#define AUTHNZ_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Status / error codes reported via optional `int32_t *out_error` on `*_v2` functions. */
#define AUTHNZ_OK                0
#define AUTHNZ_ERR_NULL          1
#define AUTHNZ_ERR_UTF8          2
#define AUTHNZ_ERR_INVALID_INPUT 3
#define AUTHNZ_ERR_EXPIRED       4
#define AUTHNZ_ERR_INVALID_TOKEN 5
#define AUTHNZ_ERR_PANIC         6

/** Free any heap-allocated UTF-8 string returned by `authnz_*` functions. */
void authnz_string_free(char *ptr);

/**
 * Hash a plaintext password using `"argon2id"` (default when algorithm is NULL) or `"bcrypt"`.
 * Returns a newly allocated PHC/bcrypt hash string, or NULL on error.
 */
char *authnz_hash_password(const char *plain_password, const char *algorithm);

/**
 * Verify a plaintext password against an Argon2id or Bcrypt hash (v2.1.0 ABI-compatible).
 * Returns `1` ONLY if valid, `0` if invalid or on error.
 */
int32_t authnz_verify_password(
    const char *plain_password,
    const char *hashed_password
);

/**
 * Verify a plaintext password against an Argon2id or Bcrypt hash (v2 diagnostic signature).
 * Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
 */
int32_t authnz_verify_password_v2(
    const char *plain_password,
    const char *hashed_password,
    int32_t *out_error
);

/**
 * Verify an EdDSA access JWT (`type == "access"`, `OKP`/`Ed25519` only) against a serialized JWKS
 * JSON document (v2.1.0 ABI-compatible).
 * Returns verified claims as a newly allocated JSON string, or NULL if verification fails.
 */
char *authnz_verify_jwt_with_jwks(
    const char *token,
    const char *jwks_json
);

/**
 * Verify an EdDSA access JWT (`type == "access"`, `OKP`/`Ed25519` only) against a serialized JWKS
 * JSON document, with optional `expected_issuer` and `expected_audience` (pass NULL to skip).
 * Returns verified claims as a newly allocated JSON string, or NULL if verification fails
 * (`*out_error` is set to `AUTHNZ_ERR_EXPIRED` vs `AUTHNZ_ERR_INVALID_TOKEN` when non-NULL).
 */
char *authnz_verify_jwt_with_jwks_v2(
    const char *token,
    const char *jwks_json,
    const char *expected_issuer,
    const char *expected_audience,
    int32_t *out_error
);

/**
 * Verify an RFC 6238 TOTP code against a Base32 secret (v2.1.0 ABI-compatible).
 * Returns `1` ONLY if valid, `0` if invalid or on error.
 */
int32_t authnz_verify_totp_code(
    const char *secret_base32,
    const char *code,
    uint64_t tolerance_steps
);

/**
 * Verify an RFC 6238 TOTP code against a Base32 secret (v2 diagnostic signature).
 * Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
 */
int32_t authnz_verify_totp_code_v2(
    const char *secret_base32,
    const char *code,
    uint64_t tolerance_steps,
    int32_t *out_error
);

/**
 * Sign a payload according to Standard Webhooks v1 (`v1,<base64>`).
 * Returns a newly allocated signature string, or NULL on error.
 */
char *authnz_sign_webhook(
    const char *secret,
    const char *msg_id,
    int64_t timestamp_secs,
    const char *payload
);

/**
 * Verify a Standard Webhooks `webhook-signature` header in constant time (v2.1.0 ABI-compatible).
 * Pass `tolerance_secs <= 0` to default to 300s; pass `now_secs <= 0` to use UTC wall clock.
 * Returns `1` ONLY if valid, `0` if invalid or on error.
 */
int32_t authnz_verify_webhook(
    const char *secret,
    const char *msg_id,
    int64_t timestamp_secs,
    const char *payload,
    const char *signature_header,
    int64_t tolerance_secs,
    int64_t now_secs
);

/**
 * Verify a Standard Webhooks `webhook-signature` header in constant time (v2 diagnostic signature).
 * Pass `tolerance_secs <= 0` to default to 300s; pass `now_secs <= 0` to use UTC wall clock.
 * Returns `1` ONLY if valid, `0` if invalid or on error (sets `*out_error` when non-NULL).
 */
int32_t authnz_verify_webhook_v2(
    const char *secret,
    const char *msg_id,
    int64_t timestamp_secs,
    const char *payload,
    const char *signature_header,
    int64_t tolerance_secs,
    int64_t now_secs,
    int32_t *out_error
);

/** Generate a deterministic weak ETag (`W/"..."`) from a JSON payload string, or NULL on error. */
char *authnz_generate_etag(const char *payload_json);

/**
 * Evaluate RBAC/ABAC access against a serialized `policies/rules.json` (v2.1.0 ABI-compatible).
 * Pass NULL/empty `policy_json` for built-in defaults.
 * Returns `1` ONLY if allowed, `0` if denied or on error.
 */
int32_t authnz_evaluate_access(
    const char *policy_json,
    const char *subject_json,
    const char *action,
    const char *resource_type,
    const char *resource_attributes_json
);

/**
 * Evaluate RBAC/ABAC access against a serialized `policies/rules.json` (v2 diagnostic signature).
 * Pass NULL/empty `policy_json` for built-in defaults.
 * Returns `1` ONLY if allowed, `0` if denied or on error (sets `*out_error` when non-NULL).
 */
int32_t authnz_evaluate_access_v2(
    const char *policy_json,
    const char *subject_json,
    const char *action,
    const char *resource_type,
    const char *resource_attributes_json,
    int32_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* AUTHNZ_H */
