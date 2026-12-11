/*
 * Auth N&Z v2.0 — C / C++ / Universal FFI Header (authnz.h)
 * ---------------------------------------------------------
 * Memory ownership:
 *   Every `char *` returned by functions in this header MUST be freed using
 *   `authnz_string_free(ptr)`. Passing NULL to `authnz_string_free` is a no-op.
 *   Boolean functions return `1` for true, `0` for false, and `-1` on invalid input.
 */

#ifndef AUTHNZ_H
#define AUTHNZ_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Free any heap-allocated UTF-8 string returned by `authnz_*` functions. */
void authnz_string_free(char *ptr);

/**
 * Hash a plaintext password using `"argon2id"` (default when algorithm is NULL) or `"bcrypt"`.
 * Returns a newly allocated PHC/bcrypt hash string, or NULL on error.
 */
char *authnz_hash_password(const char *plain_password, const char *algorithm);

/** Verify a plaintext password against an Argon2id or Bcrypt hash (1=valid, 0=invalid, -1=error). */
int32_t authnz_verify_password(const char *plain_password, const char *hashed_password);

/**
 * Verify a JWT (EdDSA/RS256) against a serialized JWKS JSON document.
 * Returns verified claims as a newly allocated JSON string, or NULL if verification fails.
 */
char *authnz_verify_jwt_with_jwks(const char *token, const char *jwks_json);

/** Verify an RFC 6238 TOTP code against a Base32 secret (1=valid, 0=invalid, -1=error). */
int32_t authnz_verify_totp_code(const char *secret_base32, const char *code, uint64_t tolerance_steps);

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
 * Verify a Standard Webhooks `webhook-signature` header in constant time.
 * Pass `now_secs <= 0` to use the current UTC wall-clock timestamp.
 * Returns 1 if valid, 0 if invalid, -1 on NULL pointer error.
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

/** Generate a deterministic weak ETag (`W/"..."`) from a JSON payload string, or NULL on error. */
char *authnz_generate_etag(const char *payload_json);

/**
 * Evaluate RBAC/ABAC access against a serialized `policies/rules.json` (pass NULL/empty for defaults).
 * Returns 1 if allowed, 0 if denied, -1 on JSON parse or NULL pointer error.
 */
int32_t authnz_evaluate_access(
    const char *policy_json,
    const char *subject_json,
    const char *action,
    const char *resource_type,
    const char *resource_attributes_json
);

#ifdef __cplusplus
}
#endif

#endif /* AUTHNZ_H */
