# `l4s3r/authnz-sdk` — PHP 8.2+ / Laravel SDK

Zero-dependency PHP 8.2+ SDK for **Auth N&Z v2.0** using built-in `ext-sodium` (`Ed25519`):
- **`JwksVerifier`**: Caches `/.well-known/jwks.json` and verifies EdDSA JWTs with `sodium_crypto_sign_verify_detached`.
- **`AuthNZClient`**: RFC 7662 `introspect($token)` and `checkPermission(...)` (`POST /authz/check`).
- **`Middleware`**: Laravel / PSR-compatible HTTP middleware enforcing JWT auth, optional revocation, and role hierarchy with RFC 7807 JSON errors.
- **`WebhookVerifier`**: Standard Webhooks HMAC-SHA256 signing & constant-time verification (`hash_equals`).

## Testing

```bash
php tests/AuthNZTest.php

# Live integration test against Rust `authnz serve`
AUTHNZ_BASE_URL=http://127.0.0.1:8000 php tests/AuthNZTest.php
```
