# Plan: Email Verification, Passwordless Magic Link / Email OTP, and Account Linking

- **Date:** 2026-12-11
- **Status:** Complete
- **Scope:** Add first-class email verification, passwordless Magic Link & 6-digit Email OTP login (MFA-aware), and normalized `user_identities` Account Linking API with lockout protection and full v1 backward compatibility.

## 1. Database Migration (`0003_email_verification_and_identities.sql`)

Additive, v1-safe SQLx migration in [`crates/authnz-store/migrations/0003_email_verification_and_identities.sql`](../../crates/authnz-store/migrations/0003_email_verification_and_identities.sql):

1. `ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ NULL;`
   - Exposed additively in `UserRecord::to_public_json()` and `GET /auth/me` as `email_verified` (`bool`) and `email_verified_at` (`RFC 3339 | null`).
   - Uses `#[serde(default)]` on `UserRecord` so existing Redis L2 cache entries deserialize cleanly.
2. `CREATE TABLE IF NOT EXISTS auth_verification_tokens`:
   - Stores single-use SHA-256 hashed verification tokens and email-salted 6-digit OTPs (`purpose IN ('email_verify', 'magic_link', 'email_otp')`), `attempts` counter (max 5 failed OTP guesses), `expires_at`, `used_at`, `ip_address`, `created_at`.
3. `CREATE TABLE IF NOT EXISTS user_identities`:
   - Stores normalized `(provider, provider_user_id)` -> `user_id` links (`UNIQUE (provider, provider_user_id)`), `email`, `profile JSONB`, `created_at`, `last_used_at`.
   - OAuth login resolves `(provider, provider_user_id)` in `user_identities` first before optional email auto-linking (`OAUTH_AUTO_LINK_BY_EMAIL`, default `true`), while keeping `metadata.oauth_providers` synced for v1 compatibility.

## 2. Endpoints & Security Invariants

### Email Verification
- `POST /auth/register`: Dispatches verification email automatically when `EMAIL_VERIFICATION_SEND_ON_REGISTER=true` (default `true`).
- `POST /auth/verify-email/request`: Rate-limited (`5/min` IP, `3/min` email), anti-enumeration `200 OK`, revokes prior unused `email_verify` tokens, 24h TTL (`EMAIL_VERIFICATION_TTL_MINUTES=1440`).
- `POST /auth/verify-email` & `GET /auth/verify-email?token=...`: Atomic single-use consumption, stamps `users.email_verified_at = NOW()`, invalidates user cache, logs `EMAIL_VERIFIED` audit event, emits `user.email_verified` webhook.
- `POST /auth/login`: When `REQUIRE_EMAIL_VERIFICATION=true` (default `false`), checks verification **after** password verification succeeds (preventing account enumeration) and returns `403` RFC 7807 `code: "EMAIL_NOT_VERIFIED"`.

### Passwordless Magic Link & 6-Digit Email OTP
- `POST /auth/magic-link/request` (`{ "email", "mode": "both" | "link" | "otp" }`): Rate-limited, anti-enumeration `200 OK`, 15m TTL (`MAGIC_LINK_TTL_MINUTES=15`), optional auto-signup via `MAGIC_LINK_ALLOW_SIGNUP` (default `false`).
- `POST /auth/magic-link/verify` & `GET /auth/magic-link/verify?token=...`: Atomic single-use consumption, marks `email_verified_at` if unset, enforces TOTP MFA + trusted-device checks if enabled, issues JWTs + session + cookies.
- `POST /auth/email-otp/verify` (`{ "email", "code" }`): Rate-limited, increments `attempts` on wrong guesses and auto-invalidates after 5 failed attempts, verifies email, enforces MFA, issues JWTs + session + cookies.

### Account Linking API
- `GET /auth/identities`: Returns linked `user_identities`, `has_password`, `passkey_count`, `email_verified`.
- `POST /auth/identities/link/{provider}`: Generates OAuth PKCE URL with `oauth_state` (`mode: "link"`, `link_user_id`). Callback rejects cross-user conflict with `409 Conflict` (`IDENTITY_ALREADY_LINKED`).
- `POST /auth/identities/link/{provider}/exchange`: Direct code-exchange JSON flow for SPAs/mobile apps.
- `DELETE /auth/identities/{id_or_provider}`: Lockout guard rejects unlinking the last sign-in method with `400 Bad Request` (`CANNOT_UNLINK_LAST_IDENTITY`).

## 3. Configuration & Testing
- New env vars in [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs) and [`.env.example`](../../.env.example): `REQUIRE_EMAIL_VERIFICATION`, `EMAIL_VERIFICATION_SEND_ON_REGISTER`, `EMAIL_VERIFICATION_TTL_MINUTES`, `MAGIC_LINK_ALLOW_SIGNUP`, `MAGIC_LINK_TTL_MINUTES`, `OAUTH_AUTO_LINK_BY_EMAIL`.
- Testing-only email capture sink in [`crates/authnz-server/src/email.rs`](../../crates/authnz-server/src/email.rs) (guarded strictly to `ENVIRONMENT=testing`, hard-disabled in production) enabling full black-box HTTP contract testing against live Postgres 16 + Redis 7 without leaking tokens in HTTP responses.
- Rust integration tests + live Postgres 16 / Redis 7 contract tests covering every flow, replay protection, OTP brute-force lockout, MFA enforcement, cross-user link conflict (`409`), and last-identity lockout guard (`400`).
