# Auth N&Z Compatibility Contract (`contract/compat.md`)

This document is the authoritative wire, storage, cryptographic, and behavioral specification frozen from the Python v1.2.2 server so that the Rust rewrite (`authnz-*`) and Python server remain drop-in compatible on shared PostgreSQL + Redis deployments.

Companion files:
- OpenAPI v1 schema: [`openapi-v1.json`](openapi-v1.json)
- Golden crypto/policy fixtures: [`fixtures/golden_compat.json`](fixtures/golden_compat.json)
- Black-box HTTP contract suite: [`tests/`](tests/)
- Migration plan: [`../docs/plans/2026-12-11-rust-rewrite.md`](../docs/plans/2026-12-11-rust-rewrite.md)

---

## 1. HTTP Cookies & Proxy Resolution

Source: [`api/dependencies.py`](../api/dependencies.py) (`get_cookie_domain_and_tls`, `set_auth_cookies`, `clear_auth_cookies`, `set_trusted_device_cookie`, `clear_trusted_device_cookie`).

| Cookie | HttpOnly | SameSite | Path | Default Max-Age | Purpose |
|---|---|---|---|---|---|
| `access_token` | `true` | `Lax` | `/` | `ACCESS_TOKEN_EXPIRE_MINUTES * 60` (900s) | Primary bearer JWT fallback when `Authorization: Bearer` header is absent |
| `refresh_token` | `true` | `Lax` | `/` | `REFRESH_TOKEN_EXPIRE_DAYS * 86400` (604800s) | Rotating refresh token JWT (legacy path `/auth` is also cleared on logout) |
| `csrf_token` | `false` | `Lax` | `/` | `REFRESH_TOKEN_EXPIRE_DAYS * 86400` (604800s) | 32-byte URL-safe random double-submit token readable by frontend JS |
| `trusted_device` | `true` | `Lax` | `/` | `30 * 86400` (2592000s) | Raw 32-byte URL-safe device trust token (legacy path `/auth` cleared on set & revoke) |

Domain & TLS rules:
- When `TRUSTED_PROXY_HEADERS=true`, host/scheme derive from `X-Forwarded-Host` and `X-Forwarded-Proto`; otherwise from `Host` and request URL scheme.
- `Secure` flag: explicit `COOKIE_SECURE` if set, else `proto == "https"`.
- `Domain` attribute: explicit `COOKIE_DOMAIN` if set, else omitted (host-only cookies — prevents cross-subdomain leakage).
- Token extraction precedence in `get_current_user`: `Authorization: Bearer <token>` header first, then `access_token` cookie (stripped of whitespace and surrounding quotes).

---

## 2. Standard HTTP Headers & Conditional 304 Fast-Path

Source: [`server.py`](../server.py), [`api/dependencies.py`](../api/dependencies.py), [`guards.py`](../guards.py).

- **Correlation ID:** Request header `X-Request-ID` is echoed in response header `X-Request-ID`; if missing, server generates a UUID v4.
- **Workspace Context Header:** `X-Workspace-ID` header (or route param / JWT `workspace_id` claim) scopes workspace role/permission checks.
- **ETag Generation (`generate_etag`):**
  - Serialize payload JSON with sorted object keys (`json.dumps(data, sort_keys=True, default=str)` — note Python's default separators `", "` and `": "`).
  - Hash UTF-8 bytes with SHA-256, take first 16 lowercase hex chars, wrap as weak ETag: `W/"<sha256_hex[:16]>"`.
  - Endpoints using conditional 304: `GET /auth/me`, `GET /auth/webauthn/credentials`, `GET /auth/trusted-devices`.
  - Response headers: `ETag: W/"..."`, `Cache-Control: private, max-age=<HTTP_CACHE_MAX_AGE>, stale-while-revalidate=<HTTP_CACHE_STALE_WHILE_REVALIDATE>`.
  - If `If-None-Match` contains the exact ETag or `*` (comma-separated candidates trimmed), return `304 Not Modified` with empty body and the same `ETag` + `Cache-Control` headers.

---

## 3. RFC 7807 Problem Details & Reason Codes

Source: [`exceptions.py`](../exceptions.py), [`authenticator.py`](../authenticator.py).

All error responses serialize as JSON:
```json
{
  "type": "https://errors.authnz.dev/<kebab-case-code>",
  "title": "<Title Case Code>",
  "status": 401,
  "detail": "<Human-readable detail>",
  "code": "<UPPER_SNAKE_CODE>"
}
```

### Registered Exception Codes
| HTTP Status | `code` | Extra fields / headers |
|---|---|---|
| 400 | `BAD_REQUEST` | — |
| 401 | `INVALID_CREDENTIALS` | `WWW-Authenticate: Bearer` |
| 401 | `TOKEN_REVOKED` | `WWW-Authenticate: Bearer error="invalid_token", error_description="Token revoked"` |
| 401 | `TOKEN_EXPIRED` | `WWW-Authenticate: Bearer error="invalid_token", error_description="Token expired"` |
| 401 | `INVALID_TOKEN` | `WWW-Authenticate: Bearer error="invalid_token"` |
| 401 | `WEBAUTHN_VERIFICATION_FAILED` | — |
| 401 | `WEBAUTHN_CLONE_DETECTED` | — |
| 401 | `UNAUTHORIZED` | Generic FastAPI `HTTPException(401)` |
| 403 | `MFA_REQUIRED` | `challenge_id`, `user_id` |
| 403 | `PERMISSION_DENIED` | Optional `required_permission`, `required_role` |
| 403 | `FORBIDDEN` | Generic FastAPI `HTTPException(403)` |
| 404 | `NOT_FOUND` | — |
| 404 | `WORKSPACE_NOT_FOUND` | — |
| 409 | `CONFLICT` | — |
| 422 | `VALIDATION_ERROR` | `errors: [{field, message, type}]` |
| 423 | `ACCOUNT_LOCKED` | `Retry-After` header, `retry_after_seconds` |
| 429 | `RATE_LIMIT_EXCEEDED` | `Retry-After` header, `retry_after_seconds` |

### Authenticator Internal Reason Strings
`INVALID_CREDENTIALS`, `ACCOUNT_INACTIVE`, `ACCOUNT_LOCKED`, `MISSING_TOKEN`, `TOKEN_EXPIRED`, `TOKEN_REVOKED`, `INVALID_TOKEN`, `TOKEN_ERROR`, `INVALID_TOKEN_TYPE`, `USER_NOT_FOUND`, `MISSING_SESSION_ID`, `SESSION_EXPIRED`, `MFA_CHALLENGE_DOES_NOT_EXIST`, `CHALLENGE_USER_MISMATCH`, `MFA_CHALLENGE_EXPIRED`, `MFA_NOT_CONFIGURED`, `MFA_ATTEMPTS_EXCEEDED`, `INVALID_MFA_CODE`.

---

## 4. Redis Keyspace, Values, TTLs & Pub/Sub Channels

Both Python and Rust read/write the exact same Redis keys so sessions, rate limits, revocations, challenges, and cache invalidations interoperate seamlessly during side-by-side rollout.

| Key Pattern | Type | Value Format | TTL | Owner |
|---|---|---|---|---|
| `session:<session_id>` | Hash | `user_id`, `created_at` (ISO-8601 UTC), `data` (JSON string) | `ttl_seconds` (default 1800 / 3600) | [`session_store.py`](../session_store.py) |
| `user_sessions:<user_id>` | Set | Member strings: `<session_id>` | `ttl_seconds` | [`session_store.py`](../session_store.py) |
| `revoked_token:<jti_or_raw>` | String | `"1"` | Remaining token lifetime (min 1s, fallback 604800s) | [`token_service.py`](../token_service.py) |
| `revoked_family:<family_id>` | String | `"1"` | 604800s (7 days) | [`token_service.py`](../token_service.py) |
| `failed_logins:<user_id>` | String (int) | Consecutive failure counter (lockout at 5) | 900s (15 min) | [`authenticator.py`](../authenticator.py) |
| `lockout:<user_id>` | String | `"1"` or expiry timestamp | 900s (15 min) | [`authenticator.py`](../authenticator.py) |
| `mfa_challenge:<challenge_id>` | String | JSON `{user_id, created_at, expires_at, attempts}` | 300s (5 min) | [`authenticator.py`](../authenticator.py) |
| `webauthn_challenge:<challenge_str>` | String | JSON `{type: "registration"\|"authentication", user_id, state}` | 300s (5 min) | [`webauthn_service.py`](../webauthn_service.py) |
| `oauth_state:<state>` | String | JSON `{provider, code_verifier, redirect_uri, target_app_url, ...}` | 600s (10 min) | [`oauth_provider.py`](../oauth_provider.py) |
| `authnz:cache:user:<user_id>` | String | JSON formatted user dict | `USER_CACHE_TTL_SECONDS` (60s) | [`user_repository.py`](../user_repository.py) |
| `authnz:cache:ident:<lower_username_or_email>` | String | `<user_id>` | `USER_CACHE_TTL_SECONDS` (60s) | [`user_repository.py`](../user_repository.py) |
| `authnz:perm_cache:<sha256_hex[:16]>` | String | `"1"` (allow) or `"0"` (deny); hash input `"{subject_id}:{scope or 'global'}:{action}:{resource}"` | `POLICY_CACHE_TTL_SECONDS` (300s) | [`policy_engine.py`](../policy_engine.py) |
| `rate_limit:<key>` | String (int) | Sliding counter via `INCR` + `EXPIRE` on first hit | `window_seconds` (60s) | [`api/dependencies.py`](../api/dependencies.py) |

### Rate Limit Keys
- `login_ip:<client_ip>`: 30 req / 60s
- `login_user:<clean_ident>`: 10 req / 60s
- `forgot_pw_ip:<client_ip>`: 5 req / 60s
- `forgot_pw_email:<clean_email>`: 3 req / 60s
- `reset_pw_ip:<client_ip>`: 10 req / 60s

### Redis Pub/Sub Channels
- `authnz:cache:invalidate` — payload JSON: `{"user_id": "<uuid>|null", "identifier": "<str>|null", "_origin_node_id": "<uuid>"}`. Receiving nodes skip if `_origin_node_id == self.node_id`, otherwise evict L1 cache entries.
- (Moved to TaskTracker in Phase 1: `ws:workspace:<workspace_id>`, `ws:user:<user_id>`.)

---

## 5. PostgreSQL Schema & `users.metadata` JSONB Keys

Core tables kept in Rust (from [`alembic/versions/0001_initial_schema.py`](../alembic/versions/0001_initial_schema.py)):
1. `users` (`id`, `username`, `email`, `hashed_password`, `is_active`, `created_at`, `roles` JSONB, `metadata` JSONB)
2. `password_reset_tokens` (`id`, `user_id`, `token_hash` SHA-256 hex(64), `expires_at`, `created_at`, `used_at`, `ip_address`)
3. `trusted_devices` (`id`, `user_id`, `token_hash` SHA-256 hex(64), `device_label`, `user_agent`, `ip_address`, `created_at`, `expires_at`, `last_used_at`)
4. `workspaces` (`id`, `name`, `slug`, `description`, `created_by`, `created_at`, `updated_at`)
5. `workspace_members` (`id`, `workspace_id`, `user_id`, `email`, `name`, `role`, `department`, `status`, `invited_by`, `invite_token`, `expires_at`, `invited_at`)
6. `audit_logs` (`id`, `workspace_id`, `event_type`, `severity`, `subject_id`, `action`, `resource`, `reason`, `ip_address`, `user_agent`, `metadata` JSONB, `timestamp`)

Tables moved to `apps/tasktracker/` in Phase 1: `tasks`, `team_members`, `notifications`.

### `users.metadata` JSONB Convention
| Key | Type | Stripped from public responses? | Notes |
|---|---|---|---|
| `department` | `string` | No | Default `"General"` |
| `clearance` | `int` | No | Default `1` (1..5) |
| `name` | `string` | No | Display name |
| `avatar_url` | `string` | No | OAuth / profile avatar |
| `mfa_enabled` | `bool` | No | `true` once `verify-setup` succeeds |
| `mfa_secret` | `string` | **YES — NEVER expose** | 160-bit Base32 uppercase secret (32 chars) |
| `backup_codes` | `string[]` | **YES — NEVER expose** | SHA-256 lowercase hex digests of 10-char Base58-like codes |
| `pending_mfa_secret` | `string` | **YES — NEVER expose** | Temporary secret before `verify-setup` |
| `pending_backup_codes` | `string[]` | **YES — NEVER expose** | Temporary hashed codes before `verify-setup` |
| `passkeys` | `object[]` | No | Array of `{credential_id, public_key, device_label, created_at, last_used_at, sign_count, transports, aaguid}` |
| `oauth_providers` | `object` | No | Map `{ "<provider>": "<provider_user_id>" }` (`google`, `github`, `microsoft`) |

---

## 6. Cryptography Formats

### Password Hashing ([`password_hasher.py`](../password_hasher.py))
- **Argon2id:** Standard PHC string `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>` (`argon2-cffi` defaults: `time_cost=3`, `memory_cost=65536` KiB, `parallelism=4`, `hash_len=32`, `salt_len=16`).
- **Bcrypt:** Standard Modular Crypt Format `$2b$12$...` (`BCRYPT_WORK_FACTOR=12`).
- **Verification:** Auto-detects `$argon2` prefix vs `$2a$`/`$2b$`/`$2y$`.
- **Rehash Trigger:** If configured target is `argon2id`, any non-`$argon2` hash or Argon2 hash with mismatched params returns `needs_rehash=true`. If target is `bcrypt`, any non-`$2` hash or mismatched cost returns `needs_rehash=true`.

### JWT Tokens ([`token_service.py`](../token_service.py))
- **v1 Legacy Algorithm:** `HS256` with UTF-8 `JWT_SECRET_KEY`.
- **Required claims verified on decode:** `sub`, `exp`, `iat`, `jti`.
- **Access token claims:** `sub` (user UUID string), `iat`, `exp`, `jti` (UUID v4), `type: "access"`, plus custom claims (`roles`, optional `workspace_id`, `workspace_role`, `permissions`).
- **Refresh token claims:** `sub`, `iat`, `exp`, `jti`, `family_id` (UUID v4), `type: "refresh"`, plus custom claims.
- **Rotation & Theft Cascade:** Presenting an already-revoked refresh token `jti` immediately calls `revoke_family(family_id)` (7-day TTL) and rejects all tokens in that family.

### TOTP & Backup Codes ([`mfa_provider.py`](../mfa_provider.py))
- **TOTP:** RFC 6238, SHA-1, 6 digits, 30s period, 160-bit Base32 secret (no whitespace), verification strips spaces and `-`, `tolerance_steps = 1` (±30s window).
- **Provisioning URI:** `otpauth://totp/{quote(issuer)}:{quote(account_name)}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30`.
- **Backup codes:** 8 codes × 10 chars from alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`; stored as `SHA-256(code.strip().encode("utf-8")).hexdigest()`; constant-time comparison and single-use consumption.

### Device Trust ([`device_trust_service.py`](../device_trust_service.py))
- Raw token: 32 bytes URL-safe base64 (`secrets.token_urlsafe(32)`).
- Stored hash: `SHA-256(token.strip().encode("utf-8")).hexdigest()`.
- Verification enforces exact User-Agent string equality (`user_agent == device.user_agent`, fail closed if either is empty/null).

### WebAuthn / Passkey Stored Blob ([`webauthn_service.py`](../webauthn_service.py))
- `credential_id`: base64url (unpadded) of raw credential ID bytes.
- `public_key`: base64url (unpadded) of `bytes(AttestedCredentialData)`:
  - `bytes[0..16]`: 16-byte AAGUID
  - `bytes[16..18]`: `u16` big-endian `cred_id_len`
  - `bytes[18..18+cred_id_len]`: raw `credential_id`
  - `bytes[18+cred_id_len..]`: CBOR-encoded COSE_Key (ES256 `-7`, RS256 `-257`, or EdDSA `-8`)
- `sign_count`: `u32` counter; clone detection rejects whenever `(incoming > 0 || stored > 0) && incoming <= stored`.
- Rust lazy migration rule: parse `public_key` bytes into `webauthn-rs` `Passkey`, store converted payload under `webauthn_rs_passkey` inside the same passkey object while retaining original `public_key`.

---

## 7. Policy Engine & Prometheus Metrics

- **Declarative rules:** [`policies/rules.json`](../policies/rules.json) (role hierarchy levels `superadmin=5 > admin=4 > developer=3 > editor=2 > viewer=1`, wildcard `"*"` and `"<domain>:*"` matching, ABAC rules for ownership, public read, clearance+department, and task creator).
- **OPA Rego:** [`policies/authnz.rego`](../policies/authnz.rego); circuit breaker opens after 5 consecutive failures and falls back to local engine.
- **Prometheus Metrics (`GET /metrics`, `text/plain; version=0.0.4`):**
  - `authnz_uptime_seconds` (gauge)
  - `authnz_auth_attempts_total{status,method}` (counter)
  - `authnz_token_validations_total{status}` (counter)
  - `authnz_security_events_total{severity,event}` (counter)
  - `authnz_active_sessions` (gauge)
  - `authnz_http_requests_total{method,path,status}` (counter; UUID path segments sanitized to `{id}`)
  - `authnz_http_request_duration_seconds_total{method,path}` (counter)

---

## 8. Environment Variables

All environment variable names in [`config.py`](../config.py) are preserved identically by the Rust configuration loader (plus new v2 variables introduced in Phase 4 such as `AUTHNZ_KEY_ENCRYPTION_KEY`, `JWT_LEGACY_HS256_ACCEPT_UNTIL`, `AUTHNZ_FEATURES`).
