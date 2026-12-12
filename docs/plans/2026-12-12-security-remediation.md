# Plan: Comprehensive Security Remediation (Waves 1–6)

- **Date:** 2026-12-12
- **Status:** Complete (Waves 1–6 Implemented & Verified)
- **Source Audit:** [`docs/SECURITY_REVIEW_2026-12-12.md`](../SECURITY_REVIEW_2026-12-12.md) (Findings #1–#29) plus 6 adjacent gaps (E1–E6) identified during code verification.
- **Scope:** Rust IAM server (`authnz-core`, `authnz-store`, `authnz-server`, `authnz-cli`), all 7 server SDKs + browser client SDK (`auth_nz/`, `sdks/*`), all 4 native bindings (`bindings/{c,node,wasm,python}`), and TaskTracker (`apps/tasktracker/`).

---

## 1. Rationale & Wave Strategy

The security review surfaced **4 Critical** (#1, #2, #14, #25), **6 High** (#3, #4, #5, #6, #15, #26), **13 Medium** (#7–#12, #16–#19, #21–#22, #27–#28), and **6 Low** (#13, #20, #23, #24, #29) findings. Several findings chain directly into full system compromise:

- **Chain A (Account Takeover + Cross-Tenant Destruction):** Self-registration → create workspace → `#1` invite self as `superadmin` (or victim to overwrite password) / `#14` `switch_workspace` puts workspace `admin` into global `roles` → `#25`/`#26` TaskTracker cross-tenant edit/delete/directory dump.
- **Chain B (SSO Account Takeover + MFA Bypass):** `#2` unverified OAuth email auto-linking + SSO bypassing MFA and `is_active`.
- **Chain C (Session Persistence + Race Conditions):** `#3` password reset / logout-all leaving refresh tokens valid + `#4` non-atomic refresh rotation + `#5` non-atomic MFA attempts/backup codes + `#12` fail-open Redis revocation.

To keep each PR reviewable, revertible, and green in CI (zero broken intermediate states across server, SDKs, bindings, and TaskTracker), remediation is split into **6 ordered waves**:

| Wave | Theme | Findings Covered | DB Migration? | Breaking Changes? |
| :--- | :--- | :--- | :---: | :---: |
| **Wave 1** | Critical Privilege Escalation, Tenant Isolation & Fail-Closed RBAC | `#1`, `#14`, `#25`, `#26`, `#11`, `#15`, **E1** | TaskTracker `team_members.workspace_id` | Yes (workspace invite/switch contract, fail-closed RBAC) |
| **Wave 2** | Critical OAuth/SSO Hardening, Token Revocation, MFA & Secrets | `#2`, `#3`, `#4`, `#5`, `#6`, `#17`, **E2**, **E3**, **E4** | Yes (`0006_security_hardening.sql`) | Yes (defaults: Ed25519, auto-link off, startup secret guards, `disable_mfa` re-auth) |
| **Wave 3** | Server Edge, Proxy IP, Redirects, CSRF, CORS & Fail-Closed Cache | `#7`, `#8`, `#9`, `#10`, `#12`, **E5** | No | Yes (CSRF header on cookie mutations, CORS env config) |
| **Wave 4** | Polyglot SDKs & Native Bindings Hardening (`iss`/`aud`, JWKS, FFI) | `#16`, `#18`, `#19`, `#20`, `#21`, `#22`, `#23`, `#24`, `#13` (`iss`/`aud`) | No | Yes (C FFI return convention, `verify_jwt` access-only, HTTPS JWKS) |
| **Wave 5** | TaskTracker Mail Relay, CORS, WebSocket & Config Hardening | `#27`, `#28`, `#29` | No | Minor (CORS env config, WS token query deprecation in prod) |
| **Wave 6** | Server Defense-in-Depth & Low Findings | `#13`, **E6** | No | Minor (Argon2id default, `>72B` bcrypt reject, `admin→admin` guard) |

> **Adjacent gaps folded in (E1–E6):**
> - **E1 (`#1`):** `accept_invite` new-user branch (`workspaces.rs:513`) also writes `invite.role` directly into global `users.roles`.
> - **E2 (`#2`):** `provision_and_issue` (`oauth.rs:836, 936`) marks emails verified unconditionally regardless of provider `email_verified`.
> - **E3 (`#3`):** Access tokens omit `family_id`, so `AuthPrincipal`'s `is_family_revoked` check (`extractors.rs:72`) never fires on active access tokens.
> - **E4 (`#5`):** `complete_mfa` omits `user.is_active` check (`mfa.rs:242`); `disable_mfa` (`mfa.rs:180`) requires no password or TOTP re-verification.
> - **E5 (`#10`):** `config.rs:185-200` hard-codes `default_cors` and never reads `CORS_ALLOWED_ORIGINS` from env.
> - **E6 (`#13`):** `forgot_password` (`auth.rs:959-978`) skips the dummy bcrypt hash when an account exists but `!user.is_active`.

---

## 2. Detailed Wave Designs

### Wave 1 — Critical Privilege Escalation, Tenant Isolation & Fail-Closed RBAC

**Findings:** `#1`, `#14`, `#25`, `#26`, `#11`, `#15`, **E1**

#### A. Workspace Invite Hardening (`#1`, **E1**)
- **Files:** [`crates/authnz-server/src/routes/workspaces.rs`](../../crates/authnz-server/src/routes/workspaces.rs)
- **Changes:**
  1. Normalize (`trim().to_lowercase()`) and validate `WorkspaceInviteRequest.role` against `admin | editor | viewer` (matching `update_member_role`), returning `422` otherwise.
  2. Stop returning `invite_url` (raw token) from `POST /workspaces/{id}/invite` in production; deliver via email only (retain `invite_url` strictly when `ENVIRONMENT == "testing"` or via test email outbox so contract tests stay deterministic).
  3. Split `POST /workspaces/invite/accept` into explicit existing-user vs. new-user paths:
     - **Existing user (email already registered):** Require valid `AuthPrincipal` (`Authorization` or auth cookie) whose normalized email matches `invite.email` and whose `is_active == true`. Never modify `hashed_password`, never touch `users.roles`, never flip `is_active`. Simply mark the workspace invite accepted and return `{ status, message, workspace_id, workspace_role }` (no password field required, no MFA bypass).
     - **New user (email not yet registered):** Validate password (`>= 8` chars), create user with global `roles: vec!["viewer".to_string()]` (NEVER `invite.role` — fixes **E1**), mark email verified (since the link arrived at `invite.email`), activate membership with `invite.role` in `workspace_members`, and mint tokens carrying `roles: ["viewer"]`, `workspace_id`, and `workspace_role: invite.role`.
  4. Never bump global `metadata.clearance` from a workspace invite.

#### B. Decouple Global `roles` from Workspace `workspace_role` (`#14`)
- **Files:**
  - Server: [`crates/authnz-server/src/routes/workspaces.rs`](../../crates/authnz-server/src/routes/workspaces.rs), [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs)
  - SDKs: [`auth_nz/guards.py`](../../auth_nz/guards.py), [`sdks/typescript/src/middleware.ts`](../../sdks/typescript/src/middleware.ts), [`sdks/typescript/src/jwks.ts`](../../sdks/typescript/src/jwks.ts), [`sdks/go/authnz.go`](../../sdks/go/authnz.go), [`sdks/java/src/main/java/dev/authnz/AuthNZClaims.java`](../../sdks/java/src/main/java/dev/authnz/AuthNZClaims.java), [`sdks/dotnet/src/L4s3r.AuthNZ/AuthNZClaims.cs`](../../sdks/dotnet/src/L4s3r.AuthNZ/AuthNZClaims.cs), [`sdks/dotnet/src/L4s3r.AuthNZ/AuthNZMiddleware.cs`](../../sdks/dotnet/src/L4s3r.AuthNZ/AuthNZMiddleware.cs), [`sdks/php/src/Claims.php`](../../sdks/php/src/Claims.php), [`sdks/php/src/Middleware.php`](../../sdks/php/src/Middleware.php), [`sdks/ruby/lib/authnz/claims.rb`](../../sdks/ruby/lib/authnz/claims.rb), [`sdks/ruby/lib/authnz/rack_middleware.rb`](../../sdks/ruby/lib/authnz/rack_middleware.rb)
- **Changes:**
  1. In `switch_workspace`, set JWT `roles` to `principal.user.roles` (global roles ONLY). Keep workspace context strictly in `workspace_id` and `workspace_role`.
  2. In `refresh_tokens`, if the presented refresh token carries a `workspace_id`, re-query `get_workspace_member` and preserve `workspace_id` + current `workspace_role` only if the user is still an active member (or global `superadmin`); otherwise drop workspace claims. Always reload global `roles` from the user record.
  3. Across all 7 server SDKs:
     - Expose `workspace_id` / `workspace_role` fields on claims types.
     - Add `hasWorkspaceRole(workspaceId, requiredRole)` and `requireWorkspaceRole(workspaceIdExtractor, requiredRole)` guards that verify `claims.workspace_id == workspaceId` and workspace hierarchy (`admin > editor > viewer`), with explicit global `superadmin` override.
     - Ensure .NET `AuthNZMiddleware` maps only global `roles` to `ClaimTypes.Role` and adds dedicated `workspace_id` / `workspace_role` claims.

#### C. Fail-Closed Role Checks & `forward_auth` Policy (`#11`, `#15`)
- **Files:** [`crates/authnz-core/src/policy.rs`](../../crates/authnz-core/src/policy.rs), [`crates/authnz-server/src/routes/interop.rs`](../../crates/authnz-server/src/routes/interop.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`policies/routes.yaml`](../../policies/routes.yaml), all 7 SDKs (same files as B), [`apps/tasktracker/deps.py`](../../apps/tasktracker/deps.py)
- **Changes:**
  1. `DeclarativePolicyEngine::has_role`: look up `required_role` and `caller_role` as `Option<i64>` — return `false` immediately if either is unknown. Validate role names referenced in `policies/rules.json` and `policies/routes.yaml` at load/reload time (reject invalid policies with a clear error).
  2. `forward_auth`: add `FORWARD_AUTH_DEFAULT_DENY` config (default `true` in production, `false` in development unless set — or default `true` globally with an explicit authenticated catch-all rule in `policies/routes.yaml` if desired; see Section 4 Decisions).
  3. All 7 SDKs + `apps/tasktracker/deps.py`:
     - `hasRole`: unknown `requiredRole` → `false`; unknown caller role → ignored (never matches).
     - Role-guard middleware constructors (`requireRole`, `requireWorkspaceRole`): validate `requiredRole` at construction time and throw/panic/return error fail-fast if unrecognized.
  4. Publish `role_hierarchy` in `GET /.well-known/openid-configuration` (custom `authnz_role_hierarchy` metadata field) so SDKs and operators have a single source of truth alongside `/authz/check`.

#### D. TaskTracker Multi-Tenant Authorization (`#25`, `#26`)
- **Files:** [`apps/tasktracker/task_router.py`](../../apps/tasktracker/task_router.py), [`apps/tasktracker/team_router.py`](../../apps/tasktracker/team_router.py), [`apps/tasktracker/schemas.py`](../../apps/tasktracker/schemas.py), [`apps/tasktracker/models.py`](../../apps/tasktracker/models.py), [`apps/tasktracker/repository.py`](../../apps/tasktracker/repository.py), [`apps/tasktracker/deps.py`](../../apps/tasktracker/deps.py)
- **Changes:**
  1. Add `require_workspace_membership(current_user, workspace_id, min_role="viewer")` helper in `deps.py` that queries `authnz_client.list_workspaces(token)`, finds matching workspace membership, and checks the membership's `role` via fail-closed workspace role hierarchy (`admin > editor > viewer`, plus global `superadmin` override).
  2. `POST /tasks`: require workspace membership with `min_role="editor"` for `ws_id` (plus optional `/authz/check` policy check — membership is mandatory, never bypassed by global `editor`).
  3. `PATCH /tasks/{task_id}`: require workspace membership with `min_role="editor"` on `existing["workspace_id"]`; remove `workspace_id` from `TaskUpdateRequest` so tasks cannot be moved across workspaces.
  4. `DELETE /tasks/{task_id}`: require workspace membership with `min_role="admin"` on `existing["workspace_id"]`.
  5. `team_router.py` (`#26`): add `workspace_id` column + composite uniqueness `(workspace_id, email)` on `TeamMember` (scoped queries in `repository.py`), require `workspace_id` query/body parameter (or active token `workspace_id`), gate `GET /team/members` by workspace `viewer`, gate `POST /team/invite` and `DELETE /team/members/{email}` by workspace `admin`, and omit `invite_url` from `POST /team/invite` response in production.

---

### Wave 2 — Critical OAuth/SSO Hardening, Token Revocation, MFA & Secrets

**Findings:** `#2`, `#3`, `#4`, `#5`, `#6`, `#17`, **E2**, **E3**, **E4**

#### A. OAuth / OIDC / SAML Security (`#2`, **E2**)
- **Files:** [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-server/src/routes/saml.rs`](../../crates/authnz-server/src/routes/saml.rs), [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs), [`crates/authnz-store/src/models.rs`](../../crates/authnz-store/src/models.rs)
- **Changes:**
  1. Default `OAUTH_AUTO_LINK_BY_EMAIL=false`.
  2. Emit an explicit `email_verified: bool` field from every provider exchange:
     - **Google:** read `ui.get("email_verified").and_then(Value::as_bool).unwrap_or(false)`.
     - **GitHub:** require a `/user/emails` entry with `primary == true && verified == true` (`email_verified = true`); otherwise `email_verified = false` (do not fall back to unverified public profile email for auto-linking).
     - **Microsoft:** decode/verify `id_token` claims when present and require `xms_edov == true` (or `1`) for `email_verified = true`; never treat Graph `mail`/`userPrincipalName` as verified for email auto-linking (eliminates nOAuth takeover).
     - **Generic OIDC:** check `claims_val.get("email_verified") == Some(true)` (only accept boolean `true` or `"true"`).
     - **SAML:** default `email_verified = false` unless the SAML provider configuration explicitly enables verified email assertions (`attribute_mapping.trusted_email_verified == true`).
  3. In `provision_and_issue`:
     - When matching by email fallback: require BOTH `state.config.oauth_auto_link_by_email == true` AND `email_verified == true`; otherwise return `409 EMAIL_ALREADY_EXISTS`.
     - Immediately check `if !existing.is_active { return Err(ApiError::unauthorized("Account is inactive.")); }` BEFORE updating metadata, upserting `user_identities`, or minting tokens.
     - Gate `mark_user_email_verified` on `email_verified == true` (**E2**).
  4. Route OAuth/SAML login issuance through a shared MFA/trusted-device helper extracted from `issue_login_or_mfa_response`:
     - JSON endpoints (`/oauth/{provider}/exchange`, SAML with `Accept: application/json`) return the standard `MFA_REQUIRED` JSON payload (`challenge_id`, `user_id`) with no auth cookies.
     - Browser redirect endpoints (`oauth_callback`, SAML ACS HTML redirect) skip setting auth cookies when MFA is required and redirect to `{target_app}/auth/callback?provider={prov}&mfa_required=true&challenge_id={cid}&user_id={uid}`.

#### B. Token Revocation Model & Atomic Refresh Rotation (`#3`, `#4`, **E3**)
- **Files:**
  - New migration: `crates/authnz-store/migrations/0006_security_hardening.sql`
  - Store: [`crates/authnz-store/src/models.rs`](../../crates/authnz-store/src/models.rs), [`crates/authnz-store/src/store.rs`](../../crates/authnz-store/src/store.rs), [`crates/authnz-store/src/postgres.rs`](../../crates/authnz-store/src/postgres.rs), [`crates/authnz-store/src/memory.rs`](../../crates/authnz-store/src/memory.rs), [`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs)
  - Core & Server: [`crates/authnz-core/src/token.rs`](../../crates/authnz-core/src/token.rs), [`crates/authnz-server/src/extractors.rs`](../../crates/authnz-server/src/extractors.rs), [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs), [`crates/authnz-server/src/routes/mfa.rs`](../../crates/authnz-server/src/routes/mfa.rs), [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-server/src/routes/workspaces.rs`](../../crates/authnz-server/src/routes/workspaces.rs), [`crates/authnz-server/src/routes/webauthn.rs`](../../crates/authnz-server/src/routes/webauthn.rs)
- **Changes:**
  1. `0006_security_hardening.sql`:
     - `ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_valid_after TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0);`
     - `ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_totp_step BIGINT;`
     - `CREATE TABLE IF NOT EXISTS user_mfa_backup_codes (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash VARCHAR(255) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());` + index on `user_id` (supports atomic `DELETE ... RETURNING` for `#5`).
  2. Add `bump_tokens_valid_after(user_id)` on `IdentityStore` (sets `tokens_valid_after = NOW()`, returns updated timestamp) and call it + `invalidate_user_cache` on:
     - `reset_password`
     - `logout` when `logout_all_devices == true`
     - `PATCH /admin/users/{id}` when `roles` changes or `is_active` becomes `false`
  3. Enforce `claims.iat < user.tokens_valid_after.timestamp()` in `AuthPrincipal::from_headers` and `refresh_tokens` (using `<=` or `<` with sub-second care: store epoch seconds and use `claims.iat < valid_after`, ensuring tokens minted *after* a bump use `iat >= valid_after`).
  4. Stamp `family_id` on access tokens too (**E3**): add `create_token_pair` helper (or `family_id: Option<String>` parameter on `create_access_token`) so every access/refresh pair shares a `family_id`.
  5. Single-device `logout`: revoke access token `jti`, revoke `principal.claims.family_id` (if present), AND if a `refresh_token` is supplied in request body or `refresh_token` cookie (and verifies for `principal.user.id`), revoke its `jti` and `family_id`.
  6. **Atomic refresh consumption (`#4`):** Add `EphemeralStore::consume_jti(&self, jti: &str, ttl_seconds: u64) -> Result<bool, CacheError>` using Redis `SET revoked_token:<jti> 1 NX EX <ttl>` and in-memory single write-lock check-and-insert. Call `consume_jti` atomically in `refresh_tokens` before minting a rotated pair; `Ok(false)` triggers immediate family revocation + `security.token_theft` webhook.

#### C. MFA Hardening (`#5`, **E4**)
- **Files:** [`crates/authnz-core/src/mfa.rs`](../../crates/authnz-core/src/mfa.rs), [`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs), [`crates/authnz-store/src/postgres.rs`](../../crates/authnz-store/src/postgres.rs), [`crates/authnz-store/src/memory.rs`](../../crates/authnz-store/src/memory.rs), [`crates/authnz-server/src/routes/mfa.rs`](../../crates/authnz-server/src/routes/mfa.rs)
- **Changes:**
  1. Check `if !user.is_active` immediately in `complete_mfa` (**E4**).
  2. Add per-IP (`mfa_complete_ip:<ip>`, e.g., 15/min) and per-user (`mfa_complete_user:<uid>`, e.g., 10/min) rate limits on `POST /auth/mfa/complete`.
  3. Replace non-atomic JSON read-modify-write attempt tracking with `EphemeralStore::increment_counter(&format!("mfa_attempts:{challenge_id}"), ttl)` (Redis `INCR` + `EXPIRE`; in-memory single write lock). On `attempts > 5`, immediately `consume_json` the challenge and return `MFA_ATTEMPTS_EXCEEDED`.
  4. Add `MfaService::verify_totp_step(&self, secret, code, skew) -> Option<u64>` returning the matched 30s counter step. Reject if `step <= user.mfa_last_totp_step` and persist atomically (`UPDATE users SET mfa_last_totp_step = $2 WHERE id = $1 AND (mfa_last_totp_step IS NULL OR mfa_last_totp_step < $2) RETURNING id`) so concurrent replay of the same TOTP code cannot succeed twice.
  5. Store backup codes in `user_mfa_backup_codes` (with lazy backfill from legacy `metadata.backup_codes` on first verify) and consume atomically via `DELETE FROM user_mfa_backup_codes WHERE id = $1 RETURNING id` (in-memory under single write lock).
  6. Atomically consume `mfa_challenge:<challenge_id>` (`consume_json`) BEFORE minting tokens — if `None`, another parallel request already won, so reject with `401`.
  7. Harden `POST /auth/mfa/disable` (**E4**): require JSON body `{ password?: string, code?: string }` — verify current password (when `user.has_password()`) OR a valid current TOTP/backup code (when passwordless/OAuth-only) before clearing MFA metadata and backup codes.

#### D. Startup Secret Guards & Ed25519 Default (`#6`, `#17`)
- **Files:** [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs), [`crates/authnz-cli/src/main.rs`](../../crates/authnz-cli/src/main.rs), [`.env.example`](../../.env.example)
- **Changes:**
  1. Flip `JWT_USE_ED25519` default from `false` to `true` (`#17`).
  2. Only accept legacy HS256 tokens when `JWT_USE_ED25519=false` or `JWT_LEGACY_HS256_ACCEPT_UNTIL` is explicitly configured (do not accept HS256 forever by default when Ed25519 is active).
  3. Add `AppConfig::validate_security(&self) -> Result<(), String>` executed at server startup:
     - Outside `ENVIRONMENT=development|testing` (unless explicit `AUTHNZ_ALLOW_EPHEMERAL_DEV_SECRETS=true`):
       - Fail startup if `AUTHNZ_KEY_ENCRYPTION_KEY` is unset or `< 32` bytes.
       - Fail startup if HS256 is enabled and `JWT_SECRET_KEY` is unset, `< 32` bytes, or matches a known placeholder.
       - Fail startup if `AUTHNZ_KEY_ENCRYPTION_KEY == JWT_SECRET_KEY` (when both are set).
     - In `development`/`testing` when unset: generate fresh CSPRNG 32-byte ephemeral keys at process start instead of a static hard-coded string literal (logging a loud dev warning).

---

### Wave 3 — Server Edge, Proxy IP, Redirects, CSRF, CORS & Fail-Closed Cache

**Findings:** `#7`, `#8`, `#9`, `#10`, `#12`, **E5**

#### A. Trusted Proxy IP & Bounded Rate-Limit Map (`#7`)
- **Files:** [`crates/authnz-server/src/extractors.rs`](../../crates/authnz-server/src/extractors.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-cli/src/main.rs`](../../crates/authnz-cli/src/main.rs), all route call sites of `client_ip_from_headers`, [`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs)
- **Changes:**
  1. Serve the Axum router with `into_make_service_with_connect_info::<SocketAddr>()` in `authnz-cli`.
  2. Introduce a `ClientIp(pub String)` Axum extractor backed by `Option<ConnectInfo<SocketAddr>>`, `State<Arc<AppState>>`, and `HeaderMap`:
     - When `config.trusted_proxy_headers == false` (default): use socket peer IP only (ignore `X-Forwarded-For` / `X-Real-IP`).
     - When `config.trusted_proxy_headers == true`: parse `X-Forwarded-For` from the right, skipping `TRUSTED_PROXY_HOPS` (default `1`) trusted proxies to select the right-most untrusted client hop, falling back to `X-Real-IP` then peer IP.
  3. Cap the in-memory `rate_limits` map in `cache.rs` (e.g., `MAX_MEM_RATE_LIMIT_KEYS = 100_000`): prune expired entries first, then evict oldest entries if still over cap.

#### B. Strict URL Origin Validation (`#8`)
- **Files:** [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-server/src/routes/saml.rs`](../../crates/authnz-server/src/routes/saml.rs), [`Cargo.toml`](../../Cargo.toml), [`crates/authnz-server/Cargo.toml`](../../crates/authnz-server/Cargo.toml)
- **Changes:**
  1. Parse both candidate and every configured allowed origin via `url::Url::parse` (rejecting non-`http`/`https`, credentials in URL, and missing host).
  2. Compare exact `url.origin().ascii_serialization()` (scheme + normalized host + effective port) instead of `starts_with`. Return the canonical origin string.

#### C. Double-Submit CSRF Middleware + Client Support (`#9`)
- **Files:** [`crates/authnz-server/src/middleware.rs`](../../crates/authnz-server/src/middleware.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs), [`crates/authnz-server/src/assets/admin_ui.html`](../../crates/authnz-server/src/assets/admin_ui.html), [`sdks/client/src/client.ts`](../../sdks/client/src/client.ts)
- **Changes:**
  1. Add `csrf_middleware` on `authnz-server`:
     - Applies to mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) when:
       - Request has no `Authorization: Bearer ...` header, AND
       - Request carries `access_token` or `refresh_token` cookie, AND
       - Path is not an explicit pre-auth exemption (`/auth/login`, `/auth/register`, `/auth/forgot-password`, `/auth/reset-password`, `/auth/magic-link/*`, `/auth/email-otp/*`, `/auth/oauth/*`, `/auth/saml/*`, `/auth/webauthn/authenticate/*`, `/oauth/token`).
     - Performs constant-time comparison (`subtle::ConstantTimeEq`) between the `csrf_token` cookie and `X-CSRF-Token` request header; returns `403 CSRF_TOKEN_INVALID` on mismatch/absence.
  2. Update `sdks/client/src/client.ts` and `admin_ui.html` to read `document.cookie`'s `csrf_token` value and attach `X-CSRF-Token` automatically on mutating requests when in cookie mode.

#### D. Configurable CORS Allowlist & Regex (`#10`, **E5**)
- **Files:** [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/middleware.rs`](../../crates/authnz-server/src/middleware.rs), [`.env.example`](../../.env.example)
- **Changes:**
  1. Read `CORS_ALLOWED_ORIGINS` (comma-separated) from env (**E5**). Default to localhost dev origins only when `!is_prod`; default to `[FRONTEND_URL]` origin (or empty if unset) in production.
  2. Read `CORS_ORIGIN_REGEX` from env (empty/disabled by default). Remove the hard-coded `l4s3r-*.vercel.app` regex completely from `middleware.rs`. Compile `CORS_ORIGIN_REGEX` at startup and fail fast on invalid regex syntax.

#### E. Fail-Closed Revocation on Redis Errors (`#12`)
- **Files:** [`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs), [`crates/authnz-server/src/metrics.rs`](../../crates/authnz-server/src/metrics.rs), [`crates/authnz-server/src/extractors.rs`](../../crates/authnz-server/src/extractors.rs), [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs)
- **Changes:**
  1. When Redis is configured and `revoke_token` / `revoke_family` fails, write through to the in-memory revocation map, log an `error!`, and increment a `cache_errors` counter.
  2. Return `Result<bool, CacheError>` from `is_token_revoked`, `is_family_revoked`, and `consume_jti`.
  3. On Redis error:
     - `refresh_tokens` ALWAYS fails closed (`503 Service Unavailable` — never issues rotated tokens if revocation state is unknown).
     - `AuthPrincipal::from_headers` fails closed when `REVOCATION_FAIL_CLOSED=true` (default `true` in production, `false` in dev with in-memory fallback check).

---

### Wave 4 — Polyglot SDKs & Native Bindings Hardening

**Findings:** `#16`, `#18`, `#19`, `#20`, `#21`, `#22`, `#23`, `#24`, `#13` (`iss`/`aud`)

#### A. `iss` / `aud` Claims End-to-End (`#13`, `#18`)
- **Files:** [`crates/authnz-core/src/token.rs`](../../crates/authnz-core/src/token.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs), all 7 server SDKs (`auth_nz/`, `sdks/{typescript,go,java,dotnet,php,ruby}`)
- **Changes:**
  1. Server: configure `iss` from `AUTHNZ_ISSUER_URL` and `aud` from `AUTHNZ_TOKEN_AUDIENCE` (defaulting to `AUTHNZ_ISSUER_URL`, plus M2M `/oauth/token` optional `audience` parameter). Stamp `iss` and `aud` on every minted JWT; validate them in `JwtService::decode_and_verify` (`validation.validate_aud = true`).
  2. All 7 SDKs: add optional `issuer` and `audience` verifier options (enforcing `claims.iss == issuer` and `aud` string/array containment when configured).
  3. Document stateless JWT revocation trade-offs and expose an opt-in `introspect: true` middleware mode in SDKs alongside existing `Client.introspect` for high-sensitivity routes.

#### B. JWKS Unknown-`kid` DoS Protection & SDK Nits (`#16`, `#20`)
- **Files:** [`auth_nz/jwks.py`](../../auth_nz/jwks.py), [`sdks/typescript/src/jwks.ts`](../../sdks/typescript/src/jwks.ts), [`sdks/go/authnz.go`](../../sdks/go/authnz.go), [`sdks/java/src/main/java/dev/authnz/JwksVerifier.java`](../../sdks/java/src/main/java/dev/authnz/JwksVerifier.java), [`sdks/dotnet/src/L4s3r.AuthNZ/JwksVerifier.cs`](../../sdks/dotnet/src/L4s3r.AuthNZ/JwksVerifier.cs), [`sdks/php/src/JwksVerifier.php`](../../sdks/php/src/JwksVerifier.php), [`sdks/ruby/lib/authnz/jwks_verifier.rb`](../../sdks/ruby/lib/authnz/jwks_verifier.rb), plus webhook verifiers in Go & Java
- **Changes:**
  1. **JWKS refresh throttle + single-flight (`#16`):** Across all 7 verifiers, enforce a minimum forced-refresh cooldown (`minRefreshIntervalSeconds = 30`), coalesce concurrent refreshes with a single-flight lock/promise (fixing Go & TS fan-out), and negative-cache unknown `kid`s until the cooldown expires.
  2. **HTTPS enforcement (`#20`):** Reject non-`https://` base URLs unless host is `localhost`, `127.0.0.1`, or `[::1]` (with explicit opt-in `allowInsecureHttp: true` for private-network/dev setups). In PHP `JwksVerifier.php`, set `follow_location => 0` on the HTTP stream context.
  3. **TS JWK filter (`#20`):** In `sdks/typescript/src/jwks.ts`, require `jwk.kty === "OKP" && jwk.crv === "Ed25519"` before calling `createPublicKey`.
  4. **Python PyJWT fallback (`#20`):** Pass `options={"require": ["exp", "sub", "jti", "iat"]}` in `auth_nz/jwks.py`.
  5. **Webhooks (`#20`):** Default tolerance to `300s` when `<= 0` in Go and Java webhook verifiers; add an optional `seenMsgIds` / replay-dedup helper interface and document `webhook-id` deduplication.
  6. **Go error sanitization (`#20`):** In `sdks/go/authnz.go`, return a generic `"Unauthorized"` message from `RequireAuth` instead of raw `err.Error()` (with optional `OnError` callback for structured logging).

#### C. Browser Client `fetch()` Origin Allowlist (`#19`)
- **Files:** [`sdks/client/src/client.ts`](../../sdks/client/src/client.ts), [`sdks/client/src/types.ts`](../../sdks/client/src/types.ts)
- **Changes:**
  1. Add `allowedOrigins?: string[]` to `AuthNZClientConfig` (defaulting to `[new URL(baseUrl).origin]`).
  2. In `client.fetch(input, init)`: resolve target URL against `baseUrl` (for relative paths) or parse absolute URL; if its `.origin` is NOT in the allowlist, call `this.fetchImpl(input, init)` directly without attaching `Authorization`, `X-CSRF-Token`, `credentials`, or performing a 401 refresh retry.

#### D. Native Bindings Hardening (`#21`, `#22`, `#23`, `#24`)
- **Files:** [`crates/authnz-core/src/token.rs`](../../crates/authnz-core/src/token.rs), [`crates/authnz-core/src/password.rs`](../../crates/authnz-core/src/password.rs), [`bindings/c/include/authnz.h`](../../bindings/c/include/authnz.h), [`bindings/c/src/lib.rs`](../../bindings/c/src/lib.rs), [`bindings/c/examples/smoke.c`](../../bindings/c/examples/smoke.c), [`bindings/node/src/lib.rs`](../../bindings/node/src/lib.rs), [`bindings/wasm/src/lib.rs`](../../bindings/wasm/src/lib.rs), [`bindings/python/src/lib.rs`](../../bindings/python/src/lib.rs), [`bindings/README.md`](../../bindings/README.md), [`auth_nz/_bridge.py`](../../auth_nz/_bridge.py)
- **Changes:**
  1. **#21 Access-token-only JWKS verification:** Add `verify_access_token_with_jwks(token, jwks, expected_iss, expected_aud)` in `authnz-core` enforcing `type == TokenType::Access` and `OKP`/`EdDSA` only. Wire `bindings/{c,node,wasm,python}` `verify_jwt_with_jwks` to use it (preserving a clearly named `verify_any_jwt_with_jwks` in core if generic verification is needed).
  2. **#22 C FFI non-truthy error convention:** Change boolean C FFI functions (`authnz_verify_password`, `authnz_verify_totp_code`, `authnz_verify_webhook`, `authnz_evaluate_access`) to return `1` ONLY on allow/valid and `0` on deny/invalid OR error, adding an optional `int32_t *out_error` parameter (populated with `AUTHNZ_OK = 0`, `AUTHNZ_ERR_NULL = 1`, `AUTHNZ_ERR_UTF8 = 2`, `AUTHNZ_ERR_INVALID_INPUT = 3`, `AUTHNZ_ERR_PANIC = 4` when non-NULL). Update `authnz.h` and `examples/smoke.c`.
  3. **#23 Non-blocking Node password hashing:** Add async `hashPasswordAsync` and `verifyPasswordAsync` using `napi::Task` / `AsyncTask` in `bindings/node/src/lib.rs` (keeping sync functions marked deprecated in JSDoc/README).
  4. **#24 Bindings polish:**
     - Wrap every `extern "C"` entry point in `std::panic::catch_unwind`.
     - Return distinct error reasons (`expired` vs `invalid`) in Node/WASM/PyO3 and via `out_error` in C.
     - Default WASM `verify_standard_webhook` tolerance to `300` when `<= 0` or `!tolerance_secs.is_finite()`.
     - Add `zeroize` to `authnz-core` for plaintext password/secret buffers where owned.
     - Document package-directory write permissions for `auth_nz/_bridge.py`.

---

### Wave 5 — TaskTracker Mail Relay, CORS, WebSocket & Config Hardening

**Findings:** `#27`, `#28`, `#29`

- **Files:** [`apps/tasktracker/task_router.py`](../../apps/tasktracker/task_router.py), [`apps/tasktracker/team_router.py`](../../apps/tasktracker/team_router.py), [`apps/tasktracker/main.py`](../../apps/tasktracker/main.py), [`apps/tasktracker/deps.py`](../../apps/tasktracker/deps.py), [`apps/tasktracker/websocket_router.py`](../../apps/tasktracker/websocket_router.py)
- **Changes:**
  1. **#27 Assignee validation & email rate limit:** Before dispatching assignment emails on `POST /tasks`, verify each assignee email belongs to a member of `ws_id` (via Auth N&Z `/workspaces/{id}/members`); reject non-member assignees (`400`) and enforce per-user outbound email rate limiting (e.g., 20 emails/min via Redis or bounded in-memory window).
  2. **#28 TaskTracker CORS:** Read `CORS_ALLOWED_ORIGINS` and optional `CORS_ORIGIN_REGEX` from env in `deps.py`; remove hard-coded `l4s3r-*.vercel.app` regex and production `localhost` defaults; replace `allow_methods=["*"]` / `allow_headers=["*"]` with explicit allowlists.
  3. **#29 WebSocket, SMTP & config hardening:**
     - WebSocket (`websocket_router.py`): check `Origin` header against `CORS_ALLOWED_ORIGINS`; disallow `?token=` query parameter in production (prefer cookies or `Sec-WebSocket-Protocol` / short-lived ticket); track `claims["exp"]` and close the socket when the token expires.
     - SMTP (`deps.py`): pass `context=ssl.create_default_context()` to `SMTP_SSL` and `starttls()`.
     - Fail startup in production if `TASKTRACKER_DATABASE_URL` / `DATABASE_URL` is unset (remove hard-coded `password123` fallback in production).
     - Never return raw exception text from `TaskTrackerMailer.dispatch_mime_email` to API callers; resolve actor display label cleanly when `email` claim is absent.

---

### Wave 6 — Server Defense-in-Depth & Low Findings

**Findings:** `#13`, **E6**

- **Files:** [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs), [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-core/src/password.rs`](../../crates/authnz-core/src/password.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/middleware.rs`](../../crates/authnz-server/src/middleware.rs), [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md), [`docs/SECURITY_REVIEW_2026-12-12.md`](../SECURITY_REVIEW_2026-12-12.md), [`.env.example`](../../.env.example), [`README.md`](../../README.md), [`.agents/skills/auth-nz/SKILL.md`](../../.agents/skills/auth-nz/SKILL.md)
- **Changes:**
  1. **Account enumeration & lockout DoS (`#13`, **E6**):**
     - Run dummy password hash verification for inactive users in both `login` and `forgot_password`.
     - Return uniform `"Invalid credentials provided."` without leaking lockout status or remaining attempts in unauthenticated responses (keep lockout/remaining metrics & audit logs server-side; throttle lockout increments per `(user, ip)` / IP rate limit to blunt targeted lockout DoS).
  2. **Argon2id default + bcrypt 72-byte guard (`#13`):**
     - Switch default `PASSWORD_HASH_ALGORITHM` from `bcrypt` to `argon2id` (transparent rehash on login migrates existing bcrypt accounts cleanly).
     - When `bcrypt` is selected, reject passwords exceeding 72 UTF-8 bytes with `400 Bad Request` instead of silently truncating.
  3. **Metrics cardinality & `X-Request-ID` (`#13`):**
     - Use Axum's `Option<MatchedPath>` template in `metrics_middleware` (`"<unmatched>"` fallback) so arbitrary URL paths cannot explode Prometheus label cardinality.
     - Validate incoming `X-Request-ID` (`<= 64` chars, ASCII `[A-Za-z0-9._-]`); generate a fresh UUID if invalid.
  4. **Role normalization & admin delegation ceiling (`#13`):**
     - Trim, lowercase, and validate role names against `policy.defined_roles()` in `admin_create_user` and `PATCH /admin/users/{id}`.
     - Enforce that `admin` callers can only assign roles strictly below `admin` (`developer`, `editor`, `viewer`); only `superadmin` may grant `admin` or `superadmin`.
  5. **Document `oauth_exchange` SPA PKCE model** (`#13`) and enforce non-empty `code_verifier` when called without a server-side OAuth state.
  6. **Documentation & checklist sync:** Check off `#1`–`#29` in `docs/SECURITY_REVIEW_2026-12-12.md` as each wave lands and keep `README.md`, `.env.example`, `docs/integration/language-agnostic.md`, and `.agents/skills/auth-nz/SKILL.md` synchronized.

---

## 3. Test Coverage & Verification Plan

Every wave adds dedicated **security regression tests** alongside running existing suites:

- **Wave 1 tests:**
  - Rust E2E + `contract/tests`: invite with `role="superadmin"` → `422`; invite existing user → unauthenticated accept rejected (`401`), authenticated wrong-email rejected (`403`), authenticated right-email succeeds without modifying password/global roles/`is_active`; new-user invite with `role="admin"` gets global `roles=["viewer"]`; `switch_workspace` keeps global `roles` unchanged and sets `workspace_role`; unknown `required_role` denied on server + all 7 SDKs; `forward_auth` unmatched route respects default-deny.
  - TaskTracker (`pytest apps/tasktracker/tests`): cross-tenant `PATCH`/`DELETE`/`POST` tasks blocked (`403`); `workspace_id` change ignored/rejected; cross-tenant `GET /team/members`, `POST /team/invite`, `DELETE /team/members/{email}` blocked (`403`).
- **Wave 2 tests:**
  - Rust E2E + `contract/tests`: OAuth auto-link denied by default; unverified provider email never auto-links and never sets `email_verified`; inactive user rejected on OAuth/SAML/`complete_mfa`; OAuth/SAML routes through MFA challenge (JSON + redirect); password reset & logout-all invalidate prior refresh AND access tokens via `tokens_valid_after`; concurrent refresh rotation (`tokio::join!`) allows exactly 1 winner and revokes family on the loser; concurrent MFA attempts respect cap of 5, TOTP replay in same step rejected, concurrent backup code double-spend allows only 1 winner, `disable_mfa` rejects unverified call; startup secret validation rejects missing/weak/shared keys outside dev/test.
- **Wave 3 tests:**
  - Rust E2E: spoofed `X-Forwarded-For` ignored when `TRUSTED_PROXY_HEADERS=false`, right-most untrusted hop picked when `true`; `resolve_target_origin` rejects `https://app.example.com.evil.net` and `https://app.example.com@evil.net`; cookie-auth `POST` without `X-CSRF-Token` returns `403`, with matching token succeeds, Bearer-auth succeeds without CSRF header; `sdks/client` sends `X-CSRF-Token`; `l4s3r-attacker.vercel.app` rejected by CORS; simulated Redis error fails closed on refresh.
- **Wave 4 tests:**
  - Server + all 7 SDK test suites (`pytest tests`, `node --test sdks/typescript/...`, `node --test sdks/client/...`, `go test`, `dotnet test`, `mvn test` / `javac`, PHP, Ruby): `iss`/`aud` mismatch rejected; rapid unknown `kid` requests trigger at most 1 JWKS HTTP fetch per cooldown window (single-flight verified); `sdks/client` `fetch("https://evil.example/api")` omits `Authorization` and `credentials`; non-HTTPS JWKS URL rejected except localhost; PyJWT rejects token without `exp`.
  - Bindings tests (`cargo test` in `bindings/c`, `bindings/node`, `bindings/wasm`, `bindings/python` + `smoke.c`): refresh token rejected by `verify_jwt_with_jwks`; C FFI returns `0` (falsy) with non-zero `out_error` on NULL/malformed input; Node async password hashing succeeds; WASM webhook tolerance `0` defaults to `300`.
- **Wave 5 & Wave 6 tests:**
  - TaskTracker: non-member assignee rejected on `POST /tasks`; rate limit triggers on excessive assignment mail; WS rejects foreign `Origin`, rejects `?token=` in prod, and disconnects on expiry; SMTP passes `ssl.SSLContext`.
  - Server: `login` / `forgot_password` return uniform errors; bcrypt rejects `>72`-byte password; `metrics` records template path (`/workspaces/{workspace_id}`); invalid `X-Request-ID` replaced; `admin` cannot create another `admin`.

**Standard verification gates per wave:**
```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check --manifest-path bindings/c/Cargo.toml
cargo check --manifest-path bindings/node/Cargo.toml
cargo check --manifest-path bindings/wasm/Cargo.toml
pytest -c contract/pytest.ini contract/tests -v
pytest tests -v
pytest apps/tasktracker/tests -v
node --test sdks/typescript/test/sdk.test.ts
node --test sdks/client/test/client.unit.test.ts
```

---

## 4. Tradeoffs & Decisions to Confirm Before Executing

1. **`forward_auth` default-deny (`#11`, Wave 1):** Recommend defaulting `FORWARD_AUTH_DEFAULT_DENY=true` in production (and `false` in `development` unless set) vs. defaulting `true` everywhere (which requires every proxied route to appear in `policies/routes.yaml`). Which default do you prefer?
2. **`refresh_tokens` workspace context (`#14`, Wave 1):** Recommend preserving `workspace_id` + fresh `workspace_role` across refreshes (after re-verifying active membership in DB) so users don't silently lose workspace context every 15 minutes. Confirm this matches your intent.
3. **`disable_mfa` re-auth (`E4`, Wave 2):** Adding a password/TOTP body requirement to `POST /auth/mfa/disable` is a minor API contract tightening (existing tests that call `POST /auth/mfa/disable` with an empty body will be updated to pass password or TOTP code). Confirm you want this included in Wave 2.
4. **C FFI breaking signature vs. additive v2 functions (`#22`, Wave 4):** Should we update `authnz_verify_password` / `authnz_verify_totp_code` / `authnz_verify_webhook` / `authnz_evaluate_access` in place (adding `int32_t *out_error` and returning `1`/`0`), or keep old signatures returning `0` on error and add `*_ex` variants with `out_error`? (In-place is cleaner since v2.1 hasn't frozen a C ABI yet.)
5. **Execution cadence:** Should we proceed wave-by-wave (implement + test + commit/review Wave 1 before starting Wave 2), or batch Waves 1 & 2 together?
