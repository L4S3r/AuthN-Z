# Security Review — 2026-12-12

Scope: Rust server (`crates/authnz-server`, `crates/authnz-core`, `crates/authnz-store`) — tokens, passwords,
login/refresh, MFA, OAuth/OIDC/SAML, workspaces, admin authorization.

Not covered: SDKs (`sdks/`), bindings (`bindings/`), `apps/tasktracker`, Python `auth_nz/` package.
Test suite was not run as part of this review.

**Strengths observed:** EdDSA/JWKS signing, Argon2id/bcrypt hashing, constant-time TOTP and backup-code
comparison, XXE-immune and XSW-hardened SAML verification, PKCE on OAuth flows, hashed one-time tokens.

Line numbers refer to commit `3460bc1` (master at time of review).

---

## Checklist

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | 🔴 Critical | Workspace invite → privilege escalation & account takeover | ☐ |
| 2 | 🔴 Critical | OAuth/SSO auto-link by unverified email; SSO bypasses MFA and `is_active` | ☐ |
| 3 | 🟠 High | Password reset / logout-all don't revoke refresh tokens | ☐ |
| 4 | 🟠 High | Refresh-token rotation race (check-then-revoke) | ☐ |
| 5 | 🟠 High | MFA attempt counter non-atomic; no rate limit; backup-code double spend | ☐ |
| 6 | 🟠 High | Hard-coded default JWT secret (also used as KEK) | ☐ |
| 7 | 🟡 Medium | Client IP trusts `X-Forwarded-For` unconditionally | ☐ |
| 8 | 🟡 Medium | Open redirect via `starts_with` origin check | ☐ |
| 9 | 🟡 Medium | CSRF token issued but never validated | ☐ |
| 10 | 🟡 Medium | Hard-coded credentialed CORS regex for `l4s3r-*.vercel.app` | ☐ |
| 11 | 🟡 Medium | Unknown required role passes `has_role`; `forward_auth` default-allow | ☐ |
| 12 | 🟡 Medium | Revocation checks fail open on Redis errors | ☐ |
| 13 | 🔵 Low | Assorted (enumeration, `iss`/`aud`, bcrypt default, metrics cardinality, admin→admin) | ☐ |

---

## 🔴 1. Workspace invite → privilege escalation & account takeover

**Files**
- `crates/authnz-server/src/routes/workspaces.rs:115` — `create_workspace`: any authenticated user creates a workspace and becomes its `admin`.
- `crates/authnz-server/src/routes/workspaces.rs:62-69` — `WorkspaceInviteRequest.role` is an unvalidated `String` (no allowlist; DB column is plain `VARCHAR(50)`).
- `crates/authnz-server/src/routes/workspaces.rs:383` — `invite_member` returns `invite_url` (containing the raw invite token) to the inviter.
- `crates/authnz-server/src/routes/workspaces.rs:416` — `accept_invite` is unauthenticated. For an existing user with the invited email it:
  - overwrites `hashed_password` (line ~463),
  - pushes `invite.role` into the user's **global** `roles` (line ~449),
  - sets `is_active = true`.

**Attack**
1. Register any account → create a workspace (you are `admin`).
2. Invite your own email with `"role": "superadmin"` → read token from `invite_url` → accept → global superadmin.
3. Or invite a victim's email → accept with the returned token → victim's password is now yours.
4. Also reactivates deactivated accounts.

**Fix**
- Validate invite role against `admin | editor | viewer` (same as `update_member_role`).
- Do not return the token/URL to the inviter (email only), or at least not in production.
- For an existing user: require the caller to be authenticated as that email; never modify their password.
- Keep workspace roles in `workspace_members` only — never append them to `users.roles`.
- Do not flip `is_active` from an invite.

---

## 🔴 2. OAuth/SSO auto-link by unverified email; SSO bypasses MFA and `is_active`

**Files**
- `crates/authnz-server/src/config.rs:306` — `OAUTH_AUTO_LINK_BY_EMAIL` defaults to `true`.
- `crates/authnz-server/src/routes/oauth.rs:785` — `provision_and_issue` falls back to matching existing users by email with no `email_verified` check.
- `crates/authnz-server/src/routes/oauth.rs:565` — Microsoft profile uses `mail` / `userPrincipalName` (attacker-controllable in multi-tenant setups — "nOAuth").
- Generic OIDC providers: merged claims never check `email_verified`.
- `provision_and_issue` (used by OAuth callback, `/exchange`, and SAML at `routes/saml.rs:308`) mints tokens directly:
  - no MFA challenge (unlike `issue_login_or_mfa_response`),
  - no `is_active` check on existing users.

**Fix**
- Default `OAUTH_AUTO_LINK_BY_EMAIL=false`.
- When linking by email, require `email_verified == true` from the provider (Google/OIDC claim; GitHub verified-primary only; Microsoft: don't trust `mail`/UPN — use `xms_edov` or require explicit linking).
- Route SSO logins through `issue_login_or_mfa_response` (or a shared helper) so MFA/trusted-device logic applies.
- Reject inactive users before issuing tokens.

---

## 🟠 3. Password reset / logout-all don't revoke refresh tokens

**Files**
- `crates/authnz-server/src/routes/auth.rs:1017` — `reset_password`
- `crates/authnz-server/src/routes/auth.rs:895` — `logout` (`logout_all_devices`)

Both call `delete_all_user_sessions`, but cache sessions are unrelated to JWTs. Refresh only checks revoked `jti` and revoked `family_id`, so existing refresh tokens keep working for the full refresh lifetime after a password reset. Plain `logout` also revokes only the access-token `jti`, not the refresh token.

**Fix**
- Store a per-user `tokens_valid_after` (or `token_version`) timestamp; bump it on password reset / logout-all / role change / deactivation.
- Check it in `refresh_tokens` and `AuthPrincipal::from_headers` (`iat < tokens_valid_after` → reject).
- On single logout, also revoke the presented refresh token / its family.

---

## 🟠 4. Refresh-token rotation race

**Files**
- `crates/authnz-server/src/routes/auth.rs:792` — `is_token_revoked(&claims.jti)`
- `crates/authnz-server/src/routes/auth.rs:854` — `revoke_token(&claims.jti, …)`

Check and revoke are separate operations, so two concurrent refreshes with the same token both succeed, forking the family and defeating reuse detection.

**Fix**
- Add an atomic `consume_jti` in `cache.rs` (Redis `SET key 1 NX EX ttl`; in-memory: check-and-insert under one write lock). Treat "already present" as reuse.

---

## 🟠 5. MFA attempt counter non-atomic; no rate limit; backup-code double spend

**Files**
- `crates/authnz-server/src/routes/mfa.rs:228` — `complete_mfa`
- `crates/authnz-server/src/routes/mfa.rs:315-330` — read `attempts`, +1, write back.

Issues
- Parallel requests bypass the 5-attempt limit (read-modify-write race).
- No `check_rate_limit` on `/mfa/complete`.
- Backup code consumption is read → verify → write; two parallel requests can use the same code.
- Challenge consumed only after success → parallel success yields multiple token pairs.
- No TOTP replay protection (same code reusable within ±1 window).

**Fix**
- Atomic attempt counter (Redis `INCR` on `mfa_attempts:<challenge_id>`).
- Per-user and per-IP rate limits on `/mfa/complete`.
- Consume the challenge atomically before issuing tokens.
- Store last accepted TOTP step per user and reject `step <= last_step`.
- Conditional DB update for backup codes (compare-and-swap on the stored array, or a separate table with `DELETE … RETURNING`).

---

## 🟠 6. Hard-coded default JWT secret

**Files**
- `crates/authnz-server/src/config.rs:116-119` — falls back to `"dev_ephemeral_jwt_secret_key_change_in_production_32b"`.
- `crates/authnz-server/src/config.rs:131-134` — `AUTHNZ_KEY_ENCRYPTION_KEY` defaults to the JWT secret (so encrypted SSO client secrets share the same weak key).
- HS256 is the default (`JWT_USE_ED25519=false`); `JWT_LEGACY_HS256_ACCEPT_UNTIL` unset ⇒ HS256 accepted forever.

**Fix**
- Fail startup if `JWT_SECRET_KEY` is unset/short unless an explicit dev flag is set.
- Require a separate KEK.
- Consider defaulting to Ed25519.

---

## 🟡 7. Client IP trusts `X-Forwarded-For` unconditionally

`crates/authnz-server/src/extractors.rs:161` — `client_ip_from_headers` ignores `config.trusted_proxy_headers`.

Impact: all per-IP rate limits (login, forgot/reset password, magic link, OTP) are bypassable; audit IPs spoofable; in-memory rate-limit map (`cache.rs` ~435) can grow unbounded since only expired entries are pruned.

**Fix:** use the socket peer address (`ConnectInfo`) unless `trusted_proxy_headers`; when trusted, take the right-most untrusted hop. Cap the in-memory map.

---

## 🟡 8. Open redirect via `starts_with`

`crates/authnz-server/src/routes/oauth.rs:91` — `resolve_target_origin` accepts any candidate that `starts_with` an allowed origin, e.g. `https://app.example.com.evil.net`. Used by OAuth and SAML (`routes/saml.rs:114`).

**Fix:** parse as URL and compare exact origin (scheme + host + port).

---

## 🟡 9. CSRF token issued but never validated

`crates/authnz-server/src/cookies.rs` (~line 88) sets `csrf_token`; `x-csrf-token` is only allowed in CORS (`middleware.rs`) and never checked. Cookie auth relies only on `SameSite=Lax`, which doesn't stop same-site (sibling subdomain) attacks.

**Fix:** double-submit check (cookie vs `X-CSRF-Token` header) on state-changing requests authenticated via cookie (not Bearer).

---

## 🟡 10. Hard-coded credentialed CORS regex

`crates/authnz-server/src/middleware.rs:54` — `^https://(([a-zA-Z0-9_-]+\.)*l4s3r\.site|l4s3r-[a-zA-Z0-9_-]+\.vercel\.app)$` with `allow_credentials(true)`. Anyone can create a Vercel project named `l4s3r-<anything>`.

**Fix:** move to config (`CORS_ORIGIN_REGEX`, empty by default); drop the `vercel.app` wildcard or scope to team-specific preview domains.

---

## 🟡 11. Unknown required role passes; `forward_auth` default-allow

- `crates/authnz-core/src/policy.rs:167` — `has_role`: unknown `required_role` → level 0 → every caller passes. A typo in `policies/rules.json` silently opens a route.
- `crates/authnz-server/src/routes/interop.rs:514` — `forward_auth` allows any authenticated user when no route rule matches.

**Fix:** unknown required role ⇒ deny (and validate rules at load time). Make default-deny configurable for `forward_auth`.

---

## 🟡 12. Revocation fails open on Redis errors

`crates/authnz-store/src/cache.rs:248-271` — `revoke_token` / `revoke_family` silently drop the write on Redis errors; `is_token_revoked` returns `false` on error (and the in-memory fallback never received the write).

**Fix:** on Redis error, also write to memory and/or treat check errors as revoked (fail closed) for refresh; emit a metric/alert.

---

## 🔵 13. Low / nits

- **Enumeration** (`routes/auth.rs` `login`): inactive users return before the password hash (timing difference); "account locked" response confirms existence. Per-account lockout allows targeted lockout DoS.
- **No `iss`/`aud` in own JWTs** (`authnz-core/src/token.rs`); `validate_aud = false`. Add and validate them.
- **bcrypt default** (`authnz-core/src/password.rs`) silently truncates at 72 bytes; prefer Argon2id default or reject >72-byte passwords under bcrypt.
- **Metrics cardinality** (`middleware.rs` `metrics_middleware`): raw path label — use matched route template.
- **`X-Request-ID`** propagated without length/charset limit.
- **Admin → admin** (`routes/auth.rs` `admin_create_user`): `admin` can grant `admin`; confirm intended. Roles not normalized (trim/lowercase) before storing.
- **`oauth_exchange`** (`routes/oauth.rs` ~1090): no server-side `state`/nonce binding (client PKCE flow) — acceptable only if documented as SPA flow.

---

## Suggested order of work

1. #1 invite flow (smallest change, biggest impact).
2. #2 OAuth auto-link + MFA/is_active on SSO.
3. #3 + #4 token revocation model (`tokens_valid_after` + atomic jti consume).
4. #5 MFA hardening.
5. #6 startup secret guards.
6. #7–#12, then #13.

Add regression tests for each (contract tests in `contract/tests/` cover HTTP behavior).
