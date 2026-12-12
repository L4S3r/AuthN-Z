# Security Review — 2026-12-12

Scope: Rust server (`crates/authnz-server`, `crates/authnz-core`, `crates/authnz-store`) — tokens, passwords,
login/refresh, MFA, OAuth/OIDC/SAML, workspaces, admin authorization.

SDKs, native bindings and `apps/tasktracker` are covered in Parts 2–4 below.
Not covered: `sdks/client/src/webauthn.ts` and React/Vue bindings (skimmed only), the admin UI HTML,
CI/publish workflows. Test suite was not run as part of this review.

**Strengths observed:** EdDSA/JWKS signing, Argon2id/bcrypt hashing, constant-time TOTP and backup-code
comparison, XXE-immune and XSW-hardened SAML verification, PKCE on OAuth flows, hashed one-time tokens.

Line numbers refer to commit `3460bc1` (master at time of review).

---

## Checklist

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | 🔴 Critical | Workspace invite → privilege escalation & account takeover | ☑ |
| 2 | 🔴 Critical | OAuth/SSO auto-link by unverified email; SSO bypasses MFA and `is_active` | ☑ |
| 3 | 🟠 High | Password reset / logout-all don't revoke refresh tokens | ☑ |
| 4 | 🟠 High | Refresh-token rotation race (check-then-revoke) | ☑ |
| 5 | 🟠 High | MFA attempt counter non-atomic; no rate limit; backup-code double spend | ☑ |
| 6 | 🟠 High | Hard-coded default JWT secret (also used as KEK) | ☑ |
| 7 | 🟡 Medium | Client IP trusts `X-Forwarded-For` unconditionally | ☑ |
| 8 | 🟡 Medium | Open redirect via `starts_with` origin check | ☑ |
| 9 | 🟡 Medium | CSRF token issued but never validated | ☑ |
| 10 | 🟡 Medium | Hard-coded credentialed CORS regex for `l4s3r-*.vercel.app` | ☑ |
| 11 | 🟡 Medium | Unknown required role passes `has_role`; `forward_auth` default-allow | ☑ |
| 12 | 🟡 Medium | Revocation checks fail open on Redis errors | ☑ |
| 13 | 🔵 Low | Assorted (enumeration, `iss`/`aud`, bcrypt default, metrics cardinality, admin→admin) | ☑ |
| 14 | 🔴 Critical | SDKs: workspace role written into `roles` claim → workspace admin = global admin in every SDK guard | ☑ |
| 15 | 🟠 High | SDKs: unknown required role passes `hasRole` in all 7 SDKs; hierarchy hard-coded | ☑ |
| 16 | 🟡 Medium | SDKs: unknown `kid` forces a JWKS refetch on every request (no throttle) | ☑ |
| 17 | 🟡 Medium | SDKs accept only EdDSA but server defaults to HS256 → SDKs unusable by default | ☑ |
| 18 | 🟡 Medium | SDKs: no revocation visibility, no `iss`/`aud` → tokens portable across services | ☑ |
| 19 | 🟡 Medium | Client SDK `fetch()` sends Bearer token + credentials to any absolute URL | ☑ |
| 20 | 🔵 Low | SDKs: assorted (JWKS over http, PyJWT `exp` not required, webhook replay, error leakage) | ☑ |
| 21 | 🟡 Medium | Bindings: `verify_jwt_with_jwks` accepts refresh tokens (no `type` check) | ☑ |
| 22 | 🟡 Medium | C FFI: error code `-1` is truthy → `if (authnz_evaluate_access(...))` allows on error | ☑ |
| 23 | 🔵 Low | Node binding hashes passwords synchronously on the event loop | ☑ |
| 24 | 🔵 Low | Bindings: assorted (error collapsing, WASM tolerance 0, panics, zeroization) | ☑ |
| 25 | 🔴 Critical | Tasktracker: cross-tenant task update/delete/create; tasks can be moved between workspaces | ☑ |
| 26 | 🟠 High | Tasktracker: team directory is global — any user lists every member across tenants | ☑ |
| 27 | 🟡 Medium | Tasktracker: assignment emails to arbitrary addresses (phishing relay) | ☑ |
| 28 | 🟡 Medium | Tasktracker: same hard-coded credentialed CORS regex, `allow_headers=*` | ☑ |
| 29 | 🔵 Low | Tasktracker: assorted (WS token in URL, no WS Origin check / expiry, SMTP TLS context, default DSN) | ☑ |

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

# Part 2 — SDKs

Scope: server-side verifiers/middleware in `sdks/typescript`, `sdks/go`, `sdks/java`, `sdks/dotnet`,
`sdks/php`, `sdks/ruby`, Python `auth_nz/`, and the browser client `sdks/client`.
Not covered: native bindings (`bindings/c`, `bindings/node`, `bindings/wasm`, `bindings/python`) —
FFI memory safety still needs its own pass; `sdks/client/src/webauthn.ts` and the React/Vue bindings were only skimmed.

**Strengths observed:** every verifier pins `alg == "EdDSA"` (no alg-confusion / `none`), only accepts
`OKP`/`Ed25519` keys (except TS, see #20), enforces `type == "access"` and `exp`; webhook verifiers use
constant-time comparison with a 300 s default tolerance; the browser client defaults to in-memory
storage and cookie mode, with `localStorage` strictly opt-in.

## 🔴 14. Workspace role written into `roles` → workspace admin is global admin in every SDK

**Files**
- `crates/authnz-server/src/routes/workspaces.rs:~703-720` — `switch_workspace` mints tokens with
  `roles: [workspace_role]` (plus `workspace_id` / `workspace_role`).
- Every SDK guard authorizes on the `roles` claim with a global hierarchy:
  `sdks/go/authnz.go:318`, `sdks/typescript/src/middleware.ts:38`, `auth_nz/guards.py:52`,
  `sdks/php/src/Claims.php:31`, `sdks/ruby/lib/authnz/claims.rb:14`,
  `sdks/java/src/main/java/dev/authnz/AuthNZClaims.java:25`, `sdks/dotnet/src/L4s3r.AuthNZ/AuthNZClaims.cs:41`.
- .NET also maps `roles` into `ClaimTypes.Role` (`AuthNZMiddleware.cs:67`), so `[Authorize(Roles = "admin")]` is affected too.

**Attack:** register → create workspace (you're its `admin`) → `POST /workspaces/switch` → access token with
`roles: ["admin"]` → passes `requiredRole: "admin"` on any SDK-protected service.
(Independent of #1 — this works even after the invite flow is fixed.)

**Fix**
- Server: keep `roles` = global roles only; put workspace membership solely in `workspace_id` / `workspace_role`.
- SDKs: add a separate `requireWorkspaceRole(workspaceId, role)` guard that reads `workspace_role` and
  checks `workspace_id` matches the resource's workspace.

## 🟠 15. Unknown required role passes in all SDK role checks

Same logic as server finding #11, copied into all 7 SDKs (files listed in #14):
`reqLevel = LEVELS[required] ?? 0` and `LEVELS[userRole] ?? 0 >= reqLevel` → a typo such as
`requiredRole: "admn"` allows **every** authenticated user (even ones with no known role).
The hierarchy is also hard-coded per SDK and can drift from `policies/rules.json`.

**Fix:** unknown required role ⇒ throw at middleware construction (fail fast) or deny; unknown user roles ⇒ no level.
Consider publishing the hierarchy from the server (e.g. in JWKS/openid-configuration metadata) or using `/authz/check`.

## 🟡 16. Unknown `kid` forces a JWKS refetch on every request

All verifiers refresh when the token's `kid` isn't cached (`jwks.ts:51`, `JwksVerifier.php:175`,
`jwks_verifier.rb:286`, `authnz.go:111`, `JwksVerifier.java:103`, `JwksVerifier.cs:67`, `auth_nz/jwks.py:49`).
This runs *before* signature verification, so an attacker sending tokens with random `kid`s turns every
request into an outbound fetch to the auth server (amplification / self-DoS). Go and TS also have no
single-flight, so concurrent misses fan out.

**Fix:** minimum interval between forced refreshes (e.g. 30–60 s) plus single-flight; negative-cache unknown kids.

## 🟡 17. SDKs only accept EdDSA, server defaults to HS256

`JWT_USE_ED25519` defaults to `false` (`crates/authnz-server/src/config.rs:120`), so the default JWKS is
empty and every SDK rejects every token. Operators are likely to "fix" this by disabling verification or
falling back to introspection without auth.

**Fix:** default to Ed25519 (also resolves part of #6); document `JWT_USE_ED25519=true` as required for SDKs.

## 🟡 18. No revocation visibility; no `iss`/`aud`

- Stateless verification can't see logout, deactivation, password reset or role changes; a revoked access
  token stays valid in SDK-protected services for its full lifetime (15 min default,
  `config.rs:221`), and roles in the token are a snapshot.
- No SDK checks `iss`/`aud` (and the server doesn't set them — see #13), so a token issued for service A
  is accepted by service B on the same auth server.

**Fix:** add `iss`/`aud` server-side and an `audience` option in every verifier; offer an opt-in
"introspect" mode (Go `Client.Introspect` already exists) for high-sensitivity routes; document the trade-off.

## 🟡 19. Browser client `fetch()` leaks the token to any URL

`sdks/client/src/client.ts:1122` — the authenticated `fetch` wrapper attaches `Authorization: Bearer …`
and `credentials: "include"` to **any** input, including absolute third-party URLs, and triggers a token
refresh on a 401 from those hosts.

**Fix:** only attach auth for the configured `baseUrl` origin plus an explicit `allowedOrigins` list;
pass other URLs through untouched.

## 🔵 20. SDK low / nits

- **JWKS over plain HTTP** is allowed by every verifier (base URL not checked for `https`); PHP
  `file_get_contents` also follows redirects. Require https except for localhost.
- **TS** `createPublicKey` accepts any `kty` from the JWKS (`jwks.ts:43`); filter to `OKP`/`Ed25519` like other SDKs.
- **Python** PyJWT fallback (`auth_nz/jwks.py:69`) doesn't pass `options={"require": ["exp", "sub", "jti"]}` —
  a token without `exp` would never expire (the Rust path does require it).
- **Webhooks:** no `webhook-id` de-duplication, so a captured webhook can be replayed within the
  5-minute window; Go and Java have no default tolerance (passing `0` disables the timestamp check).
- **Go** `RequireAuth` returns raw verifier error text (`err.Error()`) to clients (`authnz.go:362`).

---

# Part 3 — Native bindings

Scope: `bindings/c` (C FFI), `bindings/node` (napi-rs), `bindings/wasm` (wasm-bindgen), `bindings/python` (PyO3)
and the Python loader `auth_nz/_bridge.py`.

**Strengths observed:** C FFI NULL-checks every pointer and validates UTF-8; only `CString::into_raw`/`from_raw`
pairs cross the boundary; WASM is `#![forbid(unsafe_code)]`; PyO3 releases the GIL (`py.detach`) for
hashing/verification; no compiled binaries are committed (`*.pyd`, `target/` are git-ignored).

## 🟡 21. `verify_jwt_with_jwks` accepts refresh tokens

`authnz-core::token::verify_token_with_jwks` (`crates/authnz-core/src/token.rs:267`) checks signature and `exp`
but not `type`. It is exported unchanged by `bindings/c/src/lib.rs:93`, `bindings/node/src/lib.rs:39`,
`bindings/wasm/src/lib.rs:146` and `bindings/python/src/lib.rs:131`. Only the Python wrapper
(`auth_nz/jwks.py:71`) adds the `type == "access"` check — C, Node and WASM callers accept a 7-day refresh
token as an access token. It also accepts `RSA/RS256` JWKs although every SDK is EdDSA-only.

**Fix:** add `verify_access_token_with_jwks` in core that enforces `type == "access"` (and optional `aud`/`iss`)
and expose that from all bindings; keep the generic function under an explicit name if still needed.

## 🟡 22. C FFI: error code `-1` is truthy

`authnz_verify_password`, `authnz_verify_totp_code`, `authnz_verify_webhook` and `authnz_evaluate_access`
return `1`/`0`/`-1` (`bindings/c/include/authnz.h:28-73`). In C, `-1` is true, so the natural
`if (authnz_evaluate_access(...))` or `if (authnz_verify_password(pw, hash))` **allows** on a NULL pointer,
invalid UTF-8 or malformed policy/subject JSON.

**Fix:** return `0` for every non-success case and report errors via a separate out-parameter
(e.g. `int32_t *err`), or return distinct named constants (`AUTHNZ_ALLOW = 1`, `AUTHNZ_DENY = 0`,
`AUTHNZ_ERR = 2`) with a header warning; update `examples/smoke.c` to show the safe pattern.

## 🔵 23. Node binding hashes passwords on the event loop

`bindings/node/src/lib.rs:19,33` — `hash_password` / `verify_password` are synchronous `#[napi]` functions.
Argon2id at the default 64 MiB / t=3 blocks the Node event loop for every login, so a handful of
concurrent login attempts stalls the whole service. **Fix:** expose async variants via `napi::Task` /
`AsyncTask` (the PyO3 binding already releases the GIL).

## 🔵 24. Bindings — low / nits

- C/Node/WASM collapse every verification error into `NULL`/a generic error, so callers can't tell "expired"
  from "invalid" (matters for refresh UX, not security).
- WASM `verify_standard_webhook` (`bindings/wasm/src/lib.rs:157`): `tolerance_secs = 0` (or `NaN`) silently
  disables the replay window; default it to 300 when ≤ 0.
- C FFI has no `catch_unwind`; since Rust 1.81 a panic across `extern "C"` aborts the process. No reachable
  panics were found, but wrap entry points to return an error instead of aborting the host.
- Plaintext passwords/secrets passed across the boundary are not zeroized (`zeroize` crate) — defense-in-depth only.
- `auth_nz/_bridge.py` loads any `_core*.{pyd,so}` found next to the package; fine for wheels, but document
  that the package directory must not be writable by untrusted users.

---

# Part 4 — `apps/tasktracker`

Scope: `apps/tasktracker/*.py` (FastAPI service that consumes the Python SDK).

**Strengths observed:** `GET /tasks`, `GET /tasks/{id}` and the WebSocket endpoint verify workspace
membership via the auth server; notifications are scoped to `user_id`; email HTML is escaped
(`emails.py`); `ILIKE` wildcards are escaped in `repository.py:133-141`; docs/OpenAPI are disabled in production.

## 🔴 25. Cross-tenant task update / delete / create

**Files**
- `apps/tasktracker/task_router.py:154` `update_task` — checks only the global `editor` role, **no workspace
  membership check**, so any editor can edit any task in any tenant.
- `apps/tasktracker/schemas.py:41` — `TaskUpdateRequest.workspace_id` is writable, so a task can be **moved**
  into another workspace (or pulled out of one).
- `apps/tasktracker/task_router.py:175` `delete_task` — global `admin` role only, no membership check.
- `apps/tasktracker/task_router.py:113-125` `create_task` — `workspace_id` comes from the request body and is
  allowed if `check_permission(...)` passes **or** the caller has global `editor`, regardless of membership.

Combined with #14 (workspace admin → `roles: ["admin"]`), **any registered user** can delete or rewrite every
task in every tenant.

**Fix**
- Factor the membership check from `get_task` into a dependency (`require_workspace_member(ws_id, min_role)`)
  and apply it to create/update/delete using the *task's* `workspace_id`, and on update also the target one.
- Remove `workspace_id` from `TaskUpdateRequest` (or require membership in both workspaces).
- Use `workspace_role` for the role check, not global `roles`.

## 🟠 26. Team directory is global

`apps/tasktracker/team_router.py:17` — `GET /team/members` returns every team member (names, emails, roles)
to any caller with `viewer`, across all tenants. `POST /team/invite` and `DELETE /team/members/{email}` are
gated only by the global `admin` role (reachable via #14), and `invite_url` with the token is returned to the inviter.

**Fix:** scope team members by `workspace_id`; gate by workspace role; stop returning invite tokens.

## 🟡 27. Assignment emails to arbitrary addresses

`apps/tasktracker/task_router.py:132-145` — on task creation, an email is sent to every `assignees[].email`
with attacker-controlled title/description, from your sending domain, with no check that the assignee is a
workspace member and no rate limit. That's a phishing/spam relay.

**Fix:** only allow assignees who are members of the workspace; rate-limit outbound mail per user.

## 🟡 28. Hard-coded credentialed CORS regex

`apps/tasktracker/main.py:230` repeats the server's `l4s3r-*.vercel.app` regex (#10) with
`allow_credentials=True`, `allow_methods=["*"]`, `allow_headers=["*"]`; origins are hard-coded in
`deps.py:53-60` including `http://localhost:*` in production. **Fix:** load origins from env; drop
the Vercel wildcard and localhost entries in production.

## 🔵 29. Tasktracker — low / nits

- **WebSocket** (`websocket_router.py:211-245`): token accepted in the query string (ends up in proxy/access
  logs); cookie auth with no `Origin` check (cross-site WebSocket hijacking from same-site subdomains);
  connections are never re-validated, so they outlive token expiry, logout and membership removal.
- **SMTP** (`deps.py:153-156`): `starttls()` / `SMTP_SSL` are called without an explicit
  `ssl.create_default_context()` — pass one so the server certificate is verified and SMTP credentials
  can't be intercepted.
- **Default DSN** with password `password123` hard-coded (`deps.py:42`); fail if unset in production.
- **`email` claim** doesn't exist in Auth N&Z access tokens, so `created_by` / `invited_by` always fall back
  to the user id (`task_router.py:129`, `team_router.py:41`).
- **Mailer** returns raw exception text in its result dict (`deps.py:165`); make sure it never reaches responses.
- `has_role` in `deps.py:101` duplicates the SDK's unknown-role-passes logic (#15).

---

# Part 5 — Re-verification of the remediation (uncommitted working tree)

The working tree on `docs/security-review` contains an uncommitted remediation (100 files, plan in
`docs/plans/2026-12-12-security-remediation.md`, migration `0006_security_hardening.sql`) and all 29
checklist boxes above were ticked. This pass spot-checked the fixes against the code rather than the ticks.

## Verified in code

| # | Result | Evidence |
|---|--------|----------|
| 1 | ✅ Fixed | Invite role allowlisted; existing users must be signed in as the invited email; no password overwrite, no global role append, no `is_active` flip; token no longer returned (`workspaces.rs` `invite_member` / `accept_invite`). |
| 2 | ✅ Fixed (see N1) | Auto-link off by default and requires provider `email_verified`; Microsoft only trusts `xms_edov`; SSO goes through `evaluate_login_or_mfa`; inactive users rejected (`oauth.rs`, `saml.rs`). |
| 3 | ✅ Fixed | `tokens_valid_after` + `token_version` (`tv` claim) enforced in `AuthPrincipal`, refresh and introspection; bumped on reset, logout-all, admin update. |
| 4 | ✅ Fixed | `try_consume_jti` uses Redis `SET NX EX` / single write lock; fails closed on Redis error. |
| 5 | ✅ Fixed | Rate limits on `/auth/mfa/complete`, atomic `INCR` attempt counter, challenge consumed before issuing, TOTP step monotonic (`mfa_last_totp_step`), backup codes moved to `user_mfa_backup_codes`. |
| 6 | ⚠️ Partial (see N2) | Startup guard rejects missing/short/placeholder secrets and defaults to Ed25519 — but `docker-compose.yml`'s defaults pass the guard. |
| 9 | ✅ Fixed | Double-submit CSRF middleware for cookie-authenticated mutating requests (`middleware.rs`). |
| 11, 15 | ✅ Fixed | Unknown required/caller role ⇒ `false` in core `has_role` and in the Go/TS/Python SDKs checked. |
| 14 | ✅ Fixed | `switch_workspace` keeps `roles` = global roles; workspace role only in `workspace_role`. |
| 19 | ✅ Fixed | Client `fetch()` attaches auth only for `allowedOrigins` (defaults to `baseUrl` origin). |
| 21 | ✅ Fixed | Bindings call `verify_access_token_with_jwks` (type, `iss`, `aud`). |
| 22 | ✅ Fixed (see N3) | C functions return `1` only on success; errors via `out_error`. |
| 25 | ✅ Fixed | `require_workspace_member` on create/update/delete; `workspace_id` ignored on update; server workspace list filters `status = 'active'`. |

Not individually re-checked: #7, #8, #10, #12, #13, #16–#18, #20, #23, #24, #26–#29.
`cargo test --workspace` passes (exit 0). SDK test suites in other languages were not run.

## New findings from this pass

### 🟡 N1. OAuth pre-account hijack with unverified provider email
`crates/authnz-server/src/routes/oauth.rs` (`provision_and_issue`, new-user branch ~L940–1015): when no local
account exists, a **new account is created with the provider's email even if `email_verified` is false**
(only `mark_user_email_verified` is skipped). An attacker using an IdP that lets them claim
`victim@corp.com` (e.g. a Microsoft tenant UPN) pre-creates that account and keeps the identity link.
When the victim later recovers the account by password reset, the attacker can still sign in via the IdP.
`REQUIRE_EMAIL_VERIFICATION` defaults to `false`, so the account is fully usable.

**Fix:** refuse to create an account from an unverified provider email (or create it with a placeholder
email until verified), and on password reset / email verification remove identity links created
before the email was verified.

### 🟡 N2. `docker-compose.yml` defaults pass the new secret guard
`docker-compose.yml:33-34` sets `JWT_SECRET_KEY` to a public 64-hex value and `AUTHNZ_KEY_ENCRYPTION_KEY`
to `change_me_in_production_32_byte_key`. `is_known_weak_secret` (`config.rs:461`) checks `changeme` and
`change_in_production` but not `change_me_in_production`, and the value is ≥ 32 bytes, so with the Postgres
store the server starts with a publicly known KEK (encrypting signing keys and SSO client secrets).

**Fix:** use `${AUTHNZ_KEY_ENCRYPTION_KEY:?must be set}` (no default) in compose; extend the weak list
(`change_me`, `change-me`, the committed hex value) or better, reject any value found in the repo.

### 🟡 N3. C ABI break without a version bump
Every boolean C function gained a trailing `int32_t *out_error` parameter. A host compiled against the
2.1.0 header that loads the new library passes no 6th argument; the callee reads a garbage pointer and
may **write through it** (memory corruption). Ship the new signatures under new symbol names
(e.g. `authnz_verify_password_v2`) and keep the old symbols as fail-closed wrappers, or bump the
major version / soname and say so in the changelog.

### 🔵 N4. Fail-closed defaults depend on `ENVIRONMENT=production`
`REVOCATION_FAIL_CLOSED` and `FORWARD_AUTH_DEFAULT_DENY` default to `is_prod`, and `ENVIRONMENT` defaults
to `development` (which also auto-runs migrations). A production deploy that forgets `ENVIRONMENT` silently
gets fail-open revocation and default-allow forward auth. Log a loud startup warning when Postgres is used
with a non-production environment, or default these to `true` everywhere.

### 🔵 N5. Swagger UI loads unpinned CDN scripts on the auth origin
`routes/interop.rs:1038-1066` serves `/docs` in every environment, loading `swagger-ui-dist@5` from unpkg
without Subresource Integrity. The `csrf_token` cookie is intentionally JS-readable, so a compromised CDN
script running on the auth origin can perform cookie-authenticated actions for any admin who opens `/docs`.
Pin a version with `integrity=` hashes, add a CSP, or disable `/docs` in production.

### 🔵 N6. No SSRF guard on admin-configured outbound URLs
Webhook endpoints, the sync `oauth.provision` hook and dynamic OIDC discovery/JWKS URLs are fetched without
blocking private/link-local ranges (e.g. `169.254.169.254`). Superadmin-only, but worth restricting.

### 🔵 N7. Migration and legacy-code edge cases
- `ensure_legacy_backup_codes_migrated` (`routes/mfa.rs:304`) is count-then-replace; two concurrent first
  uses of legacy backup codes can re-insert a code the other request just consumed. One-time window.
- Auto-migrations are disabled in production, so `0006_security_hardening.sql` must be applied before
  deploying; otherwise every user query selecting `tokens_valid_after` fails. Add it to the release notes.

### 🔵 N8. Release workflow permissions
`.github/workflows/publish.yml` grants `contents: write` and `id-token: write` at workflow level, so every
build job (running third-party actions pinned only by tag) can mint a PyPI OIDC token. Move permissions to
the `publish-pypi` job, add a protected `environment:`, and pin actions to commit SHAs.

### ℹ️ N9. WebAuthn origin acceptance (informational)
`routes/webauthn.rs` `verify_origin` accepts any scheme on any subdomain of `WEBAUTHN_RP_ID`, plus every
CORS origin (including the `localhost` dev entries). Core assertion checks (type, challenge, origin, RP ID
hash, UP/UV, counter, signature) are correct; consider requiring `https://` and excluding dev origins in production.

### Wave 7 Remediation Status (`N1`–`N9`)

All 9 follow-up findings have been remediated per [`docs/plans/2026-12-12-security-remediation-wave7.md`](plans/2026-12-12-security-remediation-wave7.md):

| ID | Status | Evidence |
| :--- | :---: | :--- |
| **N1** | ✅ Fixed | `OAUTH_ALLOW_UNVERIFIED_SIGNUP` defaults `false` (`403 EMAIL_NOT_VERIFIED` on unverified OAuth/SAML JIT signup); `purge_unverified_identities_and_verify_email` removes unverified `user_identities` & `metadata.oauth_providers`, revokes prior tokens/sessions, and returns a user-facing re-link `notice` (`identities_purged: true`) on every first mailbox proof (`reset_password`, `verify_email`, `magic_link`, `email_otp`). |
| **N2** | ✅ Fixed | `docker-compose.yml` enforces `${AUTHNZ_KEY_ENCRYPTION_KEY:?...}`, `${POSTGRES_PASSWORD:?...}`, `${REDIS_PASSWORD:?...}`, removes committed weak defaults, enables Redis `--requirepass`, and binds Postgres/Redis/OPA to `127.0.0.1`. `is_known_weak_secret` rejects `change_me`, `change-me`, `changeme`, and committed hex `9d4e5f6a...` across persistent deployments. |
| **N3** | ✅ Fixed | Original 2.1.0 C ABI symbols restored with exact 2.1.0 parameter lists as fail-closed `catch_unwind` wrappers (`1` on success, `0`/`NULL` on deny/error); new `out_error` + `expected_issuer`/`expected_audience` signatures exposed as `*_v2` symbols in `bindings/c`. |
| **N4** | ✅ Fixed | `REVOCATION_FAIL_CLOSED` defaults `true` in all environments; `FORWARD_AUTH_DEFAULT_DENY` remains production-only with documented `policies/routes.yaml` header and prominent startup `tracing::warn!` naming `FORWARD_AUTH_DEFAULT_DENY=false` when Postgres runs outside `production`. |
| **N5** | ✅ Fixed | `DOCS_ENABLED` defaults `!is_prod` (`404` in production); npm-verified `swagger-ui-dist@5.36.0` assets vendored under `crates/authnz-server/assets/swagger-ui/` (with `VERSION` SHA-256 manifest) and served from `/docs/assets/*` with zero external CDN, `script-src 'self'` CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`. |
| **N6** | ✅ Fixed | Added `crates/authnz-server/src/ssrf.rs` (`ALLOW_PRIVATE_OUTBOUND_URLS`, default `false` outside `testing`), rejecting private/loopback/IMDS/CGNAT/`0.0.0.0/8`/`198.18.0.0/15`/ULA/NAT64/IPv4-mapped/compatible/6to4 IPs if *any* resolved address is disallowed, plus connect-time `SsrfSafeDnsResolver`, `.no_proxy()` (blocking env proxy bypasses), and `redirect::Policy::none()` on `outbound_http_client` and pinned clients. |
| **N7** | ✅ Fixed | Added atomic `IdentityStore::migrate_legacy_mfa_backup_codes` (`SELECT ... FOR UPDATE` + insert + `metadata - 'backup_codes'` in one Postgres tx / single `MemoryStore` write lock) and documented mandatory pre-deploy `authnz migrate` for `0006_security_hardening.sql`. |
| **N8** | ✅ Fixed | `.github/workflows/publish.yml` scoped to top-level `contents: read`, `contents: write` only on `publish-github-release`, `id-token: write` + `environment: pypi` only on `publish-pypi`, and all 8 actions pinned to live-verified 40-char commit SHAs. |
| **N9** | ✅ Fixed | Rewrote `verify_origin` in `routes/webauthn.rs` with `url::Url::parse`, requiring `https` in production (`http` loopback only outside prod), exact allowlist matching for `android:apk-key-hash:` / `ios:bundle-id:`, and rejecting embedded credentials, non-root paths, and arbitrary schemes. |

---

## Suggested order of work

1. #1 invite flow, #14 workspace role in `roles`, and #25 tasktracker tenant checks (smallest changes, biggest impact).
2. #2 OAuth auto-link + MFA/is_active on SSO.
2b. #15 + #11 role-check fail-closed (server and all SDKs together, so behavior stays consistent).
3. #3 + #4 token revocation model (`tokens_valid_after` + atomic jti consume).
4. #5 MFA hardening.
5. #6 startup secret guards.
6. #7–#12, #16–#19, #21–#22, #26–#28, then the Low items (#13, #20, #23, #24, #29).

Add regression tests for each (contract tests in `contract/tests/` cover HTTP behavior).
