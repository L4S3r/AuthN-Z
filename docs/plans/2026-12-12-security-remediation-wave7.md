# Plan: Security Remediation Wave 7 (Follow-Up Findings N1–N9)

- **Date:** 2026-12-12
- **Status:** Complete (Wave 7 + Wave 7.1 Implemented & Verified)
- **Source Audit:** [`docs/SECURITY_REVIEW_2026-12-12.md`](../SECURITY_REVIEW_2026-12-12.md) (Part 5 — Findings `N1`–`N9`)
- **Predecessor Plan:** [`docs/plans/2026-12-12-security-remediation.md`](2026-12-12-security-remediation.md) (Waves 1–6 Complete)
- **Scope:** Rust IAM server (`authnz-server`, `authnz-store`), C FFI binding (`bindings/c`), Docker Compose deployment (`docker-compose.yml`), GitHub Actions release workflow (`.github/workflows/publish.yml`), and documentation.

---

## 1. Rationale & Overview

An independent re-verification pass over the Waves 1–6 working tree confirmed the core remediations and surfaced **3 Medium** (`N1`–`N3`), **5 Low** (`N4`–`N8`), and **1 Informational** (`N9`) follow-up findings covering OAuth pre-account hijacking, Docker Compose secret defaults, C ABI compatibility, fail-closed env defaults, Swagger UI CDN risk, admin-configured outbound SSRF, one-time legacy MFA migration concurrency, CI release token scoping, and WebAuthn origin parsing.

| ID | Severity | Finding | Breaking Change? |
| :--- | :---: | :--- | :---: |
| **N1** | 🟡 Medium | OAuth pre-account hijack with unverified provider email | Yes (unverified OAuth signup blocked by default; SAML JIT for non-listed domains now fails) |
| **N2** | 🟡 Medium | `docker-compose.yml` defaults pass `is_known_weak_secret` | Yes (`docker compose up` requires `.env` secrets incl. `POSTGRES_PASSWORD`/`REDIS_PASSWORD`; datastores no longer on all interfaces) |
| **N3** | 🟡 Medium | C ABI break on 2.1.0 symbols without version bump | **Fixes** ABI break (restores 2.1.0 symbols + adds `*_v2`); semantics change: no `-1`, refresh tokens rejected |
| **N4** | 🔵 Low | Fail-closed defaults depend on `ENVIRONMENT=production` | Minor (`REVOCATION_FAIL_CLOSED` defaults `true`; `FORWARD_AUTH_DEFAULT_DENY` stays production-only + warning) |
| **N5** | 🔵 Low | Swagger UI loads unpinned unpkg CDN scripts on auth origin | Minor (`/docs` disabled in production by default) |
| **N6** | 🔵 Low | No SSRF guard on admin-configured outbound URLs | Minor (private/IMDS IPs blocked by default) |
| **N7** | 🔵 Low | Legacy MFA backup-code backfill race + `0006` pre-deploy docs | No |
| **N8** | 🔵 Low | Release workflow grants top-level `contents`/`id-token: write` | No (requires `pypi` GitHub environment for trusted publishing) |
| **N9** | ℹ️ Info | WebAuthn `verify_origin` accepts arbitrary schemes / dev origins | Minor (requires `https://` in production) |

---

## 2. Detailed Remediation Design (N1–N9)

### N1 — Block OAuth/SSO Pre-Account Hijack with Unverified Email
- **Files:** [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs)
- **Changes:**
  1. Add `OAUTH_ALLOW_UNVERIFIED_SIGNUP` config flag (default: `false`).
  2. In `provision_sso_user` (new-user branch): when `!email_verified && !state.config.oauth_allow_unverified_signup`, reject provisioning with `403 EMAIL_NOT_VERIFIED` (`"Provider did not verify the email address for this account."`) before creating a `users` row or inserting into `user_identities`.
  3. Defense-in-depth on **every first proof of mailbox ownership**, not only `reset_password`: if a user had `email_verified_at == None` before the event, revoke/delete any pre-existing unverified `user_identities` rows (and clear legacy `metadata.oauth_providers`) before marking `email_verified_at` — ensuring even if `OAUTH_ALLOW_UNVERIFIED_SIGNUP=true` was ever enabled, a pre-hijacker loses IdP access upon victim recovery. Apply in a shared helper called from:
     - `reset_password` (`routes/auth.rs`)
     - email verification (`verify_email_inner`, `routes/passwordless.rs`)
     - magic-link login (`verify_magic_link_inner`, `routes/passwordless.rs`)
     - email-OTP login (`verify_email_otp`, `routes/passwordless.rs`)
  4. Update the Wave 2 unit test `wave2_oauth_auto_link_email_verified_mfa_and_inactive_guards` to assert unverified new-user provisioning is rejected by default and still leaves `email_verified == false` when `oauth_allow_unverified_signup = true`.
  5. **SAML impact (document as breaking):** SAML only reports `email_verified = true` when the email domain is in the provider's `email_domains` or `attribute_mapping.trusted_email_verified` is set ([`saml.rs:309`](../../crates/authnz-server/src/routes/saml.rs)). With unverified signup blocked by default, first-time SAML JIT sign-ins for any other domain will now fail with `403 EMAIL_NOT_VERIFIED`. This is the intended secure behavior; call it out in the changelog and in the SSO admin docs (operators must list `email_domains` or set `trusted_email_verified` for IdPs they trust).

### N2 — Eliminate Committed Weak Secrets in `docker-compose.yml` & Expand Weak-Secret Guard
- **Files:** [`docker-compose.yml`](../../docker-compose.yml), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`.env.example`](../../.env.example)
- **Changes:**
  1. In `docker-compose.yml`:
     - Replace `AUTHNZ_KEY_ENCRYPTION_KEY=${AUTHNZ_KEY_ENCRYPTION_KEY:-change_me_in_production_32_byte_key}` with `${AUTHNZ_KEY_ENCRYPTION_KEY:?Set AUTHNZ_KEY_ENCRYPTION_KEY (>=32 random bytes) in .env}`.
     - Remove the committed 64-hex `JWT_SECRET_KEY` fallback (omit default or leave optional since `JWT_USE_ED25519=true` is default).
     - Replace the `password123` default on `POSTGRES_PASSWORD` (both the `postgres` service and the gateway's `DATABASE_URL`) with `${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}`; document `.env` generation with `openssl rand -hex 32`.
     - Stop publishing datastores on all host interfaces: Postgres is currently published as `"${POSTGRES_PORT:-5432}:5432"` and Redis as `"6379:6379"` with no password. Bind them to loopback (`"127.0.0.1:5432:5432"`, `"127.0.0.1:6379:6379"`) or remove the `ports:` entries, and set a Redis password (`--requirepass ${REDIS_PASSWORD:?...}`) wired into the gateway's `REDIS_PASSWORD`.
  2. In `crates/authnz-server/src/config.rs` (`is_known_weak_secret`):
     - Expand pattern detection to reject: `change_me`, `change-me`, `changeme`, `change_in_production`, `replace_with_`, `dev_ephemeral_jwt_secret_key`, and the previously committed hex string `9d4e5f6a7b8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e`.
     - Reject any known weak secret whenever `store_backend == StoreBackendConfig::Postgres` (even if `ENVIRONMENT=development`), unless `AUTHNZ_ALLOW_EPHEMERAL_DEV_SECRETS=true` is explicitly set.

### N3 — Restore Backward-Compatible 2.1.0 C ABI + Expose `*_v2` Symbols
- **Files:** [`bindings/c/include/authnz.h`](../../bindings/c/include/authnz.h), [`bindings/c/src/lib.rs`](../../bindings/c/src/lib.rs), [`bindings/c/examples/smoke.c`](../../bindings/c/examples/smoke.c), [`bindings/README.md`](../../bindings/README.md)
- **Changes:**
  1. Keep all original 2.1.0 symbol names with their **exact original parameter lists** (preventing stack/register corruption for existing binaries), hardened to be **strictly fail-closed** (returning `1` ONLY on allow/valid, `0` on deny/invalid OR error — never returning truthy `-1` — and wrapped in `catch_unwind`):
     - `int32_t authnz_verify_password(const char *plain_password, const char *hashed_password);`
     - `char *authnz_verify_jwt_with_jwks(const char *token, const char *jwks_json);` (delegates to access-only EdDSA verification)
     - `int32_t authnz_verify_totp_code(const char *secret_base32, const char *code, uint64_t tolerance_steps);`
     - `int32_t authnz_verify_webhook(const char *secret, const char *msg_id, int64_t timestamp_secs, const char *payload, const char *signature_header, int64_t tolerance_secs, int64_t now_secs);`
     - `int32_t authnz_evaluate_access(const char *policy_json, const char *subject_json, const char *action, const char *resource_type, const char *resource_attributes_json);`
  2. Expose the new diagnostic `int32_t *out_error` and `expected_issuer`/`expected_audience` signatures under explicit `*_v2` symbols:
     - `authnz_verify_password_v2(..., int32_t *out_error)`
     - `authnz_verify_jwt_with_jwks_v2(token, jwks_json, expected_issuer, expected_audience, int32_t *out_error)`
     - `authnz_verify_totp_code_v2(..., int32_t *out_error)`
     - `authnz_verify_webhook_v2(..., int32_t *out_error)`
     - `authnz_evaluate_access_v2(..., int32_t *out_error)`
  3. Update `examples/smoke.c` and Rust FFI unit tests to exercise both the fail-closed v1 symbols and the `*_v2` symbols with `out_error`.
  4. **Changelog — behavior changes on the original symbols (ABI-compatible, semantics changed):**
     - The boolean functions no longer return `-1`; errors now return `0`. Callers that checked `== -1` to detect errors lose that signal and should migrate to the `*_v2` variants with `out_error`.
     - `authnz_verify_jwt_with_jwks` now rejects refresh tokens (`type != "access"`) and non-`OKP`/`Ed25519` keys, where 2.1.0 accepted them.

### N4 — Fail-Closed Revocation Everywhere, Production-Only Forward-Auth Deny + Non-Prod Postgres Warning
- **Files:** [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs), [`.env.example`](../../.env.example)
- **Changes:**
  1. Default `REVOCATION_FAIL_CLOSED` to `true` across all environments (still overridable via `REVOCATION_FAIL_CLOSED=false` if explicitly desired in local dev).
  2. **`FORWARD_AUTH_DEFAULT_DENY`: keep the default tied to production (`is_prod`), do not flip it everywhere.** `policies/routes.yaml` has only 7 rules and its header documents "Unmatched routes require valid auth only"; default-deny everywhere would make every unmatched proxied route (e.g. `GET /api/tasks`) return `403` for existing deployments unless operators add rules. The contract tests passing only proves the *tested* routes are covered. Instead:
     - Keep `FORWARD_AUTH_DEFAULT_DENY` defaulting to `is_prod`.
     - Cover the non-production gap with the startup warning in step 3 (which must explicitly name `FORWARD_AUTH_DEFAULT_DENY=false` when it is in effect).
     - Update the `routes.yaml` header comment to describe both modes ("Unmatched routes: allowed for any authenticated user when `FORWARD_AUTH_DEFAULT_DENY=false`; denied when `true` — the production default").
     - If default-deny everywhere is later desired, ship it as a documented breaking change with a migration note.
  3. During `AppState::from_config` startup: emit a prominent `tracing::warn!` whenever `store_backend == StoreBackendConfig::Postgres` and `!config.is_production()`, clearly flagging that `ENVIRONMENT` is not `production` (auto-migrations, dev CORS, Swagger `/docs`, and relaxed cookies may be active).

### N5 — Disable Swagger `/docs` in Production & Pin SRI + CSP When Enabled
- **Files:** [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/routes/interop.rs`](../../crates/authnz-server/src/routes/interop.rs), [`.env.example`](../../.env.example)
- **Changes:**
  1. Add `DOCS_ENABLED` config flag (`bool`, defaulting to `!is_prod`, matching TaskTracker's existing `docs_enabled` behavior).
  2. In `swagger_docs` (`GET /docs`):
     - Return `404 Not Found` when `!state.config.docs_enabled`.
     - **Preferred:** vendor the exact `swagger-ui-dist` release's `swagger-ui.css` and `swagger-ui-bundle.js` into the binary (`include_str!`/`include_bytes!`) and serve them from the auth origin (e.g. `/docs/assets/*`). This removes the CDN dependency and the SRI-hash problem entirely, and lets the CSP be `script-src 'self'`.
     - **If a CDN is kept:** pin an exact immutable version and add Subresource Integrity (`integrity="sha384-..." crossorigin="anonymous"`) on both tags. **The SHA-384 hashes must be computed from the actual downloaded files (`openssl dgst -sha384 -binary <file> | openssl base64 -A`) — never written from memory or copied from an unverified source.** A wrong hash silently breaks `/docs`; an unverified one gives false assurance.
     - In both cases attach strict response headers: `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

### N6 — SSRF Guard on Admin-Configured Outbound URLs
- **Files:** New [`crates/authnz-server/src/ssrf.rs`](../../crates/authnz-server/src/ssrf.rs), [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs), [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs), [`crates/authnz-server/src/webhooks.rs`](../../crates/authnz-server/src/webhooks.rs), [`crates/authnz-server/src/routes/sso_admin.rs`](../../crates/authnz-server/src/routes/sso_admin.rs), [`crates/authnz-server/src/routes/oauth.rs`](../../crates/authnz-server/src/routes/oauth.rs), [`crates/authnz-server/src/routes/interop.rs`](../../crates/authnz-server/src/routes/interop.rs)
- **Changes:**
  1. Add `ALLOW_PRIVATE_OUTBOUND_URLS` config flag (default: `false` everywhere except `ENVIRONMENT=testing` where local mock-IdP tests run, or explicitly opted in for private-VPC deployments).
  2. Add `ssrf::validate_outbound_url(raw_url: &str, require_https: bool, allow_private: bool) -> Result<(Url, Vec<SocketAddr>), String>`:
     - Requires `https` scheme when `require_https == true` (in production) and `http`/`https` otherwise; rejects embedded URL credentials (`username`/`password`).
     - Resolves host via `tokio::net::lookup_host` and rejects any address in: loopback (`127.0.0.0/8`, `::1`); RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); link-local / cloud IMDS (`169.254.0.0/16`, `fe80::/10`); CGNAT (`100.64.0.0/10`); "this network" (`0.0.0.0/8`, `::`); benchmarking (`198.18.0.0/15`); multicast and broadcast; IPv6 ULA (`fc00::/7`); NAT64 (`64:ff9b::/96`); and IPv4-mapped / IPv4-compatible IPv6 equivalents (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`). Reject if **any** resolved address is disallowed, not just the first.
     - Returns the validated URL **together with the vetted `SocketAddr`(s)**.
  3. **Close the DNS-rebinding window (required):** checking with `lookup_host` and then letting `reqwest` resolve the hostname again at connect time is a time-of-check/time-of-use gap — an attacker-controlled DNS server can answer with a public IP for the check and `169.254.169.254` for the connection. The request must connect to exactly the IP that was checked. Either:
     - build a per-request client with `reqwest::ClientBuilder::resolve(host, vetted_addr)` (pins DNS for that host while keeping SNI/`Host`/TLS verification on the original hostname), or
     - install a custom `reqwest::dns::Resolve` implementation on the outbound client that performs the lookup and filters disallowed addresses itself, so validation and connection use the same answer.
  4. Build the dedicated outbound `reqwest::Client` (e.g. `outbound_http_client` on `AppState`) with `redirect::Policy::none()` so a validated public URL cannot `302` redirect into `http://169.254.169.254/latest/meta-data/`. Note: the current shared `http_client` (`lib.rs:185`) uses reqwest's default policy, which follows up to 10 redirects.
  5. Apply `validate_outbound_url` both at **registration/update time** (admin webhook endpoints & dynamic OIDC SSO providers) and at **request/delivery time** (async webhook delivery, sync `oauth.provision` hook, OIDC discovery/JWKS/token/userinfo fetches).

### N7 — Atomic Legacy MFA Backup-Code Migration & Pre-Deploy Migration Docs
- **Files:** [`crates/authnz-store/src/traits.rs`](../../crates/authnz-store/src/traits.rs), [`crates/authnz-store/src/postgres.rs`](../../crates/authnz-store/src/postgres.rs), [`crates/authnz-store/src/memory.rs`](../../crates/authnz-store/src/memory.rs), [`crates/authnz-server/src/routes/mfa.rs`](../../crates/authnz-server/src/routes/mfa.rs), [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md), [`README.md`](../../README.md)
- **Changes:**
  1. Add `migrate_legacy_mfa_backup_codes(&self, user_id: Uuid, code_hashes: &[String]) -> Result<bool>` to `IdentityStore`:
     - **PostgresStore:** Inside a single SQL transaction, lock the user row (`SELECT metadata FROM users WHERE id = $1 FOR UPDATE`), verify `metadata ? 'backup_codes'` is still present and `user_mfa_backup_codes` has 0 rows, insert the hashes, and atomically remove `'backup_codes'` (`UPDATE users SET metadata = metadata - 'backup_codes' WHERE id = $1`). Concurrent callers serialize on `FOR UPDATE`, see `'backup_codes'` already removed, and never re-insert consumed codes.
     - **MemoryStore:** Perform the check, insert, and metadata key removal atomically under a single `RwLock` write guard.
  2. Update `ensure_legacy_backup_codes_migrated` in `routes/mfa.rs` to call `migrate_legacy_mfa_backup_codes` and invalidate user cache only when it returns `true`.
  3. Add an explicit **Upgrade / Migration Note** in `README.md` and `docs/integration/language-agnostic.md` stating that `authnz migrate` MUST be executed before deploying v2.1+ in production so `0006_security_hardening.sql` (`tokens_valid_after`, `token_version`, `mfa_last_totp_step`, `user_mfa_backup_codes`) is applied prior to startup.

### N8 — Scope GitHub Actions Release Workflow Permissions & Pin Action SHAs
- **Files:** [`.github/workflows/publish.yml`](../../.github/workflows/publish.yml)
- **Changes:**
  1. Reduce top-level workflow `permissions:` to `contents: read`.
  2. Grant `permissions: { contents: write }` strictly on `publish-github-release`.
  3. Grant `permissions: { id-token: write }` and `environment: pypi` strictly on `publish-pypi`.
  4. Pin all GitHub Actions (`actions/checkout`, `dtolnay/rust-toolchain`, `actions/upload-artifact`, `actions/download-artifact`, `softprops/action-gh-release`, `actions/setup-python`, `PyO3/maturin-action`, `pypa/gh-action-pypi-publish`) to exact commit SHAs (with `# vX.Y.Z` trailing comments). **Resolve each SHA from the action's repository at pin time** (e.g. `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`, dereferencing annotated tags to the commit) — never write SHAs from memory. A wrong SHA fails the release; an unverified one defeats the purpose of pinning. Consider Dependabot for `github-actions` to keep pins current.
  5. Add `environment: pypi` to `publish-pypi` **only after** a `pypi` environment exists in the GitHub repository settings **and** the PyPI Trusted Publisher entry names that environment; otherwise the OIDC token claims won't match and publishing fails. Land this change in the same PR that documents the required settings.

### N9 — Strict URL-Parsed WebAuthn Origin Validation
- **Files:** [`crates/authnz-server/src/routes/webauthn.rs`](../../crates/authnz-server/src/routes/webauthn.rs)
- **Changes:**
  1. Rewrite `verify_origin` using `url::Url::parse`:
     - Allow explicit non-web native origins (`android:apk-key-hash:...`, `ios:bundle-id:...`) ONLY via exact match against `config.webauthn_allowed_origins`.
     - For web origins: parse via `url::Url::parse`, reject embedded credentials (`username`/`password`), enforce scheme `https` in production (allowing `http` for `localhost` / `127.0.0.1` only when `!config.is_production()`).
     - Compare canonical `origin().ascii_serialization()` against `config.webauthn_allowed_origins`, `config.frontend_url`, `config.cors_allowed_origins` (which already excludes dev localhost in production), or exact RP ID / subdomain of `config.webauthn_rp_id` under `https` (or `http` on `localhost` in dev/test).

---

## 3. Test Coverage & Verification Plan

New dedicated regression tests:
- **N1:** OAuth new-user provisioning with `email_verified=false` returns `403 EMAIL_NOT_VERIFIED` by default (zero user or identity created); when `oauth_allow_unverified_signup=true`, the unverified identity is purged on first mailbox proof via **each** of `reset_password`, email verification, magic-link login and email-OTP login. A SAML assertion for a domain not in `email_domains` (and without `trusted_email_verified`) is rejected for JIT signup.
- **N2:** `AppConfig::validate_security()` rejects `change_me_in_production_32_byte_key` and `9d4e5f6a7b8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e` (even in `development` with Postgres store). `docker compose config` fails without `AUTHNZ_KEY_ENCRYPTION_KEY`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`, and renders datastore ports bound to `127.0.0.1` (or absent).
- **N3:** `bindings/c` unit tests verify BOTH original 2.1.0 symbols (returning `0`/`NULL` on NULL/malformed input without touching any out-pointer; `authnz_verify_jwt_with_jwks` rejecting a refresh token) AND `*_v2` symbols (populating `AUTHNZ_ERR_*` / `AUTHNZ_ERR_EXPIRED` / `iss`+`aud`).
- **N4:** `AppConfig::from_env()` defaults `revocation_fail_closed == true` even when `ENVIRONMENT=development`; `forward_auth_default_deny` stays `false` in development and `true` in production; the non-production Postgres startup warning names `FORWARD_AUTH_DEFAULT_DENY=false` when it is in effect.
- **N5:** `GET /docs` returns `404` when `docs_enabled=false` (production default). When enabled: assets are served from the auth origin (vendored) with `script-src 'self'` CSP — or, if a CDN is kept, the `integrity=` values match hashes computed from the downloaded files.
- **N6:** `ssrf::validate_outbound_url` rejects `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:8000`, `https://10.0.0.5/hook`, `http://[::ffff:169.254.169.254]/`, `http://0.0.0.0/`, `http://198.18.0.1/`, `http://[64:ff9b::a9fe:a9fe]/`, non-HTTPS in production, and redirects; allows public HTTPS URLs. **DNS-rebinding test:** a resolver stub that returns a public IP on the first lookup and `127.0.0.1` on the second must not cause a connection to loopback (the request uses the pinned/filtered address).
- **N7:** Concurrent first-use test on legacy `users.metadata.backup_codes` confirms strictly one winner and zero code re-insertion.
- **N9:** `verify_origin` rejects `javascript://app.example.com`, `http://sub.example.com` in production, and `https://evil-example.com`, while allowing `https://sub.example.com`, `android:apk-key-hash:...` (when configured), and `http://localhost:3000` in dev/test.

Standard verification gates:
- `cargo fmt --all -- --check` & `cargo clippy --all-targets -- -D warnings`
- `cargo test` (workspace) + `cargo test --manifest-path bindings/c/Cargo.toml`
- `cargo check --manifest-path bindings/{python,node,wasm}/Cargo.toml`
- `cargo build --bin authnz` + `pytest -c contract/pytest.ini contract/tests -v`
- `pytest tests apps/tasktracker/tests -v`
- Update [`docs/SECURITY_REVIEW_2026-12-12.md`](../SECURITY_REVIEW_2026-12-12.md) Part 5 table & checklist status for `N1`–`N9`.

---

## 4. Decisions (resolved)

1. **N2 (`docker-compose.yml`): strict fail-fast — decided.** `docker compose up` fails until `.env` provides `AUTHNZ_KEY_ENCRYPTION_KEY`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. No dev override file with baked-in secrets.
2. **N5 (`GET /docs`): disabled in production — decided.** `DOCS_ENABLED` defaults to `!is_prod`; prefer vendored assets over CDN + SRI when enabled.
3. **N8 (`environment: pypi`): add it — decided, with a precondition.** Merge only after the `pypi` environment exists in GitHub repository settings and the PyPI Trusted Publisher is updated to name it.
4. **N4 (`FORWARD_AUTH_DEFAULT_DENY`): keep production-only default — decided.** Flipping it everywhere is deferred; it would be a breaking change for deployments relying on the documented "unmatched routes require valid auth only" behavior.

## 5. Review Notes Incorporated

The following corrections from the independent review of this plan were folded into the sections above:

| Section | Correction |
|---------|------------|
| N6 | Pin the vetted IP at connect time (`ClientBuilder::resolve` or a filtering `dns::Resolve`) to close the DNS-rebinding TOCTOU; block `0.0.0.0/8`, `198.18.0.0/15`, `64:ff9b::/96`; reject if *any* resolved address is disallowed. |
| N4 | Keep `FORWARD_AUTH_DEFAULT_DENY` production-only; `routes.yaml` has 7 rules and documents allow-on-unmatched, so default-deny everywhere would break proxied routes. |
| N1 | Document SAML JIT impact for non-listed domains; purge unverified identity links on every first mailbox proof (reset, verify-email, magic link, email OTP), not only reset. |
| N2 | Also require `POSTGRES_PASSWORD`, add a Redis password, and stop publishing `5432`/`6379` on all host interfaces. |
| N3 | Changelog the semantic changes on original symbols (no `-1`; refresh tokens rejected). |
| N5, N8 | SRI hashes and action SHAs must be computed/resolved from real artifacts, never written from memory; prefer vendoring Swagger assets. |

---

## 6. Wave 7.1 — Post-Implementation Follow-Up (for the implementing agent)

- **Status:** Complete (`F1`, `F2`, `F3`, `F4 Option A`, `F5` implemented & verified; local Conventional Commits created, unpushed)
- **Source:** Independent verification of the Wave 7 working tree (2026-12-12). N1–N9 were confirmed in code; `cargo test --workspace` and `cargo test --manifest-path bindings/c/Cargo.toml` pass; all 8 pinned action SHAs in `publish.yml` match upstream; vendored Swagger assets upgraded and verified against `swagger-ui-dist@5.36.0` (see [`crates/authnz-server/assets/swagger-ui/VERSION`](../../crates/authnz-server/assets/swagger-ui/VERSION)).
- **Decisions applied:**
  - **F1:** `.no_proxy()` on both SSRF clients (`build_outbound_http_client_with_resolver`, `build_pinned_outbound_client`); no `OUTBOUND_PROXY_URL`.
  - **F2:** Upgraded vendored assets to `swagger-ui-dist@5.36.0`, verified live in headless Microsoft Edge with `DOCS_ENABLED=true` (88 OpenAPI operations rendered, zero CSP violations, zero external requests, zero JS errors).
  - **F3:** All locally installed toolchains verified green (including `gcc` build & run of `bindings/c/examples/smoke.c`); Go, PHP, Ruby, and Maven (`mvn -q test`) recorded as **skipped locally, covered by CI**.
  - **F4:** **Option A** selected — keep purging all unverified-account identities on first mailbox proof and surface user-facing re-link `notice` + `identities_purged: true` on reset/verify/magic-link/email-OTP responses (no new migration).
  - **F5:** Working tree split into local Conventional Commits (unpushed), keeping `environment: pypi` in its own isolated commit.
- **Rules for the implementing agent:** do one task per commit; do not change behavior outside the files listed per task; never write hashes or SHAs from memory — compute or resolve them; keep all existing tests green.

### F1 — 🔵 Disable environment proxies on SSRF-protected clients (new finding)

**Problem.** `ssrf::build_outbound_http_client_with_resolver` and `ssrf::build_pinned_outbound_client`
(`crates/authnz-server/src/ssrf.rs`, ~L300–330) do not call `.no_proxy()`. reqwest honors
`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` from the environment by default. When a proxy is set:
- the proxy resolves the **target** hostname itself, so `SsrfSafeDnsResolver` only ever sees the proxy
  host and the private/IMDS address filter is bypassed (`http://metadata.internal/...` goes through); or
- if the proxy itself has a private address, the resolver blocks it and every outbound call
  (webhooks, OIDC discovery/JWKS/token/userinfo, `oauth.provision`) fails.

**Changes.**
1. In `ssrf.rs`, add `.no_proxy()` to **both** `build_outbound_http_client_with_resolver` and
   `build_pinned_outbound_client`, with a doc comment explaining why (proxy-side DNS bypasses the filter).
2. Do **not** add `.no_proxy()` to the general `state.http_client` (`lib.rs:~185`, used for OPA and the
   fixed Google/GitHub/Microsoft endpoints) — operators may legitimately need a proxy there.
3. Optional, only if a deployment needs egress via a proxy for admin-configured URLs: add
   `OUTBOUND_PROXY_URL` (default unset) to `config.rs`. When set, build the outbound client with
   `reqwest::Proxy::all(url)` **and** log a startup `tracing::warn!` that private-address filtering must
   be enforced by the proxy, because hostname resolution moves there. Validate the proxy URL with
   `validate_browser_redirect_url` (scheme + no credentials in logs). Document it in `.env.example`.
   Skip this step unless asked; F1.1 alone closes the finding.

**Tests** (in `crates/authnz-server/src/lib.rs` test module, next to the existing SSRF tests ~L4790+):
- Start a local TCP listener as a fake proxy; set `HTTP_PROXY`/`HTTPS_PROXY` to it **inside a
  serialized test** (env vars are process-global — guard with a `static Mutex` or the `serial_test`
  crate, and restore the previous values afterwards).
- Build the outbound client with a stub `HostResolver` mapping `blocked.test` → `127.0.0.1`.
- Assert a request to `http://blocked.test/` fails with the resolver's `PermissionDenied` error **and**
  the fake proxy listener accepted **zero** connections.
- Assert the same for `build_pinned_outbound_client` (request goes to the pinned address, not the proxy).

**Acceptance.** Both SSRF clients ignore proxy env vars; new test passes; existing SSRF/redirect/rebinding tests unchanged and green.

### F2 — 🔵 Upgrade vendored Swagger UI (5.17.14 → current release)

**Problem.** `crates/authnz-server/assets/swagger-ui/` pins `swagger-ui-dist@5.17.14`; npm's current
release at review time was `5.36.0`. The assets are authentic, but old. Only served when `DOCS_ENABLED=true`.

**Changes.**
1. Resolve the latest version: `npm view swagger-ui-dist version`.
2. Download the tarball from the npm registry
   (`https://registry.npmjs.org/swagger-ui-dist/-/swagger-ui-dist-<v>.tgz`) and extract
   `package/swagger-ui-bundle.js`, `package/swagger-ui.css`, and `package/LICENSE` over the vendored files.
   Do not hand-edit them.
3. Add `crates/authnz-server/assets/swagger-ui/VERSION` containing the version and the SHA-256 of each file
   (computed with `sha256sum`), plus the tarball URL, so future upgrades can be re-verified.
4. Update the version comment at `crates/authnz-server/src/routes/interop.rs:~1068`
   (`swagger-ui-dist@5.17.14`) and the `N5` row in `docs/SECURITY_REVIEW_2026-12-12.md` (~L536).
5. Check the new bundle still runs under the existing CSP (`script-src 'self'`): it must not need
   `'unsafe-eval'` or inline scripts. If the inline initializer in `swagger_docs` breaks, keep it as a
   served `/docs/assets/init.js` file rather than loosening the CSP.

**Tests.** Existing `/docs` tests (404 when disabled; CSP headers; assets served from `/docs/assets/*`)
stay green. Manually load `/docs` once with `DOCS_ENABLED=true` and confirm no CSP violations in the
browser console.

**Acceptance.** `VERSION` file present with hashes that match `sha256sum` of the committed files; `/docs` renders under the unchanged CSP.

### F3 — Run the verification gates not yet executed

Only the Rust workspace and C binding tests were run during verification. Run the rest from
Section 3 and fix any failures before merging:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo check --manifest-path bindings/python/Cargo.toml
cargo check --manifest-path bindings/node/Cargo.toml
cargo check --manifest-path bindings/wasm/Cargo.toml
cargo build --bin authnz
pytest -c contract/pytest.ini contract/tests -v
pytest tests apps/tasktracker/tests -v
(cd sdks/typescript && npm test)
(cd sdks/client && npm test)
(cd sdks/go && go test ./...)
(cd sdks/java && mvn -q test)
(cd sdks/dotnet/tests/L4s3r.AuthNZ.Tests && dotnet test)
(cd sdks/php && composer install && php tests/AuthNZTest.php)
(cd sdks/ruby && ruby -Ilib test/test_authnz.rb)
```

Also build and run `bindings/c/examples/smoke.c` against the built library to prove the 2.1.0 symbols
still link with the original signatures. Record which suites ran and their results in the PR description.

**Acceptance.** All suites green, or each skipped suite listed with the reason (e.g. toolchain not installed).

### F4 — Decision needed: identity purge scope (N1 follow-up)

`purge_unverified_identities_and_verify_email` (`routes/oauth.rs:~1120`) deletes **all**
`user_identities` of a not-yet-verified account on first mailbox proof — including links the real owner
created themselves after signing up with a password. That is the safe default, but users will have to
re-link providers once.

- **Option A (current, keep):** purge all; add a user-facing note to the reset/verify success response
  and the changelog ("linked sign-in providers were removed for security; please re-link").
- **Option B (narrower):** record at link time whether the provider asserted `email_verified == true`
  (new boolean column on `user_identities`, migration `0007`), and purge only links with
  `email_verified = false`. Pre-hijack links are always unverified, so security is unchanged.

Do not implement either option until the owner chooses; Option A needs only the messaging change.

### F5 — Commit and release hygiene

The working tree mixes Waves 1–7 across ~110 files. Before opening a PR:
1. Split into reviewable commits by wave (or at least: server, store+migration, bindings, SDKs,
   tasktracker, infra/CI, docs) using Conventional Commits, since `release-please` builds the changelog.
2. Mark breaking changes with `!` / a `BREAKING CHANGE:` footer so they land in release notes:
   - N1: unverified OAuth/OIDC signup refused by default; SAML JIT requires listed `email_domains` or `trusted_email_verified`.
   - N2: `docker compose up` requires `AUTHNZ_KEY_ENCRYPTION_KEY`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`.
   - N3: original C symbols return `0` (never `-1`) on error; `authnz_verify_jwt_with_jwks` rejects refresh tokens and non-Ed25519 keys.
   - Wave 2: migration `0006_security_hardening.sql` must be applied with `authnz migrate` **before** deploying in production.
3. Do not push or merge `environment: pypi` until the `pypi` environment exists in GitHub settings and the
   PyPI Trusted Publisher names it (see Section 4, item 3).

### Order

F1 → F3 (run gates, including the new F1 test) → F2 → F5. F4 waits for the owner's decision.
