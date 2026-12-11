# Plan: Live OpenAPI v2 (`utoipa`), Embedded `regorus` Rego Engine, and Self-Hosted Admin Console UI

- **Date:** 2026-12-12
- **Status:** Complete
- **Scope:** Replace the frozen v1 OpenAPI JSON with a live compile-time `utoipa` OpenAPI 3.1 specification covering all v2.0/v2.1 endpoints, embed Microsoft's pure-Rust `regorus` OPA Rego v1 engine directly inside `authnz-server` (zero external OPA sidecar required), add superadmin user listing/toggling endpoints (`GET /admin/users`, `PATCH /admin/users/{id}`), and ship a zero-CDN, single-binary self-hosted Admin Console UI at `GET /admin/ui`.

## 1. Rationale & Goals

Auth N&Z now implements live EdDSA key hot-reload, email verification, magic links/OTP, account linking, WebAuthn Level 3 passkeys, dynamic generic OIDC, pure-Rust SAML 2.0 SP, OAuth 2.1 M2M tokens, and a browser/React/Vue client SDK — yet three developer-experience and zero-dependency operational gaps remain:

1. **Stale OpenAPI Specification:** `GET /openapi.json` currently serves the frozen Python v1 snapshot (`contract/openapi-v1.json`), omitting ~35+ v2.0/v2.1 endpoints (`/.well-known/*`, `/oauth/token`, `/oauth/introspect`, `/authz/*`, `/auth/magic-link/*`, `/auth/email-otp/*`, `/auth/identities/*`, `/auth/saml/*`, `/auth/sso/discover`, `/admin/keys/*`, `/admin/sso/providers/*`, `/admin/service-clients/*`, `/admin/webhooks/*`).
2. **External Sidecar Dependency for Rego Policies:** Evaluating [`policies/authnz.rego`](../../policies/authnz.rego) currently requires running a separate Go OPA HTTP sidecar (`OPA_ENABLED=true`). Embedding `regorus` evaluates standard Rego v1 policies in-process in microseconds with hot-reload and interactive simulation.
3. **No Built-In Admin Console:** Supabase, Firebase, and BetterAuth all give operators a visual console out of the box. Embedding a zero-CDN, CSP-hardened Admin Console directly inside the `authnz` binary gives self-hosters instant visibility and control over users, JWKS rotation, SSO providers, M2M clients, webhooks, Rego policy simulation, and audit logs with zero extra containers.

## 2. Detailed Design

### A. Live `utoipa` OpenAPI 3.1 Specification (`crates/authnz-server/src/openapi.rs`)
- Add `utoipa = "6.0"` to workspace [`Cargo.toml`](../../Cargo.toml) and [`crates/authnz-server/Cargo.toml`](../../crates/authnz-server/Cargo.toml) (kept out of `authnz-core` so C/Node/WASM bindings remain lightweight).
- Build `crates/authnz-server/src/openapi.rs` with `#[derive(utoipa::OpenApi)]` + `#[derive(utoipa::ToSchema)]` documenting **every route** across all 12 tags:
  - `Health & Observability` (`/`, `/health`, `/health/live`, `/health/ready`, `/metrics`)
  - `Authentication` (`/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me`, `/auth/forgot-password`, `/auth/verify-reset-token`, `/auth/reset-password`)
  - `Email Verification & Passwordless` (`/auth/verify-email*`, `/auth/magic-link/*`, `/auth/email-otp/verify`)
  - `MFA & Trusted Devices` (`/auth/mfa/*`, `/auth/trusted-devices*`)
  - `WebAuthn Level 3 Passkeys` (`/auth/webauthn/*`)
  - `OAuth2, Dynamic OIDC & SAML 2.0 SSO` (`/auth/oauth/*`, `/auth/sso/discover`, `/auth/saml/{slug}/*`)
  - `Account Linking` (`/auth/identities*`)
  - `Multi-Tenant Workspaces` (`/workspaces*`, `/auth/workspaces/switch`)
  - `Interop, JWKS & OAuth 2.1 M2M` (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/oauth/token`, `/oauth/introspect`, `/authz/forward`, `/authz/check`, `/authz/check/batch`)
  - `Audit Logs` (`/audit/logs`, `/workspaces/{workspace_id}/audit-logs`)
  - `Policies & Embedded Rego` (`/admin/policies`, `/admin/policies/reload`, `/admin/policies/simulate`)
  - `Superadmin & Console` (`/admin/users*`, `/admin/keys*`, `/admin/sso/providers*`, `/admin/service-clients*`, `/admin/webhooks*`, `/admin/ui`)
- Define reusable `ToSchema` models (`ProblemDetails`, `AuthSuccessResponse`, `MfaRequiredResponse`, `OAuthTokenResponse`, `IntrospectResponse`, `AuthzCheckRequest`, `AuthzCheckResponse`, `PolicySimulateRequest`, `SsoProviderSummary`, `SigningKeySummary`, etc.) and security schemes (`BearerAuth`, `CookieAuth`, `BasicAuth`).
- `GET /openapi.json` returns the live OpenAPI 3.1 JSON with dynamic `info.version` (`env!("CARGO_PKG_VERSION")`) and `servers: [{ url: state.config.public_issuer_url }]`.
- Retain `contract/openapi-v1.json` untouched on disk (preserving `test_frozen_openapi_and_golden_fixtures_exist`) and expose `GET /openapi.v1.json` for legacy v1 tooling if needed.
- Keep `GET /docs` serving Swagger UI pointed at `/openapi.json` with a header link to `/admin/ui`.

### B. Embedded Pure-Rust `regorus` Rego v1 Policy Engine (`crates/authnz-server/src/rego.rs`)
- Add `regorus = { version = "0.15", default-features = false, features = ["arc", "base64", "base64url", "glob", "hex", "regex", "semver", "time", "uuid", "urlquery"] }` to [`Cargo.toml`](../../Cargo.toml) and [`crates/authnz-server/Cargo.toml`](../../crates/authnz-server/Cargo.toml) (pure Rust, zero C/Go dependencies, not added to `authnz-core` so WASM/C/Node bindings stay untouched).
- New module `crates/authnz-server/src/rego.rs`:
  - `EmbeddedRegoEngine`: compiles a `.rego` policy string (validating syntax & Rego v1 semantics via `regorus::Engine`), stores a compiled template + SHA-256 `policy_hash` + `query` (default `data.authnz.allow`), and exposes:
    - `from_source(path, source, query) -> Result<Self>`
    - `evaluate(&self, input: &serde_json::Value) -> Result<bool>` (clones the pre-parsed `regorus::Engine` per call — lock-free and thread-safe without re-parsing Rego AST on every request!)
    - `evaluate_ad_hoc(source, query, input) -> Result<bool>` (for superadmin sandbox simulation in `/admin/policies/simulate` without mutating the live policy).
- **Unified Input Enrichment for `policies/authnz.rego` Parity:**
  - When building Rego `input`, expose both `input.subject` and `input.user` (enriched with `permissions` expanded from the user's roles via `DeclarativePolicyEngine` and `workspace_role` from `context`), `input.permission = "{resource_type}:{action}"`, `input.action`, `input.resource` (containing `type`, `id`, `attributes`, plus flattened resource attribute keys like `owner_id`, `required_clearance`, `department`, `is_public`, `created_by`), and `input.context`.
  - Result: [`policies/authnz.rego`](../../policies/authnz.rego) evaluates **100% identically** to [`policies/rules.json`](../../policies/rules.json) out of the box, while allowing operators to write arbitrary custom Rego v1 logic!
- **Configuration ([`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs) & [`.env.example`](../../.env.example)):**
  - `REGO_ENABLED` (default `true` — automatically active if `REGO_POLICY_PATH` exists on disk; falls back gracefully to `DeclarativePolicyEngine` if the file is absent unless explicitly required)
  - `REGO_POLICY_PATH` (default `"policies/authnz.rego"`)
  - `REGO_QUERY` (default `"data.authnz.allow"`)
  - `ADMIN_UI_ENABLED` (default `true`)
- **Evaluation Precedence (`AppState::evaluate_policy_detailed`):**
  1. Remote OPA HTTP sidecar (only if `OPA_ENABLED=true` and circuit breaker closed) → engine `"remote_opa"`
  2. Embedded `regorus` engine (if `REGO_ENABLED=true` and `.rego` policy loaded) → engine `"embedded_rego"`
  3. `DeclarativePolicyEngine` (`policies/rules.json`) → engine `"declarative_json"`
- **Policy Admin Enhancements ([`crates/authnz-server/src/routes/policy.rs`](../../crates/authnz-server/src/routes/policy.rs)):**
  - `GET /admin/policies`: adds `rego_engine: { enabled, loaded, policy_path, query, policy_hash, load_error }` AND fixes `opa_integration.circuit_breaker_open` & `consecutive_failures` to report real live `OpaCircuitBreaker` metrics.
  - `POST /admin/policies/reload`: hot-reloads `rules.json`, `authnz.rego` (embedded `regorus`), and `routes.yaml`, then evicts distributed policy caches.
  - `POST /admin/policies/simulate`: returns `engine` (`"embedded_rego"` / `"declarative_json"` / `"remote_opa"`), supports optional `rego_override` + `rego_query` for superadmin ad-hoc Rego testing without affecting production traffic.
  - `GET /health`: adds `"embedded_rego": bool` and `"admin_ui": bool` to `features`.

### C. Superadmin User Management Endpoints (`crates/authnz-server/src/routes/auth.rs`)
- Add two missing superadmin endpoints backed by existing `IdentityStore::list_users` and `IdentityStore::update_user` (zero DB migrations needed):
  - `GET /admin/users` (optional `?is_active=true|false&role=...`): returns `{ status: "SUCCESS", count, users: [...] }` (using `to_public_json()`, never exposing password hashes).
  - `PATCH /admin/users/{user_id}`: updates `is_active` and/or `roles`, invalidates user cache (and sessions if deactivated), and records an audit event (prevents a superadmin from deactivating or stripping `superadmin` from themselves).

### D. Zero-CDN Self-Hosted Admin Console UI (`GET /admin/ui`)
- New module `crates/authnz-server/src/routes/admin_ui.rs` + embedded static asset `crates/authnz-server/src/assets/admin_ui.html` (via `include_str!`).
- **Security hardening:**
  - Strictly self-contained (zero external `<script>`, `<link>`, fonts, or CDNs — works in air-gapped networks).
  - Strict response headers: `Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
  - All API calls authenticated via standard Auth N&Z `/auth/login` (+ TOTP `/auth/mfa/complete`) & HttpOnly cookies / Bearer token, verifying `superadmin` role on `/auth/me`.
  - Respects `ADMIN_UI_ENABLED=false` (returns `404 Not Found` when disabled).
- **8 Operational Tabs:**
  1. **Overview:** Server status, version, DB/Redis readiness latencies, active Ed25519 `kid`, Rego engine status, links to `/docs`, `/openapi.json`, `/.well-known/openid-configuration`, `/.well-known/jwks.json`.
  2. **Users:** Filter/list users, create user, toggle active/inactive, edit roles.
  3. **Signing Keys (JWKS):** View active + retired grace-window keys, 1-click Rotate Signing Key with cluster-sync feedback.
  4. **Enterprise SSO:** View OIDC & SAML 2.0 providers, create OIDC or SAML 2.0 provider, toggle active, delete, copy SAML SP Metadata URL.
  5. **Service Clients (M2M):** List clients, create client with one-time `client_secret` reveal/copy box, revoke/delete client.
  6. **Webhooks:** List endpoints, register new webhook with one-time `whsec_...` reveal/copy box.
  7. **Policy & Rego Simulator:** Inspect `rules.json` + embedded `regorus` policy hash/status, 1-click Hot Reload, interactive Policy Simulator (including optional ad-hoc Rego snippet testing!).
  8. **Audit Logs:** Searchable/filterable tamper-evident audit stream by severity & event type.

## 3. Affected Files

- **New files:**
  - `crates/authnz-server/src/openapi.rs`
  - `crates/authnz-server/src/rego.rs`
  - `crates/authnz-server/src/routes/admin_ui.rs`
  - `crates/authnz-server/src/assets/admin_ui.html`
- **Modified files:**
  - [`Cargo.toml`](../../Cargo.toml), [`crates/authnz-server/Cargo.toml`](../../crates/authnz-server/Cargo.toml) (add `utoipa`, `regorus`)
  - [`crates/authnz-server/src/config.rs`](../../crates/authnz-server/src/config.rs) (`rego_enabled`, `rego_policy_path`, `rego_query`, `admin_ui_enabled`)
  - [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs) (wire `EmbeddedRegoEngine` into `AppState`, `evaluate_policy_detailed`, mount `admin_ui::router()`, add Rust E2E tests)
  - [`crates/authnz-server/src/routes/mod.rs`](../../crates/authnz-server/src/routes/mod.rs) (export `admin_ui`)
  - [`crates/authnz-server/src/routes/auth.rs`](../../crates/authnz-server/src/routes/auth.rs) (`GET /admin/users`, `PATCH /admin/users/{user_id}`)
  - [`crates/authnz-server/src/routes/policy.rs`](../../crates/authnz-server/src/routes/policy.rs) (live Rego & OPA breaker inspection, full hot-reload, `engine` & `rego_override` in `/admin/policies/simulate`)
  - [`crates/authnz-server/src/routes/interop.rs`](../../crates/authnz-server/src/routes/interop.rs) (serve live `utoipa` spec on `/openapi.json`, legacy `/openapi.v1.json`, link `/admin/ui` in `/docs`)
  - [`crates/authnz-server/src/routes/health.rs`](../../crates/authnz-server/src/routes/health.rs) (`embedded_rego` and `admin_ui` feature flags)
  - [`contract/tests/test_http_contract_interop.py`](../../contract/tests/test_http_contract_interop.py) (live contract test for OpenAPI v2 paths, embedded Rego simulation + `rego_override`, `/admin/users`, and `/admin/ui` CSP headers)
  - [`.env.example`](../../.env.example), [`README.md`](../../README.md), [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md), [`.agents/skills/auth-nz/SKILL.md`](../../.agents/skills/auth-nz/SKILL.md)

## 4. Test Coverage & Verification Plan

1. **Rust Unit & Server E2E Tests:**
   - `rego::tests::evaluates_repo_authnz_rego_rbac_and_abac_rules`: Loads real [`policies/authnz.rego`](../../policies/authnz.rego) via `EmbeddedRegoEngine` and verifies superadmin bypass, workspace role hierarchy, permission evaluation, document ownership, clearance + department ABAC, public docs, and task creator deletion.
   - `tests::live_openapi_v2_spec_covers_all_v2_endpoints`: Calls `GET /openapi.json` and asserts OpenAPI `3.1.0`, `info.version`, security schemes, and key v1 + v2.1 routes (`/oauth/token`, `/auth/magic-link/request`, `/auth/saml/{slug}/acs`, `/admin/keys/rotate`, `/admin/sso/providers`, `/admin/ui`).
   - `tests::embedded_rego_policy_evaluation_reload_and_ad_hoc_simulation`: Verifies `GET /admin/policies` reports `rego_engine.loaded == true`, `POST /admin/policies/simulate` evaluates via `"embedded_rego"`, tests custom `rego_override` sandbox rule (allowing & denying), and verifies `POST /admin/policies/reload`.
   - `tests::admin_ui_and_admin_user_management`: Verifies `GET /admin/ui` returns `200 text/html` with `Content-Security-Policy` and `X-Frame-Options: DENY` (and `404` when `ADMIN_UI_ENABLED=false`), plus `GET /admin/users` and `PATCH /admin/users/{id}` (including self-lockout prevention).
2. **Live HTTP Contract Test (`contract/tests/test_http_contract_interop.py`):**
   - `test_openapi_v2_embedded_rego_and_admin_console` running against Postgres 16 + Redis 7 in CI.
3. **Full Workspace & Bindings Verification:**
   - `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `bindings/{c,node,wasm}` checks (verifying `authnz-core` & native bindings remain zero-bloat), local `pytest -c contract/pytest.ini contract/tests -v`, and 100% green GitHub Actions CI + Release Please.

## 5. Tradeoffs & Non-Goals

- **Zero-dependency Admin UI vs. Separate React SPA:** Shipping a self-contained HTML/CSS/JS console embedded via `include_str!` keeps the `authnz` binary single-file, zero-CDN, and air-gap friendly with zero Vite/npm build pipeline added to Cargo or Docker builds. Teams wanting a custom branded UI can build on `@l4s3r/authnz-client` (`sdks/client/`).
- **`regorus` in `authnz-server` only (not `authnz-core`):** Keeps `bindings/wasm`, `bindings/c`, and `bindings/node` tiny and fast to compile while giving the gateway binary full pure-Rust OPA Rego v1 execution.
- **Zero database migrations:** Every Admin UI tab operates over existing tables (`users`, `signing_keys`, `sso_providers`, `service_clients`, `webhook_endpoints`, `audit_logs`) so upgrades from v2.0 remain strictly zero-downtime.
