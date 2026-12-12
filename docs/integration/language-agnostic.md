# Language-Agnostic Integration Guide (Auth N&Z v2)

Auth N&Z runs as a standalone Rust IAM engine (`authnz serve`) **and** ships native embedded libraries (`authnz-server`, PyO3, napi-rs, WASM). Any backend in **TypeScript/Node.js, Go, Python, Rust, Java, C#, PHP, Ruby, or Edge Workers** can authenticate and authorize users through one of four integration patterns.

---

## 1. Zero-Code Reverse-Proxy Forward-Auth (Any Language)

Put Caddy, Nginx, Traefik, or Envoy in front of your service and point forward-auth to `GET /authz/forward`. Auth N&Z validates the `Authorization: Bearer` token or `access_token` HttpOnly cookie, checks route rules in [`policies/routes.yaml`](../../policies/routes.yaml), and injects trusted identity headers into upstream requests:

- `X-Auth-User-Id`
- `X-Auth-Email`
- `X-Auth-Roles` (global roles only)
- `X-Auth-Workspace-Id`
- `X-Auth-Workspace-Role` (active workspace membership role, distinct from global roles)

Set `FORWARD_AUTH_DEFAULT_DENY=true` (default in `ENVIRONMENT=production`) to fail closed (`403`) whenever no route rule in `policies/routes.yaml` and no `X-Authz-Required-Permission` header matches.

Ready-to-use configurations live in [`deploy/proxies/`](../../deploy/proxies):
- Caddy v2: [`deploy/proxies/Caddyfile`](../../deploy/proxies/Caddyfile)
- Nginx `auth_request`: [`deploy/proxies/nginx.conf`](../../deploy/proxies/nginx.conf)
- Traefik v3: [`deploy/proxies/traefik.yml`](../../deploy/proxies/traefik.yml)

---

## 2. Stateless Asymmetric JWT Verification (EdDSA / JWKS)

Ed25519 asymmetric signing is **enabled by default** (`JWT_USE_ED25519=true`, required for SDK JWKS verification). Downstream services never share a signing secret—they fetch public keys from:

- `GET /.well-known/openid-configuration`
- `GET /.well-known/jwks.json`

Rotate signing keys with zero downtime — running `authnz serve` nodes hot-reload `signing_keys` immediately via Redis Pub/Sub (`authnz:keys:rotated`) and periodic fallback sync (`SIGNING_KEYS_REFRESH_INTERVAL_SECONDS`), keeping retired keys in JWKS across the full `SIGNING_KEY_GRACE_SECONDS` window (covering both access and refresh token lifetimes):

```bash
# Via CLI (persists key, retires prior active keys, and broadcasts Redis Pub/Sub reload)
authnz keys rotate

# Or via superadmin HTTP API (also inspect via GET /admin/keys)
curl -X POST http://authnz:8000/admin/keys/rotate \
  -H "Authorization: Bearer <superadmin_token>"
```

For existing HS256 deployments migrating to EdDSA, set `JWT_LEGACY_HS256_ACCEPT_UNTIL` (RFC 3339 timestamp or Unix seconds) so in-flight v1 tokens continue verifying until refresh tokens naturally rotate.

---

## 3. Real-Time Revocation & Fine-Grained Authorization APIs

- **OAuth 2.1 `client_credentials` M2M Tokens (`POST /oauth/token`):** Authenticate provisioned `service_clients` via HTTP Basic or form/JSON body (`grant_type=client_credentials`) with strict scope attenuation (`400 invalid_scope`), minting EdDSA M2M JWTs verifiable statelessly across all 8 SDKs via `/.well-known/jwks.json` and immediately revocable via `DELETE /admin/service-clients/{client_id}` + `POST /oauth/introspect`.
- **Dynamic Generic OIDC & Enterprise SAML 2.0 SSO (`sso_providers`):** Register Okta, Keycloak, Auth0, Microsoft Entra ID, Google Workspace, or custom OIDC/SAML IdPs at runtime via `POST /admin/sso/providers` or `authnz sso add-oidc` / `authnz sso add-saml` (with AES-256-GCM encrypted secrets, automatic OIDC discovery + JWKS `id_token` verification protected by connect-time SSRF & no-redirect guards, pure-Rust XML-DSig/Exc-C14N SAML 2.0 SP at `/auth/saml/{slug}/{metadata,login,acs}`, and email-domain Home Realm Discovery at `POST /auth/sso/discover`).
  - **SAML JIT & Unverified OAuth Note:** New-user SSO sign-up requires a verified email by default (`OAUTH_ALLOW_UNVERIFIED_SIGNUP=false`, returning `403 EMAIL_NOT_VERIFIED`). SAML providers only mark an assertion's email verified when its domain appears in `email_domains` or `attribute_mapping.trusted_email_verified` is `true` — configure `email_domains` for every corporate domain authorized for SAML JIT provisioning.
- **RFC 7662 Token Introspection (`POST /oauth/introspect`)**: Accepts `application/x-www-form-urlencoded` or JSON (`{"token": "..."}`), authenticated via HTTP Basic or body `client_id` / `client_secret` provisioned with `authnz clients create --name billing-api`. Reports immediate `active: false` upon logout, M2M client revocation, or token-family theft cascade.
- **Authorization API (`POST /authz/check` & `POST /authz/check/batch`)**: Evaluates RBAC, ABAC (`policies/rules.json`), and optional remote OPA (`policies/authnz.rego` with circuit breaker) using the same L1/L2 permission cache.
- **Live OpenAPI & Vendored Swagger UI**: `GET /openapi.json` and zero-CDN `GET /docs` (disabled by default in production via `DOCS_ENABLED=false`; serves vendored `swagger-ui-dist` assets under `/docs/assets/*` with `script-src 'self'` CSP when enabled).

---

## 4. Email Verification, Passwordless (Magic Link / OTP) & Account Linking

- **Email Verification:** `POST /auth/register` dispatches a single-use SHA-256 verification link when `EMAIL_VERIFICATION_SEND_ON_REGISTER=true`; resend via `POST /auth/verify-email/request` and confirm via `POST /auth/verify-email` (or `GET /auth/verify-email?token=...`). Enforce verified logins with `REQUIRE_EMAIL_VERIFICATION=true` (returns `403 EMAIL_NOT_VERIFIED` only after password verification to prevent enumeration).
- **Passwordless Magic Link & 6-Digit Email OTP:** `POST /auth/magic-link/request` (`{"email": "...", "mode": "both" | "link" | "otp"}`), verified via `POST /auth/magic-link/verify` (or `GET /auth/magic-link/verify?token=...`) and `POST /auth/email-otp/verify` (`{"email": "...", "code": "123456"}`, auto-invalidated after 5 failed guesses). Automatically respects TOTP MFA if enabled and supports opt-in auto-signup via `MAGIC_LINK_ALLOW_SIGNUP=true`.
- **Account Linking (`user_identities`):** Inspect connected providers and local sign-in capabilities via `GET /auth/identities`, link new OAuth providers via `POST /auth/identities/link/{provider}` (or `/exchange`), and safely unlink via `DELETE /auth/identities/{id_or_provider}` (guarded against cross-account takeover with `409 IDENTITY_ALREADY_LINKED` and last-method lockout with `400 CANNOT_UNLINK_LAST_IDENTITY`).
- **WebAuthn Level 3 Passkeys (`webauthn_credentials`):** Full pure-Rust COSE verification across **ES256 (`-7`)**, **EdDSA (`-8`)**, **RS256 (`-257`)**, and **ES384 (`-35`)**; accepts both v1 flat payloads and standard W3C browser `PublicKeyCredential` nested JSON; O(1) indexed discoverable (usernameless) login; synced passkey (`sign_count = 0`, `BE`/`BS`) support; native `android:apk-key-hash:` / `ios:bundle-id:` origins via `WEBAUTHN_ALLOWED_ORIGINS`; passkey renaming (`PATCH /auth/webauthn/credentials/{credential_id}`); and automatic lazy backfill from legacy v1 `users.metadata.passkeys`.

---

## 5. Standard Webhooks & Synchronous OAuth Provisioning

Auth N&Z delivers lifecycle events (`user.created`, `user.login`, `user.email_verified`, `user.identity_linked`, `user.identity_unlinked`, `mfa.enabled`, `workspace.member.added`, `signing_key.rotated`, `security.token_theft`) via a transactional `webhook_outbox` with exponential backoff and **Standard Webhooks** headers:

- `webhook-id`: `msg_<id>`
- `webhook-timestamp`: Unix seconds
- `webhook-signature`: `v1,<base64(HMAC-SHA256(secret, "{id}.{timestamp}.{body}"))>`

Register async or synchronous (`oauth.provision`) webhooks:

```bash
authnz webhooks add --url https://app.example.com/webhooks/authnz --events "user.created,security.token_theft"
authnz webhooks add --url https://app.example.com/hooks/oauth-provision --events "oauth.provision" --sync --timeout-ms 2500
```

A synchronous `oauth.provision` hook can return `{"allow": false, "reason": "Domain restricted"}` to reject provisioning or `{"allow": true, "roles": ["developer"], "metadata": {"org": "acme"}}` to enrich the provisioned user.

---

## 6. First-Party SDKs & Native Bindings

> **Global vs. Workspace Roles:** JWT `roles` contains **global** roles only (`superadmin > admin > developer > editor > viewer`); workspace membership lives strictly in `workspace_id` + `workspace_role` (`admin > editor > viewer`). Every SDK enforces fail-closed role checks (unknown required roles throw/deny) and provides dedicated workspace-scoped guards (`hasWorkspaceRole` / `requireWorkspaceRole` / `require_workspace_role`).
>
> **Stateless JWKS Trade-off, `iss`/`aud`, & Transport Hardening:**
> - **Issuer & Audience Pinning:** Auth N&Z stamps `iss` (`AUTHNZ_ISSUER_URL`) and `aud` (`AUTHNZ_TOKEN_AUDIENCE`, defaulting to `AUTHNZ_ISSUER_URL`, or the requested M2M `audience` on `/oauth/token`). Configure `issuer` and `audience` on every SDK `JWKSVerifier` so tokens issued for Service A are rejected by Service B.
> - **Stateless Revocation Trade-off:** Pure JWKS verification cannot observe immediate logout, password reset, deactivation, or role changes until access-token `exp` (15m default). On high-sensitivity routes, enable real-time RFC 7662 revocation by passing `introspect: true` + `AuthNZClient` to the SDK middleware/guard.
> - **JWKS Resilience & TLS:** Every SDK enforces `https://` for non-loopback Auth N&Z URLs (opt-in `allowInsecureHttp` for private networks), disables HTTP redirects, filters strictly to `OKP`/`Ed25519` (`EdDSA`) keys, and throttles unknown-`kid` refreshes with a 30s cooldown, single-flight coalescing, and negative caching.
> - **Browser Client `allowedOrigins`:** `@l4s3r/authnz-client`'s `client.fetch()` attaches `Authorization`, `X-CSRF-Token`, `credentials`, and 401 refresh retries **only** for `baseUrl`'s origin plus any explicitly configured `allowedOrigins`; requests to other origins pass straight through untouched.
> - **Webhook Replay Protection:** Every SDK webhook verifier enforces a 300s default tolerance when `<= 0` and provides a `WebhookReplayCache` / replay-dedup helper to reject replayed `webhook-id` deliveries within the window.

### TypeScript / Node.js ([`sdks/typescript`](../../sdks/typescript))

```ts
import { AuthNZClient, JWKSVerifier, expressRequireAuth } from "@l4s3r/authnz-sdk";

const verifier = new JWKSVerifier("http://authnz:8000");
const client = new AuthNZClient({ baseUrl: "http://authnz:8000" });

app.get("/api/admin", expressRequireAuth({ verifier, client, requiredRole: "admin" }), (req, res) => {
  res.json({ sub: req.authnz?.sub, roles: req.authnz?.roles });
});
```

### Go ([`sdks/go`](../../sdks/go))

```go
verifier := authnz.NewJWKSVerifier("http://authnz:8000", 5*time.Minute)
mux.Handle("/api/admin", authnz.RequireAuth(verifier, "admin")(adminHandler))
```

### Python v2.0 ([`auth_nz`](../../auth_nz))

```python
from fastapi import Depends, FastAPI
from auth_nz import AuthNZClient, JWKSVerifier, require_auth, require_role

verifier = JWKSVerifier("http://authnz:8000")
client = AuthNZClient("http://authnz:8000")
app = FastAPI()

@app.get("/api/me")
async def me(claims = Depends(require_auth(verifier, client))):
    return {"sub": claims["sub"], "roles": claims.get("roles", [])}
```

### C# / .NET 8+ / ASP.NET Core ([`sdks/dotnet`](../../sdks/dotnet))

```csharp
var verifier = new JwksVerifier("http://authnz:8000");
var client = new AuthNZClient("http://authnz:8000");
app.UseAuthNZ(new AuthNZMiddlewareOptions { Verifier = verifier, Client = client, RequiredRole = "viewer" });
```

### Java 17+ / Spring Boot 3 ([`sdks/java`](../../sdks/java))

```java
var filter = new AuthNZServletFilter(new JwksVerifier("http://authnz:8000"), new AuthNZClient("http://authnz:8000"), "viewer");
```

### PHP 8.2+ / Laravel ([`sdks/php`](../../sdks/php))

```php
$mw = new \L4s3r\AuthNZ\Middleware(new \L4s3r\AuthNZ\JwksVerifier('http://authnz:8000'), requiredRole: 'viewer');
```

### Ruby 3.1+ / Rack / Rails ([`sdks/ruby`](../../sdks/ruby))

```ruby
use AuthNZ::RackMiddleware, verifier: AuthNZ::JwksVerifier.new("http://authnz:8000"), required_role: "viewer"
```

### Frontend Browser / React 18–19 / Vue 3 ([`sdks/client`](../../sdks/client))

Zero-dependency browser client (`@l4s3r/authnz-client`) with HttpOnly cookie mode, automatic double-submit CSRF (`X-CSRF-Token` from the `csrf_token` cookie on mutating requests and cookie refreshes), single-flight refresh deduplication (preventing token-family theft cascade on parallel 401 retries), `BroadcastChannel` cross-tab sync, 1-call WebAuthn Level 3 Passkeys, Magic Link/OTP, MFA, and Enterprise SSO Home Realm Discovery:

> **Server Edge & Defense-in-Depth Hardening:**
> - In production, configure `CORS_ALLOWED_ORIGINS` (and optional `CORS_ORIGIN_REGEX`), set `TRUSTED_PROXY_HEADERS=true` + `TRUSTED_PROXY_HOPS` only behind a trusted reverse proxy, and keep `REVOCATION_FAIL_CLOSED=true` so Redis outages fail closed (`503`) rather than accepting potentially revoked tokens.
> - Custom browser clients using cookie mode must echo the `csrf_token` cookie in the `X-CSRF-Token` header on `POST`/`PUT`/`PATCH`/`DELETE` requests and cookie-backed `/auth/refresh` calls (Bearer-authenticated requests are exempt).
> - `POST /auth/oauth/{provider}/exchange` and `POST /auth/identities/link/{provider}/exchange` are SPA/mobile public-client PKCE endpoints (no server-side `oauth_state` session) and require a valid RFC 7636 `code_verifier` (`>= 43` characters); confidential web apps should use `/auth/oauth/{provider}/login` + `/callback`.
> - Password hashing defaults to **Argon2id** (`PASSWORD_HASH_ALGORITHM=argon2id`; legacy bcrypt rejects passwords `> 72` UTF-8 bytes), login/forgot-password return uniform anti-enumeration errors, Prometheus `/metrics` labels use Axum `MatchedPath` templates, `X-Request-ID` is sanitized (`<= 64` chars, `[A-Za-z0-9._-]`), and only `superadmin` may grant `admin` or `superadmin` roles.

```tsx
import { createAuthNZClient } from "@l4s3r/authnz-client";
import { AuthNZProvider, useAuth } from "@l4s3r/authnz-client/react";

const authClient = createAuthNZClient({ baseUrl: "https://auth.example.com" });

// React: wrap root in <AuthNZProvider client={authClient}> and call useAuth()
// Vue 3: app.use(createAuthNZPlugin(authClient)) and call useAuth() from "@l4s3r/authnz-client/vue"
```

### Embedded Native Libraries

- **Rust (Axum)**: Embed `authnz_server::build_router(state)` directly inside your Axum router ([`crates/authnz-server`](../../crates/authnz-server)).
- **Python (PyO3)**: [`bindings/python`](../../bindings/python) compiles `auth_nz._core` for zero-overhead password hashing, JWKS verification, TOTP, webhooks, and policy evaluation.
- **Node.js (napi-rs)**: [`bindings/node`](../../bindings/node) (`@l4s3r/authnz`).
- **WebAssembly / Edge (wasm-bindgen)**: [`bindings/wasm`](../../bindings/wasm) (`@l4s3r/authnz-wasm`, verify-only for Cloudflare Workers / Deno / browsers).
- **C / C++ / Universal FFI**: [`bindings/c`](../../bindings/c) (`libauthnz_ffi` + [`include/authnz.h`](../../bindings/c/include/authnz.h)).

---

## 7. Live OpenAPI 3.1, Embedded Rego (`regorus`) & Admin Console UI

- **Live OpenAPI 3.1 Spec (`GET /openapi.json`) & Vendored Swagger UI (`GET /docs`):** Compile-time `utoipa` schema covering every v2.0/v2.1 endpoint (`BearerAuth`, `CookieAuth`, `BasicAuth`); legacy v1 snapshot remains available at `GET /openapi.v1.json`. Interactive `/docs` serves vendored assets from `/docs/assets/*` with `script-src 'self'` CSP and is disabled by default in production (`DOCS_ENABLED=false`).
- **Embedded Pure-Rust OPA Rego v1 (`regorus`):** Evaluates [`policies/authnz.rego`](../../policies/authnz.rego) (configurable via `REGO_ENABLED`, `REGO_POLICY_PATH`, `REGO_QUERY`) directly in-process in microseconds with zero external Go OPA sidecar, hot-reloadable via `POST /admin/policies/reload`, with ad-hoc superadmin sandbox simulation via `POST /admin/policies/simulate` (`rego_override`).
- **Self-Hosted Zero-CDN Admin Console (`GET /admin/ui`):** Embedded single-file dark operational dashboard (`ADMIN_UI_ENABLED=true`, strict CSP + `X-Frame-Options: DENY`) for managing users, live JWKS key rotation, dynamic OIDC/SAML SSO providers, OAuth 2.1 M2M service clients, Standard Webhooks, Rego policy simulations, and audit logs.

---

## 8. Production Upgrade & Operations Checklist

- **Pre-deploy database migration (`0006_security_hardening.sql`):** Because auto-migrations are disabled when `ENVIRONMENT=production`, run `authnz migrate` **before** rolling out v2.1+ binaries so `tokens_valid_after`, `token_version`, `mfa_last_totp_step`, and `user_mfa_backup_codes` exist prior to startup.
- **Fail-closed defaults & startup checks:** `REVOCATION_FAIL_CLOSED` defaults to `true` across all environments; `FORWARD_AUTH_DEFAULT_DENY` defaults to `true` in production (and non-production PostgreSQL startups emit an explicit warning naming active relaxed defaults). Always set `ENVIRONMENT=production` in production deployments.
- **Outbound SSRF protection:** Webhooks (`POST /admin/webhooks`), sync `oauth.provision` hooks, and dynamic OIDC discovery/JWKS/token/userinfo fetches enforce HTTPS in production, disable automatic redirects, and filter DNS answers at connect time against private/loopback/link-local/IMDS/NAT64 ranges (`ALLOW_PRIVATE_OUTBOUND_URLS=false` outside `testing`).
- **Release pipeline PyPI environment:** Before running [`.github/workflows/publish.yml`](../../.github/workflows/publish.yml), ensure a protected `pypi` environment exists in GitHub repository settings and is named in the PyPI Trusted Publisher configuration.
