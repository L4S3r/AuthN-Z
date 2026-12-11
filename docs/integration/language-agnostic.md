# Language-Agnostic Integration Guide (Auth N&Z v2)

Auth N&Z runs as a standalone Rust IAM engine (`authnz serve`) **and** ships native embedded libraries (`authnz-server`, PyO3, napi-rs, WASM). Any backend in **TypeScript/Node.js, Go, Python, Rust, Java, C#, PHP, Ruby, or Edge Workers** can authenticate and authorize users through one of four integration patterns.

---

## 1. Zero-Code Reverse-Proxy Forward-Auth (Any Language)

Put Caddy, Nginx, Traefik, or Envoy in front of your service and point forward-auth to `GET /authz/forward`. Auth N&Z validates the `Authorization: Bearer` token or `access_token` HttpOnly cookie, checks route rules in [`policies/routes.yaml`](../../policies/routes.yaml), and injects trusted identity headers into upstream requests:

- `X-Auth-User-Id`
- `X-Auth-Email`
- `X-Auth-Roles`
- `X-Auth-Workspace-Id`

Ready-to-use configurations live in [`deploy/proxies/`](../../deploy/proxies):
- Caddy v2: [`deploy/proxies/Caddyfile`](../../deploy/proxies/Caddyfile)
- Nginx `auth_request`: [`deploy/proxies/nginx.conf`](../../deploy/proxies/nginx.conf)
- Traefik v3: [`deploy/proxies/traefik.yml`](../../deploy/proxies/traefik.yml)

---

## 2. Stateless Asymmetric JWT Verification (EdDSA / JWKS)

Enable Ed25519 asymmetric signing on the Auth N&Z server (`JWT_USE_ED25519=true`). Downstream services never share a signing secret—they fetch public keys from:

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
- **Dynamic Generic OIDC & Enterprise SAML 2.0 SSO (`sso_providers`):** Register Okta, Keycloak, Auth0, Microsoft Entra ID, Google Workspace, or custom OIDC/SAML IdPs at runtime via `POST /admin/sso/providers` or `authnz sso add-oidc` / `authnz sso add-saml` (with AES-256-GCM encrypted secrets, automatic OIDC discovery + JWKS `id_token` verification, pure-Rust XML-DSig/Exc-C14N SAML 2.0 SP at `/auth/saml/{slug}/{metadata,login,acs}`, and email-domain Home Realm Discovery at `POST /auth/sso/discover`).
- **RFC 7662 Token Introspection (`POST /oauth/introspect`)**: Accepts `application/x-www-form-urlencoded` or JSON (`{"token": "..."}`), authenticated via HTTP Basic or body `client_id` / `client_secret` provisioned with `authnz clients create --name billing-api`. Reports immediate `active: false` upon logout, M2M client revocation, or token-family theft cascade.
- **Authorization API (`POST /authz/check` & `POST /authz/check/batch`)**: Evaluates RBAC, ABAC (`policies/rules.json`), and optional remote OPA (`policies/authnz.rego` with circuit breaker) using the same L1/L2 permission cache.
- **Live OpenAPI & Swagger**: `GET /openapi.json` and `GET /docs`.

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

Zero-dependency browser client (`@l4s3r/authnz-client`) with HttpOnly cookie mode, single-flight refresh deduplication (preventing token-family theft cascade on parallel 401 retries), `BroadcastChannel` cross-tab sync, 1-call WebAuthn Level 3 Passkeys, Magic Link/OTP, MFA, and Enterprise SSO Home Realm Discovery:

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

- **Live OpenAPI 3.1 Spec (`GET /openapi.json`) & Swagger UI (`GET /docs`):** Compile-time `utoipa` schema covering every v2.0/v2.1 endpoint (`BearerAuth`, `CookieAuth`, `BasicAuth`); legacy v1 snapshot remains available at `GET /openapi.v1.json`.
- **Embedded Pure-Rust OPA Rego v1 (`regorus`):** Evaluates [`policies/authnz.rego`](../../policies/authnz.rego) (configurable via `REGO_ENABLED`, `REGO_POLICY_PATH`, `REGO_QUERY`) directly in-process in microseconds with zero external Go OPA sidecar, hot-reloadable via `POST /admin/policies/reload`, with ad-hoc superadmin sandbox simulation via `POST /admin/policies/simulate` (`rego_override`).
- **Self-Hosted Zero-CDN Admin Console (`GET /admin/ui`):** Embedded single-file dark operational dashboard (`ADMIN_UI_ENABLED=true`, strict CSP + `X-Frame-Options: DENY`) for managing users, live JWKS key rotation, dynamic OIDC/SAML SSO providers, OAuth 2.1 M2M service clients, Standard Webhooks, Rego policy simulations, and audit logs.
