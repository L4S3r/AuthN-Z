# Auth N&Z — Language-Agnostic Rust IAM & Authorization Engine

[![Rust](https://img.shields.io/badge/Rust-2021%20(Axum%20%2B%20SQLx)-orange.svg)](https://www.rust-lang.org/)
[![PyPI Version](https://img.shields.io/pypi/v/l4s3r-authnz.svg)](https://pypi.org/project/l4s3r-authnz/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/l4s3r-authnz.svg)](https://pypi.org/project/l4s3r-authnz/)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-purple.svg)](LICENSE)

> "I don't care if the user exists; I care if they are authorized to perform this specific action."

**Auth N&Z v2.0** is a production-grade, **language-agnostic** Identity and Access Management (IAM) engine written in **Rust** (`axum`, `sqlx`, `moka`, `redis`, `lettre`) with full v1 PostgreSQL/Redis/crypto compatibility, asymmetric EdDSA JWKS, reverse-proxy forward-auth, RFC 7662 token introspection, Standard Webhooks, polyglot backend SDKs (**TypeScript/Node**, **Go**, **Python**, **C# / .NET**, **Java / Spring Boot**, **PHP / Laravel**, **Ruby / Rails**), a zero-dependency frontend client SDK (**Browser / React 18–19 / Vue 3** `@l4s3r/authnz-client`), and native embedded libraries (**Rust Axum**, **PyO3**, **napi-rs**, **WASM**, **C/C++ FFI**).

> Looking to integrate from **Node.js, Go, Python, Rust, Java, C#, PHP, Ruby, or Edge Workers**? Read the [Language-Agnostic Integration Guide](docs/integration/language-agnostic.md).

---

## Key Capabilities

### 1. Authentication (AuthN)
- **Dual-Engine Password Hashing:** Argon2id (default, OWASP recommended) & Bcrypt (`<= 72`-byte guard) with transparent zero-downtime rehash migration on login.
- **Asymmetric EdDSA (Ed25519) + Legacy HS256 JWTs:** Enabled by default (`JWT_USE_ED25519=true`) with `iss`/`aud` claims, published via `GET /.well-known/jwks.json` and `GET /.well-known/openid-configuration`, AES-256-GCM encrypted key persistence (`signing_keys`), zero-downtime live hot-reload (`POST /admin/keys/rotate` / `authnz keys rotate` + Redis Pub/Sub cluster sync), and opt-in `JWT_LEGACY_HS256_ACCEPT_UNTIL` migration window.
- **Stateless Token Families & Theft Cascade:** Automatic refresh token rotation with instant family-wide cascade revocation on replay/theft.
- **Stateful Redis Distributed Sessions:** Sub-millisecond session validation and remote multi-device logout (`logout_all_devices`).
- **Email Verification, Passwordless Magic Link & 6-Digit OTP:** Optional login verification enforcement (`REQUIRE_EMAIL_VERIFICATION`), anti-enumeration magic link + OTP login with brute-force lockouts and MFA preservation, and normalized multi-provider Account Linking (`/auth/identities`).
- **WebAuthn Level 3 Passkeys:** Pure-Rust FIDO2/Passkey verification supporting `ES256`, `EdDSA`, `RS256`, and `ES384`, synced cloud passkeys (`sign_count == 0`), W3C browser JSON + v1 flat payloads, O(1) indexed discoverable login, credential renaming, and lockout protection.
- **RFC 6238 TOTP MFA & Trusted Devices:** Authenticator enrollment, constant-time single-use recovery backup codes, and User-Agent-bound trusted device tokens.
- **Social OAuth2, Dynamic Generic OIDC & Pure-Rust Enterprise SAML 2.0 SSO:** Built-in Google, GitHub, and Microsoft Entra ID plus runtime-configurable OIDC providers (Okta, Keycloak, Auth0, Cognito, Authentik with auto-discovery + JWKS `id_token` verification), pure-Rust SAML 2.0 SP (`GET /auth/saml/{slug}/metadata`, HTTP-Redirect `AuthnRequest`, HTTP-POST ACS with XML-DSig/XSW/replay protection), and email-domain Home Realm Discovery (`POST /auth/sso/discover`).
- **OAuth 2.1 `client_credentials` M2M Tokens (`POST /oauth/token`):** Scope-attenuated EdDSA JWTs for backend microservices and automation backed by `service_clients` with instant deletion revocation.
- **Transactional SMTP (`lettre`):** Non-blocking Rustls STARTTLS/TLS verification, magic link, OTP, password-reset, and workspace invitation emails with graceful console fallback.

![W3C FIDO2 and WebAuthn Passkey Ceremony Flowchart](assets/webauthn_passkey_ceremony_flowchart.jpg)

---

### 2. Authorization (AuthZ), Interop & Multi-Tenancy
- **Reverse-Proxy Forward-Auth (`GET /authz/forward`):** Zero-code auth for Caddy, Nginx `auth_request`, Traefik ForwardAuth, and Envoy `ext_authz` backed by [`policies/routes.yaml`](policies/routes.yaml) (ready-to-use proxy configs in [`deploy/proxies/`](deploy/proxies)).
- **RFC 7662 Token Introspection (`POST /oauth/introspect`):** Real-time revocation & family checks authenticated via `service_clients`.
- **Language-Neutral Authorization API (`POST /authz/check`, `POST /authz/check/batch`):** Hierarchical RBAC (`superadmin` > `admin` > `developer` > `editor` > `viewer`), declarative ABAC ([`policies/rules.json`](policies/rules.json)), **embedded pure-Rust OPA Rego v1 (`regorus`)** evaluating [`policies/authnz.rego`](policies/authnz.rego) in-process with zero sidecar + hot-reload & ad-hoc sandbox simulation, and optional remote OPA sidecar with atomic circuit breaker.
- **Standard Webhooks & Outbox:** Signed (`webhook-id`, `webhook-timestamp`, `webhook-signature` HMAC-SHA256) async lifecycle events (`user.created`, `user.login`, `mfa.enabled`, `workspace.member.added`, `security.token_theft`) with transactional outbox retries.
- **Multi-Tenant Workspaces:** Isolated tenant boundaries, scoped roles, invitations, and contextual `POST /auth/workspaces/switch`.

![Distributed Policy Storage and OPA Architecture](assets/opa_policy_engine_architecture.jpg)

---

### 3. Observability, Caching & Telemetry
- **Multi-Tier L1/L2 Caching:** Moka in-process L1 cache + Redis L2 cache with cluster-wide Pub/Sub invalidation.
- **HTTP Conditional 304 Fast-Path:** Deterministic weak ETag (`W/"..."`) and `Cache-Control` negotiation on `/auth/me`, `/auth/webauthn/credentials`, and `/auth/trusted-devices`.
- **Prometheus Metrics (`GET /metrics`) & Health Probes (`GET /health/live`, `GET /health/ready`, `GET /health`).**
- **Live OpenAPI 3.1 (`utoipa`), Vendored Swagger UI & Built-In Admin Console:** Live compile-time OpenAPI 3.1 at `GET /openapi.json`, zero-CDN vendored Swagger UI at `GET /docs` (disabled by default in production via `DOCS_ENABLED=false`; `script-src 'self'` CSP when enabled), and a zero-CDN, CSP-hardened self-hosted Admin Console at `GET /admin/ui` (manage users, JWKS rotation, OIDC/SAML SSO providers, M2M service clients, webhooks, Rego policy simulator, and audit logs).
- **Tamper-Evident Audit Logging:** Queryable security audit log with severity filtering (`GET /audit/logs`, `GET /workspaces/{id}/audit-logs`).

![Observability & Telemetry Architecture](assets/observability_telemetry_architecture.jpg)

---

## Repository Architecture

![Full-Stack System Architecture](assets/system_architecture_diagram.jpg)

```
Auth N&Z/
├── Cargo.toml                 # Rust workspace root (v2.0.0)
├── crates/
│   ├── authnz-core/           # Pure, #![forbid(unsafe_code)] crypto, JWT/JWKS, OIDC/SAML 2.0, MFA, WebAuthn L3, RBAC/ABAC, webhooks
│   ├── authnz-store/          # SQLx PostgreSQL store + migrations, Redis L2/sessions/pub-sub, Moka L1 cache, MemoryStore
│   ├── authnz-server/         # Embeddable Axum Router: IAM, Passkeys, OIDC/SAML SSO, OAuth 2.1 M2M, JWKS, introspect, /authz/*, SMTP
│   └── authnz-cli/            # Single `authnz` binary: serve, migrate, users, workspaces, policies, audit, keys, clients, sso, webhooks
├── bindings/
│   ├── python/                # PyO3 native extension (`auth_nz._core`) bundled into `l4s3r-authnz` wheels via maturin
│   ├── node/                  # napi-rs native addon (`@l4s3r/authnz`)
│   ├── wasm/                  # wasm-bindgen verify-only edge bindings (`@l4s3r/authnz-wasm`)
│   └── c/                     # C / C++ / Universal FFI (`cdylib` + `staticlib` + `include/authnz.h`)
├── sdks/
│   ├── client/                # Zero-dependency Browser / React 18–19 / Vue 3 client SDK (`@l4s3r/authnz-client`)
│   ├── typescript/            # Zero-dependency TypeScript/Node backend SDK + Express/Fastify middleware
│   ├── go/                    # Zero-dependency Go stdlib SDK + net/http middleware
│   ├── dotnet/                # C# / .NET 8+ / ASP.NET Core SDK + middleware (`L4s3r.AuthNZ`)
│   ├── java/                  # Zero-dependency Java 17+ / Spring Boot 3 SDK + Servlet filter
│   ├── php/                   # Zero-dependency PHP 8.2+ (libsodium) / Laravel SDK + middleware
│   └── ruby/                  # Zero-dependency Ruby 3.1+ (OpenSSL 3) / Rack / Rails gem
├── auth_nz/                   # Python v2.0 package (`JWKSVerifier`, `AuthNZClient`, `require_auth`, `AuthNZUserMixin`, PyO3 core)
├── policies/
│   ├── rules.json             # Declarative RBAC and ABAC rule definitions
│   ├── routes.yaml            # Forward-auth route-to-permission/role/public mapping
│   └── authnz.rego            # Open Policy Agent Rego policy suite
├── deploy/proxies/            # Ready-to-use Caddy, Nginx, and Traefik forward-auth configs
├── contract/                  # Frozen OpenAPI v1 spec, golden fixtures, black-box HTTP contract & cross-language test suite
├── apps/tasktracker/          # Extracted TaskTracker domain application (secured by auth_nz v2.0)
└── examples/task_tracker_app/ # Minimal FastAPI consumer example
```

---

## JWT Token Security & Session Lifecycle

![Token Security Lifecycle Flowchart](assets/token_security_lifecycle_flowchart.jpg)

1. **Initial Authentication:** User signs in via password, TOTP MFA, passkey, or OAuth2/OIDC PKCE and receives an EdDSA access token + rotating refresh token (both JSON and HttpOnly cookies).
2. **Token Family Lineage:** Each refresh cycle rotates both tokens. Replaying an already-consumed refresh token immediately triggers a **Theft Cascade Revocation** of the entire family and emits a `security.token_theft` webhook.
3. **Stateless or Real-Time Verification:** Downstream services verify EdDSA tokens locally via cached `/.well-known/jwks.json`, or call `POST /oauth/introspect` / `GET /authz/forward` for instant revocation enforcement.

---

## Quickstart

### 1. Run Standalone Locally (Zero External Dependencies)

```bash
cargo run --bin authnz -- serve --memory-store
```

Interactive Swagger docs: **http://localhost:8000/docs**  
Built-in Admin Console: **http://localhost:8000/admin/ui**  
Live OpenAPI 3.1 Spec: **http://localhost:8000/openapi.json**  
OIDC Discovery: **http://localhost:8000/.well-known/openid-configuration**  
JWKS: **http://localhost:8000/.well-known/jwks.json**

### 2. Local Environment Configuration (PostgreSQL + Redis)

```bash
cp .env.example .env
cargo run --bin authnz -- migrate
cargo run --bin authnz -- seed-admin --username admin --email admin@example.com --password "ChangeMeNow!123"
cargo run --bin authnz -- serve
```

### 3. Docker Compose Stack (Distroless Rust Image + Postgres 16 + Redis 7)

Generate required secrets in `.env` first (`docker-compose.yml` fails fast if `AUTHNZ_KEY_ENCRYPTION_KEY`, `POSTGRES_PASSWORD`, or `REDIS_PASSWORD` is unset, and binds Postgres/Redis ports to `127.0.0.1` only):

```bash
# Generate required secrets into .env
cat <<EOF > .env
AUTHNZ_KEY_ENCRYPTION_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
EOF

# Start core stack (authnz + postgres + redis)
docker compose up -d

# Optional: include OPA sidecar and/or Caddy forward-auth proxy
docker compose --profile opa --profile proxy up -d

# Bootstrap initial superadmin & inspect DB stats
docker compose exec authnz authnz seed-admin --username admin --email admin@example.com --password "ChangeMeNow!123"
docker compose exec authnz authnz db stats

# View logs / tear down
docker compose logs -f authnz
docker compose down -v
```

> **Production Upgrade & Migration Notes (v2.1+):**
> - **Pre-deploy migration required:** Auto-migrations are disabled when `ENVIRONMENT=production`. Run `authnz migrate` **before** rolling out v2.1+ so `0006_security_hardening.sql` (`tokens_valid_after`, `token_version`, `mfa_last_totp_step`, `user_mfa_backup_codes`) is applied prior to startup; otherwise user queries selecting those columns will fail.
> - **SAML & OAuth JIT verification:** Unverified new-user SSO sign-up is rejected by default (`OAUTH_ALLOW_UNVERIFIED_SIGNUP=false`, returning `403 EMAIL_NOT_VERIFIED`). For SAML 2.0 providers, ensure authorized corporate domains are listed in `email_domains` (or set `attribute_mapping.trusted_email_verified: true` for trusted IdPs).
> - **Outbound SSRF protection:** Admin-configured webhooks and dynamic OIDC endpoints block private, loopback, link-local/IMDS, and redirect targets by default (`ALLOW_PRIVATE_OUTBOUND_URLS=false` outside `testing`). Set `ALLOW_PRIVATE_OUTBOUND_URLS=true` only when connecting to internal VPC services.

---

## Integration Patterns (Any Language)

Full examples live in [`docs/integration/language-agnostic.md`](docs/integration/language-agnostic.md).

### Pattern A: Zero-Code Reverse-Proxy Forward-Auth (Any Language)

Drop [`deploy/proxies/Caddyfile`](deploy/proxies/Caddyfile), [`deploy/proxies/nginx.conf`](deploy/proxies/nginx.conf), or [`deploy/proxies/traefik.yml`](deploy/proxies/traefik.yml) in front of any backend. Auth N&Z validates requests against [`policies/routes.yaml`](policies/routes.yaml) and injects `X-Auth-User-Id`, `X-Auth-Email`, `X-Auth-Roles`, and `X-Auth-Workspace-Id`.

### Pattern B: Python / FastAPI v2.0 SDK (`pip install l4s3r-authnz`)

```python
from fastapi import Depends, FastAPI
from auth_nz import (
    AuthNZClient,
    JWKSVerifier,
    register_exception_handlers,
    require_auth,
    require_permission,
    require_role,
)

verifier = JWKSVerifier("http://authnz:8000")
client = AuthNZClient("http://authnz:8000")

app = FastAPI(title="Billing Microservice")
register_exception_handlers(app)

@app.get("/api/me")
async def me(claims=Depends(require_auth(verifier, client))):
    return {"sub": claims["sub"], "roles": claims.get("roles", [])}

@app.post("/api/tasks")
async def create_task(claims=Depends(require_permission(verifier, client, "create", "tasks"))):
    return {"status": "created", "actor": claims["sub"]}

@app.delete("/api/admin/purge")
async def admin_purge(claims=Depends(require_role(verifier, "admin", client))):
    return {"status": "purged"}
```

Need extra columns on `users` in a shared PostgreSQL database? Inherit `auth_nz.AuthNZUserMixin` on `auth_nz.Base` (nullable or defaulted columns only; Rust never runs `SELECT *`).

### Pattern C: Polyglot SDKs (TypeScript, Go, C#/.NET, Java, PHP, Ruby)

All SDKs verify EdDSA tokens locally via `/.well-known/jwks.json`, call `/oauth/introspect` & `/authz/check`, verify Standard Webhooks in constant time, and provide framework middleware:
- **TypeScript / Node.js:** [`sdks/typescript`](sdks/typescript) (Express / Fastify)
- **Go:** [`sdks/go`](sdks/go) (`net/http`)
- **C# / .NET 8+:** [`sdks/dotnet`](sdks/dotnet) (ASP.NET Core `UseAuthNZ`)
- **Java 17+ / Spring Boot 3:** [`sdks/java`](sdks/java) (`AuthNZServletFilter`)
- **PHP 8.2+ / Laravel:** [`sdks/php`](sdks/php) (built-in `ext-sodium`)
- **Ruby 3.1+ / Rails / Rack:** [`sdks/ruby`](sdks/ruby) (`AuthNZ::RackMiddleware`)

### Pattern D: Embedded Rust Axum Router & Native Bindings

- **Rust hosts:** embed `authnz_server::build_router(state)` directly into any Axum application ([`crates/authnz-server`](crates/authnz-server)).
- **Native crypto/policy libraries:** see [`bindings/README.md`](bindings/README.md) for PyO3 (`auth_nz._core`), napi-rs (`@l4s3r/authnz`), verify-only WASM (`@l4s3r/authnz-wasm`), and C/C++/Universal FFI ([`bindings/c/include/authnz.h`](bindings/c/include/authnz.h)).

---

## Operator CLI (`authnz`)

All administration, migration, key rotation, client provisioning, and webhook management live in one single binary:

```bash
# Server & schema migrations
authnz serve --host 0.0.0.0 --port 8000
authnz migrate

# Users & bootstrap
authnz seed-admin --username admin --email admin@example.com --password "SecretPassword123!"
authnz promote-admin alice@example.com --role superadmin
authnz users list
authnz users create --username alice --email alice@example.com --password "SecretPassword123!" --role admin
authnz users reset-password alice@example.com --password "NewSecretPassword123!"
authnz users delete alice@example.com

# Signing keys (Ed25519 JWKS rotation)
authnz keys generate
authnz keys rotate

# RFC 7662 service clients & Standard Webhooks
authnz clients create --name billing-api --scopes introspect,authz:check
authnz clients list
authnz webhooks add --url https://app.example.com/webhooks/authnz --events "user.created,security.token_theft"
authnz webhooks add --url https://app.example.com/hooks/oauth-provision --events "oauth.provision" --sync
authnz webhooks list

# Workspaces, policies, audit & diagnostics
authnz workspaces list --email admin@example.com --superadmin
authnz workspaces create --name "Acme Corp" --slug acme --owner admin@example.com
authnz policies inspect
authnz policies simulate --roles developer --action create --resource-type tasks
authnz audit tail --limit 25 --severity CRITICAL
authnz db stats
authnz db purge-audit
authnz health check
```

---

## Running the Test Suites

```bash
# 1. Rust workspace formatting, clippy, unit tests & Python v1 golden compatibility tests
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test

# 2. Native Node (napi-rs) & WASM bindings compile check
cargo check --manifest-path bindings/node/Cargo.toml
cargo check --manifest-path bindings/wasm/Cargo.toml

# 3. Black-box HTTP contract & cross-language EdDSA interop suite (auto-spawns Rust `authnz`)
cargo build --bin authnz
pytest -c contract/pytest.ini contract/tests -v

# 4. Python v2.0 SDK + PyO3 extension tests & extracted TaskTracker tests
python -m maturin develop --release
pytest tests -v
pytest apps/tasktracker/tests -v

# 5. TypeScript SDK & Go SDK tests
node --test sdks/typescript/test/sdk.test.ts
(cd sdks/go && go test -v ./...)
```

---

## License
MIT License. Auth N&Z is built for enterprise-grade security, compliance, and polyglot developer velocity.
