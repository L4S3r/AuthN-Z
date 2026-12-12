---
name: auth-nz-core
description: >-
  Architectural reference and integration runbook for Auth N&Z v2.0 — the language-agnostic Rust IAM engine
  (`authnz`), EdDSA JWKS / RFC 7662 introspection / reverse-proxy forward-auth / Standard Webhooks surface,
  polyglot SDKs (TypeScript, Go, Python v2.0 `l4s3r-authnz`), and native bindings (Rust Axum, PyO3, napi-rs, WASM).
---

# Auth N&Z v2.0 — Rust IAM Engine & Polyglot Integration Guide

- **Rust Standalone Binary & Workspace**: `authnz` ([`crates/authnz-core`](../../crates/authnz-core), [`crates/authnz-store`](../../crates/authnz-store), [`crates/authnz-server`](../../crates/authnz-server), [`crates/authnz-cli`](../../crates/authnz-cli))
- **Language-Agnostic Surface**: EdDSA JWKS (`/.well-known/jwks.json`), OIDC Discovery (`/.well-known/openid-configuration`), RFC 7662 Introspection (`POST /oauth/introspect`), Reverse-Proxy Forward-Auth (`GET /authz/forward` + [`policies/routes.yaml`](../../policies/routes.yaml)), Authorization API (`POST /authz/check`, `POST /authz/check/batch`), Standard Webhooks + synchronous `oauth.provision`, async SMTP (`lettre`)
- **Native Bindings**: PyO3 ([`bindings/python`](../../bindings/python) → `auth_nz._core`), napi-rs ([`bindings/node`](../../bindings/node)), verify-only WASM ([`bindings/wasm`](../../bindings/wasm)), C/C++/Universal FFI ([`bindings/c`](../../bindings/c))
- **Polyglot SDKs**: Browser/React/Vue ([`sdks/client`](../../sdks/client) → `@l4s3r/authnz-client`), TypeScript/Node ([`sdks/typescript`](../../sdks/typescript)), Go ([`sdks/go`](../../sdks/go)), Python v2.0 ([`auth_nz`](../../auth_nz), PyPI `l4s3r-authnz` v2.0.0), C# / .NET 8 ([`sdks/dotnet`](../../sdks/dotnet)), Java 17 / Spring Boot ([`sdks/java`](../../sdks/java)), PHP 8.2 / Laravel ([`sdks/php`](../../sdks/php)), Ruby 3.1 / Rack / Rails ([`sdks/ruby`](../../sdks/ruby))
- **Extracted Domain App**: TaskTracker ([`apps/tasktracker`](../../apps/tasktracker))
- **Integration Guide**: [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md)

---

## 1. Architectural Component Map

```
               ┌──────────────────────────────────────────────────────────┐
               │   Any Downstream Service (TS, Go, Python, Rust, Edge)    │
               │  • Forward-Auth (Caddy / Nginx / Traefik / Envoy)        │
               │  • Stateless EdDSA JWKS (`/.well-known/jwks.json`)       │
               │  • RFC 7662 `/oauth/introspect` + `/authz/check`         │
               │  • Embedded native libs (Axum / PyO3 / napi-rs / WASM)   │
               └───────────────────────────┬──────────────────────────────┘
                                           │
                                           ▼
               ┌──────────────────────────────────────────────────────────┐
               │              authnz-server (Axum + Tower)                │
               │  9 Core IAM Routers + Interop Surface + lettre SMTP      │
               │  Standard Webhooks Outbox Worker + OPA Circuit Breaker   │
               └───────────────────────────┬──────────────────────────────┘
                                           │
                ┌──────────────────────────┴──────────────────────────┐
                ▼                                                     ▼
   ┌────────────────────────┐                            ┌────────────────────────┐
   │      authnz-core       │                            │      authnz-store      │
   │  #![forbid(unsafe)]    │                            │  SQLx Postgres (v1+v2) │
   │  Argon2id/Bcrypt, JWT, │                            │  Redis L2 + Pub/Sub    │
   │  TOTP, WebAuthn-compat,│                            │  Moka L1 Cache         │
   │  RBAC/ABAC, AES-GCM,   │                            │  MemoryStore fallback  │
   │  Standard Webhooks     │                            └────────────────────────┘
   └────────────────────────┘
```

### Core Workspace & Package Map

| Path | Responsibility | Key Exports / Commands |
| :--- | :--- | :--- |
| `crates/authnz-core/` | Pure, zero-`unsafe` IAM cryptography & policy engine | `PasswordHasher`, `JwtService`, `MfaService`, `DeclarativePolicyEngine`, `RoutePolicySet`, `crypto_box`, `webhook`, `webauthn_compat` |
| `crates/authnz-store/` | Persistence, migrations & multi-tier caching | `PostgresStore`, `MemoryStore`, `EphemeralStore` (Moka L1 + Redis L2/PubSub, fail-closed revocation, bounded rate limits), `migrations/0001_baseline.sql`..`0006_security_hardening.sql` |
| `crates/authnz-server/` | Embeddable Axum HTTP gateway, embedded `regorus` Rego v1 engine, live `utoipa` OpenAPI 3.1, & zero-CDN Admin Console (`/admin/ui`) | `AppState`, `build_router()`, `EmbeddedRegoEngine`, `build_openapi_spec()`, `EmailDispatcher`, `webhooks::spawn_outbox_worker()` |
| `crates/authnz-cli/` | Single operator & server CLI binary (`authnz`) | `serve`, `migrate`, `users`, `workspaces`, `policies`, `audit`, `health`, `db`, `seed-admin`, `promote-admin`, `keys generate\|rotate`, `clients`, `webhooks` |
| `auth_nz/` | Lean Python v2.0 PyPI package (`l4s3r-authnz`) | `JWKSVerifier`, `AuthNZClient`, `WebhookReplayCache`, `require_auth`, `require_role`, `require_workspace_role`, `require_permission`, `Base`, `AuthNZUserMixin`, `register_exception_handlers`, `auth_nz.core` (PyO3) |
| `sdks/client/` | Zero-dependency Browser / React 18–19 / Vue 3 client SDK | `createAuthNZClient`, `AuthNZBrowserClient`, `AuthNZApiError`, `@l4s3r/authnz-client/react`, `@l4s3r/authnz-client/vue`, `@l4s3r/authnz-client/webauthn` |
| `sdks/typescript/` | Zero-dependency Node.js/TS SDK | `JWKSVerifier`, `AuthNZClient`, `expressRequireAuth`, `fastifyRequireAuth`, `verifyStandardWebhook` |
| `sdks/go/` | Zero-dependency Go stdlib SDK | `NewJWKSVerifier`, `Client`, `RequireAuth`, `ClaimsFromContext`, `VerifyStandardWebhook` |
| `bindings/{python,node,wasm}/` | Native embedded libraries over `authnz-core` | PyO3 (`maturin`), napi-rs (`@l4s3r/authnz`), wasm-bindgen (`@l4s3r/authnz-wasm`) |
| `deploy/proxies/` | Reverse-proxy forward-auth recipes | `Caddyfile`, `nginx.conf`, `traefik.yml` |
| `apps/tasktracker/` | Decoupled TaskTracker showcase service | FastAPI tasks/notifications/WebSockets authenticated via `auth_nz` v2.0 |

---

## 2. Quick Integration Recipes

### Recipe 1: Python / FastAPI Resource Server (`l4s3r-authnz` 2.0)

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

verifier = JWKSVerifier("https://auth.example.com", issuer="https://auth.example.com", audience="https://api.example.com")
client = AuthNZClient("https://auth.example.com")

app = FastAPI(title="Resource Microservice")
register_exception_handlers(app)

@app.get("/api/me")
async def get_my_profile(claims=Depends(require_auth(verifier, client))):
    return {"id": claims["sub"], "roles": claims.get("roles", [])}

@app.post("/api/tasks")
async def create_task(claims=Depends(require_permission(verifier, client, "create", "tasks"))):
    return {"status": "created", "actor": claims["sub"]}

@app.delete("/api/admin/purge")
async def admin_purge(claims=Depends(require_role(verifier, "admin", client))):
    return {"status": "purged"}
```

### Recipe 2: Linked-Identity Shared PostgreSQL Table (D7)

Hosts sharing PostgreSQL with Rust Auth N&Z may add nullable or defaulted columns to `users` (Rust never runs `SELECT *` and inserts only its own columns):

```python
from typing import Optional
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column
from auth_nz import AuthNZUserMixin, Base

class User(Base, AuthNZUserMixin):
    __tablename__ = "users"
    stripe_customer_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
```

### Recipe 3: Operator CLI (`authnz`)

```bash
# Run locally with in-memory store (zero DB setup; Ed25519 & Argon2id enabled by default)
authnz serve --memory-store

# Production setup
authnz migrate
authnz seed-admin --username admin --email admin@example.com --password "SecretPassword123!"
authnz keys rotate
authnz clients create --name billing-api --scopes introspect,authz:check
authnz webhooks add --url https://app.example.com/webhooks/authnz --events "user.created,security.token_theft"
authnz policies simulate --roles developer --action create --resource-type tasks
authnz audit tail --limit 25 --severity CRITICAL
```

---

## 3. Verification Commands

```bash
# Rust workspace formatting, clippy, unit & golden compatibility tests
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test

# Native Node & WASM bindings compile check
cargo check --manifest-path bindings/node/Cargo.toml
cargo check --manifest-path bindings/wasm/Cargo.toml

# Black-box HTTP contract & cross-language EdDSA suite (auto-spawns Rust `authnz`)
cargo build --bin authnz
pytest -c contract/pytest.ini contract/tests -v

# Python v2.0 SDK + PyO3 extension & decoupled TaskTracker tests
pytest tests -v
pytest apps/tasktracker/tests -v

# TypeScript SDKs & Go SDK tests
node --test sdks/typescript/test/sdk.test.ts
node --test sdks/client/test/client.unit.test.ts sdks/client/test/client.live.test.ts
(cd sdks/go && go test -v ./...)
```
