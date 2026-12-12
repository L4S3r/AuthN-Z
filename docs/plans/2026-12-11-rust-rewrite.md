# Plan: Rewrite Auth N&Z in Rust + make it language-agnostic

- **Date:** 2026-12-11
- **Status:** Complete (v2.0 cutover finished) — Rust standalone server (`authnz-core`, `authnz-store`, `authnz-server`, `authnz-cli` with `lettre` SMTP), PyO3/napi-rs/WASM bindings, TypeScript/Go/Python v2.0 SDKs, decoupled `apps/tasktracker/`, Docker & CI live; legacy Python v1 server, CLI, and Alembic retired.
- **Scope:** Full rewrite of the IAM engine in Rust with feature parity. Add a language-agnostic integration surface (service + native bindings). Move the task/team/notification domain out.

## 1. Decisions

| # | Decision | Source |
|---|---|---|
| D1 | Move the non-IAM domain out: tasks, legacy team, notifications, the realtime workspace WebSocket feed, and the `/documents/{doc_id}` ABAC demo endpoint | User |
| D2 | Support **both** integration models: a standalone service (any language over HTTP) **and** embedded native libraries | User |
| D3 | Keep existing deployments working (DB rows, password hashes, TOTP secrets, passkeys, Redis sessions) wherever technically possible | User |
| D4 | Keep the `l4s3r-authnz` PyPI package. It becomes **v2.0.0**, a Python wrapper over the Rust core | User |
| D5 ⚠️ | **Workspaces stay in the core.** They are the tenant/authorization boundary (scoped roles, `POST /auth/workspaces/switch`), not task-domain. Only their realtime feed moves out | Assumed — confirm |
| D6 ⚠️ | The extracted domain first moves to `apps/tasktracker/` (still Python/FastAPI) and consumes Auth N&Z through JWKS + the Python SDK. It can later become its own repo | Assumed — confirm |
| D7 ⚠️ | BYOU becomes **"linked identity"**: the Rust service owns the `users` table. Hosts reference users by `sub` (user UUID) and get lifecycle webhooks. Hosts *may* still add extra columns to `users`, as long as they are nullable or have defaults; Rust never uses `SELECT *` and only inserts its own columns | Assumed — confirm |

## 2. What we are porting (inventory)

About 16.5k LOC of Python app code + 2.8k LOC of tests. 62 HTTP endpoints across 13 routers ([`api/v1`](../../api/v1)).

**Kept in Rust core** (about 47 endpoints):
- `auth_router`: register, admin/users, login, refresh, logout, forgot/verify/reset password, me
- `mfa_router`: setup, verify-setup, disable, complete
- `webauthn_router`: register/authenticate options+verify, list/delete credentials
- `device_trust_router`: list, delete one, delete all
- `oauth_router`: providers, login, callback, exchange (Google, GitHub, Microsoft Entra)
- `workspace_router`: CRUD, members, invite, role change, remove, invite verify/accept, switch
- `audit_router`: `/audit/logs`, `/workspaces/{id}/audit-logs`
- `health_router`: live, ready, health, metrics
- `policy_router`: inspect, reload, simulate
- CLIs: [`cli.py`](../../cli.py), [`db_manager.py`](../../db_manager.py), [`seed_admin.py`](../../seed_admin.py), [`promote_admin.py`](../../promote_admin.py), all merged into one `authnz` binary

**Moved out (D1)**: `task_router`, `team_router`, `notification_router`, `websocket_router`, the `/documents/{doc_id}` demo, `task_repository.py`, the task/notification email templates, and the tables `tasks`, `team_members`, `notifications`.

## 3. Target architecture

```
Cargo.toml                 (workspace)
crates/
  authnz-core/     pure logic, no I/O: hashing, JWT, TOTP, backup codes, policy eval (RBAC/ABAC + regorus Rego),
                   WebAuthn credential conversion, device fingerprint, error types (RFC 7807)
  authnz-store/    sqlx (Postgres) repositories, migrations/, Redis (sessions, caches, pub/sub, challenges), L1 cache (moka)
  authnz-server/   axum Router (also usable as a library in a host axum app), extractors/guards, utoipa OpenAPI
  authnz-cli/      `authnz` binary: serve | migrate | users | workspaces | policies | audit | health | metrics |
                   db (stats, audit, users, devices, purge-audit) | seed-admin | promote-admin | keys rotate
bindings/
  python/          maturin + PyO3 → PyPI `l4s3r-authnz` 2.0 (module `auth_nz`, native part `auth_nz._core`)
  node/            napi-rs → npm `@l4s3r/authnz`
  wasm/            wasm-bindgen, verify-only (edge runtimes)
sdks/              OpenAPI-generated clients + hand-written middleware
contract/          openapi-v1.json, compat.md, black-box HTTP contract tests
apps/tasktracker/  extracted domain (D6)
```

### Python → Rust library mapping

| Python | Rust |
|---|---|
| FastAPI, pydantic, pydantic-settings | axum + tower-http, serde + validator, figment + dotenvy (same env var names as [`config.py`](../../config.py)) |
| SQLAlchemy/asyncpg + Alembic | sqlx (postgres, runtime-tokio, rustls) + `sqlx migrate` |
| redis-py | fred (pooling + pub/sub) |
| argon2-cffi / bcrypt | `argon2` / `bcrypt` (both PHC/`$2b$` compatible) |
| PyJWT | `jsonwebtoken` |
| pyotp | `totp-rs` |
| python-fido2 | `webauthn-rs` |
| httpx + OAuth | reqwest + `openidconnect` / `oauth2` |
| smtplib | lettre |
| OPA client / local engine | reqwest (remote OPA, with circuit breaker) / regorus (in-process Rego) |
| metrics.py | `metrics` + `metrics-exporter-prometheus` |
| Swagger | utoipa + utoipa-swagger-ui |
| Sentry | sentry + tracing |
| argparse | clap |
| pytest | cargo test + testcontainers (Postgres 16, Redis 7) |

Config becomes immutable after startup (`configure_authnz()`'s run-time mutation is dropped). The `create_authnz_router(enable_*)` flags become `AUTHNZ_FEATURES`-style config switches plus Cargo features.

## 4. Compatibility strategy (D3)

| Asset | Strategy |
|---|---|
| DB schema | Rust baseline migration `0001_baseline.sql` reproduces [`0001_initial_schema`](../../alembic/versions/0001_initial_schema.py) for kept tables, written with `CREATE TABLE/INDEX IF NOT EXISTS`, so it is a no-op on existing DBs. Moved tables are not touched; TaskTracker owns their migrations from then on. New tables only arrive in later migrations (`signing_keys`, `webhook_endpoints`, `webhook_outbox`, `service_clients`) |
| Password hashes | Read as-is. Keep transparent rehash-on-login (bcrypt→argon2id), same parameters |
| JWT | Phase 4 introduces asymmetric keys. `JWT_LEGACY_HS256_ACCEPT_UNTIL` keeps accepting old HS256 tokens until refresh tokens naturally expire (≤ `REFRESH_TOKEN_EXPIRE_DAYS`) |
| TOTP / backup codes | Read `users.metadata` keys `mfa_enabled`, `mfa_secret`, `backup_codes`, `pending_mfa_secret`, `pending_backup_codes` unchanged |
| Passkeys | Stored base64url python-fido2 `AttestedCredentialData` (aaguid 16B ‖ credIdLen u16 BE ‖ credId ‖ COSE key) plus `sign_count`. Rust parses it, builds a webauthn-rs credential lazily on first use, and writes it back under a new key, leaving the original in place. Fallback if conversion fails: user re-registers |
| Redis | Identical key names/TTLs: `session:*`, `user_sessions:*`, `mfa_challenge:*`, `webauthn_challenge:*`, `authnz:cache:user:*`, `authnz:cache:ident:*`, `authnz:perm_cache:*`, token-family / jti revocation keys, same pub/sub channels. This lets Python and Rust run side by side during migration |
| Cookies & error bodies | Same names, paths (`refresh_token` path=/), domain logic, and RFC 7807 `reason` codes. Full inventory goes in `contract/compat.md` (Phase 0) |
| Policies | Same [`policies/rules.json`](../../policies/rules.json) and [`policies/authnz.rego`](../../policies/authnz.rego) |

## 5. Language-agnostic surface (new)

1. **Asymmetric JWT + JWKS:** EdDSA (Ed25519) by default, RS256 optional. `kid` header, `GET /.well-known/jwks.json`, `GET /.well-known/openid-configuration`. Private keys live in `signing_keys`, encrypted with AES-256-GCM under `AUTHNZ_KEY_ENCRYPTION_KEY`. `authnz keys rotate` keeps the previous key published for one access-token lifetime.
2. **Token introspection (RFC 7662):** `POST /oauth/introspect`, authenticated by `service_clients` credentials. Reports token-family revocation and jti blocklist status.
3. **Forward auth:** `GET /authz/forward` for Nginx `auth_request`, Traefik ForwardAuth, Caddy `forward_auth`, and Envoy `ext_authz` (HTTP mode). Reads `X-Forwarded-Method/Uri` and maps routes to permissions via `policies/routes.yaml`. Returns 200 with `X-Auth-User-Id`, `X-Auth-Email`, `X-Auth-Roles`, `X-Auth-Workspace-Id`, or 401/403 in RFC 7807 form.
4. **Authorization API:** `POST /authz/check {subject, action, resource, context}` and `POST /authz/check/batch`. Same engine and caching as the internal guards.
5. **Webhooks (Standard Webhooks spec):** headers `webhook-id`, `webhook-timestamp`, `webhook-signature` (HMAC-SHA256). Transactional outbox with retries. Events include `user.created`, `user.updated`, `user.deleted`, `user.login`, `mfa.enabled`, `workspace.member.added`, `security.token_theft`. The Python `oauth_provision_hook` becomes a **synchronous** `oauth.provision` webhook (configurable timeout) that can deny or enrich provisioning.
6. **SDKs:**
   - Generated clients from `contract/openapi-v1.json` for TypeScript, Go, Java, C#, PHP, Ruby.
   - Hand-written guard middleware, priority 1: Python (FastAPI/Django/Flask, inside the PyPI package), TS (Express/Fastify/Next.js), Go (net/http). Priority 2: Spring, ASP.NET.
7. **Native bindings (embedded mode):** PyO3, napi-rs and WASM expose hash/verify password, JWT verify against JWKS (cached), TOTP verify, and local policy evaluation. Rust hosts embed the full `authnz_server::router(config)`.

### Python package 2.0 (D4)
`l4s3r-authnz` 2.0.0 (breaking, semver major) contains:
- `auth_nz._core` (PyO3)
- FastAPI guards `require_auth/require_role/require_permission` with the same signatures, backed by JWKS + optional introspection
- an async HTTP client for the service
- the `AuthNZUserMixin` for hosts that add columns to `users` (D7)

The in-process FastAPI routers are removed: auth endpoints are served by the Rust service (sidecar or central). Wheels are built with maturin + cibuildwheel for Linux/macOS/Windows, Python 3.10–3.14 (abi3).

## 6. Phases & exit criteria

| Phase | Work | Exit criteria | Est. |
|---|---|---|---|
| 0. Contract freeze | Export `/openapi.json` → `contract/openapi-v1.json`. Write `contract/compat.md` (cookies, Redis keys, metadata keys, error reasons). Convert the relevant pytest tests into a black-box HTTP suite driven by `AUTHNZ_BASE_URL`. Generate golden fixtures from Python (hashes, TOTP, passkey blobs, HS256 tokens) | Contract suite green against the current Python server | 1 wk |
| 1. Extract TaskTracker | Move the D1 code to `apps/tasktracker/` (Python). It authenticates via the Auth N&Z guards. Remove the task/team/notification routers from the core | Both apps run; contract + pytest green | 1 wk |
| 2. Core crate + PyO3 | `authnz-core`; Python package calls `_core` for hashing/JWT/TOTP/policy | Golden fixtures pass in Rust; pytest green on the Python package using Rust | 3 wk |
| 3. Store + server | `authnz-store`, `authnz-server`, `authnz-cli`, ported router by router: health → auth → mfa → device trust → webauthn → oauth → workspaces → audit → policies. During coexistence a reverse proxy routes migrated paths to Rust, sharing Postgres + Redis | Contract suite green against Rust for every ported router; mixed Python/Rust sessions interoperate | 8–10 wk |
| 4. Language-agnostic features | Section 5 items 1–5 | Rust-issued token verified by PyJWT, `jose` (Node) and `golang-jwt`; forward-auth demo with Caddy + Nginx | 4 wk |
| 5. SDKs & bindings | Section 5 items 6–7 + Python 2.0 | Example apps in Python, Node, Go protected end-to-end | 3–4 wk |
| 6. Packaging & cutover | Static musl binary + distroless Docker image, GitHub releases, crates.io, PyPI wheels, npm. Update CI ([`.github/workflows`](../../.github/workflows)), docker-compose, Dockerfile. Retire Python server code. Update docs (section 9) | Production runs the Rust binary; Python server removed | 1–2 wk |

Total: roughly 21–25 weeks for one experienced Rust developer. Phases 4 and 5 can overlap with the end of Phase 3.

## 7. Testing
- `cargo test` unit tests per crate; `cargo clippy -D warnings`; `cargo fmt --check`; `cargo deny` (licenses/advisories).
- Integration tests with testcontainers (Postgres 16, Redis 7, OPA).
- The black-box contract suite (Phase 0) runs in CI against the Rust server, and against Python until cutover.
- Golden compatibility tests use the Python-generated fixtures.
- Cross-language JWT verification job.
- Smoke tests for the Python wheel (`pytest` in `bindings/python`).

## 8. Risks
| Risk | Mitigation |
|---|---|
| Passkey conversion python-fido2 → webauthn-rs | Golden fixtures in Phase 0; lazy conversion keeps the original blob; re-registration fallback |
| Behavioural drift (cookies, error reasons, ETag/304 semantics) | Contract suite + `compat.md` are the source of truth |
| HS256 → EdDSA switch logs users out | Legacy acceptance window (section 4) |
| Python 2.0 breaks hosts using embedded routers | Major version bump, migration guide, 1.x stays on PyPI |
| webauthn-rs API is opinionated (attestation/UV policies) | Configure to match current behaviour; document differences |
| Scope creep | Section 5 features start only after Phase 3 parity |

## 9. Docs to update during implementation
[`README.md`](../../README.md), [`.agents/skills/auth-nz/SKILL.md`](../../.agents/skills/auth-nz/SKILL.md), [`docs/FUTURE_DEVELOPMENT.md`](../FUTURE_DEVELOPMENT.md), [`apps/tasktracker/ROADMAP.md`](../../apps/tasktracker/ROADMAP.md), new `docs/integration/` guides (forward-auth, JWKS, webhooks, per-language SDKs). CHANGELOG is generated by release tooling and is never edited by hand.

## 10. Open questions
1. Confirm D5 (workspaces stay in core), D6 (`apps/tasktracker/` first) and D7 (linked identity).
2. Does the TaskTracker frontend (tasks.l4s3r.site) depend on the moved WebSocket/notification endpoints at the same URLs? If so, the reverse proxy must route those paths to TaskTracker.
