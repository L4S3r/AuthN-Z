# Plan: Dynamic Generic OIDC, Enterprise SAML 2.0 SSO, and OAuth 2.1 M2M Tokens

- **Date:** 2026-12-11
- **Status:** Complete
- **Scope:** Add RFC 6749 / OAuth 2.1 `client_credentials` M2M token issuance (`POST /oauth/token`), runtime-configurable generic OIDC providers (with `.well-known/openid-configuration` discovery + ID token JWKS verification), pure-Rust SAML 2.0 Service Provider SSO (SP metadata, HTTP-Redirect `AuthnRequest`, HTTP-POST ACS with strict XML-DSig/XSW/replay verification), email-domain Home Realm Discovery, and superadmin HTTP + CLI management.

## 1. Motivation & Goals

Auth N&Z currently supports only three hardcoded env-var social OAuth providers (`google`, `github`, `microsoft`) and uses `service_clients` solely to authenticate `/oauth/introspect`. Closing the remaining enterprise & B2B IAM gap requires three capabilities:

1. **OAuth 2.1 `client_credentials` M2M Tokens (`POST /oauth/token`):** Lets backend services, cron jobs, and microservices mint scoped EdDSA JWTs using provisioned `service_clients` — verifiable statelessly across all 8 SDKs via `/.well-known/jwks.json` and revocable via client deletion/introspection.
2. **Dynamic Generic OIDC Providers (`sso_providers`, `protocol = 'oidc'`):** Lets operators register Okta, Keycloak, Auth0, AWS Cognito, Authentik, Apple, GitLab, or tenant-specific IdPs at runtime without restarting the server, with AES-256-GCM encrypted `client_secret`, automatic OIDC discovery, PKCE + `nonce`, and remote JWKS `id_token` verification.
3. **Pure-Rust Enterprise SAML 2.0 SP (`sso_providers`, `protocol = 'saml'`):** Lets enterprise tenants connect Okta, Microsoft Entra ID, Google Workspace, OneLogin, or JumpCloud with SP metadata XML, HTTP-Redirect `AuthnRequest`, and HTTP-POST ACS — built in pure Rust (`#![forbid(unsafe_code)]`, zero `xmlsec1`/OpenSSL C dependencies) with strict XML Signature Wrapping (XSW) and replay protections.

## 2. Database Migration (`0005_sso_providers.sql`)

Strictly additive migration in [`crates/authnz-store/migrations/0005_sso_providers.sql`](../../crates/authnz-store/migrations/0005_sso_providers.sql):

```sql
CREATE TABLE IF NOT EXISTS sso_providers (
    id UUID PRIMARY KEY,
    slug VARCHAR(64) NOT NULL UNIQUE,
    display_name VARCHAR(255) NOT NULL,
    protocol VARCHAR(16) NOT NULL, -- 'oidc' | 'saml'
    workspace_id UUID NULL REFERENCES workspaces(id) ON DELETE SET NULL,
    email_domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    -- Generic OIDC configuration
    issuer_url TEXT NULL,
    client_id VARCHAR(255) NULL,
    client_secret_encrypted TEXT NULL,
    scopes JSONB NOT NULL DEFAULT '["openid","email","profile"]'::jsonb,
    authorization_endpoint TEXT NULL,
    token_endpoint TEXT NULL,
    userinfo_endpoint TEXT NULL,
    jwks_uri TEXT NULL,

    -- SAML 2.0 IdP configuration
    idp_entity_id TEXT NULL,
    idp_sso_url TEXT NULL,
    idp_certificate_pem TEXT NULL,
    sp_entity_id TEXT NULL,
    allow_idp_initiated BOOLEAN NOT NULL DEFAULT FALSE,

    -- Claim / Attribute mapping (e.g. {"email": "...", "name": "...", "groups": "..."})
    attribute_mapping JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_sso_providers_protocol_active
    ON sso_providers (protocol, is_active);
CREATE INDEX IF NOT EXISTS ix_sso_providers_workspace_id
    ON sso_providers (workspace_id);
```

- `client_secret_encrypted` uses [`authnz_core::crypto_box::encrypt_secret`](../../crates/authnz-core/src/crypto_box.rs) (AES-256-GCM under `AUTHNZ_KEY_ENCRYPTION_KEY`) and is **never** returned in HTTP/CLI read responses.

## 3. Protocol Designs & Security Invariants

### A. OAuth 2.1 `client_credentials` M2M (`POST /oauth/token`)
- Accepts `application/x-www-form-urlencoded` and `application/json`.
- Requires `grant_type=client_credentials` (returns standard RFC 6749 `400 unsupported_grant_type` otherwise).
- Authenticates `service_clients` via HTTP Basic or body `client_id` + `client_secret` (constant-time Argon2/Bcrypt check via `verify_password_blocking`).
- **Scope attenuation:** Every requested space/comma-delimited scope must be authorized by `client.scopes` (or client has `"*"`); unauthorized scope requests fail with `400 invalid_scope`.
- Mints EdDSA (or HS256 if Ed25519 disabled) JWT with `sub: "client:<client_id>"`, `client_id`, `token_use: "m2m"`, `scope`, `scopes: [...]`, `roles: ["service"]`, optional `aud`, TTL `M2M_TOKEN_EXPIRE_SECONDS` (default `3600`).
- Updates `GET /.well-known/openid-configuration` to advertise `token_endpoint` and `grant_types_supported`.
- Adds `DELETE /admin/service-clients/{client_id}` (superadmin) so service clients can be revoked cleanly.

### B. Dynamic Generic OIDC (`routes/oauth.rs` + `routes/identities.rs`)
- Any active `sso_providers` row with `protocol = 'oidc'` automatically plugs into:
  - `GET /auth/oauth/providers` (lists built-in env providers + dynamic OIDC providers + active SSO metadata)
  - `GET /auth/oauth/{slug}/login` (discovers endpoints via `{issuer_url}/.well-known/openid-configuration` when not explicitly overridden; generates PKCE S256 + `state` + `nonce`)
  - `GET /auth/oauth/{slug}/callback` & `POST /auth/oauth/{slug}/exchange`
  - `POST /auth/identities/link/{slug}` & `/exchange` (account linking works out-of-the-box for any custom OIDC provider!)
- **ID Token Verification:** Validates `id_token` signature against the provider's remote `jwks_uri` (supporting `EdDSA`, `RS256`, `ES256`, `ES384`), checks `iss`, `aud == client_id`, `exp`, and `nonce`, then merges claims with `userinfo_endpoint` (if configured) and applies `attribute_mapping`.
- **Home Realm Discovery (`POST /auth/sso/discover`):** Given `{ "email": "alice@acme.com" }`, matches active `sso_providers` whose `email_domains` contain `acme.com` and returns `{ "matched": true, "providers": [{ "slug", "display_name", "protocol", "login_url" }] }`.

### C. Pure-Rust SAML 2.0 SP (`crates/authnz-core/src/saml.rs` + `crates/authnz-server/src/routes/saml.rs`)
- **Zero C dependencies:** Uses `roxmltree` (pure Rust, `#![forbid(unsafe_code)]`, strictly disallows DTDs/XXE entities), `flate2` (pure-Rust `miniz_oxide` DEFLATE for HTTP-Redirect), and `x509-cert` (RustCrypto pure Rust SPKI extraction from the pinned IdP PEM certificate) paired with existing `rsa`, `p256`, `p384`, and `sha2`.
- **Endpoints:**
  - `GET /auth/saml/{slug}/metadata`: Returns `application/samlmetadata+xml` SP `<md:EntityDescriptor>` (`entityID`, `AssertionConsumerService` HTTP-POST URL, `NameIDFormat`).
  - `GET /auth/saml/{slug}/login`: Generates `_authnz_<hex>` `AuthnRequest`, persists `InResponseTo` state in `EphemeralStore` (600s TTL), returns HTTP-Redirect URL (or `302 Found` when `?redirect=true`).
  - `POST /auth/saml/{slug}/acs`: Parses `SAMLResponse` (+ `RelayState`), enforces full cryptographic & anti-XSW validation, upserts `user_identities` (`provider = "saml:<slug>"`), marks `email_verified_at`, runs sync `oauth.provision` hook, issues JWTs + cookies + audit + `user.login` webhook.
- **Strict SAML Security Checks:**
  1. DTD/XXE rejected at XML parser level (`roxmltree`).
  2. Rejects any document containing duplicate `ID` attributes (anti-XSW).
  3. `<ds:Signature>` must be a direct child of root `<samlp:Response>` or its single `<saml:Assertion>` child, with `<ds:Reference URI="#<id>">` matching that exact element.
  4. Exclusive XML Canonicalization (`xml-exc-c14n`) digest check (`SHA-256` / `SHA-384` / `SHA-512` / `SHA-1`) + cryptographic signature verification (`rsa-sha256`, `rsa-sha384`, `rsa-sha512`, `ecdsa-sha256`, `ecdsa-sha384`) against the pinned `idp_certificate_pem`.
  5. Extracts `NameID`, `Conditions`, and `AttributeStatement` **exclusively** from the cryptographically verified signed subtree.
  6. Validates `StatusCode == Success`, `Destination`, `AudienceRestriction`, `NotBefore`/`NotOnOrAfter` (60s clock skew), `InResponseTo` (unless `allow_idp_initiated=true`), and records `saml_assertion_seen:<assertion_id>` in `EphemeralStore` to block assertion replay.

### D. Superadmin Management APIs & CLI
- HTTP (`routes/sso_admin.rs`, superadmin-only):
  - `GET /admin/sso/providers`
  - `POST /admin/sso/providers`
  - `PATCH /admin/sso/providers/{slug}`
  - `DELETE /admin/sso/providers/{slug}`
  - `DELETE /admin/service-clients/{client_id}` (in `routes/interop.rs`)
- CLI ([`crates/authnz-cli/src/main.rs`](../../crates/authnz-cli/src/main.rs)):
  - `authnz sso add-oidc`, `authnz sso add-saml`, `authnz sso list`, `authnz sso delete <slug>`

## 4. Tradeoffs & Notes

- **Pure-Rust XML-DSig (`roxmltree` + `x509-cert`) vs `samael` (`openssl` + `xmlsec1`):** `samael` depends on system OpenSSL and C `libxml2`/`xmlsec1`, breaking Windows builds, distroless containers, and WASM. Implementing strict `xml-exc-c14n` + `roxmltree` + RustCrypto `x509-cert`/`rsa`/`p256`/`p384` inside `authnz-core` keeps `#![forbid(unsafe_code)]`, zero native C libraries, and complete control over XSW defenses.
- **SAML Encryption (`<EncryptedAssertion>`):** Plaintext signed assertions over HTTPS (standard for Okta/Entra/Google/Keycloak) are supported in this pass; XML-Enc `<EncryptedAssertion>` decryption can be added later if needed.
- **Scope:** Additive migration `0005_sso_providers.sql` — zero breaking changes to existing tables or v1/v2.0 contracts.

## 5. Affected Files

- `Cargo.toml`, `crates/authnz-core/Cargo.toml`, `crates/authnz-server/Cargo.toml` (add `roxmltree`, `flate2`, `x509-cert`)
- `crates/authnz-core/src/saml.rs` (new) + `crates/authnz-core/src/lib.rs`
- `crates/authnz-store/migrations/0005_sso_providers.sql` (new)
- `crates/authnz-store/src/{models,traits,memory,postgres}.rs`
- `crates/authnz-server/src/{config,lib}.rs`, `crates/authnz-server/src/routes/{mod,interop,oauth,identities}.rs`, new `crates/authnz-server/src/routes/{saml,sso_admin}.rs`
- `crates/authnz-cli/src/main.rs`
- `contract/tests/test_http_contract_interop.py`, `.env.example`, `docs/integration/language-agnostic.md`

## 6. Test Coverage

1. **Rust Core SAML Unit Tests (`authnz-core`):**
   - Generate self-signed RSA-2048 & ECDSA P-256 X.509 certs in test, sign real SAML 2.0 `<samlp:Response>` & `<saml:Assertion>` XML documents with `xml-exc-c14n` + XML-DSig, verify valid assertions pass and extract `NameID` + attributes.
   - Verify rejection of tampered attributes, wrong certificate, expired `NotOnOrAfter`, wrong `Audience`, duplicate `ID` XML Signature Wrapping (XSW) injection, and `InResponseTo` mismatch.
2. **Rust Server E2E Tests (`authnz-server`):**
   - **OAuth 2.1 M2M:** Provision service client -> `POST /oauth/token` (`client_credentials`, form + JSON, Basic + body auth) -> verify EdDSA JWT via JWKS & `POST /oauth/introspect` -> verify unauthorized scope fails `400 invalid_scope` -> delete client -> token issuance fails `401`.
   - **Dynamic OIDC:** Spawn local mock OIDC IdP (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/token`, `/userinfo`) -> register via `POST /admin/sso/providers` -> `POST /auth/sso/discover` matches email domain -> full PKCE + `nonce` + RS256/EdDSA `id_token` exchange -> provisions verified user & `user_identities`.
   - **SAML 2.0 SP:** Register SAML provider via `POST /admin/sso/providers` -> `GET /auth/saml/{slug}/metadata` XML -> `GET /auth/saml/{slug}/login` -> sign valid `SAMLResponse` with matching `InResponseTo` -> `POST /auth/saml/{slug}/acs` issues JWTs & cookies -> replaying the same `SAMLResponse` fails `401` -> tampered signature fails `401`.
3. **Live Postgres 16 + Redis 7 CI Contract Test (`contract/tests/test_http_contract_interop.py`):**
   - Exercises `POST /admin/service-clients` -> `POST /oauth/token` (`client_credentials`) -> JWKS EdDSA verification + `/oauth/introspect` + `POST /admin/sso/providers` -> `POST /auth/sso/discover` -> `GET /auth/saml/{slug}/metadata` + `GET /auth/saml/{slug}/login` against real Postgres 16 (`0005` migration) & Redis 7!
