# Plan: Full WebAuthn Level 3 Passkeys & Indexed Credential Store

- **Date:** 2026-12-11
- **Status:** Complete
- **Scope:** Upgrade WebAuthn / Passkeys to full W3C WebAuthn Level 3 compliance across all major COSE algorithms (`ES256`, `EdDSA`, `RS256`, `ES384`), normalize passkeys into an indexed `webauthn_credentials` table with O(1) discoverable lookup and lazy v1 migration, fix the synced-passkey sign-counter bug, accept both v1 flat and standard W3C browser `PublicKeyCredential` payloads, and add passkey rename + lockout protection.

## 1. Audit Findings (Why This Change Is Needed)

Inspecting [`crates/authnz-core/src/webauthn_compat.rs`](../../crates/authnz-core/src/webauthn_compat.rs) and [`crates/authnz-server/src/routes/webauthn.rs`](../../crates/authnz-server/src/routes/webauthn.rs) surfaced seven concrete production bugs and Level 3 gaps:

1. **Synced Passkey False-Positive Clone Detection (Critical Bug):** Apple iCloud Keychain, Google Password Manager, and 1Password synced passkeys always emit `sign_count = 0` (`BE=1, BS=1`). Current `verify_sign_counter(0, 0)` increments and stores `1`, causing login #2 (`stored=1, incoming=0`) to falsely fail with `WEBAUTHN_CLONE_DETECTED`. W3C WebAuthn Level 2/3 §7.2 requires keeping `sign_count = 0` when both stored and incoming counters are `0`.
2. **RS256 (`COSE -257`) Fails on Login:** Windows Hello (TPM 2.0) and enterprise keys commonly register with RS256 (`-257`). Currently registration accepts `-257`, but `verify_legacy_assertion` rejects every RS256 login with an error.
3. **O(N) Full-Table User Scan on Passwordless Login:** `POST /auth/webauthn/authenticate/verify` currently loads all active users (`list_users(Some(true), None)`) and linearly scans `users.metadata.passkeys` in memory when `identifier` is omitted.
4. **No Standard W3C Browser `PublicKeyCredential` Wire Format:** Modern browser `navigator.credentials.create/get` payloads nest fields under `response: { clientDataJSON, attestationObject / authenticatorData, signature, userHandle }`, whereas the server only accepted the flat v1 JSON payload.
5. **Missing WebAuthn Level 3 Flags, Extensions & Attestation Verification:** `UV` (User Verified), `BE` (Backup Eligibility), `BS` (Backup State), `ED` (Extension Data trailing CBOR), `clientDataJSON.crossOrigin`, native mobile origins (`android:apk-key-hash:...`), `packed` self-attestation verification, and challenge `user_id` binding were not enforced/recorded.
6. **Passkey Count Mismatch in Lockout Guard:** `UserRecord::passkey_count()` inspected `metadata.webauthn_credentials`, while WebAuthn stored records under `metadata.passkeys`.
7. **Missing Duplicate Protection, Rename Endpoint & Delete Lockout Guard:** Registering the same `credential_id` twice was not rejected (`409`), renaming a passkey (`PATCH`) was missing, and deleting a passwordless user's last passkey was not guarded against self-lockout.

## 2. Architectural Decision: Pure-Rust Level 3 Engine vs `webauthn-rs`

| Dimension | `webauthn-rs` crate | Pure-Rust Level 3 in `authnz-core` (Recommended) |
|---|---|---|
| C / OpenSSL dependency | Requires `openssl-sys` (complicates static Linux/musl, Windows MSVC, and breaks WASM) | **Zero C dependencies**, `#![forbid(unsafe_code)]`, works identically in server, PyO3, napi-rs, C FFI, and WASM |
| Wire compatibility | Opinionated nested-only serde types | Accepts **both** v1 flat payloads and standard W3C browser `PublicKeyCredential` JSON seamlessly |
| Algorithms | ES256, RS256, EdDSA | **ES256 (`-7`), EdDSA (`-8`), RS256 (`-257` via `rsa`), ES384 (`-35` via `p384`)** |
| Legacy `python-fido2` blobs | Requires custom conversion adapter | Native zero-loss parser + lazy DB backfill from `users.metadata.passkeys` |

**Choice:** Implement full W3C WebAuthn Level 3 verification in pure Rust inside [`crates/authnz-core/src/webauthn_compat.rs`](../../crates/authnz-core/src/webauthn_compat.rs) using audited RustCrypto crates (`p256`, `p384`, `ed25519-dalek`, `rsa`, `sha2`, `ciborium`).

## 3. Database Migration (`0004_webauthn_level3_credentials.sql`)

Strictly additive migration in [`crates/authnz-store/migrations/0004_webauthn_level3_credentials.sql`](../../crates/authnz-store/migrations/0004_webauthn_level3_credentials.sql):

```sql
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    cose_alg INTEGER NOT NULL DEFAULT -7,
    aaguid VARCHAR(36) NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    sign_count BIGINT NOT NULL DEFAULT 0,
    device_label VARCHAR(255) NOT NULL DEFAULT 'Biometric Passkey / Security Key',
    transports JSONB NOT NULL DEFAULT '[]'::jsonb,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    attestation_format VARCHAR(32) NOT NULL DEFAULT 'none',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_webauthn_credentials_user_id ON webauthn_credentials (user_id);
```

**Zero-Downtime v1 Lazy Migration:**
- On `GET /auth/webauthn/credentials`, `POST /auth/webauthn/authenticate/options`, `POST /auth/webauthn/authenticate/verify`, and `GET /auth/identities`, if a user has legacy entries in `users.metadata.passkeys` that are not yet in `webauthn_credentials`, the server transparently upserts them into `webauthn_credentials`.
- Lookup during discoverable login checks `get_webauthn_credential_by_id(credential_id)` in **O(1)** (and falls back to `user_handle` UUID if provided), eliminating the full-table scan.

## 4. Protocol & API Changes

### A. `authnz-core` ([`crates/authnz-core/src/webauthn_compat.rs`](../../crates/authnz-core/src/webauthn_compat.rs))
- Add `AuthenticatorFlags` struct (`up`, `uv`, `be`, `bs`, `at`, `ed`) with parser from byte 32 of `authenticatorData`.
- Fix `verify_sign_counter(stored, incoming)`: keep `0` when `stored == 0 && incoming == 0`; detect clone whenever `(incoming > 0 || stored > 0) && incoming <= stored`.
- Extend `CosePublicKey` with `Es384 { x, y }` (`alg: -35`) alongside `Es256 (-7)`, `EdDsa (-8)`, and `Rs256 (-257)`.
- Implement full cryptographic verification for **RS256** (`rsa::pkcs1v15::VerifyingKey<Sha256>`) and **ES384** (`p384::ecdsa::VerifyingKey`) alongside ES256 and EdDSA.
- Handle `ED` (Extension Data) flag safely when slicing `AttestedCredentialData` by computing exact CBOR byte length of the COSE key map via `ciborium` cursor rather than assuming extensions are absent.
- Add `verify_registration_attestation(...)`: verifies `clientDataJSON` (`type == "webauthn.create"`, `challenge`, allowed `origin`, `crossOrigin` policy), `rpIdHash`, `UP`/`AT`/(optional `UV`) flags, extracts `BE`/`BS`/`UV`/`sign_count`/`aaguid`/`cose_alg`, parses `attestationObject` (`fmt` + `attStmt`), cryptographically verifies `packed` self-attestation (`sig` over `authData || sha256(clientDataJSON)` using credential public key) and `none` attestation, and returns structured `VerifiedRegistration`.
- Extend `verify_assertion(...)` (keeping `verify_legacy_assertion` as a compatible wrapper!) to support `require_user_verification`, `allow_cross_origin`, allowed-origins list, and return `VerifiedAssertion { new_counter, flags }`.

### B. `authnz-store` ([`models.rs`](../../crates/authnz-store/src/models.rs), [`traits.rs`](../../crates/authnz-store/src/traits.rs), [`memory.rs`](../../crates/authnz-store/src/memory.rs), [`postgres.rs`](../../crates/authnz-store/src/postgres.rs))
- Add `WebAuthnCredentialRecord` with `to_public_json()` (preserving all v1 keys: `credential_id`, `public_key`, `device_label`, `created_at`, `last_used_at`, `sign_count`, `transports`, `aaguid` + additive Level 3 fields: `id`, `cose_alg`, `backup_eligible`, `backup_state`, `user_verified`, `attestation_format`).
- Add `IdentityStore` methods:
  - `create_webauthn_credential(record)` (returns `409` Conflict on duplicate `credential_id`)
  - `get_webauthn_credential_by_id(credential_id)` (O(1) lookup)
  - `list_webauthn_credentials(user_id)`
  - `update_webauthn_credential_usage(credential_id, new_sign_count, backup_state, user_verified)`
  - `rename_webauthn_credential(user_id, credential_id, device_label)`
  - `delete_webauthn_credential(user_id, credential_id)`
- Fix `UserRecord::passkey_count()` to read legacy `metadata.passkeys` accurately, and update `GET /auth/identities` + `DELETE /auth/identities/{id_or_provider}` to include `list_webauthn_credentials(user.id)` in the lockout guard.

### C. `authnz-server` ([`config.rs`](../../crates/authnz-server/src/config.rs), [`routes/webauthn.rs`](../../crates/authnz-server/src/routes/webauthn.rs), [`routes/identities.rs`](../../crates/authnz-server/src/routes/identities.rs))
- New config flags (and [`.env.example`](../../.env.example)):
  - `WEBAUTHN_ALLOWED_ORIGINS` (comma-separated explicit origins including `android:apk-key-hash:...` and `ios:bundle-id:...`, merged with `FRONTEND_URL` / RP ID subdomains)
  - `WEBAUTHN_USER_VERIFICATION` (`preferred` | `required` | `discouraged`, default `preferred`)
  - `WEBAUTHN_RESIDENT_KEY` (`preferred` | `required` | `discouraged`, default `preferred`)
  - `WEBAUTHN_ATTESTATION` (`none` | `indirect` | `direct`, default `none`)
  - `WEBAUTHN_ALLOW_CROSS_ORIGIN` (default `false`)
- `POST /auth/webauthn/register/options`: advertises `pubKeyCredParams` `[-7, -8, -257, -35]`, `timeout: 60000`, `attestation`, and Level 3 `authenticatorSelection: { residentKey, requireResidentKey, userVerification }`.
- `POST /auth/webauthn/register/verify`: accepts **both** v1 flat payload and W3C standard nested `{ id, rawId, response: { clientDataJSON, attestationObject, transports } }`; rejects duplicate `credential_id` with `409 CREDENTIAL_ALREADY_REGISTERED`; persists to `webauthn_credentials` (and syncs `metadata.passkeys` for v1 readers); emits `user.passkey_registered` webhook.
- `POST /auth/webauthn/authenticate/options`: sets `timeout: 60000`, `userVerification`, `rpId`, `allowCredentials` (from `webauthn_credentials` + lazy-migrated `metadata.passkeys`).
- `POST /auth/webauthn/authenticate/verify`: accepts **both** v1 flat payload and W3C standard nested `{ id, rawId, response: { clientDataJSON, authenticatorData, signature, userHandle } }`; resolves user in O(1) via `webauthn_credentials` (verifying challenge `user_id` binding when non-discoverable, and `userHandle` binding when present); updates `sign_count`, `backup_state`, `user_verified`, `last_used_at`; emits `user.login` webhook (`method: "webauthn_passkey"`).
- `PATCH /auth/webauthn/credentials/{credential_id}`: renames `device_label` (returns updated passkey JSON).
- `DELETE /auth/webauthn/credentials/{credential_id}`: enforces last-method lockout protection (`400 CANNOT_UNLINK_LAST_IDENTITY` if passwordless user has no password and no linked OAuth identities and only 1 passkey), deletes from both `webauthn_credentials` and `metadata.passkeys`, and emits `user.passkey_removed` webhook.

## 5. Affected Files

- `Cargo.toml`, `crates/authnz-core/Cargo.toml` (add `rsa = { version = "0.9", features = ["sha2"] }`, `p384 = { version = "0.13", features = ["ecdsa"] }`)
- `crates/authnz-core/src/webauthn_compat.rs`
- `crates/authnz-store/migrations/0004_webauthn_level3_credentials.sql` (new)
- `crates/authnz-store/src/{models,traits,memory,postgres}.rs`
- `crates/authnz-server/src/{config,lib}.rs`, `crates/authnz-server/src/routes/{webauthn,identities}.rs`
- `contract/tests/test_http_contract_stateful.py` & `contract/tests/test_http_contract_interop.py`
- `.env.example`, `docs/integration/language-agnostic.md`

## 6. Test Coverage

1. **Rust Core Crypto & Level 3 Tests (`authnz-core`):**
   - Full signature verification roundtrips for **ES256 (`-7`)**, **EdDSA (`-8`)**, **RS256 (`-257`)**, and **ES384 (`-35`)**.
   - Synced passkey `sign_count = 0 -> 0 -> 0` (no false clone detection!) vs hardware counter regression `1 -> 1` (`WebAuthnCloneDetected`).
   - `UV` required rejection, `crossOrigin: true` rejection, `ED` trailing CBOR extension data parsing, `packed` self-attestation verification, and Android `android:apk-key-hash:...` origin matching.
   - All existing `golden_compat.rs` Python `python-fido2` vectors remain 100% green.
2. **Rust Server E2E Tests (`authnz-server`):**
   - Standard W3C nested browser `PublicKeyCredential` payload registration + discoverable (usernameless) login.
   - Duplicate credential registration rejected with `409 CREDENTIAL_ALREADY_REGISTERED`.
   - Passkey rename (`PATCH`) + passwordless last-passkey delete lockout protection (`400 CANNOT_UNLINK_LAST_IDENTITY`).
   - Legacy `users.metadata.passkeys` lazy backfill into `webauthn_credentials`.
3. **Live Postgres 16 + Redis 7 Contract Suite (`contract/tests/`):**
   - Existing v1 flat WebAuthn contract flow stays 100% green on `0004` Postgres schema.
   - New live contract test exercising RS256 + EdDSA + synced `sign_count=0` repeated logins + W3C nested browser JSON + usernameless discoverable login + `PATCH` rename against real Postgres 16!
