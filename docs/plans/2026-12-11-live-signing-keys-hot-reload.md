# Plan: Zero-Downtime Live `signing_keys` Hot-Reload & Cluster Sync

- **Date:** 2026-12-11
- **Status:** Complete
- **Scope:** Hot-reload Ed25519 signing keys across running `authnz serve` nodes without restarts via `RwLock<JwtService>`, Redis Pub/Sub (`authnz:keys:rotated`, `authnz:cache:invalidate`), periodic fallback polling, extended refresh-token-safe grace windows, and superadmin `/admin/keys` endpoints.

## 1. Context & Findings

1. `AppState.jwt` in [`crates/authnz-server/src/lib.rs`](../../crates/authnz-server/src/lib.rs) was immutable after startup, meaning `authnz keys rotate` persisted the new key to PostgreSQL without updating live `authnz serve` processes.
2. The retired-key JWKS grace cutoff was `max(access_token_expire_minutes, 60)` minutes, shorter than `REFRESH_TOKEN_EXPIRE_DAYS` (default 7 days), risking premature refresh-token rejection after rotation.
3. [`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs) published user L1 invalidation events to `authnz:cache:invalidate`, but no background Redis Pub/Sub subscriber consumed those messages yet.

## 2. Architecture & Changes

1. **`authnz-core`** ([`crates/authnz-core/src/token.rs`](../../crates/authnz-core/src/token.rs)):
   - Add `JwtService::active_kid(&self) -> Option<&str>`.
2. **`authnz-store`** ([`crates/authnz-store/src/cache.rs`](../../crates/authnz-store/src/cache.rs)):
   - Export `CHANNEL_KEYS_ROTATED = "authnz:keys:rotated"` and `CHANNEL_CACHE_INVALIDATE = "authnz:cache:invalidate"`.
   - Store `redis_url: Option<String>` on `EphemeralStore` and expose `redis_url(&self) -> Option<&str>`.
   - Add `publish_keys_rotated(&self, active_kid: &str)` and `apply_remote_user_invalidation(&self, payload: &str)` (deduplicating via `_origin_node_id`).
3. **`authnz-server`** ([`config.rs`](../../crates/authnz-server/src/config.rs), [`lib.rs`](../../crates/authnz-server/src/lib.rs), [`cluster_sync.rs`](../../crates/authnz-server/src/cluster_sync.rs), [`routes/interop.rs`](../../crates/authnz-server/src/routes/interop.rs)):
   - Change `AppState.jwt` to `tokio::sync::RwLock<JwtService>` and update call sites across routers and extractors.
   - Add `SIGNING_KEYS_REFRESH_INTERVAL_SECONDS` (default `60`) and `SIGNING_KEY_GRACE_SECONDS` (default `max(3600, access_token_expire_minutes * 60, refresh_token_expire_days * 86400)`).
   - Add `AppState::reload_signing_keys()` (fail-safe on transient store errors, swaps only on actual `active_kid` or JWKS diff) and `AppState::rotate_signing_key(kid: Option<String>)` (generate, AES-256-GCM encrypt, persist, retire previous keys, reload local `JwtService`, publish `authnz:keys:rotated`, record `signing_key.rotated` audit + webhook event).
   - Spawn `spawn_cluster_sync_worker(state)` handling Redis Pub/Sub (`authnz:keys:rotated` + `authnz:cache:invalidate`, exponential backoff reconnect `1s..30s`) and periodic safety-net reloads.
   - Expose superadmin endpoints `GET /admin/keys` and `POST /admin/keys/rotate`.
4. **`authnz-cli`** ([`crates/authnz-cli/src/main.rs`](../../crates/authnz-cli/src/main.rs)):
   - Start `spawn_cluster_sync_worker(state.clone())` during `authnz serve`.
   - Have `authnz keys rotate` publish `authnz:keys:rotated` over Redis when configured.
5. **Documentation & Tests**:
   - Update [`.env.example`](../../.env.example) and [`docs/integration/language-agnostic.md`](../integration/language-agnostic.md).
   - Add Rust tests covering live rotation, pre-rotation token continuity, post-rotation `kid` issuance, and grace-window expiry pruning.
   - Add live contract & CI tests verifying `POST /admin/keys/rotate` and CLI `authnz keys rotate` hot-reload `/.well-known/jwks.json` on a running Postgres 16 + Redis 7 server without restart.
