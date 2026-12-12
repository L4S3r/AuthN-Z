use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use moka::future::Cache;
use rand::{rngs::OsRng, RngCore};
use redis::{aio::ConnectionManager, AsyncCommands};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::models::UserRecord;

const MAX_IN_MEMORY_RATE_LIMIT_ENTRIES: usize = 50_000;

/// Outcome of a revocation check against Redis + local write-through fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationCheck {
    Active,
    Revoked,
    BackendError(String),
}

/// Outcome of an atomic single-use JTI claim (refresh token rotation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeJtiOutcome {
    Consumed,
    AlreadyConsumed,
    BackendError(String),
}

/// Redis Pub/Sub channel for cross-node L1 user profile cache invalidation.
pub const CHANNEL_CACHE_INVALIDATE: &str = "authnz:cache:invalidate";
/// Redis Pub/Sub channel for zero-downtime cross-node Ed25519 signing key hot-reload.
pub const CHANNEL_KEYS_ROTATED: &str = "authnz:keys:rotated";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPayload {
    pub user_id: String,
    pub created_at: String,
    pub data: Value,
}

#[derive(Default)]
struct InMemoryEphemeral {
    sessions: HashMap<String, (SessionPayload, Instant)>,
    user_sessions: HashMap<String, HashSet<String>>,
    revoked_tokens: HashMap<String, Instant>,
    revoked_families: HashMap<String, Instant>,
    failed_logins: HashMap<String, (u32, Instant)>,
    lockouts: HashMap<String, Instant>,
    kv_json: HashMap<String, (Value, Instant)>,
    counters: HashMap<String, (u64, Instant)>,
    rate_limits: HashMap<String, (u64, Instant)>,
    perm_cache: HashMap<String, (bool, Instant)>,
}

/// Distributed Redis + L1 moka + automatic in-memory fallback store matching `contract/compat.md`.
pub struct EphemeralStore {
    redis: Option<ConnectionManager>,
    redis_url: Option<String>,
    mem: RwLock<InMemoryEphemeral>,
    l1_users: Cache<Uuid, UserRecord>,
    l1_idents: Cache<String, Uuid>,
    user_cache_enabled: bool,
    user_cache_l2_ttl: u64,
    policy_cache_ttl: u64,
    node_id: String,
    force_revocation_error: AtomicBool,
}

impl EphemeralStore {
    pub async fn new(
        redis_url: Option<&str>,
        require_redis: bool,
        user_cache_enabled: bool,
        l1_ttl_secs: u64,
        l2_ttl_secs: u64,
        policy_cache_ttl: u64,
    ) -> authnz_core::Result<Self> {
        let mut conn: Option<ConnectionManager> = None;
        if let Some(url) = redis_url {
            match redis::Client::open(url) {
                Ok(client) => match tokio::time::timeout(
                    Duration::from_secs(2),
                    ConnectionManager::new(client),
                )
                .await
                {
                    Ok(Ok(mgr)) => {
                        conn = Some(mgr);
                    }
                    Ok(Err(e)) => {
                        if require_redis {
                            return Err(authnz_core::AuthNZError::Crypto(format!(
                                "Redis required but unreachable: {e}"
                            )));
                        }
                        tracing::warn!(
                            "Redis unreachable ({e}); falling back to in-memory ephemeral state."
                        );
                    }
                    Err(_) => {
                        if require_redis {
                            return Err(authnz_core::AuthNZError::Crypto(
                                "Redis connection timed out and REQUIRE_REDIS is enabled.".into(),
                            ));
                        }
                        tracing::warn!(
                            "Redis timed out; falling back to in-memory ephemeral state."
                        );
                    }
                },
                Err(e) if require_redis => {
                    return Err(authnz_core::AuthNZError::Crypto(format!(
                        "Invalid Redis URL: {e}"
                    )));
                }
                Err(_) => {}
            }
        } else if require_redis {
            return Err(authnz_core::AuthNZError::Crypto(
                "REQUIRE_REDIS is enabled but no Redis URL configured.".into(),
            ));
        }

        let l1_users = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(l1_ttl_secs.max(1)))
            .build();
        let l1_idents = Cache::builder()
            .max_capacity(8192)
            .time_to_live(Duration::from_secs(l1_ttl_secs.max(1)))
            .build();

        Ok(Self {
            redis: conn,
            redis_url: redis_url.map(String::from),
            mem: RwLock::new(InMemoryEphemeral::default()),
            l1_users,
            l1_idents,
            user_cache_enabled,
            user_cache_l2_ttl: l2_ttl_secs,
            policy_cache_ttl,
            node_id: Uuid::new_v4().to_string(),
            force_revocation_error: AtomicBool::new(false),
        })
    }

    /// Test helper to simulate a Redis revocation backend outage deterministically.
    #[doc(hidden)]
    pub fn set_revocation_backend_fault(&self, fault: bool) {
        self.force_revocation_error.store(fault, Ordering::Relaxed);
    }

    pub fn is_redis_connected(&self) -> bool {
        self.redis.is_some()
    }

    pub fn redis_url(&self) -> Option<&str> {
        self.redis_url.as_deref()
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub async fn ping_redis(&self) -> Option<std::result::Result<(), String>> {
        let mut mgr = self.redis.clone()?;
        let res: redis::RedisResult<String> = redis::cmd("PING").query_async(&mut mgr).await;
        Some(res.map(|_| ()).map_err(|e| e.to_string()))
    }

    // --- Sessions (`session:<sid>`, `user_sessions:<uid>`) ---

    pub async fn create_session(
        &self,
        user_id: &str,
        session_data: Value,
        ttl_seconds: u64,
    ) -> String {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let session_id = URL_SAFE_NO_PAD.encode(raw);
        let created_at = Utc::now().to_rfc3339();
        let data_json = serde_json::to_string(&session_data).unwrap_or_else(|_| "{}".into());

        if let Some(mut mgr) = self.redis.clone() {
            let skey = format!("session:{session_id}");
            let ukey = format!("user_sessions:{user_id}");
            let _: redis::RedisResult<()> = redis::pipe()
                .hset_multiple(
                    &skey,
                    &[
                        ("user_id", user_id),
                        ("created_at", created_at.as_str()),
                        ("data", data_json.as_str()),
                    ],
                )
                .expire(&skey, ttl_seconds as i64)
                .sadd(&ukey, &session_id)
                .expire(&ukey, ttl_seconds as i64)
                .query_async(&mut mgr)
                .await;
            return session_id;
        }

        let mut g = self.mem.write().await;
        let exp = Instant::now() + Duration::from_secs(ttl_seconds);
        g.sessions.insert(
            session_id.clone(),
            (
                SessionPayload {
                    user_id: user_id.to_string(),
                    created_at,
                    data: session_data,
                },
                exp,
            ),
        );
        g.user_sessions
            .entry(user_id.to_string())
            .or_default()
            .insert(session_id.clone());
        session_id
    }

    pub async fn delete_session(&self, session_id: &str) -> bool {
        if let Some(mut mgr) = self.redis.clone() {
            let skey = format!("session:{session_id}");
            let uid: redis::RedisResult<Option<String>> = mgr.hget(&skey, "user_id").await;
            if let Ok(Some(u)) = uid {
                let _: redis::RedisResult<()> =
                    mgr.srem(format!("user_sessions:{u}"), session_id).await;
            }
            let del: redis::RedisResult<i64> = mgr.del(&skey).await;
            return del.unwrap_or(0) > 0;
        }
        let mut g = self.mem.write().await;
        if let Some((payload, _)) = g.sessions.remove(session_id) {
            if let Some(set) = g.user_sessions.get_mut(&payload.user_id) {
                set.remove(session_id);
            }
            return true;
        }
        false
    }

    pub async fn delete_all_user_sessions(&self, user_id: &str) -> u64 {
        if let Some(mut mgr) = self.redis.clone() {
            let ukey = format!("user_sessions:{user_id}");
            let sids: Vec<String> = mgr.smembers(&ukey).await.unwrap_or_default();
            if !sids.is_empty() {
                let keys: Vec<String> = sids.iter().map(|s| format!("session:{s}")).collect();
                let _: redis::RedisResult<()> = mgr.del(keys).await;
                let _: redis::RedisResult<()> = mgr.del(&ukey).await;
                return sids.len() as u64;
            }
            return 0;
        }
        let mut g = self.mem.write().await;
        if let Some(sids) = g.user_sessions.remove(user_id) {
            let count = sids.len() as u64;
            for sid in sids {
                g.sessions.remove(&sid);
            }
            return count;
        }
        0
    }

    // --- Token & Family Revocation (`revoked_token:<jti>`, `revoked_family:<fid>`) ---

    /// Revoke a token JTI. Returns `false` if the Redis write failed (the revocation is still
    /// written through to local memory so this node never forgets it).
    pub async fn revoke_token(&self, jti: &str, ttl_seconds: u64) -> bool {
        let ttl = ttl_seconds.max(1);
        let mut redis_ok = true;
        if let Some(mut mgr) = self.redis.clone() {
            let res: redis::RedisResult<()> =
                mgr.set_ex(format!("revoked_token:{jti}"), "1", ttl).await;
            if let Err(e) = res {
                tracing::error!(jti = %jti, error = %e, "Redis revoke_token failed; falling back to local write-through");
                redis_ok = false;
            }
        }
        if self.redis.is_none() || !redis_ok {
            let mut g = self.mem.write().await;
            g.revoked_tokens
                .insert(jti.to_string(), Instant::now() + Duration::from_secs(ttl));
        }
        redis_ok
    }

    pub async fn check_token_revoked(&self, jti: &str) -> RevocationCheck {
        {
            let g = self.mem.read().await;
            if g.revoked_tokens
                .get(jti)
                .is_some_and(|exp| Instant::now() < *exp)
            {
                return RevocationCheck::Revoked;
            }
        }
        if self.force_revocation_error.load(Ordering::Relaxed) {
            return RevocationCheck::BackendError(
                "simulated Redis revocation backend fault".into(),
            );
        }
        if let Some(mut mgr) = self.redis.clone() {
            let exists: redis::RedisResult<bool> = mgr.exists(format!("revoked_token:{jti}")).await;
            return match exists {
                Ok(true) => RevocationCheck::Revoked,
                Ok(false) => RevocationCheck::Active,
                Err(e) => {
                    tracing::error!(jti = %jti, error = %e, "Redis is_token_revoked failed");
                    RevocationCheck::BackendError(e.to_string())
                }
            };
        }
        RevocationCheck::Active
    }

    pub async fn is_token_revoked(&self, jti: &str) -> bool {
        !matches!(self.check_token_revoked(jti).await, RevocationCheck::Active)
    }

    /// Atomically claim a single-use token `jti` (e.g. refresh token rotation).
    /// Returns `Consumed` iff this caller was the first to claim `jti`, `AlreadyConsumed` on replay,
    /// or `BackendError` if Redis failed (callers MUST fail closed).
    pub async fn try_consume_jti(&self, jti: &str, ttl_seconds: u64) -> ConsumeJtiOutcome {
        let ttl = ttl_seconds.max(1);
        {
            let g = self.mem.read().await;
            if g.revoked_tokens
                .get(jti)
                .is_some_and(|exp| Instant::now() < *exp)
            {
                return ConsumeJtiOutcome::AlreadyConsumed;
            }
        }
        if self.force_revocation_error.load(Ordering::Relaxed) {
            return ConsumeJtiOutcome::BackendError(
                "simulated Redis revocation backend fault".into(),
            );
        }
        if let Some(mut mgr) = self.redis.clone() {
            let key = format!("revoked_token:{jti}");
            let res: redis::RedisResult<Option<String>> = redis::cmd("SET")
                .arg(&key)
                .arg("1")
                .arg("NX")
                .arg("EX")
                .arg(ttl)
                .query_async(&mut mgr)
                .await;
            return match res {
                Ok(Some(_)) => ConsumeJtiOutcome::Consumed,
                Ok(None) => ConsumeJtiOutcome::AlreadyConsumed,
                Err(e) => {
                    tracing::error!(jti = %jti, error = %e, "Redis consume_jti failed; failing closed");
                    let mut g = self.mem.write().await;
                    g.revoked_tokens
                        .insert(jti.to_string(), Instant::now() + Duration::from_secs(ttl));
                    ConsumeJtiOutcome::BackendError(e.to_string())
                }
            };
        }
        let mut g = self.mem.write().await;
        let now = Instant::now();
        if g.revoked_tokens.get(jti).is_some_and(|exp| now < *exp) {
            return ConsumeJtiOutcome::AlreadyConsumed;
        }
        g.revoked_tokens
            .insert(jti.to_string(), now + Duration::from_secs(ttl));
        ConsumeJtiOutcome::Consumed
    }

    pub async fn consume_jti(&self, jti: &str, ttl_seconds: u64) -> bool {
        matches!(
            self.try_consume_jti(jti, ttl_seconds).await,
            ConsumeJtiOutcome::Consumed
        )
    }

    pub async fn revoke_family(&self, family_id: &str, ttl_seconds: u64) -> bool {
        let ttl = ttl_seconds.max(1);
        let mut redis_ok = true;
        if let Some(mut mgr) = self.redis.clone() {
            let res: redis::RedisResult<()> = mgr
                .set_ex(format!("revoked_family:{family_id}"), "1", ttl)
                .await;
            if let Err(e) = res {
                tracing::error!(family_id = %family_id, error = %e, "Redis revoke_family failed; falling back to local write-through");
                redis_ok = false;
            }
        }
        if self.redis.is_none() || !redis_ok {
            let mut g = self.mem.write().await;
            g.revoked_families.insert(
                family_id.to_string(),
                Instant::now() + Duration::from_secs(ttl),
            );
        }
        redis_ok
    }

    pub async fn check_family_revoked(&self, family_id: &str) -> RevocationCheck {
        {
            let g = self.mem.read().await;
            if g.revoked_families
                .get(family_id)
                .is_some_and(|exp| Instant::now() < *exp)
            {
                return RevocationCheck::Revoked;
            }
        }
        if self.force_revocation_error.load(Ordering::Relaxed) {
            return RevocationCheck::BackendError(
                "simulated Redis revocation backend fault".into(),
            );
        }
        if let Some(mut mgr) = self.redis.clone() {
            let exists: redis::RedisResult<bool> =
                mgr.exists(format!("revoked_family:{family_id}")).await;
            return match exists {
                Ok(true) => RevocationCheck::Revoked,
                Ok(false) => RevocationCheck::Active,
                Err(e) => {
                    tracing::error!(family_id = %family_id, error = %e, "Redis is_family_revoked failed");
                    RevocationCheck::BackendError(e.to_string())
                }
            };
        }
        RevocationCheck::Active
    }

    pub async fn is_family_revoked(&self, family_id: &str) -> bool {
        !matches!(
            self.check_family_revoked(family_id).await,
            RevocationCheck::Active
        )
    }

    // --- Account Lockout (`failed_logins:<uid>`, `lockout:<uid>`) ---

    pub async fn is_account_locked(&self, user_id: &str) -> Option<u64> {
        if let Some(mut mgr) = self.redis.clone() {
            let key = format!("lockout:{user_id}");
            let ttl: redis::RedisResult<i64> = mgr.ttl(&key).await;
            if let Ok(secs) = ttl {
                if secs > 0 {
                    return Some(secs as u64);
                }
            }
            return None;
        }
        let g = self.mem.read().await;
        g.lockouts.get(user_id).and_then(|exp| {
            let now = Instant::now();
            if now < *exp {
                Some((*exp - now).as_secs().max(1))
            } else {
                None
            }
        })
    }

    /// Record a failed login attempt; returns `(attempt_count, newly_locked)`.
    pub async fn record_failed_login(
        &self,
        user_id: &str,
        max_attempts: u32,
        lockout_seconds: u64,
    ) -> (u32, bool) {
        if let Some(mut mgr) = self.redis.clone() {
            let fkey = format!("failed_logins:{user_id}");
            let count: u32 = mgr.incr(&fkey, 1).await.unwrap_or(1);
            if count == 1 {
                let _: redis::RedisResult<()> = mgr.expire(&fkey, lockout_seconds as i64).await;
            }
            if count >= max_attempts {
                let _: redis::RedisResult<()> = mgr
                    .set_ex(format!("lockout:{user_id}"), "1", lockout_seconds)
                    .await;
                return (count, count == max_attempts);
            }
            return (count, false);
        }

        let mut g = self.mem.write().await;
        let now = Instant::now();
        let entry = g
            .failed_logins
            .entry(user_id.to_string())
            .or_insert((0, now + Duration::from_secs(lockout_seconds)));
        if now >= entry.1 {
            *entry = (0, now + Duration::from_secs(lockout_seconds));
        }
        entry.0 += 1;
        let count = entry.0;
        if count >= max_attempts {
            g.lockouts.insert(
                user_id.to_string(),
                now + Duration::from_secs(lockout_seconds),
            );
            return (count, count == max_attempts);
        }
        (count, false)
    }

    pub async fn clear_login_failures(&self, user_id: &str) {
        if let Some(mut mgr) = self.redis.clone() {
            let _: redis::RedisResult<()> = mgr
                .del(vec![
                    format!("failed_logins:{user_id}"),
                    format!("lockout:{user_id}"),
                ])
                .await;
            return;
        }
        let mut g = self.mem.write().await;
        g.failed_logins.remove(user_id);
        g.lockouts.remove(user_id);
    }

    // --- Challenges & OAuth State (`mfa_challenge:*`, `webauthn_challenge:*`, `oauth_state:*`) ---

    pub async fn set_json(&self, key: &str, value: &Value, ttl_seconds: u64) {
        if let Some(mut mgr) = self.redis.clone() {
            if let Ok(raw) = serde_json::to_string(value) {
                let _: redis::RedisResult<()> = mgr.set_ex(key, raw, ttl_seconds).await;
                return;
            }
        }
        let mut g = self.mem.write().await;
        g.kv_json.insert(
            key.to_string(),
            (
                value.clone(),
                Instant::now() + Duration::from_secs(ttl_seconds),
            ),
        );
    }

    pub async fn get_json(&self, key: &str) -> Option<Value> {
        if let Some(mut mgr) = self.redis.clone() {
            let raw: redis::RedisResult<Option<String>> = mgr.get(key).await;
            if let Ok(Some(s)) = raw {
                return serde_json::from_str(&s).ok();
            }
            return None;
        }
        let g = self.mem.read().await;
        g.kv_json
            .get(key)
            .filter(|(_, exp)| Instant::now() < *exp)
            .map(|(v, _)| v.clone())
    }

    pub async fn consume_json(&self, key: &str) -> Option<Value> {
        if let Some(mut mgr) = self.redis.clone() {
            let raw: redis::RedisResult<Option<String>> = mgr.get_del(key).await;
            if let Ok(Some(s)) = raw {
                return serde_json::from_str(&s).ok();
            }
            return None;
        }
        let mut g = self.mem.write().await;
        g.kv_json
            .remove(key)
            .filter(|(_, exp)| Instant::now() < *exp)
            .map(|(v, _)| v)
    }

    /// Atomically increment a TTL-bounded counter (e.g. MFA verification attempts).
    pub async fn increment_counter(&self, key: &str, ttl_seconds: u64) -> u64 {
        let ttl = ttl_seconds.max(1);
        if let Some(mut mgr) = self.redis.clone() {
            let current: redis::RedisResult<u64> = mgr.incr(key, 1).await;
            if let Ok(n) = current {
                if n == 1 {
                    let _: redis::RedisResult<()> = mgr.expire(key, ttl as i64).await;
                }
                return n;
            }
        }
        let mut g = self.mem.write().await;
        let now = Instant::now();
        enforce_bounded_window_map(&mut g.counters, now, MAX_IN_MEMORY_RATE_LIMIT_ENTRIES);
        let entry = g
            .counters
            .entry(key.to_string())
            .or_insert((0, now + Duration::from_secs(ttl)));
        if now >= entry.1 {
            *entry = (0, now + Duration::from_secs(ttl));
        }
        entry.0 += 1;
        entry.0
    }

    /// Delete an ephemeral key (e.g. cleanup of attempt counters after challenge completion).
    pub async fn delete_key(&self, key: &str) {
        if let Some(mut mgr) = self.redis.clone() {
            let _: redis::RedisResult<()> = mgr.del(key).await;
            return;
        }
        let mut g = self.mem.write().await;
        g.counters.remove(key);
        g.kv_json.remove(key);
    }

    // --- Rate Limiting (`rate_limit:<key>`) ---

    pub async fn check_rate_limit(
        &self,
        key: &str,
        max_requests: u64,
        window_seconds: u64,
    ) -> bool {
        if let Some(mut mgr) = self.redis.clone() {
            let rkey = format!("rate_limit:{key}");
            let current: redis::RedisResult<u64> = mgr.incr(&rkey, 1).await;
            if let Ok(n) = current {
                if n == 1 {
                    let _: redis::RedisResult<()> = mgr.expire(&rkey, window_seconds as i64).await;
                }
                return n <= max_requests;
            }
        }

        let mut g = self.mem.write().await;
        let now = Instant::now();
        enforce_bounded_window_map(&mut g.rate_limits, now, MAX_IN_MEMORY_RATE_LIMIT_ENTRIES);
        let entry = g
            .rate_limits
            .entry(key.to_string())
            .or_insert((0, now + Duration::from_secs(window_seconds)));
        if now >= entry.1 {
            *entry = (0, now + Duration::from_secs(window_seconds));
        }
        entry.0 += 1;
        entry.0 <= max_requests
    }

    // --- Policy Decision Cache (`authnz:perm_cache:<hash>`) ---

    pub async fn get_policy_decision(&self, cache_key: &str) -> Option<bool> {
        if let Some(mut mgr) = self.redis.clone() {
            let val: redis::RedisResult<Option<String>> = mgr.get(cache_key).await;
            if let Ok(Some(v)) = val {
                return Some(v == "1");
            }
        }
        let g = self.mem.read().await;
        g.perm_cache
            .get(cache_key)
            .filter(|(_, exp)| Instant::now() < *exp)
            .map(|(b, _)| *b)
    }

    pub async fn set_policy_decision(&self, cache_key: &str, decision: bool) {
        if let Some(mut mgr) = self.redis.clone() {
            let _: redis::RedisResult<()> = mgr
                .set_ex(
                    cache_key,
                    if decision { "1" } else { "0" },
                    self.policy_cache_ttl,
                )
                .await;
        }
        let mut g = self.mem.write().await;
        g.perm_cache.insert(
            cache_key.to_string(),
            (
                decision,
                Instant::now() + Duration::from_secs(self.policy_cache_ttl),
            ),
        );
    }

    pub async fn invalidate_policy_cache(&self) {
        self.mem.write().await.perm_cache.clear();
        if let Some(mut mgr) = self.redis.clone() {
            let keys: Vec<String> = mgr.keys("authnz:perm_cache:*").await.unwrap_or_default();
            if !keys.is_empty() {
                let _: redis::RedisResult<()> = mgr.del(keys).await;
            }
        }
    }

    // --- Multi-tier User Profile Cache (L1 moka + L2 Redis + Pub/Sub invalidation) ---

    pub async fn get_cached_user(&self, user_id: Uuid) -> Option<UserRecord> {
        if !self.user_cache_enabled {
            return None;
        }
        if let Some(user) = self.l1_users.get(&user_id).await {
            return Some(user);
        }
        if let Some(mut mgr) = self.redis.clone() {
            let raw: redis::RedisResult<Option<String>> =
                mgr.get(format!("authnz:cache:user:{user_id}")).await;
            if let Ok(Some(json_str)) = raw {
                if let Ok(user) = parse_cached_user_json(&json_str) {
                    self.l1_users.insert(user_id, user.clone()).await;
                    return Some(user);
                }
            }
        }
        None
    }

    pub async fn get_cached_user_by_identifier(&self, identifier: &str) -> Option<UserRecord> {
        if !self.user_cache_enabled {
            return None;
        }
        let clean = identifier.trim().to_lowercase();
        if let Some(uid) = self.l1_idents.get(&clean).await {
            if let Some(u) = self.get_cached_user(uid).await {
                return Some(u);
            }
        }
        if let Some(mut mgr) = self.redis.clone() {
            let uid_str: redis::RedisResult<Option<String>> =
                mgr.get(format!("authnz:cache:ident:{clean}")).await;
            if let Ok(Some(s)) = uid_str {
                if let Ok(uid) = Uuid::parse_str(s.trim()) {
                    if let Some(u) = self.get_cached_user(uid).await {
                        self.l1_idents.insert(clean, uid).await;
                        return Some(u);
                    }
                }
            }
        }
        None
    }

    pub async fn cache_user(&self, user: &UserRecord) {
        if !self.user_cache_enabled {
            return;
        }
        self.l1_users.insert(user.id, user.clone()).await;
        let uname = user.username.to_lowercase();
        let email = user.email.to_lowercase();
        self.l1_idents.insert(uname.clone(), user.id).await;
        self.l1_idents.insert(email.clone(), user.id).await;

        if let Some(mut mgr) = self.redis.clone() {
            if let Ok(serialized) = serde_json::to_string(user) {
                let uid = user.id.to_string();
                let _: redis::RedisResult<()> = redis::pipe()
                    .set_ex(
                        format!("authnz:cache:user:{uid}"),
                        &serialized,
                        self.user_cache_l2_ttl,
                    )
                    .set_ex(
                        format!("authnz:cache:ident:{uname}"),
                        &uid,
                        self.user_cache_l2_ttl,
                    )
                    .set_ex(
                        format!("authnz:cache:ident:{email}"),
                        &uid,
                        self.user_cache_l2_ttl,
                    )
                    .query_async(&mut mgr)
                    .await;
            }
        }
    }

    pub async fn invalidate_user_cache(&self, user_id: Uuid, publish: bool) {
        if let Some(u) = self.l1_users.get(&user_id).await {
            self.l1_idents.invalidate(&u.username.to_lowercase()).await;
            self.l1_idents.invalidate(&u.email.to_lowercase()).await;
        }
        self.l1_users.invalidate(&user_id).await;

        if let Some(mut mgr) = self.redis.clone() {
            let uid = user_id.to_string();
            let _: redis::RedisResult<()> = mgr.del(format!("authnz:cache:user:{uid}")).await;
            if publish {
                let envelope = serde_json::json!({
                    "user_id": uid,
                    "identifier": Value::Null,
                    "_origin_node_id": self.node_id,
                });
                let _: redis::RedisResult<()> = mgr
                    .publish(CHANNEL_CACHE_INVALIDATE, envelope.to_string())
                    .await;
            }
        }
    }

    /// Broadcast a signing-key rotation notification to all cluster nodes over Redis Pub/Sub.
    pub async fn publish_keys_rotated(&self, active_kid: &str) -> bool {
        let Some(mut mgr) = self.redis.clone() else {
            return false;
        };
        let envelope = serde_json::json!({
            "active_kid": active_kid,
            "rotated_at": Utc::now().to_rfc3339(),
            "_origin_node_id": self.node_id,
        });
        let res: redis::RedisResult<i64> = mgr
            .publish(CHANNEL_KEYS_ROTATED, envelope.to_string())
            .await;
        res.is_ok()
    }

    /// Apply a remote `authnz:cache:invalidate` Pub/Sub payload to this node's L1 cache.
    pub async fn apply_remote_user_invalidation(&self, payload: &str) -> bool {
        let Ok(val) = serde_json::from_str::<Value>(payload) else {
            return false;
        };
        if val.get("_origin_node_id").and_then(Value::as_str) == Some(self.node_id.as_str()) {
            return false;
        }
        let mut evicted = false;
        if let Some(uid_str) = val.get("user_id").and_then(Value::as_str) {
            if let Ok(uid) = Uuid::parse_str(uid_str) {
                if let Some(u) = self.l1_users.get(&uid).await {
                    self.l1_idents.invalidate(&u.username.to_lowercase()).await;
                    self.l1_idents.invalidate(&u.email.to_lowercase()).await;
                }
                self.l1_users.invalidate(&uid).await;
                evicted = true;
            }
        }
        if let Some(ident) = val.get("identifier").and_then(Value::as_str) {
            let clean = ident.trim().to_lowercase();
            if !clean.is_empty() {
                self.l1_idents.invalidate(&clean).await;
                evicted = true;
            }
        }
        evicted
    }
}

/// Prune expired entries and cap in-memory window maps so spoofed or flooded keys cannot exhaust RAM.
fn enforce_bounded_window_map(
    map: &mut HashMap<String, (u64, Instant)>,
    now: Instant,
    max_entries: usize,
) {
    if map.len() >= 5000 {
        map.retain(|_, (_, exp)| now < *exp);
    }
    if map.len() >= max_entries {
        let evict_count = (max_entries / 10).max(1);
        let mut by_expiry: Vec<(String, Instant)> =
            map.iter().map(|(k, (_, exp))| (k.clone(), *exp)).collect();
        by_expiry.sort_by_key(|(_, exp)| *exp);
        for (k, _) in by_expiry.into_iter().take(evict_count) {
            map.remove(&k);
        }
    }
}

/// Parse either Rust-serialized `UserRecord` or Python-serialized `UserProfileCache` JSON.
fn parse_cached_user_json(raw: &str) -> std::result::Result<UserRecord, String> {
    if let Ok(u) = serde_json::from_str::<UserRecord>(raw) {
        return Ok(u);
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let id = val
        .get("id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or("missing id")?;
    let is_active = match val.get("is_active") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(1) != 0,
        _ => true,
    };
    let created_at = val
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let roles = val
        .get("roles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let email_verified_at = val
        .get("email_verified_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc));
    let tokens_valid_after = val
        .get("tokens_valid_after")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or(DateTime::UNIX_EPOCH);
    let token_version = val
        .get("token_version")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let mfa_last_totp_step = val.get("mfa_last_totp_step").and_then(Value::as_i64);
    Ok(UserRecord {
        id,
        username: val
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        email: val
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        hashed_password: val
            .get("hashed_password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        is_active,
        email_verified_at,
        created_at,
        roles,
        metadata: val
            .get("metadata")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})),
        tokens_valid_after,
        token_version,
        mfa_last_totp_step,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn remote_user_invalidation_deduplicates_self_origin() {
        let store = EphemeralStore::new(None, false, true, 60, 60, 60)
            .await
            .unwrap();
        let uid = Uuid::new_v4();
        let user = UserRecord {
            id: uid,
            username: "cache_user".into(),
            email: "cache_user@example.com".into(),
            hashed_password: "hash".into(),
            is_active: true,
            email_verified_at: None,
            created_at: Utc::now(),
            roles: vec!["user".into()],
            metadata: serde_json::json!({}),
            tokens_valid_after: DateTime::UNIX_EPOCH,
            token_version: 1,
            mfa_last_totp_step: None,
        };
        store.cache_user(&user).await;
        assert!(store.get_cached_user(uid).await.is_some());

        // Same-origin message is ignored
        let self_msg = serde_json::json!({
            "user_id": uid.to_string(),
            "_origin_node_id": store.node_id(),
        })
        .to_string();
        assert!(!store.apply_remote_user_invalidation(&self_msg).await);
        assert!(store.get_cached_user(uid).await.is_some());

        // Remote-origin message evicts both user and identifier caches
        let remote_msg = serde_json::json!({
            "user_id": uid.to_string(),
            "_origin_node_id": "sibling-node-99",
        })
        .to_string();
        assert!(store.apply_remote_user_invalidation(&remote_msg).await);
        assert!(store.get_cached_user(uid).await.is_none());
        assert!(store
            .get_cached_user_by_identifier("cache_user@example.com")
            .await
            .is_none());
    }

    #[test]
    fn wave3_bounded_window_map_prunes_expired_and_caps_active_entries() {
        let mut map: HashMap<String, (u64, Instant)> = HashMap::new();
        let now = Instant::now();
        let past = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
        let future_soon = now + Duration::from_secs(30);
        let future_later = now + Duration::from_secs(300);

        // Insert 20 entries exceeding a cap of 10 (half expired, half active)
        for i in 0..10 {
            map.insert(format!("soon-{i}"), (1, future_soon));
        }
        for i in 0..5 {
            map.insert(format!("later-{i}"), (1, future_later));
        }
        map.insert("expired".into(), (1, past));

        enforce_bounded_window_map(&mut map, now, 10);
        assert!(
            map.len() < 16,
            "map must evict oldest entries once max_entries is exceeded"
        );
        // Repeated enforcement drives size strictly below cap
        for _ in 0..10 {
            enforce_bounded_window_map(&mut map, now, 10);
        }
        assert!(map.len() < 10);
        // Longer-lived entries survive eviction over soonest-expiring ones
        assert!(map.contains_key("later-0"));
    }
}
