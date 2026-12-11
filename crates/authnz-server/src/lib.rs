#![forbid(unsafe_code)]

pub mod cluster_sync;
pub mod config;
pub mod cookies;
pub mod email;
pub mod extractors;
pub mod http_error;
pub mod metrics;
pub mod middleware;
pub mod openapi;
pub mod rego;
pub mod routes;
pub mod webhooks;

use authnz_core::{
    crypto_box::{decrypt_secret, encrypt_secret},
    policy::{policy_cache_key, DeclarativePolicyEngine},
    token::Ed25519KeyPair,
    AuthNZError, Jwk, JwtService, MfaService, PasswordHasher, Result, RoutePolicySet,
};
use authnz_store::{
    EphemeralStore, IdentityStore, MemoryStore, NewAuditEvent, PostgresStore, SigningKeyRecord,
    UserRecord,
};
use axum::{middleware as axum_mw, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::{
    config::{AppConfig, StoreBackendConfig},
    email::EmailDispatcher,
    metrics::MetricsCollector,
    middleware::{build_cors_layer, metrics_middleware, request_id_middleware},
    rego::{build_rego_input, EmbeddedRegoEngine, RegoStatus},
};

/// Lightweight atomic circuit breaker protecting remote OPA calls.
pub struct OpaCircuitBreaker {
    consecutive_failures: AtomicU32,
    open_until_unix: AtomicI64,
}

impl Default for OpaCircuitBreaker {
    fn default() -> Self {
        Self {
            consecutive_failures: AtomicU32::new(0),
            open_until_unix: AtomicI64::new(0),
        }
    }
}

impl OpaCircuitBreaker {
    pub fn is_open(&self) -> bool {
        let open_until = self.open_until_unix.load(Ordering::Relaxed);
        open_until > 0 && Utc::now().timestamp() < open_until
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.open_until_unix.store(0, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        let prev = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if prev >= 5 {
            self.open_until_unix
                .store(Utc::now().timestamp() + 30, Ordering::Relaxed);
        }
    }
}

pub struct KeyRotationOutcome {
    pub active_kid: String,
    pub retired_previous_keys: u64,
    pub public_jwk: Jwk,
    pub cluster_notified: bool,
}

pub struct AppState {
    pub config: AppConfig,
    pub store: Arc<dyn IdentityStore>,
    pub cache: Arc<EphemeralStore>,
    pub hasher: PasswordHasher,
    pub jwt: RwLock<JwtService>,
    pub mfa: MfaService,
    pub policy_engine: RwLock<DeclarativePolicyEngine>,
    pub rego_engine: RwLock<Option<EmbeddedRegoEngine>>,
    pub rego_load_error: RwLock<Option<String>>,
    pub route_policies: RwLock<RoutePolicySet>,
    pub opa_breaker: OpaCircuitBreaker,
    pub metrics: Arc<MetricsCollector>,
    pub http_client: reqwest::Client,
    pub email: EmailDispatcher,
}

impl AppState {
    pub async fn from_config(config: AppConfig) -> Result<Arc<Self>> {
        let store: Arc<dyn IdentityStore> = match config.store_backend {
            StoreBackendConfig::Postgres => {
                let pg = PostgresStore::connect(&config.database_url, config.db_pool_size).await?;
                if !config.is_production() {
                    let _ = pg.run_migrations().await;
                }
                Arc::new(pg)
            }
            StoreBackendConfig::Memory => Arc::new(MemoryStore::new()),
        };

        let cache = Arc::new(
            EphemeralStore::new(
                config.redis_url.as_deref(),
                config.require_redis,
                config.user_cache_enabled,
                config.user_cache_l1_ttl_seconds,
                config.user_cache_ttl_seconds,
                config.policy_cache_ttl_seconds,
            )
            .await?,
        );

        let hasher = PasswordHasher::new(config.password_hasher.clone())?;
        let jwt = init_jwt_service(&config, store.as_ref(), true).await?;

        let engine = match std::fs::read_to_string(&config.policy_file_path) {
            Ok(raw) => DeclarativePolicyEngine::from_json_str(&raw)
                .unwrap_or_else(|_| DeclarativePolicyEngine::built_in_defaults()),
            Err(_) => DeclarativePolicyEngine::built_in_defaults(),
        };

        let (rego_engine, rego_load_error) = if config.rego_enabled {
            match EmbeddedRegoEngine::from_file(&config.rego_policy_path, &config.rego_query) {
                Ok(re) => {
                    tracing::info!(
                        path = %config.rego_policy_path,
                        query = %config.rego_query,
                        hash = %re.policy_hash(),
                        "Loaded embedded pure-Rust Rego policy engine (regorus)"
                    );
                    (Some(re), None)
                }
                Err(e) => {
                    let msg = e.to_string();
                    if std::path::Path::new(&config.rego_policy_path).exists() {
                        tracing::warn!(
                            path = %config.rego_policy_path,
                            error = %msg,
                            "Embedded Rego policy failed to load; falling back to declarative JSON policy engine"
                        );
                        (None, Some(msg))
                    } else {
                        tracing::debug!(
                            path = %config.rego_policy_path,
                            "Rego policy file not found; using declarative JSON policy engine"
                        );
                        (None, None)
                    }
                }
            }
        } else {
            (None, None)
        };

        let route_policies = match std::fs::read_to_string(&config.route_policy_file_path) {
            Ok(raw) => RoutePolicySet::parse(&raw),
            Err(_) => RoutePolicySet::default(),
        };

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| AuthNZError::Crypto(format!("HTTP client init failed: {e}")))?;

        let email = EmailDispatcher::from_config(&config);

        Ok(Arc::new(Self {
            config,
            store,
            cache,
            hasher,
            jwt: RwLock::new(jwt),
            mfa: MfaService::new(),
            policy_engine: RwLock::new(engine),
            rego_engine: RwLock::new(rego_engine),
            rego_load_error: RwLock::new(rego_load_error),
            route_policies: RwLock::new(route_policies),
            opa_breaker: OpaCircuitBreaker::default(),
            metrics: Arc::new(MetricsCollector::new()),
            http_client,
            email,
        }))
    }

    pub async fn hash_password_blocking(&self, plain: String) -> Result<String> {
        let hasher = self.hasher.clone();
        tokio::task::spawn_blocking(move || hasher.hash(&plain, None))
            .await
            .map_err(|e| AuthNZError::Crypto(format!("Hash task join error: {e}")))?
    }

    pub async fn verify_password_blocking(&self, plain: String, hashed: String) -> bool {
        let hasher = self.hasher.clone();
        tokio::task::spawn_blocking(move || hasher.verify(&plain, &hashed))
            .await
            .unwrap_or(false)
    }

    pub async fn get_user_cached(&self, user_id: Uuid) -> Result<Option<UserRecord>> {
        if let Some(u) = self.cache.get_cached_user(user_id).await {
            return Ok(Some(u));
        }
        let user = self.store.get_user_by_id(user_id).await?;
        if let Some(ref u) = user {
            self.cache.cache_user(u).await;
        }
        Ok(user)
    }

    pub async fn get_user_by_identifier_cached(&self, ident: &str) -> Result<Option<UserRecord>> {
        if let Some(u) = self.cache.get_cached_user_by_identifier(ident).await {
            return Ok(Some(u));
        }
        let user = self.store.get_user_by_identifier(ident).await?;
        if let Some(ref u) = user {
            self.cache.cache_user(u).await;
        }
        Ok(user)
    }

    pub async fn has_global_role(&self, user: &UserRecord, required: &str) -> bool {
        let engine = self.policy_engine.read().await;
        user.roles.iter().any(|r| engine.has_role(r, required))
    }

    pub async fn has_workspace_role(
        &self,
        user: &UserRecord,
        workspace_id: Uuid,
        required: &str,
    ) -> bool {
        if self.has_global_role(user, "superadmin").await {
            return true;
        }
        if let Ok(Some(member)) = self
            .store
            .get_workspace_member(workspace_id, Some(user.id), Some(&user.email))
            .await
        {
            if member.status == "active" {
                let engine = self.policy_engine.read().await;
                return engine.has_role(&member.role, required);
            }
        }
        false
    }

    pub async fn rego_status(&self) -> RegoStatus {
        let guard = self.rego_engine.read().await;
        let err_guard = self.rego_load_error.read().await;
        RegoStatus {
            enabled: self.config.rego_enabled,
            loaded: guard.is_some(),
            policy_path: self.config.rego_policy_path.clone(),
            query: self.config.rego_query.clone(),
            policy_hash: guard.as_ref().map(|e| e.policy_hash().to_string()),
            load_error: err_guard.clone(),
        }
    }

    pub async fn reload_rego_policy(&self) -> RegoStatus {
        if !self.config.rego_enabled {
            *self.rego_engine.write().await = None;
            *self.rego_load_error.write().await = None;
            return self.rego_status().await;
        }
        match EmbeddedRegoEngine::from_file(&self.config.rego_policy_path, &self.config.rego_query)
        {
            Ok(re) => {
                *self.rego_engine.write().await = Some(re);
                *self.rego_load_error.write().await = None;
            }
            Err(e) => {
                let err_msg = if std::path::Path::new(&self.config.rego_policy_path).exists() {
                    Some(e.to_string())
                } else {
                    None
                };
                *self.rego_engine.write().await = None;
                *self.rego_load_error.write().await = err_msg;
            }
        }
        self.rego_status().await
    }

    pub async fn evaluate_policy(
        &self,
        subject: &Value,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        resource_attributes: &Value,
        context: &Value,
    ) -> bool {
        self.evaluate_policy_detailed(
            subject,
            action,
            resource_type,
            resource_id,
            resource_attributes,
            context,
            true,
        )
        .await
        .0
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_policy_detailed(
        &self,
        subject: &Value,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        resource_attributes: &Value,
        context: &Value,
        use_cache: bool,
    ) -> (bool, &'static str) {
        let sub_id = subject
            .get("id")
            .or_else(|| subject.get("user_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let scope = context.get("workspace_id").and_then(Value::as_str);
        let key = policy_cache_key(
            sub_id,
            action,
            &format!("{resource_type}/{resource_id}"),
            scope,
        );

        if use_cache {
            if let Some(cached) = self.cache.get_policy_decision(&key).await {
                return (cached, "cache");
            }
        }

        // 1. Optional remote OPA sidecar with circuit breaker
        if self.config.opa_enabled && !self.opa_breaker.is_open() {
            let opa_input = json!({
                "input": {
                    "subject": subject,
                    "action": action,
                    "resource": {
                        "type": resource_type,
                        "id": resource_id,
                        "attributes": resource_attributes,
                    },
                    "context": context,
                }
            });
            let timeout = std::time::Duration::from_secs_f64(
                self.config.opa_timeout_seconds.clamp(0.1, 10.0),
            );
            match self
                .http_client
                .post(&self.config.opa_url)
                .timeout(timeout)
                .json(&opa_input)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(body) = resp.json::<Value>().await {
                        if let Some(allowed) = body.get("result").and_then(Value::as_bool) {
                            self.opa_breaker.record_success();
                            if use_cache {
                                self.cache.set_policy_decision(&key, allowed).await;
                            }
                            return (allowed, "remote_opa");
                        }
                    }
                    self.opa_breaker.record_failure();
                }
                _ => {
                    self.opa_breaker.record_failure();
                }
            }
        }

        // 2. Embedded pure-Rust regorus Rego v1 engine (zero external sidecar)
        if self.config.rego_enabled {
            let maybe_rego = self.rego_engine.read().await;
            if let Some(ref rego) = *maybe_rego {
                let declarative = self.policy_engine.read().await;
                let rego_input = build_rego_input(
                    &declarative,
                    subject,
                    action,
                    resource_type,
                    resource_id,
                    resource_attributes,
                    context,
                );
                match rego.evaluate(&rego_input) {
                    Ok(allowed) => {
                        if use_cache {
                            self.cache.set_policy_decision(&key, allowed).await;
                        }
                        return (allowed, "embedded_rego");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Embedded Rego evaluation error; falling back to declarative JSON engine");
                    }
                }
            }
        }

        // 3. Built-in declarative JSON RBAC/ABAC policy engine
        let decision = {
            let engine = self.policy_engine.read().await;
            engine.evaluate_access(subject, action, resource_type, resource_attributes)
        };
        if use_cache {
            self.cache.set_policy_decision(&key, decision).await;
        }
        (decision, "declarative_json")
    }

    /// Hot-reload Ed25519 signing keys from the persistent store without restarting the server.
    ///
    /// Returns `Ok(true)` if the active key or published JWKS changed, `Ok(false)` if unchanged.
    /// Transient database errors preserve the current in-memory `JwtService`.
    pub async fn reload_signing_keys(&self) -> Result<bool> {
        if !self.config.jwt_use_ed25519 {
            return Ok(false);
        }
        let next_svc = init_jwt_service(&self.config, self.store.as_ref(), false).await?;
        let new_active_kid = next_svc.active_kid().map(String::from);
        let new_jwks = next_svc.jwks();

        let mut guard = self.jwt.write().await;
        let changed = guard.active_kid() != new_active_kid.as_deref() || guard.jwks() != new_jwks;
        if changed {
            tracing::info!(
                old_kid = guard.active_kid().unwrap_or("none"),
                new_kid = new_active_kid.as_deref().unwrap_or("none"),
                jwks_key_count = new_jwks.keys.len(),
                "Hot-reloaded Ed25519 signing keys"
            );
            *guard = next_svc;
        }
        Ok(changed)
    }

    /// Generate, encrypt, persist, and activate a new Ed25519 signing key with zero downtime.
    ///
    /// Retires previous active keys (keeping them in JWKS during `signing_key_grace_seconds`),
    /// reloads this node's `JwtService` synchronously, and broadcasts `authnz:keys:rotated`
    /// over Redis Pub/Sub so sibling nodes hot-reload immediately.
    pub async fn rotate_signing_key(
        self: &Arc<Self>,
        kid: Option<String>,
        actor_id: Option<String>,
    ) -> Result<KeyRotationOutcome> {
        if !self.config.jwt_use_ed25519 {
            return Err(AuthNZError::BadRequest(
                "Signing key rotation requires JWT_USE_ED25519=true.".into(),
            ));
        }

        let kp = Ed25519KeyPair::generate(kid)?;
        let encrypted = encrypt_secret(kp.pkcs8_pem(), &self.config.key_encryption_key)?;
        let jwk = kp.to_jwk();
        let public_jwk_val = serde_json::to_value(&jwk)
            .map_err(|e| AuthNZError::Crypto(format!("JWK serialization failed: {e}")))?;

        self.store
            .insert_signing_key(SigningKeyRecord {
                kid: kp.kid.clone(),
                algorithm: "EdDSA".to_string(),
                public_jwk: public_jwk_val,
                encrypted_private_key: encrypted,
                is_active: true,
                created_at: Utc::now(),
                retired_at: None,
            })
            .await?;
        let retired = self.store.retire_other_signing_keys(&kp.kid).await?;

        self.reload_signing_keys().await?;
        let cluster_notified = self.cache.publish_keys_rotated(&kp.kid).await;

        let _ = self
            .store
            .record_audit(NewAuditEvent {
                workspace_id: None,
                event_type: "SIGNING_KEY_ROTATED".into(),
                severity: "WARNING".into(),
                subject_id: actor_id,
                action: Some("rotate_key".into()),
                resource: Some("signing_keys".into()),
                reason: Some("ZERO_DOWNTIME_KEY_ROTATION".into()),
                ip_address: None,
                user_agent: None,
                metadata: json!({
                    "active_kid": kp.kid,
                    "retired_previous_keys": retired,
                    "cluster_notified": cluster_notified,
                }),
            })
            .await;

        webhooks::emit_event(
            self,
            "signing_key.rotated",
            json!({
                "active_kid": kp.kid,
                "retired_previous_keys": retired,
                "cluster_notified": cluster_notified,
            }),
        )
        .await;

        Ok(KeyRotationOutcome {
            active_kid: kp.kid,
            retired_previous_keys: retired,
            public_jwk: jwk,
            cluster_notified,
        })
    }
}

async fn init_jwt_service(
    config: &AppConfig,
    store: &dyn IdentityStore,
    allow_bootstrap: bool,
) -> Result<JwtService> {
    if !config.jwt_use_ed25519 {
        return Ok(JwtService::hs256(config.jwt_secret_key.clone())
            .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until));
    }

    let existing = store.list_signing_keys().await?;
    let active_rec = existing.iter().find(|k| k.is_active);

    let primary = if let Some(rec) = active_rec {
        let pem = decrypt_secret(&rec.encrypted_private_key, &config.key_encryption_key)?;
        Ed25519KeyPair::from_pkcs8_pem(&rec.kid, &pem)?
    } else if allow_bootstrap {
        let kp = Ed25519KeyPair::generate(None)?;
        let enc = encrypt_secret(kp.pkcs8_pem(), &config.key_encryption_key)?;
        let jwk_val = serde_json::to_value(kp.to_jwk()).unwrap_or_else(|_| json!({}));
        store
            .insert_signing_key(SigningKeyRecord {
                kid: kp.kid.clone(),
                algorithm: "EdDSA".to_string(),
                public_jwk: jwk_val,
                encrypted_private_key: enc,
                is_active: true,
                created_at: Utc::now(),
                retired_at: None,
            })
            .await?;
        kp
    } else {
        return Err(AuthNZError::Crypto(
            "No active Ed25519 signing key found in store during hot-reload.".into(),
        ));
    };

    let primary_kid = primary.kid.clone();
    let mut svc = JwtService::ed25519(primary, Some(config.jwt_secret_key.clone()))
        .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until);

    // Keep recently-retired signing keys published across the full configured grace window
    // (default covers both access and refresh token lifetimes so key rotations never log users out).
    let grace_cutoff = Utc::now() - Duration::seconds(config.signing_key_grace_seconds.max(60));
    for rec in existing {
        if rec.kid == primary_kid {
            continue;
        }
        let still_within_grace = rec.retired_at.is_none_or(|rt| rt >= grace_cutoff);
        if still_within_grace {
            if let Ok(jwk) = serde_json::from_value::<Jwk>(rec.public_jwk) {
                svc.add_verifying_jwk(jwk);
            }
        }
    }

    Ok(svc)
}

/// Construct the complete Axum router (embeddable inside any Rust Axum application or run standalone).
pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = build_cors_layer(state.config.cors_allowed_origins.clone());

    Router::new()
        .merge(routes::health::router())
        .merge(routes::auth::router())
        .merge(routes::passwordless::router())
        .merge(routes::identities::router())
        .merge(routes::mfa::router())
        .merge(routes::device_trust::router())
        .merge(routes::webauthn::router())
        .merge(routes::oauth::router())
        .merge(routes::saml::router())
        .merge(routes::sso_admin::router())
        .merge(routes::workspaces::router())
        .merge(routes::audit::router())
        .merge(routes::policy::router())
        .merge(routes::interop::router())
        .merge(routes::admin_ui::router())
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            metrics_middleware,
        ))
        .layer(axum_mw::from_fn(request_id_middleware))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use authnz_core::{crypto_box::encrypt_secret, token::Ed25519KeyPair};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    fn test_ed25519_config(grace_seconds: i64) -> AppConfig {
        let mut cfg = AppConfig::from_env();
        cfg.environment = "testing".to_string();
        cfg.store_backend = StoreBackendConfig::Memory;
        cfg.redis_url = None;
        cfg.require_redis = false;
        cfg.jwt_use_ed25519 = true;
        cfg.key_encryption_key = "test_hot_reload_key_encryption_secret_32b".to_string();
        cfg.signing_key_grace_seconds = grace_seconds;
        cfg.signing_keys_refresh_interval_seconds = 0;
        cfg
    }

    fn jwt_header_kid(token: &str) -> Option<String> {
        let seg = token.split('.').next()?;
        let raw = URL_SAFE_NO_PAD.decode(seg).ok()?;
        let hdr: Value = serde_json::from_slice(&raw).ok()?;
        hdr.get("kid").and_then(Value::as_str).map(String::from)
    }

    #[tokio::test]
    async fn signing_keys_live_hot_reload_preserves_inflight_tokens() {
        let state = AppState::from_config(test_ed25519_config(3600))
            .await
            .expect("state init");

        let (initial_kid, access_before, refresh_before) = {
            let jwt = state.jwt.read().await;
            let kid = jwt.active_kid().expect("active kid").to_string();
            let at = jwt
                .create_access_token("user-1", None, 900)
                .expect("access token");
            let rt = jwt
                .create_refresh_token("user-1", None, 86_400, None)
                .expect("refresh token");
            (kid, at, rt)
        };
        assert_eq!(
            jwt_header_kid(&access_before).as_deref(),
            Some(initial_kid.as_str())
        );

        // Rotate via AppState (same path as POST /admin/keys/rotate)
        let outcome = state
            .rotate_signing_key(
                Some("ed25519-rot-1".to_string()),
                Some("admin-1".to_string()),
            )
            .await
            .expect("rotate signing key");
        assert_eq!(outcome.active_kid, "ed25519-rot-1");
        assert_eq!(outcome.retired_previous_keys, 1);

        // JWKS immediately exposes BOTH active and retired grace keys; old tokens still verify
        {
            let jwt = state.jwt.read().await;
            assert_eq!(jwt.active_kid(), Some("ed25519-rot-1"));
            let kids: Vec<String> = jwt.jwks().keys.into_iter().map(|k| k.kid).collect();
            assert!(kids.contains(&"ed25519-rot-1".to_string()));
            assert!(kids.contains(&initial_kid));

            assert_eq!(jwt.decode_and_verify(&access_before).unwrap().sub, "user-1");
            assert_eq!(
                jwt.decode_and_verify(&refresh_before).unwrap().sub,
                "user-1"
            );

            let access_after = jwt
                .create_access_token("user-1", None, 900)
                .expect("post-rotation token");
            assert_eq!(
                jwt_header_kid(&access_after).as_deref(),
                Some("ed25519-rot-1")
            );
            assert_eq!(jwt.decode_and_verify(&access_after).unwrap().sub, "user-1");
        }

        // Simulate an external `authnz keys rotate` persisting a new key directly to the store
        let cli_kp = Ed25519KeyPair::generate(Some("ed25519-cli-2".to_string())).unwrap();
        let enc = encrypt_secret(cli_kp.pkcs8_pem(), &state.config.key_encryption_key).unwrap();
        state
            .store
            .insert_signing_key(SigningKeyRecord {
                kid: cli_kp.kid.clone(),
                algorithm: "EdDSA".to_string(),
                public_jwk: serde_json::to_value(cli_kp.to_jwk()).unwrap(),
                encrypted_private_key: enc,
                is_active: true,
                created_at: Utc::now(),
                retired_at: None,
            })
            .await
            .unwrap();
        state
            .store
            .retire_other_signing_keys(&cli_kp.kid)
            .await
            .unwrap();

        assert!(state.reload_signing_keys().await.unwrap());
        assert_eq!(state.jwt.read().await.active_kid(), Some("ed25519-cli-2"));
        // Second reload without changes is a clean no-op
        assert!(!state.reload_signing_keys().await.unwrap());
    }

    #[tokio::test]
    async fn signing_keys_grace_expiry_prunes_old_retired_keys() {
        let state = AppState::from_config(test_ed25519_config(3600))
            .await
            .expect("state init");

        let expired_kp = Ed25519KeyPair::generate(Some("ed25519-expired".to_string())).unwrap();
        let enc = encrypt_secret(expired_kp.pkcs8_pem(), &state.config.key_encryption_key).unwrap();
        state
            .store
            .insert_signing_key(SigningKeyRecord {
                kid: expired_kp.kid.clone(),
                algorithm: "EdDSA".to_string(),
                public_jwk: serde_json::to_value(expired_kp.to_jwk()).unwrap(),
                encrypted_private_key: enc,
                is_active: false,
                created_at: Utc::now() - Duration::hours(4),
                retired_at: Some(Utc::now() - Duration::hours(3)),
            })
            .await
            .unwrap();

        let _ = state.reload_signing_keys().await.unwrap();
        let kids: Vec<String> = state
            .jwt
            .read()
            .await
            .jwks()
            .keys
            .into_iter()
            .map(|k| k.kid)
            .collect();
        assert!(!kids.contains(&"ed25519-expired".to_string()));
        assert_eq!(kids.len(), 1);
    }

    async fn spawn_test_server(cfg: AppConfig) -> (Arc<AppState>, String) {
        let state = AppState::from_config(cfg).await.expect("state init");
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        (state, format!("http://{addr}"))
    }

    #[tokio::test]
    async fn email_verification_enforcement_and_anti_enumeration() {
        let mut cfg = test_ed25519_config(3600);
        cfg.require_email_verification = true;
        cfg.email_verification_send_on_register = true;
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // 1. Register user (auto-dispatches verification email)
        let reg = client
            .post(format!("{base}/auth/register"))
            .json(&json!({
                "username": "verify_alice",
                "email": "verify_alice@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), 201);
        let reg_body: Value = reg.json().await.unwrap();
        assert_eq!(reg_body["user"]["email_verified"], json!(false));

        // 2. Wrong password returns 401 (never leaks unverified status before password check)
        let bad_pw = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "verify_alice@example.com",
                "password": "WrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_pw.status(), 401);

        // 3. Correct password while unverified returns 403 EMAIL_NOT_VERIFIED
        let unverified = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "verify_alice@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unverified.status(), 403);
        let err_body: Value = unverified.json().await.unwrap();
        assert_eq!(err_body["code"], json!("EMAIL_NOT_VERIFIED"));

        // 4. Consume verification token from testing capture sink
        let captured = state.email.captured_emails();
        let verify_token = captured
            .iter()
            .rev()
            .find(|e| e.purpose == "email_verify" && e.to == "verify_alice@example.com")
            .and_then(|e| e.token.clone())
            .expect("captured verification token");

        let v_ok = client
            .post(format!("{base}/auth/verify-email"))
            .json(&json!({ "token": verify_token }))
            .send()
            .await
            .unwrap();
        assert_eq!(v_ok.status(), 200);
        assert_eq!(
            v_ok.json::<Value>().await.unwrap()["email_verified"],
            json!(true)
        );

        // 5. Replaying verification token fails with 400
        let v_replay = client
            .post(format!("{base}/auth/verify-email"))
            .json(&json!({ "token": verify_token }))
            .send()
            .await
            .unwrap();
        assert_eq!(v_replay.status(), 400);

        // 6. Login now succeeds with email_verified = true
        let login_ok = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "verify_alice@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_ok.status(), 200);
        assert_eq!(
            login_ok.json::<Value>().await.unwrap()["email_verified"],
            json!(true)
        );
    }

    #[tokio::test]
    async fn magic_link_and_email_otp_enforce_brute_force_and_mfa() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        let reg = client
            .post(format!("{base}/auth/register"))
            .json(&json!({
                "username": "magic_bob",
                "email": "magic_bob@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), 201);
        let user_id = Uuid::parse_str(
            reg.json::<Value>().await.unwrap()["user"]["id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

        // Request both magic link and 6-digit OTP
        let req_resp = client
            .post(format!("{base}/auth/magic-link/request"))
            .json(&json!({ "email": "magic_bob@example.com", "mode": "both" }))
            .send()
            .await
            .unwrap();
        assert_eq!(req_resp.status(), 200);

        let captured = state.email.captured_emails();
        let email_entry = captured
            .iter()
            .rev()
            .find(|e| e.purpose == "magic_link_and_otp" && e.to == "magic_bob@example.com")
            .expect("captured magic link & otp email");
        let raw_link = email_entry.token.clone().expect("magic link token");
        let raw_otp = email_entry.otp.clone().expect("6-digit otp");
        assert_eq!(raw_otp.len(), 6);
        let wrong_otp = if raw_otp == "000000" {
            "111111"
        } else {
            "000000"
        };

        // 4 wrong OTP attempts -> 401; 5th wrong attempt -> 400 and burns OTP
        for attempt in 1..=5 {
            let r = client
                .post(format!("{base}/auth/email-otp/verify"))
                .json(&json!({ "email": "magic_bob@example.com", "code": wrong_otp }))
                .send()
                .await
                .unwrap();
            if attempt < 5 {
                assert_eq!(r.status(), 401);
            } else {
                assert_eq!(r.status(), 400);
            }
        }
        // Even the real OTP is now rejected because 5 attempts exhausted it
        let burned = client
            .post(format!("{base}/auth/email-otp/verify"))
            .json(&json!({ "email": "magic_bob@example.com", "code": raw_otp }))
            .send()
            .await
            .unwrap();
        assert_eq!(burned.status(), 400);

        // Verify magic link succeeds, marks email verified, and rejects replay
        let ml_ok = client
            .post(format!("{base}/auth/magic-link/verify"))
            .json(&json!({ "token": raw_link }))
            .send()
            .await
            .unwrap();
        assert_eq!(ml_ok.status(), 200);
        let ml_body: Value = ml_ok.json().await.unwrap();
        assert!(ml_body["access_token"].as_str().is_some());
        assert_eq!(ml_body["email_verified"], json!(true));

        let ml_replay = client
            .post(format!("{base}/auth/magic-link/verify"))
            .json(&json!({ "token": raw_link }))
            .send()
            .await
            .unwrap();
        assert_eq!(ml_replay.status(), 400);

        // Enable MFA on Bob -> passwordless Email OTP MUST return MFA_REQUIRED (never bypass 2FA)
        let mut user = state.store.get_user_by_id(user_id).await.unwrap().unwrap();
        let mut meta = user.metadata.as_object().cloned().unwrap_or_default();
        meta.insert("mfa_enabled".into(), json!(true));
        meta.insert("mfa_secret".into(), json!("JBSWY3DPEHPK3PXP"));
        user.metadata = Value::Object(meta.clone());
        state
            .store
            .update_user(
                user_id,
                authnz_store::UpdateUserInput {
                    metadata: Some(Value::Object(meta)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state.cache.invalidate_user_cache(user_id, false).await;

        let otp_req = client
            .post(format!("{base}/auth/magic-link/request"))
            .json(&json!({ "email": "magic_bob@example.com", "mode": "otp" }))
            .send()
            .await
            .unwrap();
        assert_eq!(otp_req.status(), 200);
        let fresh_otp = state
            .email
            .captured_emails()
            .iter()
            .rev()
            .find(|e| e.purpose == "email_otp" && e.to == "magic_bob@example.com")
            .and_then(|e| e.otp.clone())
            .expect("fresh otp");

        let mfa_chal = client
            .post(format!("{base}/auth/email-otp/verify"))
            .json(&json!({ "email": "magic_bob@example.com", "code": fresh_otp }))
            .send()
            .await
            .unwrap();
        assert_eq!(mfa_chal.status(), 200);
        let mfa_body: Value = mfa_chal.json().await.unwrap();
        assert_eq!(mfa_body["status"], json!("MFA_REQUIRED"));
        assert!(mfa_body["challenge_id"].as_str().is_some());
    }

    #[tokio::test]
    async fn magic_link_auto_signup_when_enabled() {
        let mut cfg = test_ed25519_config(3600);
        cfg.magic_link_allow_signup = true;
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        let r = client
            .post(format!("{base}/auth/magic-link/request"))
            .json(&json!({ "email": "brand_new@example.com", "mode": "link" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);

        let tok = state
            .email
            .captured_emails()
            .iter()
            .rev()
            .find(|e| e.purpose == "magic_link" && e.to == "brand_new@example.com")
            .and_then(|e| e.token.clone())
            .expect("captured auto-signup link token");

        let verified = client
            .post(format!("{base}/auth/magic-link/verify"))
            .json(&json!({ "token": tok }))
            .send()
            .await
            .unwrap();
        assert_eq!(verified.status(), 200);
        let body: Value = verified.json().await.unwrap();
        assert_eq!(body["email"], json!("brand_new@example.com"));
        assert_eq!(body["email_verified"], json!(true));
        let uid = Uuid::parse_str(body["user_id"].as_str().unwrap()).unwrap();
        let created = state.store.get_user_by_id(uid).await.unwrap().unwrap();
        assert!(!created.has_password());
    }

    #[tokio::test]
    async fn account_linking_conflict_and_last_identity_lockout_guard() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // User A: standard password user
        let reg_a = client
            .post(format!("{base}/auth/register"))
            .json(&json!({
                "username": "link_alice",
                "email": "link_alice@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg_a.status(), 201);
        let login_a: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "link_alice@example.com",
                "password": "StrongPassword!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token_a = login_a["access_token"].as_str().unwrap().to_string();
        let uid_a = Uuid::parse_str(login_a["user_id"].as_str().unwrap()).unwrap();
        let user_a = state.store.get_user_by_id(uid_a).await.unwrap().unwrap();

        // User B: passwordless OAuth-only user (`password_set: false`)
        let user_b = state
            .store
            .create_user(authnz_store::CreateUserInput {
                username: "link_bob".into(),
                email: "link_bob@example.com".into(),
                hashed_password: "unusable_random_hash".into(),
                is_active: true,
                roles: vec!["viewer".into()],
                metadata: json!({"password_set": false}),
            })
            .await
            .unwrap();
        let token_b = state
            .jwt
            .read()
            .await
            .create_access_token(&user_b.id.to_string(), None, 900)
            .unwrap();

        // Link google:g-123 to User A
        let linked_a = routes::identities::link_provider_profile(
            &state,
            &user_a,
            json!({
                "provider": "google",
                "provider_user_id": "g-123",
                "email": "link_alice@example.com"
            }),
            "127.0.0.1",
        )
        .await
        .expect("link google to Alice");
        assert_eq!(linked_a.provider, "google");

        // Attempting to link google:g-123 to User B must fail with 409 IDENTITY_ALREADY_LINKED
        let conflict = routes::identities::link_provider_profile(
            &state,
            &user_b,
            json!({
                "provider": "google",
                "provider_user_id": "g-123",
                "email": "link_bob@example.com"
            }),
            "127.0.0.1",
        )
        .await;
        assert!(conflict.is_err());

        // Link github:gh-999 to passwordless User B -> unlinking sole identity must fail 400 CANNOT_UNLINK_LAST_IDENTITY
        routes::identities::link_provider_profile(
            &state,
            &user_b,
            json!({
                "provider": "github",
                "provider_user_id": "gh-999",
                "email": "link_bob@example.com"
            }),
            "127.0.0.1",
        )
        .await
        .expect("link github to Bob");

        let bob_list: Value = client
            .get(format!("{base}/auth/identities"))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bob_list["has_password"], json!(false));
        assert_eq!(bob_list["identities"].as_array().unwrap().len(), 1);

        let lockout = client
            .delete(format!("{base}/auth/identities/github"))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap();
        assert_eq!(lockout.status(), 400);
        assert_eq!(
            lockout.json::<Value>().await.unwrap()["code"],
            json!("CANNOT_UNLINK_LAST_IDENTITY")
        );

        // Link a second provider (microsoft) to Bob -> now unlinking github succeeds (200)
        let user_b_fresh = state
            .store
            .get_user_by_id(user_b.id)
            .await
            .unwrap()
            .unwrap();
        routes::identities::link_provider_profile(
            &state,
            &user_b_fresh,
            json!({
                "provider": "microsoft",
                "provider_user_id": "ms-888",
                "email": "link_bob@example.com"
            }),
            "127.0.0.1",
        )
        .await
        .expect("link microsoft to Bob");

        let unlink_gh = client
            .delete(format!("{base}/auth/identities/github"))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap();
        assert_eq!(unlink_gh.status(), 200);

        // Alice (who has a password) CAN unlink her only OAuth provider
        let unlink_alice = client
            .delete(format!("{base}/auth/identities/google"))
            .bearer_auth(&token_a)
            .send()
            .await
            .unwrap();
        assert_eq!(unlink_alice.status(), 200);
    }

    #[tokio::test]
    async fn webauthn_level3_browser_payload_synced_counter_rename_and_lockout() {
        use ciborium::Value as CborValue;
        use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
        use sha2::{Digest, Sha256};

        let mut cfg = test_ed25519_config(3600);
        cfg.webauthn_rp_id = "localhost".to_string();
        cfg.frontend_url = "http://localhost:3000".to_string();
        cfg.webauthn_allowed_origins = vec!["android:apk-key-hash:test_android_hash".to_string()];
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // Passwordless user (`password_set: false`) to also exercise last-passkey lockout guard
        let user = state
            .store
            .create_user(authnz_store::CreateUserInput {
                username: "passkey_l3".into(),
                email: "passkey_l3@example.com".into(),
                hashed_password: "unusable_random_hash".into(),
                is_active: true,
                roles: vec!["viewer".into()],
                metadata: json!({"password_set": false}),
            })
            .await
            .unwrap();
        let token = state
            .jwt
            .read()
            .await
            .create_access_token(&user.id.to_string(), None, 900)
            .unwrap();

        let opts_resp: Value = client
            .post(format!("{base}/auth/webauthn/register/options"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge = opts_resp["options"]["challenge"].as_str().unwrap();
        assert_eq!(
            opts_resp["options"]["authenticatorSelection"]["residentKey"],
            json!("preferred")
        );

        // Build EdDSA (-8) synced passkey (UP|UV|BE|BS|AT = 0x5d) with Android origin + packed self-attestation
        let ed_sk = EdSigningKey::generate(&mut rand::rngs::OsRng);
        let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(
            &CborValue::Map(vec![
                (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
                (
                    CborValue::Integer(3.into()),
                    CborValue::Integer((-8).into()),
                ),
                (
                    CborValue::Integer((-1).into()),
                    CborValue::Integer(6.into()),
                ),
                (CborValue::Integer((-2).into()), CborValue::Bytes(ed_pk)),
            ]),
            &mut cose_bytes,
        )
        .unwrap();
        let cid_bytes = b"l3_synced_ed25519_cred";
        let cid_b64 = URL_SAFE_NO_PAD.encode(cid_bytes);
        let mut auth_data = Sha256::digest(b"localhost").to_vec();
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10 | 0x40);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0xaa; 16]);
        auth_data.extend_from_slice(&(cid_bytes.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cid_bytes);
        auth_data.extend_from_slice(&cose_bytes);

        let reg_cd = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": "android:apk-key-hash:test_android_hash",
            "crossOrigin": false,
        })
        .to_string();
        let mut att_signed = auth_data.clone();
        att_signed.extend_from_slice(&Sha256::digest(reg_cd.as_bytes()));
        let att_sig = ed_sk.sign(&att_signed).to_bytes().to_vec();

        let mut att_obj = Vec::new();
        ciborium::into_writer(
            &CborValue::Map(vec![
                (
                    CborValue::Text("fmt".into()),
                    CborValue::Text("packed".into()),
                ),
                (
                    CborValue::Text("authData".into()),
                    CborValue::Bytes(auth_data),
                ),
                (
                    CborValue::Text("attStmt".into()),
                    CborValue::Map(vec![
                        (
                            CborValue::Text("alg".into()),
                            CborValue::Integer((-8).into()),
                        ),
                        (CborValue::Text("sig".into()), CborValue::Bytes(att_sig)),
                    ]),
                ),
            ]),
            &mut att_obj,
        )
        .unwrap();

        // Standard W3C nested browser PublicKeyCredential registration payload
        let reg_payload = json!({
            "id": cid_b64,
            "rawId": cid_b64,
            "device_label": "Android Synced Key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "transports": ["internal", "hybrid"],
            }
        });
        let reg_res = client
            .post(format!("{base}/auth/webauthn/register/verify"))
            .bearer_auth(&token)
            .json(&reg_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(reg_res.status(), 200);
        let reg_json: Value = reg_res.json().await.unwrap();
        assert_eq!(reg_json["passkey"]["cose_alg"], json!(-8));
        assert_eq!(reg_json["passkey"]["backup_eligible"], json!(true));
        assert_eq!(reg_json["passkey"]["backup_state"], json!(true));
        assert_eq!(reg_json["passkey"]["attestation_format"], json!("packed"));

        // Re-registering the same credential_id must fail with 409 CREDENTIAL_ALREADY_REGISTERED
        let opts2: Value = client
            .post(format!("{base}/auth/webauthn/register/options"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch2 = opts2["options"]["challenge"].as_str().unwrap();
        let reg_cd2 = json!({
            "type": "webauthn.create",
            "challenge": ch2,
            "origin": "http://localhost:3000",
        })
        .to_string();
        let mut att_obj2 = Vec::new();
        let mut ad2 = Sha256::digest(b"localhost").to_vec();
        ad2.push(0x01 | 0x40);
        ad2.extend_from_slice(&0u32.to_be_bytes());
        ad2.extend_from_slice(&[0xaa; 16]);
        ad2.extend_from_slice(&(cid_bytes.len() as u16).to_be_bytes());
        ad2.extend_from_slice(cid_bytes);
        ad2.extend_from_slice(&cose_bytes);
        ciborium::into_writer(
            &CborValue::Map(vec![
                (
                    CborValue::Text("fmt".into()),
                    CborValue::Text("none".into()),
                ),
                (CborValue::Text("authData".into()), CborValue::Bytes(ad2)),
                (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
            ]),
            &mut att_obj2,
        )
        .unwrap();
        let dup_res = client
            .post(format!("{base}/auth/webauthn/register/verify"))
            .bearer_auth(&token)
            .json(&json!({
                "id": cid_b64,
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(reg_cd2.as_bytes()),
                    "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj2),
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_res.status(), 409);
        assert_eq!(
            dup_res.json::<Value>().await.unwrap()["code"],
            json!("CREDENTIAL_ALREADY_REGISTERED")
        );

        // TWO consecutive discoverable (usernameless) logins with sign_count=0 must BOTH succeed!
        let user_handle_b64 = URL_SAFE_NO_PAD.encode(user.id.to_string().as_bytes());
        for _ in 0..2 {
            let ao: Value = client
                .post(format!("{base}/auth/webauthn/authenticate/options"))
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let auth_ch = ao["options"]["challenge"].as_str().unwrap();
            let assert_cd = json!({
                "type": "webauthn.get",
                "challenge": auth_ch,
                "origin": "http://localhost:3000",
            })
            .to_string();
            let mut assert_ad = Sha256::digest(b"localhost").to_vec();
            assert_ad.push(0x01 | 0x04 | 0x08 | 0x10);
            assert_ad.extend_from_slice(&0u32.to_be_bytes());
            let mut signed = assert_ad.clone();
            signed.extend_from_slice(&Sha256::digest(assert_cd.as_bytes()));
            let sig = ed_sk.sign(&signed).to_bytes();

            let av = client
                .post(format!("{base}/auth/webauthn/authenticate/verify"))
                .json(&json!({
                    "id": cid_b64,
                    "response": {
                        "clientDataJSON": URL_SAFE_NO_PAD.encode(assert_cd.as_bytes()),
                        "authenticatorData": URL_SAFE_NO_PAD.encode(&assert_ad),
                        "signature": URL_SAFE_NO_PAD.encode(sig),
                        "userHandle": user_handle_b64,
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(av.status(), 200);
            assert_eq!(
                av.json::<Value>().await.unwrap()["user_id"],
                json!(user.id.to_string())
            );
        }

        // Rename passkey via PATCH
        let ren = client
            .patch(format!("{base}/auth/webauthn/credentials/{cid_b64}"))
            .bearer_auth(&token)
            .json(&json!({ "device_label": "Pixel 9 Pro" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ren.status(), 200);
        assert_eq!(
            ren.json::<Value>().await.unwrap()["passkey"]["device_label"],
            json!("Pixel 9 Pro")
        );

        // Passwordless user with 1 passkey & 0 OAuth links cannot delete sole passkey (400 lockout guard)
        let del_blocked = client
            .delete(format!("{base}/auth/webauthn/credentials/{cid_b64}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_blocked.status(), 400);
        assert_eq!(
            del_blocked.json::<Value>().await.unwrap()["code"],
            json!("CANNOT_UNLINK_LAST_IDENTITY")
        );
    }

    async fn seed_superadmin_and_token(state: &Arc<AppState>) -> String {
        let admin = state
            .store
            .create_user(authnz_store::CreateUserInput {
                username: format!("admin_{}", &Uuid::new_v4().simple().to_string()[..6]),
                email: format!(
                    "admin_{}@example.com",
                    &Uuid::new_v4().simple().to_string()[..6]
                ),
                hashed_password: "hash".into(),
                is_active: true,
                roles: vec!["superadmin".into()],
                metadata: json!({}),
            })
            .await
            .unwrap();
        let mut claims = serde_json::Map::new();
        claims.insert("roles".into(), json!(["superadmin"]));
        state
            .jwt
            .read()
            .await
            .create_access_token(&admin.id.to_string(), Some(claims), 900)
            .unwrap()
    }

    #[tokio::test]
    async fn oauth21_client_credentials_m2m_scope_attenuation_and_revocation() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        // 1. Provision M2M service client
        let created: Value = client
            .post(format!("{base}/admin/service-clients"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "name": "Billing Worker",
                "scopes": ["read:tasks", "introspect"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cid = created["client_id"].as_str().unwrap().to_string();
        let csec = created["client_secret"].as_str().unwrap().to_string();

        // 2. Unauthorized scope request must fail with 400 invalid_scope
        let bad_scope = client
            .post(format!("{base}/oauth/token"))
            .basic_auth(&cid, Some(&csec))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "delete:all"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_scope.status(), 400);
        assert_eq!(
            bad_scope.json::<Value>().await.unwrap()["error"],
            json!("invalid_scope")
        );

        // 3. Valid attenuated scope request mints EdDSA M2M JWT
        let tok_resp = client
            .post(format!("{base}/oauth/token"))
            .basic_auth(&cid, Some(&csec))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "read:tasks"),
                ("audience", "https://billing.internal"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), 200);
        let tok_body: Value = tok_resp.json().await.unwrap();
        assert_eq!(tok_body["token_type"], json!("Bearer"));
        assert_eq!(tok_body["scope"], json!("read:tasks"));
        let m2m_jwt = tok_body["access_token"].as_str().unwrap();

        // Verify statelessly via JWKS
        let jwks: authnz_core::Jwks = client
            .get(format!("{base}/.well-known/jwks.json"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let verified = authnz_core::token::verify_token_with_jwks(m2m_jwt, &jwks)
            .expect("M2M JWT JWKS verify");
        assert_eq!(verified.sub, format!("client:{cid}"));
        assert_eq!(verified.extra.get("token_use"), Some(&json!("m2m")));
        assert_eq!(
            verified.extra.get("aud"),
            Some(&json!("https://billing.internal"))
        );

        // Introspect reports active = true
        let intro_ok: Value = client
            .post(format!("{base}/oauth/introspect"))
            .basic_auth(&cid, Some(&csec))
            .json(&json!({ "token": m2m_jwt }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(intro_ok["active"], json!(true));
        assert_eq!(intro_ok["client_id"], json!(cid));
        assert_eq!(intro_ok["token_use"], json!("m2m"));

        // 4. Delete service client -> instant revocation on /oauth/token and /oauth/introspect
        let del = client
            .delete(format!("{base}/admin/service-clients/{cid}"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), 200);

        let after_del = client
            .post(format!("{base}/oauth/token"))
            .basic_auth(&cid, Some(&csec))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await
            .unwrap();
        assert_eq!(after_del.status(), 401);

        let intro_revoked: Value = client
            .post(format!("{base}/oauth/introspect"))
            .json(&json!({ "token": m2m_jwt }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(intro_revoked["active"], json!(false));
    }

    #[tokio::test]
    async fn dynamic_generic_oidc_discovery_jwks_and_home_realm_discovery() {
        use axum::{routing::get, routing::post, Json as AxumJson};
        use tokio::sync::Mutex;

        // 1. Spawn in-process mock OIDC IdP (discovery + JWKS + token + userinfo)
        let idp_kp = Ed25519KeyPair::generate(Some("mock-idp-k1".into())).unwrap();
        let idp_jwt = Arc::new(JwtService::ed25519(idp_kp, None));
        let expected_nonce_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = idp_listener.local_addr().unwrap();
        let idp_base = format!("http://{idp_addr}");

        let disc_base = idp_base.clone();
        let jwks_svc = idp_jwt.clone();
        let tok_svc = idp_jwt.clone();
        let tok_base = idp_base.clone();
        let tok_nonce = expected_nonce_slot.clone();

        let idp_router = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let b = disc_base.clone();
                    async move {
                        AxumJson(json!({
                            "issuer": b,
                            "authorization_endpoint": format!("{b}/authorize"),
                            "token_endpoint": format!("{b}/token"),
                            "userinfo_endpoint": format!("{b}/userinfo"),
                            "jwks_uri": format!("{b}/.well-known/jwks.json"),
                        }))
                    }
                }),
            )
            .route(
                "/.well-known/jwks.json",
                get(move || {
                    let svc = jwks_svc.clone();
                    async move { AxumJson(serde_json::to_value(svc.jwks()).unwrap()) }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let svc = tok_svc.clone();
                    let iss = tok_base.clone();
                    let nonce_lock = tok_nonce.clone();
                    async move {
                        let nonce = nonce_lock.lock().await.clone();
                        let mut extra = serde_json::Map::new();
                        extra.insert("iss".into(), json!(iss));
                        extra.insert("aud".into(), json!("acme-client-id"));
                        extra.insert("nonce".into(), json!(nonce));
                        extra.insert("email".into(), json!("ceo@acme.example"));
                        extra.insert("name".into(), json!("Acme CEO"));
                        let id_token = svc
                            .create_access_token("okta-sub-999", Some(extra), 300)
                            .unwrap();
                        AxumJson(json!({
                            "access_token": "mock-idp-at",
                            "id_token": id_token,
                            "token_type": "Bearer",
                        }))
                    }
                }),
            )
            .route(
                "/userinfo",
                get(|| async {
                    AxumJson(json!({
                        "sub": "okta-sub-999",
                        "email": "ceo@acme.example",
                        "picture": "https://cdn.acme.example/ceo.png",
                    }))
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(idp_listener, idp_router).await;
        });

        // 2. Boot Auth N&Z and register dynamic OIDC provider via superadmin API
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let admin_tok = seed_superadmin_and_token(&state).await;

        let create_res = client
            .post(format!("{base}/admin/sso/providers"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "slug": "acme-okta",
                "display_name": "Acme Okta",
                "protocol": "oidc",
                "issuer_url": idp_base,
                "client_id": "acme-client-id",
                "client_secret": "super-secret-oidc-val",
                "email_domains": ["acme.example"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_res.status(), 201);
        let create_json: Value = create_res.json().await.unwrap();
        assert_eq!(create_json["provider"]["has_client_secret"], json!(true));
        assert!(create_json["provider"].get("client_secret").is_none());

        // 3. Home Realm Discovery matches acme.example
        let disc: Value = client
            .post(format!("{base}/auth/sso/discover"))
            .json(&json!({ "email": "ceo@acme.example" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(disc["matched"], json!(true));
        assert_eq!(disc["providers"][0]["slug"], json!("acme-okta"));

        // 4. Start OIDC login -> extract state & nonce -> complete callback
        let login_init: Value = client
            .get(format!("{base}/auth/oauth/acme-okta/login"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let oauth_state = login_init["state"].as_str().unwrap();
        let auth_url = login_init["authorization_url"].as_str().unwrap();
        let nonce_val = auth_url
            .split("nonce=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .unwrap()
            .to_string();
        *expected_nonce_slot.lock().await = nonce_val;

        let cb = client
            .get(format!(
                "{base}/auth/oauth/acme-okta/callback?code=mock_code&state={oauth_state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(cb.status(), 302);
        let loc = cb.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("provider=acme-okta&is_new_user=true"));

        let provisioned = state
            .store
            .get_user_by_identifier("ceo@acme.example")
            .await
            .unwrap()
            .expect("OIDC user provisioned");
        assert!(provisioned.is_email_verified());
        let idents = state
            .store
            .list_user_identities(provisioned.id)
            .await
            .unwrap();
        assert_eq!(idents.len(), 1);
        assert_eq!(idents[0].provider, "acme-okta");
        assert_eq!(idents[0].provider_user_id, "okta-sub-999");
    }

    #[tokio::test]
    async fn saml2_sp_metadata_authn_request_acs_replay_and_tamper() {
        use base64::engine::general_purpose::STANDARD;
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::pkcs1v15::SigningKey as RsaSigningKey;
        use rsa::signature::{SignatureEncoding, Signer as _};
        use rsa::RsaPrivateKey;
        use sha2::{Digest, Sha256};
        use x509_cert::der::asn1::{BitString, ObjectIdentifier, OctetString, UtcTime};
        use x509_cert::der::pem::LineEnding;
        use x509_cert::der::EncodePem;
        use x509_cert::name::RdnSequence;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
        use x509_cert::time::{Time, Validity};
        use x509_cert::{Certificate, TbsCertificate, Version};

        let rsa_sk = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let pub_der = rsa_sk.to_public_key().to_pkcs1_der().unwrap();
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: None,
        };
        let cert = Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::from(1u8),
                signature: alg.clone(),
                issuer: RdnSequence::default(),
                validity: Validity {
                    not_before: Time::UtcTime(
                        UtcTime::from_unix_duration(std::time::Duration::from_secs(1_700_000_000))
                            .unwrap(),
                    ),
                    not_after: Time::UtcTime(
                        UtcTime::from_unix_duration(std::time::Duration::from_secs(2_000_000_000))
                            .unwrap(),
                    ),
                },
                subject: RdnSequence::default(),
                subject_public_key_info: SubjectPublicKeyInfoOwned {
                    algorithm: alg.clone(),
                    subject_public_key: BitString::from_bytes(pub_der.as_bytes()).unwrap(),
                },
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            },
            signature_algorithm: alg,
            signature: BitString::from_bytes(OctetString::new(vec![0u8; 32]).unwrap().as_bytes())
                .unwrap(),
        };
        let cert_pem = cert.to_pem(LineEnding::LF).unwrap();

        let mut cfg = test_ed25519_config(3600);
        cfg.public_issuer_url = "https://auth.example.com".into();
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        let create = client
            .post(format!("{base}/admin/sso/providers"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "slug": "corp-saml",
                "display_name": "Corp SAML",
                "protocol": "saml",
                "idp_entity_id": "https://idp.corp.example",
                "idp_sso_url": "https://idp.corp.example/sso",
                "idp_certificate_pem": cert_pem,
                "email_domains": ["corp.example"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create.status(), 201);

        // 1. Metadata XML
        let meta_res = client
            .get(format!("{base}/auth/saml/corp-saml/metadata"))
            .send()
            .await
            .unwrap();
        assert_eq!(meta_res.status(), 200);
        let meta_xml = meta_res.text().await.unwrap();
        assert!(meta_xml.contains("https://auth.example.com/auth/saml/corp-saml/acs"));

        // 2. SP-initiated Login
        let login_res: Value = client
            .get(format!("{base}/auth/saml/corp-saml/login"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let req_id = login_res["request_id"].as_str().unwrap();
        assert!(login_res["authorization_url"]
            .as_str()
            .unwrap()
            .contains("SAMLRequest="));

        // 3. Build & sign real SAMLResponse with matching InResponseTo
        let sp_entity = "https://auth.example.com/auth/saml/corp-saml/metadata";
        let acs_url = "https://auth.example.com/auth/saml/corp-saml/acs";
        let future = (Utc::now() + Duration::minutes(10)).to_rfc3339();
        let assertion_id = "_saml_assert_e2e_1";
        let unsigned_assertion = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" IssueInstant="2026-12-11T00:00:00Z" Version="2.0"><saml:Issuer>https://idp.corp.example</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">vp@corp.example</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{req_id}" NotOnOrAfter="{future}" Recipient="{acs_url}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="{future}"><saml:AudienceRestriction><saml:Audience>{sp_entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="displayName"><saml:AttributeValue>VP Corp</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        );
        let doc_a = roxmltree::Document::parse(&unsigned_assertion).unwrap();
        let c14n_a = authnz_core::saml::exclusive_c14n(doc_a.root_element(), None, &[]);
        let digest_b64 = STANDARD.encode(Sha256::digest(c14n_a.as_bytes()));
        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let doc_si = roxmltree::Document::parse(&signed_info).unwrap();
        let c14n_si = authnz_core::saml::exclusive_c14n(doc_si.root_element(), None, &[]);
        let signer = RsaSigningKey::<Sha256>::new(rsa_sk);
        let sig_b64 = STANDARD.encode(signer.sign(c14n_si.as_bytes()).to_vec());
        let sig_block = format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"#
        );
        let signed_assertion =
            unsigned_assertion.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig_block}"), 1);
        let saml_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resp_e2e_1" Version="2.0" IssueInstant="2026-12-11T00:00:00Z" Destination="{acs_url}" InResponseTo="{req_id}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.corp.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed_assertion}</samlp:Response>"#
        );
        let saml_b64 = STANDARD.encode(&saml_xml);

        let acs_ok = client
            .post(format!("{base}/auth/saml/corp-saml/acs"))
            .header("Accept", "application/json")
            .form(&[("SAMLResponse", saml_b64.as_str()), ("RelayState", req_id)])
            .send()
            .await
            .unwrap();
        assert_eq!(acs_ok.status(), 200);
        let acs_body: Value = acs_ok.json().await.unwrap();
        assert_eq!(acs_body["user"]["email"], json!("vp@corp.example"));
        assert_eq!(acs_body["user"]["email_verified"], json!(true));
        assert!(acs_body["access_token"].as_str().is_some());

        // 4. Replay of the exact same signed SAMLResponse MUST fail with 401
        let replay = client
            .post(format!("{base}/auth/saml/corp-saml/acs"))
            .header("Accept", "application/json")
            .form(&[("SAMLResponse", saml_b64.as_str()), ("RelayState", req_id)])
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 401);
    }

    #[tokio::test]
    async fn live_openapi_v2_spec_covers_all_v2_endpoints() {
        let cfg = test_ed25519_config(3600);
        let (_state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{base}/openapi.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let spec: Value = resp.json().await.unwrap();
        assert_eq!(spec["openapi"], json!("3.1.0"));
        assert_eq!(spec["info"]["version"], json!(env!("CARGO_PKG_VERSION")));
        assert!(spec["components"]["securitySchemes"]["BearerAuth"].is_object());
        assert!(spec["components"]["securitySchemes"]["CookieAuth"].is_object());
        assert!(spec["components"]["securitySchemes"]["BasicAuth"].is_object());

        let paths = spec["paths"].as_object().expect("openapi paths object");
        for required in [
            "/auth/login",
            "/auth/magic-link/request",
            "/auth/email-otp/verify",
            "/auth/identities",
            "/auth/webauthn/credentials/{credential_id}",
            "/auth/sso/discover",
            "/auth/saml/{slug}/acs",
            "/oauth/token",
            "/oauth/introspect",
            "/authz/forward",
            "/authz/check",
            "/admin/users",
            "/admin/users/{user_id}",
            "/admin/keys/rotate",
            "/admin/sso/providers",
            "/admin/policies/simulate",
            "/admin/ui",
        ] {
            assert!(
                paths.contains_key(required),
                "Missing expected v2 path in live OpenAPI 3.1 spec: {required}"
            );
        }

        // Legacy v1 frozen spec remains available on /openapi.v1.json
        let v1 = client
            .get(format!("{base}/openapi.v1.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(v1.status(), 200);
    }

    #[tokio::test]
    async fn embedded_rego_policy_evaluation_reload_and_ad_hoc_simulation() {
        let mut cfg = test_ed25519_config(3600);
        cfg.rego_enabled = true;
        // Resolve repo root policies/authnz.rego relative to CARGO_MANIFEST_DIR
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
        cfg.rego_policy_path = repo_root
            .join("policies")
            .join("authnz.rego")
            .to_string_lossy()
            .to_string();
        cfg.policy_file_path = repo_root
            .join("policies")
            .join("rules.json")
            .to_string_lossy()
            .to_string();

        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        // 1. Inspect policies reports embedded regorus loaded
        let inspect: Value = client
            .get(format!("{base}/admin/policies"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inspect["rego_engine"]["enabled"], json!(true));
        assert_eq!(inspect["rego_engine"]["loaded"], json!(true));
        assert!(inspect["rego_engine"]["policy_hash"].as_str().is_some());

        // 2. Simulate ABAC clearance rule evaluated via embedded_rego
        let sim_ok: Value = client
            .post(format!("{base}/admin/policies/simulate"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "subject": {
                    "id": "u-sec",
                    "roles": [],
                    "clearance": 4,
                    "department": "Security"
                },
                "action": "read",
                "resource_type": "documents",
                "resource_id": "doc-top-secret",
                "resource_attributes": {
                    "required_clearance": 3,
                    "department": "Security"
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sim_ok["allowed"], json!(true));
        assert_eq!(sim_ok["engine"], json!("embedded_rego"));

        // 3. Superadmin ad-hoc Rego sandbox override
        let custom_rego = r#"
package authnz
import rego.v1
default allow := false
allow if {
    input.action == "approve_wire"
    input.user.department == "Treasury"
}
"#;
        let sandbox_ok: Value = client
            .post(format!("{base}/admin/policies/simulate"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "subject": { "id": "u-tr", "roles": ["viewer"], "department": "Treasury" },
                "action": "approve_wire",
                "resource_type": "wires",
                "rego_override": custom_rego
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sandbox_ok["allowed"], json!(true));
        assert_eq!(sandbox_ok["engine"], json!("embedded_rego_sandbox"));

        let sandbox_deny: Value = client
            .post(format!("{base}/admin/policies/simulate"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "subject": { "id": "u-mkt", "roles": ["viewer"], "department": "Marketing" },
                "action": "approve_wire",
                "resource_type": "wires",
                "rego_override": custom_rego
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sandbox_deny["allowed"], json!(false));

        // 4. Hot-reload reloads rules.json + authnz.rego cleanly
        let reload: Value = client
            .post(format!("{base}/admin/policies/reload"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reload["rego_engine"]["loaded"], json!(true));
    }

    #[tokio::test]
    async fn admin_ui_and_admin_user_management() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        // 1. Admin Console UI returns 200 HTML with strict CSP & X-Frame-Options: DENY
        let ui_resp = client.get(format!("{base}/admin/ui")).send().await.unwrap();
        assert_eq!(ui_resp.status(), 200);
        assert_eq!(ui_resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert!(ui_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        let html = ui_resp.text().await.unwrap();
        assert!(html.contains("Auth N&amp;Z Admin Console"));
        assert!(!html.contains("https://unpkg.com"));

        // 2. Superadmin can create, list, and deactivate/promote users, but cannot lock out self
        let created: Value = client
            .post(format!("{base}/admin/users"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "username": "managed_usr",
                "email": "managed@example.com",
                "password": "ManagedPassword!2026",
                "roles": ["viewer"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let managed_id = created["user"]["id"].as_str().unwrap().to_string();

        let listed: Value = client
            .get(format!("{base}/admin/users?role=viewer"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(listed["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["id"] == json!(managed_id)));

        let patched: Value = client
            .patch(format!("{base}/admin/users/{managed_id}"))
            .bearer_auth(&admin_tok)
            .json(&json!({ "is_active": false, "roles": ["editor"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(patched["user"]["is_active"], json!(false));
        assert_eq!(patched["user"]["roles"], json!(["editor"]));

        // Self-deactivation guard
        let me: Value = client
            .get(format!("{base}/auth/me"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let my_id = me["user_id"].as_str().unwrap();
        let self_disable = client
            .patch(format!("{base}/admin/users/{my_id}"))
            .bearer_auth(&admin_tok)
            .json(&json!({ "is_active": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(self_disable.status(), 400);

        // 3. Disabling ADMIN_UI_ENABLED returns 404 on /admin/ui
        let mut disabled_cfg = test_ed25519_config(3600);
        disabled_cfg.admin_ui_enabled = false;
        let (_st2, base2) = spawn_test_server(disabled_cfg).await;
        let ui_off = client
            .get(format!("{base2}/admin/ui"))
            .send()
            .await
            .unwrap();
        assert_eq!(ui_off.status(), 404);
    }
}
