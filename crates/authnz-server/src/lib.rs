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
pub mod ssrf;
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
    middleware::{
        build_cors_layer, client_ip_middleware, csrf_middleware, metrics_middleware,
        request_id_middleware,
    },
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
    pub outbound_http_client: reqwest::Client,
    pub email: EmailDispatcher,
}

impl AppState {
    pub async fn from_config(config: AppConfig) -> Result<Arc<Self>> {
        config.validate_security().map_err(AuthNZError::Crypto)?;
        if let Some(warning) = config.non_prod_postgres_warning() {
            tracing::warn!("{warning}");
        }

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
            Ok(raw) => DeclarativePolicyEngine::from_json_str(&raw)?,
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
            Ok(raw) => {
                let parsed = RoutePolicySet::parse(&raw);
                parsed.validate_roles(engine.role_hierarchy())?;
                parsed
            }
            Err(_) => RoutePolicySet::default(),
        };

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| AuthNZError::Crypto(format!("HTTP client init failed: {e}")))?;

        let outbound_http_client = ssrf::build_outbound_http_client(
            config.allow_private_outbound_urls,
            std::time::Duration::from_secs(10),
        )
        .map_err(AuthNZError::Crypto)?;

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
            outbound_http_client,
            email,
        }))
    }

    pub async fn hash_password_blocking(&self, plain: String) -> Result<String> {
        let hasher = self.hasher.clone();
        tokio::task::spawn_blocking(move || hasher.hash_owned(plain, None))
            .await
            .map_err(|e| AuthNZError::Crypto(format!("Hash task join error: {e}")))?
    }

    pub async fn verify_password_blocking(&self, plain: String, hashed: String) -> bool {
        let hasher = self.hasher.clone();
        tokio::task::spawn_blocking(move || hasher.verify_owned(plain, &hashed))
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
    let issuer = Some(config.effective_issuer());
    let audience = Some(config.effective_token_audience());
    if !config.jwt_use_ed25519 {
        return Ok(JwtService::hs256(config.jwt_secret_key.clone())
            .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until)
            .with_issuer_audience(issuer, audience));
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
    // Only enable legacy HS256 fallback in Ed25519 mode when an explicit cutoff window is configured.
    let legacy_hs256_secret = config
        .jwt_legacy_hs256_accept_until
        .map(|_| config.jwt_secret_key.clone());
    let mut svc = JwtService::ed25519(primary, legacy_hs256_secret)
        .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until)
        .with_issuer_audience(issuer, audience);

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
    let cors = build_cors_layer(
        state.config.cors_allowed_origins.clone(),
        state.config.cors_origin_regex.as_deref(),
    )
    .expect("CORS_ORIGIN_REGEX already validated during AppState::from_config");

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
        .route_layer(axum_mw::from_fn_with_state(
            state.clone(),
            metrics_middleware,
        ))
        .layer(axum_mw::from_fn(csrf_middleware))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            client_ip_middleware,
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
        cfg.allow_private_outbound_urls = true;
        // Keep Argon2id default while using lightweight cost parameters in unit tests
        cfg.password_hasher.argon2_memory_cost_kib = 4096;
        cfg.password_hasher.argon2_time_cost = 1;
        cfg.password_hasher.argon2_parallelism = 1;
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
                        extra.insert("email_verified".into(), json!(true));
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

    #[tokio::test]
    async fn wave1_workspace_invite_escalation_and_takeover_blocked() {
        let outbox_path = std::env::temp_dir().join(format!(
            "authnz_wave1_invite_outbox_{}.jsonl",
            Uuid::new_v4().simple()
        ));
        let mut cfg = test_ed25519_config(3600);
        cfg.environment = "testing".to_string();
        cfg.test_email_outbox_path = Some(outbox_path.to_string_lossy().to_string());
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // Register attacker and victim
        let attacker_pw = "AttackerPass!2026";
        let victim_pw = "VictimSecret!2026";
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "attacker_w1",
                    "email": "attacker_w1@example.com",
                    "password": attacker_pw
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "victim_w1",
                    "email": "victim_w1@example.com",
                    "password": victim_pw
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );

        let attacker_login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "attacker_w1@example.com", "password": attacker_pw}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let attacker_tok = attacker_login["access_token"].as_str().unwrap().to_string();

        let victim_login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "victim_w1@example.com", "password": victim_pw}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let victim_tok = victim_login["access_token"].as_str().unwrap().to_string();
        let victim_id = Uuid::parse_str(victim_login["user_id"].as_str().unwrap()).unwrap();

        // Attacker creates workspace (becomes workspace admin)
        let ws_resp: Value = client
            .post(format!("{base}/workspaces"))
            .bearer_auth(&attacker_tok)
            .json(&json!({"name": "Attacker WS"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_id = ws_resp["workspace"]["id"].as_str().unwrap().to_string();

        // 1. Invite with invalid global role "superadmin" -> 422 rejected
        let bad_invite = client
            .post(format!("{base}/workspaces/{ws_id}/invite"))
            .bearer_auth(&attacker_tok)
            .json(&json!({"email": "attacker_w1@example.com", "role": "superadmin"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_invite.status(), 422);

        // 2. Invite existing victim as workspace "admin" -> must NOT leak invite_url to inviter
        let victim_invite: Value = client
            .post(format!("{base}/workspaces/{ws_id}/invite"))
            .bearer_auth(&attacker_tok)
            .json(&json!({"email": "victim_w1@example.com", "role": "admin"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(victim_invite.get("invite_url").is_none());
        assert!(victim_invite["member"].get("invite_token").is_none());

        // Read captured token from test outbox
        let outbox_raw = std::fs::read_to_string(&outbox_path).unwrap();
        let victim_invite_tok = outbox_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|e| e["purpose"] == "workspace_invite" && e["to"] == "victim_w1@example.com")
            .and_then(|e| e["token"].as_str().map(String::from))
            .expect("captured victim invite token");

        // 3. Unauthenticated accept for existing user -> 401; victim password untouched
        let unauth_accept = client
            .post(format!("{base}/workspaces/invite/accept"))
            .json(&json!({
                "token": victim_invite_tok,
                "password": "HijackedPassword!999"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_accept.status(), 401);

        // 4. Attacker authenticated as wrong email -> 403
        let wrong_user_accept = client
            .post(format!("{base}/workspaces/invite/accept"))
            .bearer_auth(&attacker_tok)
            .json(&json!({
                "token": victim_invite_tok,
                "password": "HijackedPassword!999"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_user_accept.status(), 403);

        // 5. Deactivated victim cannot be reactivated via invite
        state
            .store
            .update_user(
                victim_id,
                authnz_store::UpdateUserInput {
                    is_active: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state.cache.invalidate_user_cache(victim_id, true).await;
        let inactive_accept = client
            .post(format!("{base}/workspaces/invite/accept"))
            .bearer_auth(&victim_tok)
            .json(&json!({"token": victim_invite_tok}))
            .send()
            .await
            .unwrap();
        assert_eq!(inactive_accept.status(), 401);

        // Re-enable victim and accept legitimately as victim (no password overwrite, no global role escalation)
        state
            .store
            .update_user(
                victim_id,
                authnz_store::UpdateUserInput {
                    is_active: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state.cache.invalidate_user_cache(victim_id, true).await;
        let ok_accept: Value = client
            .post(format!("{base}/workspaces/invite/accept"))
            .bearer_auth(&victim_tok)
            .json(&json!({
                "token": victim_invite_tok,
                "password": "IgnoredPassword!999"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_accept["status"], "SUCCESS");
        let victim_after = state
            .store
            .get_user_by_id(victim_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(victim_after.roles, vec!["viewer".to_string()]);
        // Original password still works, ignored password rejected
        assert_eq!(
            client
                .post(format!("{base}/auth/login"))
                .json(&json!({"identifier": "victim_w1@example.com", "password": victim_pw}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/login"))
                .json(&json!({"identifier": "victim_w1@example.com", "password": "IgnoredPassword!999"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 6. New user invited as workspace "admin" receives global roles=["viewer"], NOT ["admin"] (E1)
        let _fresh_invite: Value = client
            .post(format!("{base}/workspaces/{ws_id}/invite"))
            .bearer_auth(&attacker_tok)
            .json(&json!({"email": "fresh_w1@example.com", "role": "admin"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let outbox_raw2 = std::fs::read_to_string(&outbox_path).unwrap();
        let fresh_invite_tok = outbox_raw2
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|e| e["purpose"] == "workspace_invite" && e["to"] == "fresh_w1@example.com")
            .and_then(|e| e["token"].as_str().map(String::from))
            .expect("captured fresh invite token");

        let fresh_accept: Value = client
            .post(format!("{base}/workspaces/invite/accept"))
            .json(&json!({
                "token": fresh_invite_tok,
                "password": "FreshUserPass!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fresh_accept["status"], "SUCCESS");
        let fresh_at = fresh_accept["access_token"].as_str().unwrap();
        let fresh_claims = state.jwt.read().await.decode_and_verify(fresh_at).unwrap();
        assert_eq!(fresh_claims.extra["roles"], json!(["viewer"]));
        assert_eq!(fresh_claims.extra["workspace_id"], json!(ws_id));
        assert_eq!(fresh_claims.extra["workspace_role"], json!("admin"));

        let _ = std::fs::remove_file(&outbox_path);
    }

    #[tokio::test]
    async fn wave1_switch_workspace_decouples_roles_and_refresh_preserves_verified_membership() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "ws_owner_w1",
                    "email": "ws_owner_w1@example.com",
                    "password": "OwnerPassword!2026"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "ws_owner_w1@example.com",
                "password": "OwnerPassword!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok = login["access_token"].as_str().unwrap().to_string();

        let ws_resp: Value = client
            .post(format!("{base}/workspaces"))
            .bearer_auth(&tok)
            .json(&json!({"name": "Isolated Tenant"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_id = ws_resp["workspace"]["id"].as_str().unwrap().to_string();

        let sw: Value = client
            .post(format!("{base}/auth/workspaces/switch"))
            .bearer_auth(&tok)
            .json(&json!({"workspace_id": ws_id}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sw_at = sw["access_token"].as_str().unwrap();
        let sw_rt = sw["refresh_token"].as_str().unwrap();
        let sw_claims = state.jwt.read().await.decode_and_verify(sw_at).unwrap();

        // Global roles stay ["viewer"]; workspace admin stays strictly in workspace_role
        assert_eq!(sw_claims.extra["roles"], json!(["viewer"]));
        assert_eq!(sw_claims.extra["workspace_id"], json!(ws_id));
        assert_eq!(sw_claims.extra["workspace_role"], json!("admin"));

        // Global admin endpoint MUST reject workspace-switched user
        let admin_probe = client
            .get(format!("{base}/admin/policies"))
            .bearer_auth(sw_at)
            .send()
            .await
            .unwrap();
        assert_eq!(admin_probe.status(), 403);

        // Refresh preserves re-verified workspace_id + workspace_role without escalating global roles
        let refreshed: Value = client
            .post(format!("{base}/auth/refresh"))
            .json(&json!({"refresh_token": sw_rt}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ref_at = refreshed["access_token"].as_str().unwrap();
        let ref_claims = state.jwt.read().await.decode_and_verify(ref_at).unwrap();
        assert_eq!(ref_claims.extra["roles"], json!(["viewer"]));
        assert_eq!(ref_claims.extra["workspace_id"], json!(ws_id));
        assert_eq!(ref_claims.extra["workspace_role"], json!("admin"));
    }

    #[tokio::test]
    async fn wave1_forward_auth_default_deny_and_oidc_role_hierarchy() {
        let mut cfg = test_ed25519_config(3600);
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
        cfg.route_policy_file_path = repo_root
            .join("policies")
            .join("routes.yaml")
            .to_string_lossy()
            .to_string();
        cfg.forward_auth_default_deny = true;
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        // OIDC discovery publishes authoritative role hierarchy
        let disc: Value = client
            .get(format!("{base}/.well-known/openid-configuration"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(disc["authnz_role_hierarchy"]["superadmin"], json!(5));
        assert_eq!(disc["authnz_role_hierarchy"]["viewer"], json!(1));

        // Unmatched route returns 403 when forward_auth_default_deny = true
        let unmatched = client
            .get(format!("{base}/authz/forward"))
            .bearer_auth(&admin_tok)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", "/api/unmatched/internal")
            .send()
            .await
            .unwrap();
        assert_eq!(unmatched.status(), 403);

        // Matched public route still returns 200
        let pub_route = client
            .get(format!("{base}/authz/forward"))
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", "/public/logo.svg")
            .send()
            .await
            .unwrap();
        assert_eq!(pub_route.status(), 200);

        // Matched admin route returns 200 for superadmin
        let matched_admin = client
            .get(format!("{base}/authz/forward"))
            .bearer_auth(&admin_tok)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", "/api/admin/settings")
            .send()
            .await
            .unwrap();
        assert_eq!(matched_admin.status(), 200);
    }

    #[tokio::test]
    async fn wave2_oauth_auto_link_email_verified_mfa_and_inactive_guards() {
        let mut cfg = test_ed25519_config(3600);
        cfg.oauth_auto_link_by_email = false;
        let (state, _base) = spawn_test_server(cfg).await;

        // Seed existing active password user
        let hp = state
            .hash_password_blocking("LocalUserPass!2026".into())
            .await
            .unwrap();
        let existing = state
            .store
            .create_user(authnz_store::CreateUserInput {
                username: "sso_target".into(),
                email: "sso_target@example.com".into(),
                hashed_password: hp,
                is_active: true,
                roles: vec!["viewer".into()],
                metadata: json!({}),
            })
            .await
            .unwrap();

        // 1. Default OAUTH_AUTO_LINK_BY_EMAIL=false blocks email auto-linking even with verified email
        let res_off = routes::oauth::provision_sso_user(
            &state,
            json!({
                "provider": "google",
                "provider_user_id": "g-sub-1",
                "email": "sso_target@example.com",
                "email_verified": true,
            }),
            "127.0.0.1",
        )
        .await;
        assert!(res_off.is_err());

        // 2. Default OAUTH_ALLOW_UNVERIFIED_SIGNUP=false rejects unverified new-user SSO signup (N1)
        let res_unv_new = routes::oauth::provision_sso_user(
            &state,
            json!({
                "provider": "microsoft",
                "provider_user_id": "ms-sub-unv",
                "email": "ms_unverified@example.com",
                "email_verified": false,
            }),
            "127.0.0.1",
        )
        .await;
        assert!(res_unv_new.is_err());
        assert!(state
            .store
            .get_user_by_identifier("ms_unverified@example.com")
            .await
            .unwrap()
            .is_none());

        // When explicitly opted in (oauth_allow_unverified_signup=true), new unverified SSO user
        // is created but MUST NOT be marked email_verified (E2).
        let mut cfg_unv_allow = test_ed25519_config(3600);
        cfg_unv_allow.oauth_allow_unverified_signup = true;
        let (state_unv, _) = spawn_test_server(cfg_unv_allow).await;
        let (unverified_new, is_new) = routes::oauth::provision_sso_user(
            &state_unv,
            json!({
                "provider": "microsoft",
                "provider_user_id": "ms-sub-unv",
                "email": "ms_unverified@example.com",
                "email_verified": false,
            }),
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert!(is_new);
        assert!(!unverified_new.is_email_verified());

        // 3. Even with oauth_auto_link_by_email=true, unverified email CANNOT auto-link
        let mut cfg_on = test_ed25519_config(3600);
        cfg_on.oauth_auto_link_by_email = true;
        let (state_on, _base_on) = spawn_test_server(cfg_on).await;
        let hp2 = state_on
            .hash_password_blocking("LocalUserPass!2026".into())
            .await
            .unwrap();
        let target2 = state_on
            .store
            .create_user(authnz_store::CreateUserInput {
                username: "sso_target2".into(),
                email: "sso_target2@example.com".into(),
                hashed_password: hp2,
                is_active: true,
                roles: vec!["viewer".into()],
                metadata: json!({}),
            })
            .await
            .unwrap();
        let res_unverified = routes::oauth::provision_sso_user(
            &state_on,
            json!({
                "provider": "microsoft",
                "provider_user_id": "ms-evil-sub",
                "email": "sso_target2@example.com",
                "email_verified": false,
            }),
            "127.0.0.1",
        )
        .await;
        assert!(res_unverified.is_err());

        // 4. Deactivated user is rejected by SSO before mutating identities or minting tokens
        state_on
            .store
            .update_user(
                target2.id,
                authnz_store::UpdateUserInput {
                    is_active: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state_on.cache.invalidate_user_cache(target2.id, true).await;
        let res_inactive = routes::oauth::provision_sso_user(
            &state_on,
            json!({
                "provider": "google",
                "provider_user_id": "g-inactive",
                "email": "sso_target2@example.com",
                "email_verified": true,
            }),
            "127.0.0.1",
        )
        .await;
        assert!(res_inactive.is_err());

        // 5. Existing active user with MFA enabled routes through MFA challenge (JSON & redirect)
        let secret = state.mfa.generate_secret();
        state
            .store
            .update_user(
                existing.id,
                authnz_store::UpdateUserInput {
                    metadata: Some(json!({"mfa_enabled": true, "mfa_secret": secret})),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state.cache.invalidate_user_cache(existing.id, true).await;
        let mfa_user = state
            .store
            .get_user_by_id(existing.id)
            .await
            .unwrap()
            .unwrap();
        let headers = axum::http::HeaderMap::new();
        let outcome =
            routes::auth::evaluate_login_or_mfa(&state, &mfa_user, &headers, "oauth:google")
                .await
                .unwrap();
        assert!(matches!(
            outcome,
            routes::auth::LoginOutcome::MfaRequired { .. }
        ));
        let redirect_resp = routes::oauth::build_sso_redirect_response(
            &state,
            &headers,
            "http://localhost:3000",
            "google",
            outcome,
            false,
        );
        assert_eq!(redirect_resp.status(), axum::http::StatusCode::FOUND);
        let loc = redirect_resp
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.contains("mfa_required=true&challenge_id="));
        assert!(redirect_resp
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .is_none());
    }

    #[tokio::test]
    async fn wave2_password_reset_logout_all_and_single_logout_revoke_tokens() {
        let outbox_path = std::env::temp_dir().join(format!(
            "authnz_wave2_reset_outbox_{}.jsonl",
            Uuid::new_v4().simple()
        ));
        let mut cfg = test_ed25519_config(3600);
        cfg.environment = "testing".to_string();
        cfg.test_email_outbox_path = Some(outbox_path.to_string_lossy().to_string());
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        let pw1 = "InitialStrong!2026";
        let pw2 = "RotatedStrong!2026";
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "rev_user",
                    "email": "rev_user@example.com",
                    "password": pw1
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );

        // Login Device A and Device B
        let login_a: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "rev_user@example.com", "password": pw1}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let login_b: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "rev_user@example.com", "password": pw1}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let uid = login_a["user_id"].as_str().unwrap().to_string();
        let at_a = login_a["access_token"].as_str().unwrap().to_string();
        let rt_a = login_a["refresh_token"].as_str().unwrap().to_string();
        let at_b = login_b["access_token"].as_str().unwrap().to_string();
        let rt_b = login_b["refresh_token"].as_str().unwrap().to_string();

        // Access & refresh tokens share family_id (E3)
        let at_a_claims = state.jwt.read().await.decode_and_verify(&at_a).unwrap();
        let rt_a_claims = state.jwt.read().await.decode_and_verify(&rt_a).unwrap();
        assert!(at_a_claims.family_id.is_some());
        assert_eq!(at_a_claims.family_id, rt_a_claims.family_id);

        // 1. Single-device logout on Device A revokes BOTH at_a and rt_a without killing Device B
        assert_eq!(
            client
                .post(format!("{base}/auth/logout"))
                .bearer_auth(&at_a)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/auth/me"))
                .bearer_auth(&at_a)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/refresh"))
                .json(&json!({"refresh_token": rt_a}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .get(format!("{base}/auth/me"))
                .bearer_auth(&at_b)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 2. logout_all_devices revokes Device B access & refresh tokens immediately
        assert_eq!(
            client
                .post(format!("{base}/auth/logout"))
                .bearer_auth(&at_b)
                .json(&json!({"logout_all_devices": true}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/refresh"))
                .json(&json!({"refresh_token": rt_b}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let intro_b: Value = client
            .post(format!("{base}/oauth/introspect"))
            .json(&json!({"token": at_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(intro_b["active"], json!(false));

        // 3. Password reset revokes existing access & refresh tokens within the same second
        let login_c: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "rev_user@example.com", "password": pw1}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let at_c = login_c["access_token"].as_str().unwrap().to_string();
        let rt_c = login_c["refresh_token"].as_str().unwrap().to_string();

        assert_eq!(
            client
                .post(format!("{base}/auth/forgot-password"))
                .json(&json!({"email": "rev_user@example.com"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let outbox_raw = std::fs::read_to_string(&outbox_path).unwrap();
        let reset_tok = outbox_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|e| e["purpose"] == "password_reset" && e["to"] == "rev_user@example.com")
            .and_then(|e| e["token"].as_str().map(String::from))
            .expect("captured password reset token");

        assert_eq!(
            client
                .post(format!("{base}/auth/reset-password"))
                .json(&json!({"token": reset_tok, "new_password": pw2}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/auth/me"))
                .bearer_auth(&at_c)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/refresh"))
                .json(&json!({"refresh_token": rt_c}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // Fresh login after password reset works immediately, then role change revokes it too
        let login_d: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "rev_user@example.com", "password": pw2}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let at_d = login_d["access_token"].as_str().unwrap().to_string();
        let rt_d = login_d["refresh_token"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .get(format!("{base}/auth/me"))
                .bearer_auth(&at_d)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .patch(format!("{base}/admin/users/{uid}"))
                .bearer_auth(&admin_tok)
                .json(&json!({"roles": ["editor"]}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/refresh"))
                .json(&json!({"refresh_token": rt_d}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        let _ = std::fs::remove_file(&outbox_path);
    }

    #[tokio::test]
    async fn wave2_concurrent_refresh_rotation_allows_strictly_one_winner() {
        let cfg = test_ed25519_config(3600);
        let (_state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "race_user",
                    "email": "race_user@example.com",
                    "password": "RacePassword!2026"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "race_user@example.com", "password": "RacePassword!2026"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rt = login["refresh_token"].as_str().unwrap().to_string();

        // Fire 8 concurrent refresh requests with the exact same refresh token
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let b = barrier.clone();
            let c = client.clone();
            let url = format!("{base}/auth/refresh");
            let tok = rt.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let resp = c
                    .post(url)
                    .json(&json!({"refresh_token": tok}))
                    .send()
                    .await
                    .unwrap();
                let status = resp.status().as_u16();
                let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                (status, body)
            }));
        }

        let mut winners = Vec::new();
        let mut losers = 0usize;
        for h in handles {
            let (status, body) = h.await.unwrap();
            if status == 200 {
                winners.push(body);
            } else {
                assert_eq!(status, 401);
                losers += 1;
            }
        }
        assert_eq!(winners.len(), 1, "exactly one concurrent refresh may win");
        assert_eq!(losers, 7);

        // Reuse detection from the 7 losers MUST have cascade-revoked the entire family (including winner's tokens!)
        let winner_at = winners[0]["access_token"].as_str().unwrap();
        let winner_rt = winners[0]["refresh_token"].as_str().unwrap();
        assert_eq!(
            client
                .get(format!("{base}/auth/me"))
                .bearer_auth(winner_at)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/refresh"))
                .json(&json!({"refresh_token": winner_rt}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }

    #[tokio::test]
    async fn wave2_mfa_atomic_attempts_totp_replay_backup_double_spend_and_disable_reauth() {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        let pw = "MfaStrongPass!2026";
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "mfa_hardened",
                    "email": "mfa_hardened@example.com",
                    "password": pw
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_hardened@example.com", "password": pw}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok = login["access_token"].as_str().unwrap().to_string();
        let uid_str = login["user_id"].as_str().unwrap().to_string();
        let uid = Uuid::parse_str(&uid_str).unwrap();

        let setup: Value = client
            .post(format!("{base}/auth/mfa/setup"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret = setup["secret"].as_str().unwrap().to_string();
        let backup_codes: Vec<String> = setup["backup_codes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        let now_ts = Utc::now().timestamp() as u64;
        let totp_now = state.mfa.totp_at(&secret, now_ts).unwrap();

        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/verify-setup"))
                .bearer_auth(&tok)
                .json(&json!({"code": totp_now}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 1. disable_mfa without password/code -> 401 rejected (E4)
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/disable"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/disable"))
                .bearer_auth(&tok)
                .json(&json!({"password": "WrongPassword!999"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 2. Atomic attempt cap: 6 wrong guesses invalidate the challenge (even under concurrency)
        let ch1_body: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_hardened@example.com", "password": pw}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch1 = ch1_body["challenge_id"].as_str().unwrap().to_string();
        let b1 = Arc::new(tokio::sync::Barrier::new(6));
        let mut wrong_handles = Vec::new();
        for _ in 0..6 {
            let b = b1.clone();
            let c = client.clone();
            let url = format!("{base}/auth/mfa/complete");
            let u = uid_str.clone();
            let ch = ch1.clone();
            wrong_handles.push(tokio::spawn(async move {
                b.wait().await;
                c.post(url)
                    .json(&json!({"user_id": u, "challenge_id": ch, "code": "000000"}))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }));
        }
        for h in wrong_handles {
            assert_eq!(h.await.unwrap(), 401);
        }
        // Challenge ch1 must be gone now even with a valid TOTP code
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/complete"))
                .json(&json!({"user_id": uid_str, "challenge_id": ch1, "code": totp_now}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 3. TOTP replay protection: same TOTP step works ONCE, then rejected on a second challenge
        // Clear rate-limit buckets cleanly by creating a fresh user for replay + backup double-spend checks
        let pw_b = "MfaReplayPass!2026";
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "mfa_replay_u",
                    "email": "mfa_replay_u@example.com",
                    "password": pw_b
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let lb: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok_b = lb["access_token"].as_str().unwrap().to_string();
        let uid_b_str = lb["user_id"].as_str().unwrap().to_string();
        let uid_b = Uuid::parse_str(&uid_b_str).unwrap();
        let setup_b: Value = client
            .post(format!("{base}/auth/mfa/setup"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret_b = setup_b["secret"].as_str().unwrap().to_string();
        let backups_b: Vec<String> = setup_b["backup_codes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        let code_b = state
            .mfa
            .totp_at(&secret_b, Utc::now().timestamp() as u64)
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/verify-setup"))
                .bearer_auth(&tok_b)
                .json(&json!({"code": code_b}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let ch_r1: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch_r2: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/complete"))
                .json(&json!({
                    "user_id": uid_b_str,
                    "challenge_id": ch_r1["challenge_id"].as_str().unwrap(),
                    "code": code_b
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        // Replaying the exact same TOTP code on challenge 2 MUST fail
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/complete"))
                .json(&json!({
                    "user_id": uid_b_str,
                    "challenge_id": ch_r2["challenge_id"].as_str().unwrap(),
                    "code": code_b
                }))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 4. Concurrent backup-code double spend: strictly 1 winner
        let ch_b1: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch_b2: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bc_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut bc_handles = Vec::new();
        for ch_id in [
            ch_b1["challenge_id"].as_str().unwrap().to_string(),
            ch_b2["challenge_id"].as_str().unwrap().to_string(),
        ] {
            let b = bc_barrier.clone();
            let c = client.clone();
            let url = format!("{base}/auth/mfa/complete");
            let u = uid_b_str.clone();
            let bc = backups_b[0].clone();
            bc_handles.push(tokio::spawn(async move {
                b.wait().await;
                c.post(url)
                    .json(&json!({"user_id": u, "challenge_id": ch_id, "code": bc}))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }));
        }
        let mut bc_ok = 0usize;
        for h in bc_handles {
            if h.await.unwrap() == 200 {
                bc_ok += 1;
            }
        }
        assert_eq!(bc_ok, 1, "backup code cannot be double-spent concurrently");

        // 5. Deactivated user rejected on complete_mfa (E4)
        let ch_inact: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "mfa_replay_u@example.com", "password": pw_b}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        state
            .store
            .update_user(
                uid_b,
                authnz_store::UpdateUserInput {
                    is_active: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        state.cache.invalidate_user_cache(uid_b, true).await;
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/complete"))
                .json(&json!({
                    "user_id": uid_b_str,
                    "challenge_id": ch_inact["challenge_id"].as_str().unwrap(),
                    "code": backups_b[1]
                }))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 6. disable_mfa succeeds with valid password (and clears backup codes)
        let _ = (uid, backup_codes);
        assert_eq!(
            client
                .post(format!("{base}/auth/mfa/disable"))
                .bearer_auth(&tok)
                .json(&json!({"password": pw}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    #[tokio::test]
    async fn wave2_startup_secret_guards_and_ed25519_rejects_hs256_by_default() {
        let mut prod_cfg = test_ed25519_config(3600);
        prod_cfg.environment = "production".to_string();
        prod_cfg.store_backend = StoreBackendConfig::Postgres;
        prod_cfg.allow_ephemeral_dev_secrets = false;
        prod_cfg.key_encryption_key_configured = false;
        prod_cfg.jwt_secret_key_configured = false;
        assert!(prod_cfg.validate_security().is_err());

        // Short KEK rejected
        prod_cfg.key_encryption_key_configured = true;
        prod_cfg.key_encryption_key = "too_short".to_string();
        assert!(prod_cfg.validate_security().is_err());

        // Known placeholder KEK rejected
        prod_cfg.key_encryption_key =
            "replace_with_a_32_byte_encryption_key_for_signing_keys".to_string();
        assert!(prod_cfg.validate_security().is_err());

        // Shared KEK == JWT secret rejected
        let strong = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8";
        prod_cfg.key_encryption_key = strong.to_string();
        prod_cfg.jwt_secret_key_configured = true;
        prod_cfg.jwt_secret_key = strong.to_string();
        assert!(prod_cfg.validate_security().is_err());

        // Distinct strong keys pass
        prod_cfg.jwt_secret_key = "z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4j3i2".to_string();
        assert!(prod_cfg.validate_security().is_ok());

        // Ed25519 mode with no JWT_LEGACY_HS256_ACCEPT_UNTIL rejects HS256 tokens
        let mut ed_cfg = test_ed25519_config(3600);
        ed_cfg.jwt_legacy_hs256_accept_until = None;
        let hs_secret = ed_cfg.jwt_secret_key.clone();
        let (state, _base) = spawn_test_server(ed_cfg).await;
        let hs_only = JwtService::hs256(hs_secret);
        let forged_hs = hs_only
            .create_access_token(&Uuid::new_v4().to_string(), None, 300)
            .unwrap();
        assert!(state
            .jwt
            .read()
            .await
            .decode_and_verify(&forged_hs)
            .is_err());
    }

    #[tokio::test]
    async fn wave3_trusted_proxy_ip_resolution_and_spoof_rejection() {
        let mut cfg = test_ed25519_config(3600);
        cfg.trusted_proxy_headers = false;
        cfg.trusted_proxy_hops = 1;
        let peer: std::net::IpAddr = "198.51.100.42".parse().unwrap();

        let mut hdrs = axum::http::HeaderMap::new();
        hdrs.insert("x-forwarded-for", "1.2.3.4, 203.0.113.9".parse().unwrap());
        hdrs.insert("x-real-ip", "9.9.9.9".parse().unwrap());
        hdrs.insert("x-authnz-internal-client-ip", "8.8.8.8".parse().unwrap());

        // Untrusted proxy mode ignores all forwarded headers and returns peer socket IP
        assert_eq!(
            extractors::resolve_client_ip(&cfg, Some(peer), &hdrs),
            "198.51.100.42"
        );

        // Trusted proxy with hops=1 selects right-most untrusted hop (203.0.113.9)
        cfg.trusted_proxy_headers = true;
        cfg.trusted_proxy_hops = 1;
        assert_eq!(
            extractors::resolve_client_ip(&cfg, Some(peer), &hdrs),
            "203.0.113.9"
        );

        // Trusted proxy with hops=2 skips CDN/LB hop (10.0.0.5) and returns true client (203.0.113.9)
        let mut hdrs2 = axum::http::HeaderMap::new();
        hdrs2.insert(
            "x-forwarded-for",
            "1.2.3.4, 203.0.113.9, 10.0.0.5".parse().unwrap(),
        );
        cfg.trusted_proxy_hops = 2;
        assert_eq!(
            extractors::resolve_client_ip(&cfg, Some(peer), &hdrs2),
            "203.0.113.9"
        );

        // End-to-end: rotating spoofed XFF & internal IP header cannot bypass forgot-password IP rate limit (5/60s)
        let mut rl_cfg = test_ed25519_config(3600);
        rl_cfg.trusted_proxy_headers = false;
        let (_state, base) = spawn_test_server(rl_cfg).await;
        let client = reqwest::Client::new();

        for i in 0..5 {
            let resp = client
                .post(format!("{base}/auth/forgot-password"))
                .header("X-Forwarded-For", format!("192.0.2.{}", 10 + i))
                .header(
                    "X-Authnz-Internal-Client-Ip",
                    format!("198.51.100.{}", 10 + i),
                )
                .json(&json!({"email": format!("rl{i}@example.com")}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
        let blocked = client
            .post(format!("{base}/auth/forgot-password"))
            .header("X-Forwarded-For", "192.0.2.99")
            .header("X-Authnz-Internal-Client-Ip", "198.51.100.99")
            .json(&json!({"email": "rl6@example.com"}))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), 429);
    }

    #[tokio::test]
    async fn wave3_oauth_target_origin_exact_url_validation() {
        let mut cfg = test_ed25519_config(3600);
        cfg.frontend_url = "https://app.example.com".to_string();
        cfg.allowed_frontend_origins = vec!["https://console.example.org".to_string()];
        let (state, _base) = spawn_test_server(cfg).await;

        // Exact allowlisted origin (including default port normalization & path stripping) succeeds
        assert_eq!(
            routes::oauth::resolve_target_origin(
                &state,
                Some("https://console.example.org:443/callback?x=1")
            ),
            "https://console.example.org"
        );
        // Subdomain prefix bypass MUST fall back to default frontend_url
        assert_eq!(
            routes::oauth::resolve_target_origin(&state, Some("https://app.example.com.evil.net")),
            "https://app.example.com"
        );
        // Userinfo bypass MUST fall back
        assert_eq!(
            routes::oauth::resolve_target_origin(&state, Some("https://app.example.com@evil.net")),
            "https://app.example.com"
        );
        // Non-matching port MUST fall back
        assert_eq!(
            routes::oauth::resolve_target_origin(&state, Some("https://app.example.com:8443")),
            "https://app.example.com"
        );
        // Non-HTTP(S) scheme MUST fall back
        assert_eq!(
            routes::oauth::resolve_target_origin(&state, Some("javascript:alert(1)")),
            "https://app.example.com"
        );
    }

    #[tokio::test]
    async fn wave3_double_submit_csrf_enforced_for_cookies_and_skipped_for_bearer() {
        let cfg = test_ed25519_config(3600);
        let (_state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "csrf_user",
                    "email": "csrf_user@example.com",
                    "password": "CsrfStrong!2026"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );

        let login_resp = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "csrf_user@example.com",
                "password": "CsrfStrong!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), 200);

        let mut access_cookie = String::new();
        let mut refresh_cookie = String::new();
        let mut csrf_cookie = String::new();
        for hv in login_resp.headers().get_all(reqwest::header::SET_COOKIE) {
            let s = hv.to_str().unwrap_or("");
            if let Some(pair) = s.split(';').next() {
                if let Some(v) = pair.strip_prefix("access_token=") {
                    access_cookie = v.to_string();
                } else if let Some(v) = pair.strip_prefix("refresh_token=") {
                    refresh_cookie = v.to_string();
                } else if let Some(v) = pair.strip_prefix("csrf_token=") {
                    csrf_cookie = v.to_string();
                }
            }
        }
        assert!(!access_cookie.is_empty());
        assert!(!refresh_cookie.is_empty());
        assert!(!csrf_cookie.is_empty());

        let login_body: Value = login_resp.json().await.unwrap();
        let bearer_tok = login_body["access_token"].as_str().unwrap().to_string();

        // 1. Cookie-authenticated mutating request WITHOUT X-CSRF-Token -> 403 CSRF_TOKEN_INVALID
        let cookie_header = format!("access_token={access_cookie}; csrf_token={csrf_cookie}");
        let missing_csrf = client
            .post(format!("{base}/workspaces"))
            .header(reqwest::header::COOKIE, &cookie_header)
            .json(&json!({"name": "Should Fail Missing"}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), 403);
        let missing_body: Value = missing_csrf.json().await.unwrap();
        assert_eq!(missing_body["code"], json!("CSRF_TOKEN_INVALID"));

        // 2. Cookie-authenticated mutating request with WRONG X-CSRF-Token -> 403
        let wrong_csrf = client
            .post(format!("{base}/workspaces"))
            .header(reqwest::header::COOKIE, &cookie_header)
            .header("X-CSRF-Token", "not-the-right-token")
            .json(&json!({"name": "Should Fail Wrong"}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_csrf.status(), 403);

        // 3. Cookie-authenticated mutating request WITH matching X-CSRF-Token -> 201
        let valid_csrf = client
            .post(format!("{base}/workspaces"))
            .header(reqwest::header::COOKIE, &cookie_header)
            .header("X-CSRF-Token", &csrf_cookie)
            .json(&json!({"name": "Cookie Csrf Workspace"}))
            .send()
            .await
            .unwrap();
        assert_eq!(valid_csrf.status(), 201);

        // 4. Bearer-authenticated mutating request WITHOUT X-CSRF-Token -> 201 (exempt)
        let bearer_ok = client
            .post(format!("{base}/workspaces"))
            .bearer_auth(&bearer_tok)
            .json(&json!({"name": "Bearer Exempt Workspace"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bearer_ok.status(), 201);

        // 5. Cookie-based /auth/refresh (empty JSON body) enforces X-CSRF-Token
        let refresh_cookie_hdr =
            format!("refresh_token={refresh_cookie}; csrf_token={csrf_cookie}");
        let refresh_no_csrf = client
            .post(format!("{base}/auth/refresh"))
            .header(reqwest::header::COOKIE, &refresh_cookie_hdr)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(refresh_no_csrf.status(), 403);

        let refresh_with_csrf = client
            .post(format!("{base}/auth/refresh"))
            .header(reqwest::header::COOKIE, &refresh_cookie_hdr)
            .header("X-CSRF-Token", &csrf_cookie)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(refresh_with_csrf.status(), 200);
    }

    #[tokio::test]
    async fn wave3_cors_rejects_hardcoded_vercel_and_validates_config() {
        let mut cfg = test_ed25519_config(3600);
        cfg.cors_allowed_origins = vec!["https://trusted.example.com".to_string()];
        cfg.cors_origin_regex = Some(r"^https://preview-[a-z0-9]+\.example\.com$".to_string());
        let (_state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // Previously hard-coded l4s3r-*.vercel.app origin MUST NOT be allowed
        let attacker = client
            .request(reqwest::Method::OPTIONS, format!("{base}/health/live"))
            .header("Origin", "https://l4s3r-attacker.vercel.app")
            .header("Access-Control-Request-Method", "GET")
            .send()
            .await
            .unwrap();
        assert!(attacker
            .headers()
            .get("access-control-allow-origin")
            .is_none());

        // Configured explicit origin IS allowed
        let trusted = client
            .request(reqwest::Method::OPTIONS, format!("{base}/health/live"))
            .header("Origin", "https://trusted.example.com")
            .header("Access-Control-Request-Method", "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(
            trusted
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://trusted.example.com")
        );

        // Configured regex origin IS allowed
        let preview = client
            .request(reqwest::Method::OPTIONS, format!("{base}/health/live"))
            .header("Origin", "https://preview-pr42.example.com")
            .header("Access-Control-Request-Method", "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(
            preview
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://preview-pr42.example.com")
        );

        // Invalid CORS_ORIGIN_REGEX fails startup validate_security()
        let mut bad_cfg = test_ed25519_config(3600);
        bad_cfg.cors_origin_regex = Some("[unclosed-regex".to_string());
        assert!(bad_cfg.validate_security().is_err());
    }

    #[tokio::test]
    async fn wave3_revocation_backend_error_fails_closed_and_records_metric() {
        let mut cfg = test_ed25519_config(3600);
        cfg.revocation_fail_closed = true;
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "failclosed_u",
                    "email": "failclosed_u@example.com",
                    "password": "FailClosed!2026"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "failclosed_u@example.com",
                "password": "FailClosed!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let at = login["access_token"].as_str().unwrap().to_string();
        let rt = login["refresh_token"].as_str().unwrap().to_string();

        // Inject revocation backend fault (simulates Redis outage)
        state.cache.set_revocation_backend_fault(true);

        // /auth/me fails closed with 503 when revocation_fail_closed=true
        let me_resp = client
            .get(format!("{base}/auth/me"))
            .bearer_auth(&at)
            .send()
            .await
            .unwrap();
        assert_eq!(me_resp.status(), 503);

        // /auth/refresh ALWAYS fails closed with 503
        let ref_resp = client
            .post(format!("{base}/auth/refresh"))
            .json(&json!({"refresh_token": rt}))
            .send()
            .await
            .unwrap();
        assert_eq!(ref_resp.status(), 503);

        // /oauth/introspect ALWAYS fails closed with 503
        let intro_resp = client
            .post(format!("{base}/oauth/introspect"))
            .json(&json!({"token": at}))
            .send()
            .await
            .unwrap();
        assert_eq!(intro_resp.status(), 503);

        // Prometheus /metrics increments authnz_cache_errors_total
        let metrics_text = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text.contains("authnz_cache_errors_total"),
            "expected authnz_cache_errors_total in /metrics output"
        );

        // Clearing fault restores normal operation
        state.cache.set_revocation_backend_fault(false);
        let me_ok = client
            .get(format!("{base}/auth/me"))
            .bearer_auth(&at)
            .send()
            .await
            .unwrap();
        assert_eq!(me_ok.status(), 200);
    }

    #[tokio::test]
    async fn wave4_server_stamps_and_enforces_iss_aud_while_introspecting_m2m_audiences() {
        let mut cfg = test_ed25519_config(3600);
        cfg.public_issuer_url = "https://auth.wave4.test".to_string();
        cfg.token_audience = Some("https://auth-api.wave4.test".to_string());
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let admin_tok = seed_superadmin_and_token(&state).await;

        // 1. User login tokens carry configured iss & aud
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "w4_user",
                    "email": "w4_user@example.com",
                    "password": "Wave4Strong!2026"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({
                "identifier": "w4_user@example.com",
                "password": "Wave4Strong!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let at = login["access_token"].as_str().unwrap();
        let claims = state.jwt.read().await.decode_and_verify(at).unwrap();
        assert_eq!(claims.extra["iss"], json!("https://auth.wave4.test"));
        assert_eq!(claims.extra["aud"], json!("https://auth-api.wave4.test"));

        // 2. M2M token minted for a different downstream audience cannot access Auth N&Z /auth/me
        //    but CAN be introspected by /oauth/introspect (which returns iss & aud)
        let sc: Value = client
            .post(format!("{base}/admin/service-clients"))
            .bearer_auth(&admin_tok)
            .json(&json!({"name": "w4-billing", "scopes": ["read:invoices", "introspect"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cid = sc["client_id"].as_str().unwrap();
        let csec = sc["client_secret"].as_str().unwrap();
        let m2m_resp: Value = client
            .post(format!("{base}/oauth/token"))
            .basic_auth(cid, Some(csec))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "read:invoices"),
                ("audience", "https://billing.wave4.test"),
            ])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let m2m_at = m2m_resp["access_token"].as_str().unwrap();

        // Auth N&Z's own /auth/me rejects a token whose audience is billing.wave4.test
        let me_rej = client
            .get(format!("{base}/auth/me"))
            .bearer_auth(m2m_at)
            .send()
            .await
            .unwrap();
        assert_eq!(me_rej.status(), 401);

        // /oauth/introspect validates issuer and reports active + iss + aud for downstream service
        let intro: Value = client
            .post(format!("{base}/oauth/introspect"))
            .basic_auth(cid, Some(csec))
            .json(&json!({"token": m2m_at}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(intro["active"], json!(true));
        assert_eq!(intro["iss"], json!("https://auth.wave4.test"));
        assert_eq!(intro["aud"], json!("https://billing.wave4.test"));
    }

    #[tokio::test]
    async fn wave6_defense_in_depth_login_uniform_errors_metrics_cardinality_req_id_admin_ceiling_and_pkce(
    ) {
        let cfg = test_ed25519_config(3600);
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();
        let superadmin_tok = seed_superadmin_and_token(&state).await;

        // 1. Default password hashing algorithm is Argon2id
        let pw = "Wave6StrongPass!2026";
        assert_eq!(
            client
                .post(format!("{base}/auth/register"))
                .json(&json!({
                    "username": "w6_user",
                    "email": "w6_user@example.com",
                    "password": pw
                }))
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        let stored_user = state
            .store
            .get_user_by_identifier("w6_user@example.com")
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored_user.hashed_password.starts_with("$argon2id$"),
            "new accounts must default to Argon2id"
        );

        // 2. Login failure & lockout return uniform 401 without revealing remaining attempts or lockout
        for _ in 0..6 {
            let bad = client
                .post(format!("{base}/auth/login"))
                .json(
                    &json!({"identifier": "w6_user@example.com", "password": "WrongPassword!999"}),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), 401);
            let body: Value = bad.json().await.unwrap();
            assert_eq!(body["detail"], json!("Invalid credentials provided."));
        }
        // Locked out even with the right password from same IP -> still uniform 401
        let locked_valid = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "w6_user@example.com", "password": pw}))
            .send()
            .await
            .unwrap();
        assert_eq!(locked_valid.status(), 401);
        let locked_body: Value = locked_valid.json().await.unwrap();
        assert_eq!(
            locked_body["detail"],
            json!("Invalid credentials provided.")
        );

        // 3. X-Request-ID sanitization (valid echoed, invalid/oversized replaced with fresh UUID)
        let r_ok = client
            .get(format!("{base}/health/live"))
            .header("X-Request-ID", "trace_ok-123.45")
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_ok.headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok()),
            Some("trace_ok-123.45")
        );
        let too_long = "x".repeat(80);
        let r_long = client
            .get(format!("{base}/health/live"))
            .header("X-Request-ID", &too_long)
            .send()
            .await
            .unwrap();
        let gen_id = r_long
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert_ne!(gen_id, too_long);
        assert!(Uuid::parse_str(gen_id).is_ok());

        let r_bad_chars = client
            .get(format!("{base}/health/live"))
            .header("X-Request-ID", "bad/id with spaces")
            .send()
            .await
            .unwrap();
        let gen_id2 = r_bad_chars
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(Uuid::parse_str(gen_id2).is_ok());

        // 4. Metrics cardinality uses MatchedPath template, never raw UUID path
        let probe_ws_id = Uuid::new_v4().to_string();
        let _ = client
            .get(format!("{base}/workspaces/{probe_ws_id}"))
            .bearer_auth(&superadmin_tok)
            .send()
            .await
            .unwrap();
        let metrics_text = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text.contains(r#"path="/workspaces/{workspace_id}""#),
            "expected MatchedPath template in Prometheus metrics"
        );
        assert!(
            !metrics_text.contains(&probe_ws_id),
            "raw UUID path must never appear as a Prometheus label"
        );

        // 5. Admin role normalization & delegation ceiling (admin cannot grant admin/superadmin)
        let admin_created: Value = client
            .post(format!("{base}/admin/users"))
            .bearer_auth(&superadmin_tok)
            .json(&json!({
                "username": "w6_admin",
                "email": "w6_admin@example.com",
                "password": "AdminPassword!2026",
                "roles": ["  ADMIN  "]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(admin_created["user"]["roles"], json!(["admin"]));

        let admin_login: Value = client
            .post(format!("{base}/auth/login"))
            .json(&json!({"identifier": "w6_admin@example.com", "password": "AdminPassword!2026"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let regular_admin_tok = admin_login["access_token"].as_str().unwrap();

        // Admin CANNOT grant admin role
        let admin_to_admin = client
            .post(format!("{base}/admin/users"))
            .bearer_auth(regular_admin_tok)
            .json(&json!({
                "username": "w6_peer_admin",
                "email": "w6_peer_admin@example.com",
                "password": "PeerPassword!2026",
                "roles": ["admin"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_to_admin.status(), 403);

        // Unknown role rejected with 422
        let unknown_role = client
            .post(format!("{base}/admin/users"))
            .bearer_auth(regular_admin_tok)
            .json(&json!({
                "username": "w6_unknown",
                "email": "w6_unknown@example.com",
                "password": "PeerPassword!2026",
                "roles": ["nonexistent_role"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_role.status(), 422);

        // Admin CAN provision developer/editor/viewer with whitespace/case normalized & deduplicated
        let dev_resp = client
            .post(format!("{base}/admin/users"))
            .bearer_auth(regular_admin_tok)
            .json(&json!({
                "username": "w6_dev",
                "email": "w6_dev@example.com",
                "password": "DevPassword!2026",
                "roles": ["  Developer ", "EDITOR", "developer"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dev_resp.status(), 201);
        let dev_body: Value = dev_resp.json().await.unwrap();
        assert_eq!(dev_body["user"]["roles"], json!(["developer", "editor"]));

        // 6. POST /auth/oauth/{provider}/exchange requires PKCE code_verifier (>= 43 chars)
        let missing_pkce = client
            .post(format!("{base}/auth/oauth/google/exchange"))
            .json(&json!({"code": "dummy-code"}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_pkce.status(), 400);
        let short_pkce = client
            .post(format!("{base}/auth/oauth/google/exchange"))
            .json(&json!({"code": "dummy-code", "code_verifier": "too-short"}))
            .send()
            .await
            .unwrap();
        assert_eq!(short_pkce.status(), 400);
    }

    #[tokio::test]
    async fn wave7_n1_unverified_oauth_signup_purged_on_all_mailbox_proofs_and_saml_jit() {
        use authnz_core::device::hash_token_sha256;
        use base64::engine::general_purpose::STANDARD;
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::pkcs1v15::SigningKey as RsaSigningKey;
        use rsa::signature::{SignatureEncoding, Signer};
        use rsa::RsaPrivateKey;
        use sha2::{Digest, Sha256};
        use x509_cert::der::asn1::{BitString, OctetString};
        use x509_cert::der::pem::LineEnding;
        use x509_cert::der::EncodePem;
        use x509_cert::name::RdnSequence;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::spki::{
            AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned,
        };
        use x509_cert::time::{Time, Validity};
        use x509_cert::{Certificate, TbsCertificate, Version};

        let mut cfg = test_ed25519_config(3600);
        cfg.oauth_allow_unverified_signup = true;
        let (state, base) = spawn_test_server(cfg).await;
        let client = reqwest::Client::new();

        // Helper: provision a pre-hijacked unverified OAuth user with an active identity link
        async fn seed_prehijacked(state: &Arc<AppState>, email: &str, sub: &str) -> UserRecord {
            let (u, is_new) = routes::oauth::provision_sso_user(
                state,
                json!({
                    "provider": "microsoft",
                    "provider_user_id": sub,
                    "email": email,
                    "email_verified": false,
                }),
                "127.0.0.1",
            )
            .await
            .unwrap();
            assert!(is_new);
            assert!(!u.is_email_verified());
            assert_eq!(
                state.store.list_user_identities(u.id).await.unwrap().len(),
                1
            );
            assert!(u.metadata.get("oauth_providers").is_some());
            u
        }

        // 1a. Recovery via password reset purges unverified identity links & marks verified
        let u_reset = seed_prehijacked(&state, "victim_reset@example.com", "att-reset").await;
        let raw_reset = "wave7_reset_tok_0123456789abcdef";
        state
            .store
            .create_password_reset_token(
                u_reset.id,
                &hash_token_sha256(raw_reset),
                Some("127.0.0.1"),
                Utc::now() + Duration::minutes(15),
            )
            .await
            .unwrap();
        let r_reset = client
            .post(format!("{base}/auth/reset-password"))
            .json(&json!({"token": raw_reset, "new_password": "RealOwnerPassword!2026"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_reset.status(), 200);
        let reset_body: Value = r_reset.json().await.unwrap();
        assert_eq!(reset_body["identities_purged"], json!(true));
        assert!(reset_body["notice"]
            .as_str()
            .unwrap_or("")
            .contains("re-link"));
        assert!(state
            .store
            .list_user_identities(u_reset.id)
            .await
            .unwrap()
            .is_empty());
        let u_reset_after = state
            .store
            .get_user_by_id(u_reset.id)
            .await
            .unwrap()
            .unwrap();
        assert!(u_reset_after.is_email_verified());
        assert!(u_reset_after.metadata.get("oauth_providers").is_none());
        assert!(u_reset_after.has_password());

        // 1b. Recovery via verify-email purges unverified identity links & revokes attacker token
        let u_ver = seed_prehijacked(&state, "victim_verify@example.com", "att-verify").await;
        let attacker_tok = state
            .jwt
            .read()
            .await
            .create_access_token(
                &u_ver.id.to_string(),
                Some(
                    json!({"roles": ["viewer"], "tv": u_ver.token_version})
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
                900,
            )
            .unwrap();
        let raw_ver = "wave7_verify_email_tok_0123456789";
        state
            .store
            .create_verification_token(
                Some(u_ver.id),
                &u_ver.email,
                "email_verify",
                &hash_token_sha256(raw_ver),
                Some("127.0.0.1"),
                Utc::now() + Duration::minutes(15),
            )
            .await
            .unwrap();
        let r_ver = client
            .post(format!("{base}/auth/verify-email"))
            .json(&json!({"token": raw_ver}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ver.status(), 200);
        let ver_body: Value = r_ver.json().await.unwrap();
        assert_eq!(ver_body["identities_purged"], json!(true));
        assert!(ver_body["notice"]
            .as_str()
            .unwrap_or("")
            .contains("re-link"));
        assert!(state
            .store
            .list_user_identities(u_ver.id)
            .await
            .unwrap()
            .is_empty());
        let u_ver_after = state.store.get_user_by_id(u_ver.id).await.unwrap().unwrap();
        assert!(u_ver_after.is_email_verified());
        assert!(u_ver_after.metadata.get("oauth_providers").is_none());
        assert!(u_ver_after.token_version > u_ver.token_version);
        let r_att_me = client
            .get(format!("{base}/auth/me"))
            .bearer_auth(&attacker_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r_att_me.status(), 401);

        // 1c. Recovery via magic-link login purges unverified identity links
        let u_magic = seed_prehijacked(&state, "victim_magic@example.com", "att-magic").await;
        let raw_magic = "wave7_magic_tok_0123456789abcdef";
        state
            .store
            .create_verification_token(
                Some(u_magic.id),
                &u_magic.email,
                "magic_link",
                &hash_token_sha256(raw_magic),
                Some("127.0.0.1"),
                Utc::now() + Duration::minutes(15),
            )
            .await
            .unwrap();
        let r_magic = client
            .post(format!("{base}/auth/magic-link/verify"))
            .json(&json!({"token": raw_magic}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_magic.status(), 200);
        let magic_body: Value = r_magic.json().await.unwrap();
        assert_eq!(magic_body["identities_purged"], json!(true));
        assert!(magic_body["notice"]
            .as_str()
            .unwrap_or("")
            .contains("re-link"));
        assert!(state
            .store
            .list_user_identities(u_magic.id)
            .await
            .unwrap()
            .is_empty());
        let u_magic_after = state
            .store
            .get_user_by_id(u_magic.id)
            .await
            .unwrap()
            .unwrap();
        assert!(u_magic_after.is_email_verified());
        assert!(u_magic_after.metadata.get("oauth_providers").is_none());

        // 1d. Recovery via email-OTP login purges unverified identity links
        let u_otp = seed_prehijacked(&state, "victim_otp@example.com", "att-otp").await;
        let otp_code = "654321";
        let otp_hash = hash_token_sha256(&format!("otp:{}:{otp_code}", u_otp.email));
        state
            .store
            .create_verification_token(
                Some(u_otp.id),
                &u_otp.email,
                "email_otp",
                &otp_hash,
                Some("127.0.0.1"),
                Utc::now() + Duration::minutes(15),
            )
            .await
            .unwrap();
        let r_otp = client
            .post(format!("{base}/auth/email-otp/verify"))
            .json(&json!({"email": u_otp.email, "code": otp_code}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_otp.status(), 200);
        let otp_body: Value = r_otp.json().await.unwrap();
        assert_eq!(otp_body["identities_purged"], json!(true));
        assert!(otp_body["notice"]
            .as_str()
            .unwrap_or("")
            .contains("re-link"));
        assert!(state
            .store
            .list_user_identities(u_otp.id)
            .await
            .unwrap()
            .is_empty());
        let u_otp_after = state.store.get_user_by_id(u_otp.id).await.unwrap().unwrap();
        assert!(u_otp_after.is_email_verified());
        assert!(u_otp_after.metadata.get("oauth_providers").is_none());

        // 2. SAML JIT for an unlisted email domain (without trusted_email_verified) is rejected
        // under default oauth_allow_unverified_signup=false
        let mut rng = rand::rngs::OsRng;
        let rsa_sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_der = rsa_sk.to_public_key().to_pkcs1_der().unwrap();
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: None,
        };
        let cert = Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[1]).unwrap(),
                signature: alg.clone(),
                issuer: RdnSequence::default(),
                validity: Validity {
                    not_before: Time::UtcTime(
                        x509_cert::der::asn1::UtcTime::from_unix_duration(
                            std::time::Duration::from_secs(1_700_000_000),
                        )
                        .unwrap(),
                    ),
                    not_after: Time::UtcTime(
                        x509_cert::der::asn1::UtcTime::from_unix_duration(
                            std::time::Duration::from_secs(2_000_000_000),
                        )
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

        let mut saml_cfg = test_ed25519_config(3600);
        saml_cfg.public_issuer_url = "https://auth.example.com".into();
        let (saml_state, saml_base) = spawn_test_server(saml_cfg).await;
        let admin_tok = seed_superadmin_and_token(&saml_state).await;
        let create = client
            .post(format!("{saml_base}/admin/sso/providers"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "slug": "strict-saml",
                "display_name": "Strict SAML",
                "protocol": "saml",
                "idp_entity_id": "https://idp.strict.example",
                "idp_sso_url": "https://idp.strict.example/sso",
                "idp_certificate_pem": cert_pem,
                "email_domains": ["authorized.example"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create.status(), 201);

        let login_res: Value = client
            .get(format!("{saml_base}/auth/saml/strict-saml/login"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let req_id = login_res["request_id"].as_str().unwrap();
        let sp_entity = "https://auth.example.com/auth/saml/strict-saml/metadata";
        let acs_url = "https://auth.example.com/auth/saml/strict-saml/acs";
        let future = (Utc::now() + Duration::minutes(10)).to_rfc3339();
        let assertion_id = "_saml_unlisted_dom_1";
        let unsigned_assertion = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" IssueInstant="2026-12-12T00:00:00Z" Version="2.0"><saml:Issuer>https://idp.strict.example</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">outsider@other-domain.example</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{req_id}" NotOnOrAfter="{future}" Recipient="{acs_url}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="{future}"><saml:AudienceRestriction><saml:Audience>{sp_entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#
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
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resp_unlisted_1" Version="2.0" IssueInstant="2026-12-12T00:00:00Z" Destination="{acs_url}" InResponseTo="{req_id}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.strict.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed_assertion}</samlp:Response>"#
        );
        let saml_b64 = STANDARD.encode(&saml_xml);
        let acs_rej = client
            .post(format!("{saml_base}/auth/saml/strict-saml/acs"))
            .header("Accept", "application/json")
            .form(&[("SAMLResponse", saml_b64.as_str()), ("RelayState", req_id)])
            .send()
            .await
            .unwrap();
        assert_eq!(acs_rej.status(), 403);
        let err_body: Value = acs_rej.json().await.unwrap();
        assert_eq!(err_body["code"], json!("EMAIL_NOT_VERIFIED"));
        assert!(saml_state
            .store
            .get_user_by_identifier("outsider@other-domain.example")
            .await
            .unwrap()
            .is_none());
    }

    #[test]
    fn wave7_n2_weak_secret_guard_and_n4_safe_defaults_warning() {
        // N2: Postgres in development (without explicit ephemeral opt-in) rejects committed weak secrets
        let mut cfg = test_ed25519_config(3600);
        cfg.environment = "development".into();
        cfg.store_backend = StoreBackendConfig::Postgres;
        cfg.allow_ephemeral_dev_secrets = false;
        cfg.key_encryption_key_configured = true;
        cfg.key_encryption_key = "change_me_in_production_32_byte_key".into();
        assert!(
            cfg.validate_security().is_err(),
            "committed docker-compose KEK must be rejected in development with Postgres"
        );

        // Committed docker-compose 64-hex JWT_SECRET_KEY must be rejected even with Ed25519 enabled
        cfg.key_encryption_key =
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into();
        cfg.jwt_secret_key_configured = true;
        cfg.jwt_secret_key =
            "9d4e5f6a7b8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e".into();
        assert!(
            cfg.validate_security().is_err(),
            "committed docker-compose JWT_SECRET_KEY must be rejected"
        );

        // Distinct strong keys pass
        cfg.jwt_secret_key =
            "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f".into();
        assert!(cfg.validate_security().is_ok());

        // Production never allows AUTHNZ_ALLOW_EPHEMERAL_DEV_SECRETS to bypass weak-secret checks
        let mut prod_cfg = cfg.clone();
        prod_cfg.environment = "production".into();
        prod_cfg.allow_ephemeral_dev_secrets = true;
        prod_cfg.key_encryption_key = "change-me-still-weak-32-byte-secret!".into();
        assert!(prod_cfg.validate_security().is_err());

        // N4: Revocation fail-closed defaults true in development; forward_auth_default_deny stays prod-only;
        // non-prod Postgres warning explicitly names FORWARD_AUTH_DEFAULT_DENY=false when active
        let fresh_dev = AppConfig::from_env();
        if std::env::var("REVOCATION_FAIL_CLOSED").is_err() {
            assert!(fresh_dev.revocation_fail_closed);
        }
        if !fresh_dev.is_production() && std::env::var("FORWARD_AUTH_DEFAULT_DENY").is_err() {
            assert!(!fresh_dev.forward_auth_default_deny);
        }

        cfg.forward_auth_default_deny = false;
        cfg.docs_enabled = true;
        let warn = cfg
            .non_prod_postgres_warning()
            .expect("expected warning for non-prod Postgres");
        assert!(warn.contains("FORWARD_AUTH_DEFAULT_DENY=false"));
        assert!(warn.contains("Swagger /docs"));

        cfg.environment = "production".into();
        assert!(cfg.non_prod_postgres_warning().is_none());
    }

    #[tokio::test]
    async fn wave7_n5_swagger_docs_disabled_in_prod_and_vendored_self_csp() {
        let client = reqwest::Client::new();

        // 1. Disabled (production default) -> 404 on /docs and all /docs/assets/*
        let mut cfg_off = test_ed25519_config(3600);
        cfg_off.docs_enabled = false;
        let (_s_off, base_off) = spawn_test_server(cfg_off).await;
        for path in [
            "/docs",
            "/docs/assets/swagger-ui.css",
            "/docs/assets/swagger-ui-bundle.js",
            "/docs/assets/swagger-init.js",
        ] {
            let r = client
                .get(format!("{base_off}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                404,
                "expected 404 on {path} when docs_enabled=false"
            );
        }

        // 2. Enabled -> self-hosted vendored assets, zero external CDN, strict script-src 'self' CSP
        let mut cfg_on = test_ed25519_config(3600);
        cfg_on.docs_enabled = true;
        let (_s_on, base_on) = spawn_test_server(cfg_on).await;
        let r_docs = client.get(format!("{base_on}/docs")).send().await.unwrap();
        assert_eq!(r_docs.status(), 200);
        let csp = r_docs
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("script-src 'self'"));
        assert!(!csp.contains("unpkg.com"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(
            r_docs
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            r_docs
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            r_docs
                .headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        let html = r_docs.text().await.unwrap();
        assert!(!html.contains("unpkg.com"));
        assert!(html.contains("/docs/assets/swagger-ui.css"));
        assert!(html.contains("/docs/assets/swagger-ui-bundle.js"));
        assert!(html.contains("/docs/assets/swagger-init.js"));
        assert!(html.contains("SwaggerUIBundle"));

        for (path, expected_ct) in [
            ("/docs/assets/swagger-ui.css", "text/css"),
            (
                "/docs/assets/swagger-ui-bundle.js",
                "application/javascript",
            ),
            ("/docs/assets/swagger-init.js", "application/javascript"),
        ] {
            let asset = client.get(format!("{base_on}{path}")).send().await.unwrap();
            assert_eq!(asset.status(), 200);
            let ct = asset
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(ct.contains(expected_ct));
            assert!(!asset.bytes().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn wave7_n6_ssrf_ranges_redirects_and_dns_rebinding_protection() {
        use crate::ssrf::{
            build_outbound_http_client_with_resolver, build_pinned_outbound_client,
            validate_outbound_url, validate_outbound_url_with_resolver, HostResolver, LookupFuture,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // 1. Disallowed literal IP ranges & protocols
        for blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000/health",
            "https://10.0.0.5/hook",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://100.64.0.1/hook",
            "http://[::ffff:169.254.169.254]/",
            "http://0.0.0.0/",
            "http://198.18.0.1/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://[::1]:8000/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "https://user:pass@93.184.216.34/hook",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_outbound_url(blocked, false, false).await.is_err(),
                "expected SSRF guard to reject {blocked}"
            );
        }
        // Non-HTTPS rejected in production
        assert!(
            validate_outbound_url("http://93.184.216.34/hook", true, false)
                .await
                .is_err()
        );
        // Public HTTPS allowed
        let (ok_url, ok_addrs) = validate_outbound_url("https://93.184.216.34/hook", true, false)
            .await
            .expect("public HTTPS IP should be allowed");
        assert_eq!(ok_url.scheme(), "https");
        assert_eq!(ok_addrs.len(), 1);

        // 2. Reject if ANY resolved address in DNS set is disallowed (not just the first)
        struct MixedResolver;
        impl HostResolver for MixedResolver {
            fn lookup(&self, _host: String, port: u16) -> LookupFuture {
                Box::pin(async move {
                    Ok(vec![
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), port),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port),
                    ])
                })
            }
        }
        assert!(validate_outbound_url_with_resolver(
            "https://mixed.example.test/hook",
            true,
            false,
            &MixedResolver
        )
        .await
        .is_err());

        // 3. DNS-rebinding TOCTOU test:
        // Stub returns a public IP on lookup #1 and 127.0.0.1 (a real local trap listener) on lookup #2.
        let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let trap_hit = Arc::new(AtomicBool::new(false));
        let trap_hit_bg = trap_hit.clone();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = trap_listener.accept().await {
                trap_hit_bg.store(true, Ordering::SeqCst);
            }
        });

        struct RebindingStubResolver {
            calls: AtomicUsize,
            trap_port: u16,
        }
        impl HostResolver for RebindingStubResolver {
            fn lookup(&self, _host: String, port: u16) -> LookupFuture {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let p = if port == 0 { self.trap_port } else { port };
                Box::pin(async move {
                    if n == 0 {
                        // First lookup: public IP (TEST-NET-2 198.51.100.1)
                        Ok(vec![SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                            p,
                        )])
                    } else {
                        // Second lookup: attacker rebinds to loopback!
                        Ok(vec![SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                            p,
                        )])
                    }
                })
            }
        }

        let stub = Arc::new(RebindingStubResolver {
            calls: AtomicUsize::new(0),
            trap_port: trap_addr.port(),
        });
        let target_url = format!("http://rebind.attacker.test:{}/hook", trap_addr.port());
        let (_parsed, vetted) =
            validate_outbound_url_with_resolver(&target_url, false, false, stub.as_ref())
                .await
                .expect("first lookup returns public IP");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);

        // Pinned client uses vetted addr directly (never triggers lookup #2)
        let pinned_client = build_pinned_outbound_client(
            "rebind.attacker.test",
            &vetted,
            std::time::Duration::from_millis(150),
        )
        .unwrap();
        let _ = pinned_client.get(&target_url).send().await;
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "pinned client must never connect to rebound loopback address"
        );

        // Connect-time SsrfSafeDnsResolver ALSO blocks lookup #2 (which returns 127.0.0.1)
        let filtering_client = build_outbound_http_client_with_resolver(
            false,
            std::time::Duration::from_secs(2),
            stub.clone(),
        )
        .unwrap();
        let rebind_res = filtering_client.get(&target_url).send().await;
        assert!(
            rebind_res.is_err(),
            "SsrfSafeDnsResolver must block rebound 127.0.0.1 at connect time"
        );
        assert_eq!(stub.calls.load(Ordering::SeqCst), 2);
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "rebound request must never reach loopback listener"
        );

        // 4. Redirect test: outbound_http_client MUST NOT follow 302 into internal targets
        let imds_hit = Arc::new(AtomicBool::new(false));
        let imds_hit_bg = imds_hit.clone();
        let redir_app = Router::new()
            .route(
                "/start",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/imds")],
                    )
                }),
            )
            .route(
                "/imds",
                axum::routing::get(move || {
                    let flag = imds_hit_bg.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "secret-imds-creds"
                    }
                }),
            );
        let redir_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(redir_listener, redir_app).await;
        });
        let no_redir_client =
            crate::ssrf::build_outbound_http_client(true, std::time::Duration::from_secs(2))
                .unwrap();
        let redir_resp = no_redir_client
            .get(format!("http://{redir_addr}/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(redir_resp.status(), 302);
        assert!(!imds_hit.load(Ordering::SeqCst));

        // 5. Admin webhook & OIDC provider registration enforce SSRF guard when allow_private=false
        let mut cfg_strict = test_ed25519_config(3600);
        cfg_strict.allow_private_outbound_urls = false;
        let (strict_state, strict_base) = spawn_test_server(cfg_strict).await;
        let admin_tok = seed_superadmin_and_token(&strict_state).await;
        let http = reqwest::Client::new();
        let wh_rej = http
            .post(format!("{strict_base}/admin/webhooks"))
            .bearer_auth(&admin_tok)
            .json(&json!({"url": "http://169.254.169.254/latest/meta-data/"}))
            .send()
            .await
            .unwrap();
        assert_eq!(wh_rej.status(), 400);
        let sso_rej = http
            .post(format!("{strict_base}/admin/sso/providers"))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "slug": "evil-imds",
                "display_name": "Evil",
                "protocol": "oidc",
                "client_id": "cid",
                "issuer_url": "http://169.254.169.254/latest/meta-data/"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sso_rej.status(), 400);
    }

    #[tokio::test]
    async fn wave7_1_f1_ssrf_clients_ignore_env_proxies() {
        use crate::ssrf::{
            build_outbound_http_client_with_resolver, build_pinned_outbound_client, HostResolver,
            LookupFuture,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::OnceLock;

        // Serialize mutation of process-global proxy env vars and restore on drop.
        static ENV_PROXY_MUTEX: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        let _guard = ENV_PROXY_MUTEX
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;

        struct ProxyEnvGuard {
            prev_http: Option<String>,
            prev_https: Option<String>,
            prev_all: Option<String>,
        }
        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in [
                    ("HTTP_PROXY", &self.prev_http),
                    ("HTTPS_PROXY", &self.prev_https),
                    ("ALL_PROXY", &self.prev_all),
                ] {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
        let _env_restore = ProxyEnvGuard {
            prev_http: std::env::var("HTTP_PROXY").ok(),
            prev_https: std::env::var("HTTPS_PROXY").ok(),
            prev_all: std::env::var("ALL_PROXY").ok(),
        };

        // Start a local TCP listener acting as a fake proxy; assert zero connections arrive.
        let fake_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = fake_proxy.local_addr().unwrap();
        let proxy_hit = Arc::new(AtomicBool::new(false));
        let proxy_hit_bg = proxy_hit.clone();
        tokio::spawn(async move {
            if let Ok((_sock, _)) = fake_proxy.accept().await {
                proxy_hit_bg.store(true, Ordering::SeqCst);
            }
        });
        let proxy_url = format!("http://{proxy_addr}");
        std::env::set_var("HTTP_PROXY", &proxy_url);
        std::env::set_var("HTTPS_PROXY", &proxy_url);
        std::env::set_var("ALL_PROXY", &proxy_url);

        // 1. Outbound SSRF client with stub resolver mapping `blocked.test` -> `127.0.0.1`
        struct BlockedStubResolver;
        impl HostResolver for BlockedStubResolver {
            fn lookup(&self, _host: String, port: u16) -> LookupFuture {
                Box::pin(async move {
                    Ok(vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                        port,
                    )])
                })
            }
        }
        let outbound_client = build_outbound_http_client_with_resolver(
            false,
            std::time::Duration::from_secs(2),
            Arc::new(BlockedStubResolver),
        )
        .unwrap();
        let err = outbound_client
            .get("http://blocked.test/")
            .send()
            .await
            .expect_err("blocked.test -> 127.0.0.1 must be rejected by SsrfSafeDnsResolver");
        let mut saw_permission_denied = false;
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
        while let Some(src) = cur {
            if let Some(io_err) = src.downcast_ref::<std::io::Error>() {
                if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                    saw_permission_denied = true;
                    break;
                }
            }
            if src.to_string().contains("SSRF guard blocked") {
                saw_permission_denied = true;
                break;
            }
            cur = src.source();
        }
        assert!(
            saw_permission_denied,
            "expected PermissionDenied from SsrfSafeDnsResolver, got: {err:?}"
        );
        assert!(
            !proxy_hit.load(Ordering::SeqCst),
            "outbound SSRF client must ignore HTTP_PROXY/HTTPS_PROXY"
        );

        // 2. Pinned outbound client connects directly to the pinned address, bypassing fake proxy
        let target_app = Router::new().route("/ping", axum::routing::get(|| async { "pinned-ok" }));
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });
        let pinned_client = build_pinned_outbound_client(
            "pinned.example.test",
            &[target_addr],
            std::time::Duration::from_secs(2),
        )
        .unwrap();
        let resp = pinned_client
            .get(format!(
                "http://pinned.example.test:{}/ping",
                target_addr.port()
            ))
            .send()
            .await
            .expect("pinned client must connect directly to pinned address");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "pinned-ok");
        assert!(
            !proxy_hit.load(Ordering::SeqCst),
            "pinned outbound client must ignore HTTP_PROXY/HTTPS_PROXY"
        );
    }

    #[tokio::test]
    async fn wave7_n7_concurrent_legacy_mfa_backup_code_migration_atomic() {
        let state = AppState::from_config(test_ed25519_config(3600))
            .await
            .unwrap();
        let hp = state
            .hash_password_blocking("LegacyMfaPass!2026".into())
            .await
            .unwrap();
        let hash_a = state.mfa.hash_backup_code("AAAA-1111");
        let hash_b = state.mfa.hash_backup_code("BBBB-2222");
        let user = state
            .store
            .create_user(authnz_store::CreateUserInput {
                username: "legacy_mfa_race".into(),
                email: "legacy_mfa_race@example.com".into(),
                hashed_password: hp,
                is_active: true,
                roles: vec!["viewer".into()],
                metadata: json!({
                    "mfa_enabled": true,
                    "backup_codes": [hash_a.clone(), hash_b.clone()],
                }),
            })
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(12));
        let mut handles = Vec::new();
        for _ in 0..12 {
            let st = state.clone();
            let b = barrier.clone();
            let uid = user.id;
            let codes = vec![hash_a.clone(), hash_b.clone()];
            let ha = hash_a.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let migrated = st
                    .store
                    .migrate_legacy_mfa_backup_codes(uid, &codes)
                    .await
                    .unwrap();
                let consumed = st.store.consume_mfa_backup_code(uid, &ha).await.unwrap();
                (migrated, consumed)
            }));
        }

        let mut migrated_wins = 0usize;
        let mut consumed_wins = 0usize;
        for h in handles {
            let (m, c) = h.await.unwrap();
            if m {
                migrated_wins += 1;
            }
            if c {
                consumed_wins += 1;
            }
        }
        assert_eq!(
            migrated_wins, 1,
            "exactly one caller must perform legacy backfill"
        );
        assert_eq!(consumed_wins, 1, "exactly one caller must consume hash_a");
        assert_eq!(
            state.store.count_mfa_backup_codes(user.id).await.unwrap(),
            1,
            "only hash_b must remain (zero code re-insertion)"
        );
        let refreshed = state.store.get_user_by_id(user.id).await.unwrap().unwrap();
        assert!(refreshed.metadata.get("backup_codes").is_none());
    }

    #[test]
    fn wave7_n9_webauthn_origin_url_parsing() {
        let mut prod = test_ed25519_config(3600);
        prod.environment = "production".into();
        prod.webauthn_rp_id = "example.com".into();
        prod.frontend_url = "https://app.example.com".into();
        prod.cors_allowed_origins = vec!["https://app.example.com".into()];
        prod.webauthn_allowed_origins = vec![
            "android:apk-key-hash:trusted_android_hash".into(),
            "ios:bundle-id:com.example.authnz".into(),
        ];

        // Allowed in production
        assert!(routes::webauthn::verify_origin_for_config(
            &prod,
            "https://example.com"
        ));
        assert!(routes::webauthn::verify_origin_for_config(
            &prod,
            "https://sub.example.com"
        ));
        assert!(routes::webauthn::verify_origin_for_config(
            &prod,
            "android:apk-key-hash:trusted_android_hash"
        ));
        assert!(routes::webauthn::verify_origin_for_config(
            &prod,
            "ios:bundle-id:com.example.authnz"
        ));

        // Rejected in production
        for bad in [
            "javascript://app.example.com",
            "http://sub.example.com",
            "http://example.com",
            "http://localhost:3000",
            "https://evil-example.com",
            "https://user:pass@app.example.com",
            "https://app.example.com/extra-path",
            "android:apk-key-hash:unlisted_hash",
            "ios:bundle-id:com.evil.app",
            "",
        ] {
            assert!(
                !routes::webauthn::verify_origin_for_config(&prod, bad),
                "expected production WebAuthn verify_origin to reject '{bad}'"
            );
        }

        // Dev/testing allows http://localhost:3000 but still rejects javascript:// and http://sub.example.com
        let mut dev = prod.clone();
        dev.environment = "development".into();
        dev.webauthn_rp_id = "example.com".into();
        dev.cors_allowed_origins = vec!["http://localhost:3000".into()];
        assert!(routes::webauthn::verify_origin_for_config(
            &dev,
            "http://localhost:3000"
        ));
        assert!(!routes::webauthn::verify_origin_for_config(
            &dev,
            "javascript://app.example.com"
        ));
        assert!(!routes::webauthn::verify_origin_for_config(
            &dev,
            "http://sub.example.com"
        ));
    }
}
