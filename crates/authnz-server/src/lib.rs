#![forbid(unsafe_code)]

pub mod config;
pub mod cookies;
pub mod email;
pub mod extractors;
pub mod http_error;
pub mod metrics;
pub mod middleware;
pub mod routes;
pub mod webhooks;

use authnz_core::{
    crypto_box::{decrypt_secret, encrypt_secret},
    policy::{policy_cache_key, DeclarativePolicyEngine},
    token::Ed25519KeyPair,
    AuthNZError, Jwk, JwtService, MfaService, PasswordHasher, Result, RoutePolicySet,
};
use authnz_store::{
    EphemeralStore, IdentityStore, MemoryStore, PostgresStore, SigningKeyRecord, UserRecord,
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
    fn is_open(&self) -> bool {
        let open_until = self.open_until_unix.load(Ordering::Relaxed);
        open_until > 0 && Utc::now().timestamp() < open_until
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

pub struct AppState {
    pub config: AppConfig,
    pub store: Arc<dyn IdentityStore>,
    pub cache: Arc<EphemeralStore>,
    pub hasher: PasswordHasher,
    pub jwt: JwtService,
    pub mfa: MfaService,
    pub policy_engine: RwLock<DeclarativePolicyEngine>,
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
        let jwt = init_jwt_service(&config, store.as_ref()).await?;

        let engine = match std::fs::read_to_string(&config.policy_file_path) {
            Ok(raw) => DeclarativePolicyEngine::from_json_str(&raw)
                .unwrap_or_else(|_| DeclarativePolicyEngine::built_in_defaults()),
            Err(_) => DeclarativePolicyEngine::built_in_defaults(),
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
            jwt,
            mfa: MfaService::new(),
            policy_engine: RwLock::new(engine),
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

    pub async fn evaluate_policy(
        &self,
        subject: &Value,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        resource_attributes: &Value,
        context: &Value,
    ) -> bool {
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

        if let Some(cached) = self.cache.get_policy_decision(&key).await {
            return cached;
        }

        // Optional remote OPA sidecar with circuit breaker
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
                            self.cache.set_policy_decision(&key, allowed).await;
                            return allowed;
                        }
                    }
                    self.opa_breaker.record_failure();
                }
                _ => {
                    self.opa_breaker.record_failure();
                }
            }
        }

        let decision = {
            let engine = self.policy_engine.read().await;
            engine.evaluate_access(subject, action, resource_type, resource_attributes)
        };
        self.cache.set_policy_decision(&key, decision).await;
        decision
    }
}

async fn init_jwt_service(config: &AppConfig, store: &dyn IdentityStore) -> Result<JwtService> {
    if !config.jwt_use_ed25519 {
        return Ok(JwtService::hs256(config.jwt_secret_key.clone())
            .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until));
    }

    let existing = store.list_signing_keys().await.unwrap_or_default();
    let active_rec = existing.iter().find(|k| k.is_active);

    let primary = if let Some(rec) = active_rec {
        let pem = decrypt_secret(&rec.encrypted_private_key, &config.key_encryption_key)?;
        Ed25519KeyPair::from_pkcs8_pem(&rec.kid, &pem)?
    } else {
        let kp = Ed25519KeyPair::generate(None)?;
        let enc = encrypt_secret(kp.pkcs8_pem(), &config.key_encryption_key)?;
        let jwk_val = serde_json::to_value(kp.to_jwk()).unwrap_or_else(|_| json!({}));
        let _ = store
            .insert_signing_key(SigningKeyRecord {
                kid: kp.kid.clone(),
                algorithm: "EdDSA".to_string(),
                public_jwk: jwk_val,
                encrypted_private_key: enc,
                is_active: true,
                created_at: Utc::now(),
                retired_at: None,
            })
            .await;
        kp
    };

    let primary_kid = primary.kid.clone();
    let mut svc = JwtService::ed25519(primary, Some(config.jwt_secret_key.clone()))
        .with_legacy_hs256_accept_until(config.jwt_legacy_hs256_accept_until);

    // Keep recently-retired signing keys published for at least one access token lifetime (min 60m)
    let grace_cutoff = Utc::now() - Duration::minutes(config.access_token_expire_minutes.max(60));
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
        .merge(routes::mfa::router())
        .merge(routes::device_trust::router())
        .merge(routes::webauthn::router())
        .merge(routes::oauth::router())
        .merge(routes::workspaces::router())
        .merge(routes::audit::router())
        .merge(routes::policy::router())
        .merge(routes::interop::router())
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            metrics_middleware,
        ))
        .layer(axum_mw::from_fn(request_id_middleware))
        .layer(cors)
        .with_state(state)
}
