use authnz_core::{HashAlgorithm, PasswordHasherConfig};
use std::env;

/// Strongly-typed immutable server configuration preserving all Python `config.py` env var names.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub environment: String,
    pub host: String,
    pub port: u16,
    pub store_backend: StoreBackendConfig,

    // Cryptography & Tokens
    pub jwt_secret_key: String,
    pub jwt_use_ed25519: bool,
    pub jwt_legacy_hs256_accept_until: Option<i64>,
    pub key_encryption_key: String,
    pub signing_keys_refresh_interval_seconds: u64,
    pub signing_key_grace_seconds: i64,
    pub access_token_expire_minutes: i64,
    pub refresh_token_expire_days: i64,
    pub m2m_token_expire_seconds: i64,
    pub password_hasher: PasswordHasherConfig,
    pub webauthn_enabled: bool,
    pub webauthn_rp_id: String,
    pub webauthn_rp_name: String,
    pub webauthn_allowed_origins: Vec<String>,
    pub webauthn_user_verification: String,
    pub webauthn_resident_key: String,
    pub webauthn_attestation: String,
    pub webauthn_allow_cross_origin: bool,

    // Database & Redis
    pub database_url: String,
    pub db_pool_size: u32,
    pub redis_url: Option<String>,
    pub require_redis: bool,

    // Frontend, Cookies & CORS
    pub frontend_url: String,
    pub public_issuer_url: String,
    pub cookie_domain: Option<String>,
    pub cookie_secure: Option<bool>,
    pub trusted_proxy_headers: bool,
    pub cors_allowed_origins: Vec<String>,
    pub allowed_frontend_origins: Vec<String>,

    // OAuth2 Providers
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub github_client_id: Option<String>,
    pub github_client_secret: Option<String>,
    pub microsoft_client_id: Option<String>,
    pub microsoft_client_secret: Option<String>,
    pub microsoft_tenant_id: String,

    // Policy, Embedded Rego (regorus) & Remote OPA
    pub opa_enabled: bool,
    pub opa_url: String,
    pub opa_timeout_seconds: f64,
    pub rego_enabled: bool,
    pub rego_policy_path: String,
    pub rego_query: String,
    pub admin_ui_enabled: bool,
    pub policy_cache_ttl_seconds: u64,
    pub policy_file_path: String,
    pub route_policy_file_path: String,
    pub require_introspect_client_auth: bool,
    pub webhook_worker_interval_ms: u64,

    // Caching
    pub user_cache_enabled: bool,
    pub user_cache_ttl_seconds: u64,
    pub user_cache_l1_ttl_seconds: u64,
    pub http_cache_max_age: u64,
    pub http_cache_stale_while_revalidate: u64,

    // Email Verification, Passwordless & Account Linking
    pub require_email_verification: bool,
    pub email_verification_send_on_register: bool,
    pub email_verification_ttl_minutes: i64,
    pub magic_link_allow_signup: bool,
    pub magic_link_ttl_minutes: i64,
    pub oauth_auto_link_by_email: bool,

    // SMTP Email Delivery (lettre)
    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_user: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: String,
    /// Testing-only JSONL outbox capture path (strictly ignored outside `ENVIRONMENT=testing`).
    pub test_email_outbox_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreBackendConfig {
    Postgres,
    Memory,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let _ = dotenvy::dotenv();

        let environment = env_str("ENVIRONMENT", "development");
        let is_prod = environment.eq_ignore_ascii_case("production");
        let is_test = environment.eq_ignore_ascii_case("testing");

        let host = env_str("AUTHNZ_HOST", "0.0.0.0");
        let port = env_parse("AUTHNZ_PORT", 8000);
        let store_backend = match env_str("AUTHNZ_STORE", "postgres").to_lowercase().as_str() {
            "memory" => StoreBackendConfig::Memory,
            _ => StoreBackendConfig::Postgres,
        };

        let jwt_secret_key = env::var("JWT_SECRET_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "dev_ephemeral_jwt_secret_key_change_in_production_32b".to_string());
        let jwt_use_ed25519 = env_bool("JWT_USE_ED25519", false);
        let jwt_legacy_hs256_accept_until = env::var("JWT_LEGACY_HS256_ACCEPT_UNTIL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| {
                s.trim().parse::<i64>().ok().or_else(|| {
                    chrono::DateTime::parse_from_rfc3339(s.trim())
                        .ok()
                        .map(|dt| dt.timestamp())
                })
            });
        let key_encryption_key = env::var("AUTHNZ_KEY_ENCRYPTION_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| jwt_secret_key.clone());

        let algo = HashAlgorithm::parse(&env_str("PASSWORD_HASH_ALGORITHM", "bcrypt"))
            .unwrap_or(HashAlgorithm::Bcrypt);
        let password_hasher = PasswordHasherConfig {
            default_algorithm: algo,
            bcrypt_work_factor: env_parse("BCRYPT_WORK_FACTOR", 12),
            argon2_time_cost: env_parse("ARGON2_TIME_COST", 3),
            argon2_memory_cost_kib: env_parse("ARGON2_MEMORY_COST", 65536),
            argon2_parallelism: env_parse("ARGON2_PARALLELISM", 4),
        };

        let frontend_url = env_str("FRONTEND_URL", "http://localhost:3000");
        let default_rp_id = frontend_url
            .split("://")
            .nth(1)
            .unwrap_or("localhost")
            .split('/')
            .next()
            .unwrap_or("localhost")
            .split(':')
            .next()
            .unwrap_or("localhost")
            .to_string();

        let database_url = resolve_database_url(is_test);

        let redis_host = {
            let h = env_str("REDIS_HOST", "127.0.0.1");
            if h == "localhost" {
                "127.0.0.1".to_string()
            } else {
                h
            }
        };
        let redis_port = env_str("REDIS_PORT", "6379");
        let redis_db = env_str("REDIS_DB", "0");
        let redis_password = env::var("REDIS_PASSWORD").ok().filter(|s| !s.is_empty());
        let require_redis = (env_bool("REQUIRE_REDIS", false) || is_prod) && !is_test;
        let redis_url = if is_test && !env_bool("REQUIRE_REDIS", false) {
            None
        } else {
            let auth_part = redis_password
                .as_deref()
                .map(|p| format!(":{p}@"))
                .unwrap_or_default();
            Some(format!(
                "redis://{auth_part}{redis_host}:{redis_port}/{redis_db}"
            ))
        };

        let default_cors = vec![
            "https://auth-api.l4s3r.site",
            "https://tasks.l4s3r.site",
            "https://l4s3r.site",
            "https://www.l4s3r.site",
            "http://localhost:3000",
            "http://localhost:5173",
            "http://localhost:8000",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
            "http://127.0.0.1:8000",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let allowed_frontend_origins = env::var("ALLOWED_FRONTEND_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let webauthn_allowed_origins = env::var("WEBAUTHN_ALLOWED_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let access_token_expire_minutes: i64 = env_parse("ACCESS_TOKEN_EXPIRE_MINUTES", 15);
        let refresh_token_expire_days: i64 = env_parse("REFRESH_TOKEN_EXPIRE_DAYS", 7);
        let default_key_grace_seconds = (access_token_expire_minutes * 60)
            .max(refresh_token_expire_days * 86400)
            .max(3600);
        let signing_key_grace_seconds =
            env_parse("SIGNING_KEY_GRACE_SECONDS", default_key_grace_seconds);
        let signing_keys_refresh_interval_seconds =
            env_parse("SIGNING_KEYS_REFRESH_INTERVAL_SECONDS", 60);

        Self {
            environment,
            host,
            port,
            store_backend,
            jwt_secret_key,
            jwt_use_ed25519,
            jwt_legacy_hs256_accept_until,
            key_encryption_key,
            signing_keys_refresh_interval_seconds,
            signing_key_grace_seconds,
            access_token_expire_minutes,
            refresh_token_expire_days,
            m2m_token_expire_seconds: env_parse("M2M_TOKEN_EXPIRE_SECONDS", 3600),
            password_hasher,
            webauthn_enabled: env_bool("WEBAUTHN_ENABLED", true),
            webauthn_rp_id: env_str("WEBAUTHN_RP_ID", &default_rp_id),
            webauthn_rp_name: env_str("WEBAUTHN_RP_NAME", "Auth N&Z"),
            webauthn_allowed_origins,
            webauthn_user_verification: env_str("WEBAUTHN_USER_VERIFICATION", "preferred")
                .to_lowercase(),
            webauthn_resident_key: env_str("WEBAUTHN_RESIDENT_KEY", "preferred").to_lowercase(),
            webauthn_attestation: env_str("WEBAUTHN_ATTESTATION", "none").to_lowercase(),
            webauthn_allow_cross_origin: env_bool("WEBAUTHN_ALLOW_CROSS_ORIGIN", false),
            database_url,
            db_pool_size: env_parse("DB_POOL_SIZE", 10),
            redis_url,
            require_redis,
            frontend_url,
            public_issuer_url: env_str("AUTHNZ_ISSUER_URL", "http://localhost:8000"),
            cookie_domain: env::var("COOKIE_DOMAIN").ok().filter(|s| !s.is_empty()),
            cookie_secure: env::var("COOKIE_SECURE").ok().and_then(|s| parse_bool(&s)),
            trusted_proxy_headers: env_bool("TRUSTED_PROXY_HEADERS", false),
            cors_allowed_origins: default_cors,
            allowed_frontend_origins,
            google_client_id: env::var("GOOGLE_CLIENT_ID").ok().filter(|s| !s.is_empty()),
            google_client_secret: env::var("GOOGLE_CLIENT_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
            github_client_id: env::var("GITHUB_CLIENT_ID").ok().filter(|s| !s.is_empty()),
            github_client_secret: env::var("GITHUB_CLIENT_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
            microsoft_client_id: env::var("MICROSOFT_CLIENT_ID")
                .ok()
                .filter(|s| !s.is_empty()),
            microsoft_client_secret: env::var("MICROSOFT_CLIENT_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
            microsoft_tenant_id: env_str("MICROSOFT_TENANT_ID", "common"),
            opa_enabled: env_bool("OPA_ENABLED", false),
            opa_url: env_str("OPA_URL", "http://localhost:8181/v1/data/authnz/allow"),
            opa_timeout_seconds: env_parse("OPA_TIMEOUT_SECONDS", 1.0),
            rego_enabled: env_bool("REGO_ENABLED", true),
            rego_policy_path: env_str("REGO_POLICY_PATH", "policies/authnz.rego"),
            rego_query: env_str("REGO_QUERY", "data.authnz.allow"),
            admin_ui_enabled: env_bool("ADMIN_UI_ENABLED", true),
            policy_cache_ttl_seconds: env_parse("POLICY_CACHE_TTL_SECONDS", 300),
            policy_file_path: env_str("POLICY_FILE_PATH", "policies/rules.json"),
            route_policy_file_path: env_str("ROUTE_POLICY_FILE_PATH", "policies/routes.yaml"),
            require_introspect_client_auth: env_bool("REQUIRE_INTROSPECT_CLIENT_AUTH", false),
            webhook_worker_interval_ms: env_parse("WEBHOOK_WORKER_INTERVAL_MS", 500),
            user_cache_enabled: env_bool("USER_CACHE_ENABLED", true),
            user_cache_ttl_seconds: env_parse("USER_CACHE_TTL_SECONDS", 60),
            user_cache_l1_ttl_seconds: env_parse("USER_CACHE_L1_TTL_SECONDS", 30),
            http_cache_max_age: env_parse("HTTP_CACHE_MAX_AGE", 60),
            http_cache_stale_while_revalidate: env_parse("HTTP_CACHE_STALE_WHILE_REVALIDATE", 300),
            require_email_verification: env_bool("REQUIRE_EMAIL_VERIFICATION", false),
            email_verification_send_on_register: env_bool(
                "EMAIL_VERIFICATION_SEND_ON_REGISTER",
                true,
            ),
            email_verification_ttl_minutes: env_parse("EMAIL_VERIFICATION_TTL_MINUTES", 1440),
            magic_link_allow_signup: env_bool("MAGIC_LINK_ALLOW_SIGNUP", false),
            magic_link_ttl_minutes: env_parse("MAGIC_LINK_TTL_MINUTES", 15),
            oauth_auto_link_by_email: env_bool("OAUTH_AUTO_LINK_BY_EMAIL", true),
            smtp_host: env::var("SMTP_HOST").ok().filter(|s| !s.trim().is_empty()),
            smtp_port: env_parse("SMTP_PORT", 587),
            smtp_user: env::var("SMTP_USER").ok().filter(|s| !s.trim().is_empty()),
            smtp_password: env::var("SMTP_PASSWORD").ok().filter(|s| !s.is_empty()),
            smtp_from: env_str("SMTP_FROM", "Auth N&Z <no-reply@authnz.local>"),
            test_email_outbox_path: if is_test {
                env::var("AUTHNZ_TEST_OUTBOX_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            } else {
                None
            },
        }
    }

    pub fn is_production(&self) -> bool {
        self.environment.eq_ignore_ascii_case("production")
    }
}

fn resolve_database_url(is_test: bool) -> String {
    if is_test {
        if let Ok(url) = env::var("TEST_DATABASE_URL") {
            if !url.trim().is_empty() {
                return authnz_store::normalize_pg_url(&url);
            }
        }
    }
    if let Ok(url) = env::var("DATABASE_URL") {
        if !url.trim().is_empty() {
            return authnz_store::normalize_pg_url(&url);
        }
    }
    let user = env_str("POSTGRES_USER", "authnz_app");
    let pass = env_str("POSTGRES_PASSWORD", "");
    let host = env_str("POSTGRES_HOST", "127.0.0.1");
    let port = env_str("POSTGRES_PORT", "5432");
    let db = env_str("POSTGRES_DB", "authnz");
    let auth = if pass.is_empty() {
        format!("{user}@")
    } else {
        format!("{user}:{pass}@")
    };
    format!("postgres://{auth}{host}:{port}/{db}")
}

fn env_str(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn env_bool(key: &str, default: bool) -> bool {
    env::var(key)
        .ok()
        .and_then(|v| parse_bool(&v))
        .unwrap_or(default)
}
