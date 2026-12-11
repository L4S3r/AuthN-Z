#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use authnz_core::{
    crypto_box::encrypt_secret, policy::DeclarativePolicyEngine,
    saml::validate_idp_certificate_pem, token::Ed25519KeyPair, PasswordHasher,
};
use authnz_server::{
    build_router,
    cluster_sync::spawn_cluster_sync_worker,
    config::{AppConfig, StoreBackendConfig},
    webhooks::spawn_outbox_worker,
    AppState,
};
use authnz_store::{
    AuditQuery, CreateUserInput, EphemeralStore, IdentityStore, MemoryStore, PostgresStore,
    ServiceClientRecord, SigningKeyRecord, SsoProviderRecord, UpdateUserInput,
    WebhookEndpointRecord,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use clap::{Parser, Subcommand};
use rand::RngCore;
use serde_json::{json, Value};
use tracing_subscriber::{fmt, EnvFilter};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "authnz",
    version,
    about = "Auth N&Z — language-agnostic IAM engine and operator CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Auth N&Z HTTP server
    Serve {
        /// Bind host address (overrides AUTHNZ_HOST)
        #[arg(long)]
        host: Option<String>,
        /// Bind TCP port (overrides AUTHNZ_PORT)
        #[arg(long)]
        port: Option<u16>,
        /// Use in-memory store (development & contract testing without PostgreSQL)
        #[arg(long)]
        memory_store: bool,
    },
    /// Run PostgreSQL schema migrations
    Migrate,
    /// Manage user accounts
    Users {
        #[command(subcommand)]
        action: UserCommands,
    },
    /// Manage workspaces
    Workspaces {
        #[command(subcommand)]
        action: WorkspaceCommands,
    },
    /// Inspect or simulate RBAC/ABAC policies
    Policies {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Inspect audit log records
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
    /// Check service dependency health (PostgreSQL & Redis)
    Health {
        #[command(subcommand)]
        action: HealthCommands,
    },
    /// Database maintenance and statistics
    Db {
        #[command(subcommand)]
        action: DbCommands,
    },
    /// Create or ensure an initial superadmin user exists
    SeedAdmin {
        #[arg(long, default_value = "admin")]
        username: String,
        #[arg(long, default_value = "admin@authnz.local")]
        email: String,
        #[arg(long, env = "AUTHNZ_ADMIN_PASSWORD")]
        password: String,
    },
    /// Promote an existing user to a privileged role
    PromoteAdmin {
        /// Username or email
        identifier: String,
        #[arg(long, default_value = "superadmin")]
        role: String,
    },
    /// Signing key generation, rotation, and inspection
    Keys {
        #[command(subcommand)]
        action: KeyCommands,
    },
    /// Manage RFC 7662 service clients for token introspection
    Clients {
        #[command(subcommand)]
        action: ClientCommands,
    },
    /// Manage Standard Webhooks endpoints
    Webhooks {
        #[command(subcommand)]
        action: WebhookCommands,
    },
    /// Manage dynamic OIDC & SAML 2.0 enterprise SSO providers
    Sso {
        #[command(subcommand)]
        action: SsoCommands,
    },
}

#[derive(Subcommand)]
enum UserCommands {
    /// List users
    List {
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        active_only: bool,
    },
    /// Create a new user
    Create {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "user")]
        role: String,
    },
    /// Reset a user's password directly
    ResetPassword {
        /// Username, email, or UUID
        identifier: String,
        #[arg(long)]
        password: String,
    },
    /// Delete a user by UUID, username, or email
    Delete {
        /// Username, email, or UUID
        identifier: String,
    },
}

#[derive(Subcommand)]
enum WorkspaceCommands {
    /// List workspaces visible to an email/user
    List {
        #[arg(long)]
        email: String,
        #[arg(long)]
        superadmin: bool,
    },
    /// Create a workspace owned by an existing user
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        description: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Print loaded declarative policy rules and role hierarchy
    Inspect,
    /// Simulate an authorization decision
    Simulate {
        #[arg(long)]
        roles: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource_type: String,
        #[arg(long, default_value = "{}")]
        resource_attrs: String,
    },
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Show recent audit log events
    Tail {
        #[arg(long, default_value_t = 25)]
        limit: i64,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        event_type: Option<String>,
    },
}

#[derive(Subcommand)]
enum HealthCommands {
    /// Ping PostgreSQL and Redis
    Check,
}

#[derive(Subcommand)]
enum DbCommands {
    /// Display row counts across IAM tables
    Stats,
    /// Purge all audit log entries
    PurgeAudit,
}

#[derive(Subcommand)]
enum KeyCommands {
    /// Generate a new Ed25519 JWT signing keypair (PKCS#8 PEM + public JWK)
    Generate {
        #[arg(long)]
        kid: Option<String>,
    },
    /// Persist a new active Ed25519 signing key and retire previous keys (grace window preserved in JWKS)
    Rotate {
        #[arg(long)]
        kid: Option<String>,
    },
}

#[derive(Subcommand)]
enum ClientCommands {
    /// Create a service client for RFC 7662 /oauth/introspect
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long, default_value = "introspect,authz:check")]
        scopes: String,
    },
    /// List configured service clients
    List,
}

#[derive(Subcommand)]
enum WebhookCommands {
    /// Register a webhook endpoint (async outbox or synchronous oauth.provision hook)
    Add {
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "*")]
        events: String,
        #[arg(long)]
        sync: bool,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: i32,
    },
    /// List active webhook endpoints
    List,
}

#[derive(Subcommand)]
enum SsoCommands {
    /// Register or update a dynamic generic OIDC provider (Okta, Keycloak, Auth0, etc.)
    AddOidc {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        issuer_url: String,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        client_secret: Option<String>,
        #[arg(long, default_value = "openid,email,profile")]
        scopes: String,
        #[arg(long, default_value = "")]
        domains: String,
    },
    /// Register or update an enterprise SAML 2.0 Identity Provider
    AddSaml {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        idp_entity_id: Option<String>,
        #[arg(long)]
        idp_sso_url: String,
        #[arg(long)]
        idp_cert_file: String,
        #[arg(long, default_value = "")]
        domains: String,
        #[arg(long)]
        allow_idp_initiated: bool,
    },
    /// List configured dynamic OIDC and SAML 2.0 providers
    List,
    /// Delete a dynamic SSO provider by slug
    Delete { slug: String },
}

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn connect_store(config: &AppConfig) -> authnz_core::Result<Arc<dyn IdentityStore>> {
    match config.store_backend {
        StoreBackendConfig::Memory => Ok(Arc::new(MemoryStore::new())),
        StoreBackendConfig::Postgres => {
            let pg = PostgresStore::connect(&config.database_url, config.db_pool_size).await?;
            Ok(Arc::new(pg))
        }
    }
}

async fn resolve_user(
    store: &dyn IdentityStore,
    identifier: &str,
) -> authnz_core::Result<Option<authnz_store::UserRecord>> {
    if let Ok(uid) = Uuid::parse_str(identifier) {
        if let Some(u) = store.get_user_by_id(uid).await? {
            return Ok(Some(u));
        }
    }
    store.get_user_by_identifier(identifier).await
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = AppConfig::from_env();

    match cli.command {
        Commands::Serve {
            host,
            port,
            memory_store,
        } => {
            if let Some(h) = host {
                config.host = h;
            }
            if let Some(p) = port {
                config.port = p;
            }
            if memory_store {
                config.store_backend = StoreBackendConfig::Memory;
            }
            let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
            let state = AppState::from_config(config).await?;
            spawn_outbox_worker(state.clone());
            spawn_cluster_sync_worker(state.clone());
            let app = build_router(state);

            let listener = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!("Auth N&Z server listening on http://{addr}");
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        }
        Commands::Migrate => {
            let pg = PostgresStore::connect(&config.database_url, config.db_pool_size).await?;
            pg.run_migrations().await?;
            println!("Migrations applied successfully.");
        }
        Commands::Users { action } => {
            let store = connect_store(&config).await?;
            match action {
                UserCommands::List { role, active_only } => {
                    let is_active = if active_only { Some(true) } else { None };
                    let users = store.list_users(is_active, role.as_deref()).await?;
                    let payload: Vec<Value> = users.iter().map(|u| u.to_public_json()).collect();
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                }
                UserCommands::Create {
                    username,
                    email,
                    password,
                    role,
                } => {
                    let hasher = PasswordHasher::new(config.password_hasher.clone())?;
                    let hashed = hasher.hash(&password, None)?;
                    let user = store
                        .create_user(CreateUserInput {
                            username,
                            email,
                            hashed_password: hashed,
                            is_active: true,
                            roles: vec![role],
                            metadata: json!({}),
                        })
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&user.to_public_json())?);
                }
                UserCommands::ResetPassword {
                    identifier,
                    password,
                } => {
                    let user = resolve_user(store.as_ref(), &identifier)
                        .await?
                        .ok_or("User not found")?;
                    let hasher = PasswordHasher::new(config.password_hasher.clone())?;
                    let hashed = hasher.hash(&password, None)?;
                    store
                        .update_user(
                            user.id,
                            UpdateUserInput {
                                hashed_password: Some(hashed),
                                ..Default::default()
                            },
                        )
                        .await?;
                    println!("Password updated for {} ({})", user.username, user.id);
                }
                UserCommands::Delete { identifier } => {
                    let user = resolve_user(store.as_ref(), &identifier)
                        .await?
                        .ok_or("User not found")?;
                    store.delete_user(user.id).await?;
                    println!("Deleted user {} ({})", user.username, user.id);
                }
            }
        }
        Commands::Workspaces { action } => {
            let store = connect_store(&config).await?;
            match action {
                WorkspaceCommands::List { email, superadmin } => {
                    let uid = store
                        .get_user_by_identifier(&email)
                        .await?
                        .map(|u| u.id)
                        .unwrap_or_else(Uuid::nil);
                    let list = store
                        .list_workspaces_for_user(uid, &email, superadmin)
                        .await?;
                    let payload: Vec<Value> = list
                        .into_iter()
                        .map(|(ws, role)| {
                            let mut v = ws.to_json();
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert("role".into(), json!(role));
                            }
                            v
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                }
                WorkspaceCommands::Create {
                    name,
                    slug,
                    owner,
                    description,
                } => {
                    let user = resolve_user(store.as_ref(), &owner)
                        .await?
                        .ok_or("Owner user not found")?;
                    let ws = store
                        .create_workspace(&name, &slug, description.as_deref(), &user)
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&ws.to_json())?);
                }
            }
        }
        Commands::Policies { action } => {
            let engine = match std::fs::read_to_string(&config.policy_file_path) {
                Ok(raw) => DeclarativePolicyEngine::from_json_str(&raw)?,
                Err(_) => DeclarativePolicyEngine::built_in_defaults(),
            };
            match action {
                PolicyCommands::Inspect => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "policy_hash": engine.policy_hash(),
                            "role_hierarchy": engine.role_hierarchy(),
                            "defined_roles": engine.defined_roles(),
                            "abac_rules": engine.abac_rules(),
                        }))?
                    );
                }
                PolicyCommands::Simulate {
                    roles,
                    action,
                    resource_type,
                    resource_attrs,
                } => {
                    let role_list: Vec<&str> = roles
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let subject = json!({ "roles": role_list });
                    let attrs: Value = serde_json::from_str(&resource_attrs)?;
                    let allowed = engine.evaluate_access(&subject, &action, &resource_type, &attrs);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "allowed": allowed,
                            "roles": role_list,
                            "action": action,
                            "resource_type": resource_type,
                            "resource_attributes": attrs,
                        }))?
                    );
                }
            }
        }
        Commands::Audit { action } => {
            let store = connect_store(&config).await?;
            match action {
                AuditCommands::Tail {
                    limit,
                    severity,
                    event_type,
                } => {
                    let logs = store
                        .query_audit(AuditQuery {
                            include_global: true,
                            severity,
                            event_type,
                            limit,
                            offset: 0,
                            ..Default::default()
                        })
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&logs)?);
                }
            }
        }
        Commands::Health { action } => match action {
            HealthCommands::Check => {
                let store = connect_store(&config).await?;
                let db_ok = store.ping().await.is_ok();
                let cache =
                    EphemeralStore::new(config.redis_url.as_deref(), false, false, 30, 60, 300)
                        .await?;
                let redis_status = match cache.ping_redis().await {
                    Some(Ok(())) => "connected".to_string(),
                    Some(Err(err)) => format!("error: {err}"),
                    None => "memory_fallback".to_string(),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "database": if db_ok { "connected" } else { "error" },
                        "redis": redis_status,
                    }))?
                );
                if !db_ok {
                    std::process::exit(1);
                }
            }
        },
        Commands::Db { action } => {
            let store = connect_store(&config).await?;
            match action {
                DbCommands::Stats => {
                    let stats = store.stats().await?;
                    println!("{}", serde_json::to_string_pretty(&stats)?);
                }
                DbCommands::PurgeAudit => {
                    let deleted = store.purge_audit_logs().await?;
                    println!("Purged {deleted} audit log entries.");
                }
            }
        }
        Commands::SeedAdmin {
            username,
            email,
            password,
        } => {
            let store = connect_store(&config).await?;
            if let Some(existing) = store.get_user_by_identifier(&email).await? {
                let mut roles = existing.roles.clone();
                if !roles.iter().any(|r| r == "superadmin") {
                    roles.push("superadmin".to_string());
                    store
                        .update_user(
                            existing.id,
                            UpdateUserInput {
                                roles: Some(roles),
                                ..Default::default()
                            },
                        )
                        .await?;
                }
                println!(
                    "Admin already exists and has superadmin role: {}",
                    existing.email
                );
            } else {
                let hasher = PasswordHasher::new(config.password_hasher.clone())?;
                let hashed = hasher.hash(&password, None)?;
                let user = store
                    .create_user(CreateUserInput {
                        username,
                        email,
                        hashed_password: hashed,
                        is_active: true,
                        roles: vec!["superadmin".to_string()],
                        metadata: json!({"name": "Administrator"}),
                    })
                    .await?;
                println!("{}", serde_json::to_string_pretty(&user.to_public_json())?);
            }
        }
        Commands::PromoteAdmin { identifier, role } => {
            let store = connect_store(&config).await?;
            let user = resolve_user(store.as_ref(), &identifier)
                .await?
                .ok_or("User not found")?;
            let mut roles = user.roles.clone();
            if !roles.iter().any(|r| r == &role) {
                roles.push(role.clone());
                store
                    .update_user(
                        user.id,
                        UpdateUserInput {
                            roles: Some(roles.clone()),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            println!(
                "User {} ({}) now has roles: {:?}",
                user.username, user.id, roles
            );
        }
        Commands::Keys { action } => match action {
            KeyCommands::Generate { kid } => {
                let kp = Ed25519KeyPair::generate(kid)?;
                let jwk = kp.to_jwk();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "kid": kp.kid,
                        "jwk": jwk,
                        "pkcs8_pem": kp.pkcs8_pem(),
                    }))?
                );
            }
            KeyCommands::Rotate { kid } => {
                let store = connect_store(&config).await?;
                let kp = Ed25519KeyPair::generate(kid)?;
                let encrypted = encrypt_secret(kp.pkcs8_pem(), &config.key_encryption_key)?;
                let jwk = kp.to_jwk();
                store
                    .insert_signing_key(SigningKeyRecord {
                        kid: kp.kid.clone(),
                        algorithm: "EdDSA".to_string(),
                        public_jwk: serde_json::to_value(&jwk)?,
                        encrypted_private_key: encrypted,
                        is_active: true,
                        created_at: Utc::now(),
                        retired_at: None,
                    })
                    .await?;
                let retired = store.retire_other_signing_keys(&kp.kid).await?;
                let cluster_notified = match EphemeralStore::new(
                    config.redis_url.as_deref(),
                    false,
                    false,
                    30,
                    60,
                    300,
                )
                .await
                {
                    Ok(cache) => cache.publish_keys_rotated(&kp.kid).await,
                    Err(_) => false,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "ROTATED",
                        "active_kid": kp.kid,
                        "retired_previous_keys": retired,
                        "cluster_notified": cluster_notified,
                        "public_jwk": jwk,
                    }))?
                );
            }
        },
        Commands::Clients { action } => {
            let store = connect_store(&config).await?;
            match action {
                ClientCommands::Create {
                    name,
                    client_id,
                    scopes,
                } => {
                    let cid = client_id.unwrap_or_else(|| {
                        format!("svc_{}", &Uuid::new_v4().simple().to_string()[..16])
                    });
                    let mut raw = [0u8; 24];
                    rand::rngs::OsRng.fill_bytes(&mut raw);
                    let secret = format!("sec_{}", hex::encode(raw));
                    let hasher = PasswordHasher::new(config.password_hasher.clone())?;
                    let hash = hasher.hash(&secret, None)?;
                    let scope_vec: Vec<String> = scopes
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let rec = store
                        .create_service_client(ServiceClientRecord {
                            id: Uuid::new_v4(),
                            client_id: cid,
                            client_secret_hash: hash,
                            name,
                            scopes: scope_vec,
                            is_active: true,
                            created_at: Utc::now(),
                        })
                        .await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "id": rec.id.to_string(),
                            "client_id": rec.client_id,
                            "client_secret": secret,
                            "name": rec.name,
                            "scopes": rec.scopes,
                        }))?
                    );
                }
                ClientCommands::List => {
                    let clients = store.list_service_clients().await?;
                    let out: Vec<Value> = clients
                        .into_iter()
                        .map(|c| {
                            json!({
                                "id": c.id.to_string(),
                                "client_id": c.client_id,
                                "name": c.name,
                                "scopes": c.scopes,
                                "is_active": c.is_active,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
            }
        }
        Commands::Webhooks { action } => {
            let store = connect_store(&config).await?;
            match action {
                WebhookCommands::Add {
                    url,
                    events,
                    sync,
                    timeout_ms,
                } => {
                    let mut raw = [0u8; 24];
                    rand::rngs::OsRng.fill_bytes(&mut raw);
                    let secret = format!("whsec_{}", STANDARD.encode(raw));
                    let ev_vec: Vec<String> = events
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let rec = store
                        .create_webhook_endpoint(WebhookEndpointRecord {
                            id: Uuid::new_v4(),
                            url,
                            signing_secret: secret.clone(),
                            events: ev_vec,
                            is_sync: sync,
                            timeout_ms,
                            is_active: true,
                            created_at: Utc::now(),
                        })
                        .await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "id": rec.id.to_string(),
                            "url": rec.url,
                            "signing_secret": secret,
                            "events": rec.events,
                            "is_sync": rec.is_sync,
                            "timeout_ms": rec.timeout_ms,
                        }))?
                    );
                }
                WebhookCommands::List => {
                    let eps = store.list_active_webhook_endpoints().await?;
                    let out: Vec<Value> = eps
                        .into_iter()
                        .map(|e| {
                            json!({
                                "id": e.id.to_string(),
                                "url": e.url,
                                "events": e.events,
                                "is_sync": e.is_sync,
                                "timeout_ms": e.timeout_ms,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
            }
        }
        Commands::Sso { action } => {
            let store = connect_store(&config).await?;
            match action {
                SsoCommands::AddOidc {
                    slug,
                    name,
                    issuer_url,
                    client_id,
                    client_secret,
                    scopes,
                    domains,
                } => {
                    let encrypted = match client_secret.as_deref().filter(|s| !s.is_empty()) {
                        Some(sec) => Some(encrypt_secret(sec, &config.key_encryption_key)?),
                        None => None,
                    };
                    let scope_vec: Vec<String> = scopes
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let domain_vec: Vec<String> = domains
                        .split(',')
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let now = Utc::now();
                    let rec = store
                        .upsert_sso_provider(SsoProviderRecord {
                            id: Uuid::new_v4(),
                            slug,
                            display_name: name,
                            protocol: "oidc".into(),
                            workspace_id: None,
                            email_domains: domain_vec,
                            is_active: true,
                            issuer_url: Some(issuer_url),
                            client_id: Some(client_id),
                            client_secret_encrypted: encrypted,
                            scopes: scope_vec,
                            authorization_endpoint: None,
                            token_endpoint: None,
                            userinfo_endpoint: None,
                            jwks_uri: None,
                            idp_entity_id: None,
                            idp_sso_url: None,
                            idp_certificate_pem: None,
                            sp_entity_id: None,
                            allow_idp_initiated: false,
                            attribute_mapping: json!({}),
                            created_at: now,
                            updated_at: now,
                        })
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&rec.to_public_json())?);
                }
                SsoCommands::AddSaml {
                    slug,
                    name,
                    idp_entity_id,
                    idp_sso_url,
                    idp_cert_file,
                    domains,
                    allow_idp_initiated,
                } => {
                    let cert_pem = std::fs::read_to_string(&idp_cert_file)?;
                    validate_idp_certificate_pem(&cert_pem)?;
                    let domain_vec: Vec<String> = domains
                        .split(',')
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let now = Utc::now();
                    let rec = store
                        .upsert_sso_provider(SsoProviderRecord {
                            id: Uuid::new_v4(),
                            slug,
                            display_name: name,
                            protocol: "saml".into(),
                            workspace_id: None,
                            email_domains: domain_vec,
                            is_active: true,
                            issuer_url: None,
                            client_id: None,
                            client_secret_encrypted: None,
                            scopes: Vec::new(),
                            authorization_endpoint: None,
                            token_endpoint: None,
                            userinfo_endpoint: None,
                            jwks_uri: None,
                            idp_entity_id,
                            idp_sso_url: Some(idp_sso_url),
                            idp_certificate_pem: Some(cert_pem),
                            sp_entity_id: None,
                            allow_idp_initiated,
                            attribute_mapping: json!({}),
                            created_at: now,
                            updated_at: now,
                        })
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&rec.to_public_json())?);
                }
                SsoCommands::List => {
                    let providers = store.list_sso_providers(None, false).await?;
                    let out: Vec<Value> = providers.iter().map(|p| p.to_public_json()).collect();
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
                SsoCommands::Delete { slug } => {
                    let deleted = store.delete_sso_provider(&slug).await?;
                    if !deleted {
                        return Err(format!("SSO provider '{slug}' not found.").into());
                    }
                    println!("Deleted SSO provider '{slug}'.");
                }
            }
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Shutdown signal received, draining connections...");
}
