//! Enterprise SSO Management & Home Realm Discovery (`routes/sso_admin.rs`)
//! - `POST   /auth/sso/discover`            — Public email-domain Home Realm Discovery
//! - `GET    /admin/sso/providers`          — Superadmin list of dynamic OIDC & SAML providers
//! - `POST   /admin/sso/providers`          — Superadmin create OIDC or SAML provider
//! - `PATCH  /admin/sso/providers/{slug}`   — Superadmin update domains, certs, secrets, or active flag
//! - `DELETE /admin/sso/providers/{slug}`   — Superadmin remove provider

use std::sync::Arc;

use authnz_core::{crypto_box::encrypt_secret, saml::validate_idp_certificate_pem};
use authnz_store::{NewAuditEvent, SsoProviderRecord};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    extractors::AuthPrincipal,
    http_error::{ApiError, ValidatedJson},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/sso/discover", post(discover_sso_by_email))
        .route(
            "/admin/sso/providers",
            get(list_sso_providers).post(create_sso_provider),
        )
        .route(
            "/admin/sso/providers/{slug}",
            patch(update_sso_provider).delete(delete_sso_provider),
        )
}

#[derive(Debug, Deserialize)]
struct DiscoverSsoRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
struct CreateSsoProviderRequest {
    slug: String,
    display_name: String,
    protocol: String, // "oidc" | "saml"
    #[serde(default)]
    workspace_id: Option<Uuid>,
    #[serde(default)]
    email_domains: Vec<String>,
    #[serde(default = "default_true")]
    is_active: bool,

    // OIDC fields
    #[serde(default)]
    issuer_url: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default = "default_oidc_scopes")]
    scopes: Vec<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    jwks_uri: Option<String>,

    // SAML fields
    #[serde(default)]
    idp_entity_id: Option<String>,
    #[serde(default)]
    idp_sso_url: Option<String>,
    #[serde(default)]
    idp_certificate_pem: Option<String>,
    #[serde(default)]
    sp_entity_id: Option<String>,
    #[serde(default)]
    allow_idp_initiated: bool,

    #[serde(default)]
    attribute_mapping: Option<Value>,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateSsoProviderRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    workspace_id: Option<Uuid>,
    #[serde(default)]
    email_domains: Option<Vec<String>>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    issuer_url: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    idp_entity_id: Option<String>,
    #[serde(default)]
    idp_sso_url: Option<String>,
    #[serde(default)]
    idp_certificate_pem: Option<String>,
    #[serde(default)]
    sp_entity_id: Option<String>,
    #[serde(default)]
    allow_idp_initiated: Option<bool>,
    #[serde(default)]
    attribute_mapping: Option<Value>,
}

fn default_true() -> bool {
    true
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}

fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !matches!(slug, "google" | "github" | "microsoft" | "providers")
}

async fn validate_optional_outbound_sso_url(
    state: &AppState,
    field: &str,
    raw: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(url) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        crate::ssrf::validate_outbound_url(
            url,
            state.config.is_production(),
            state.config.allow_private_outbound_urls,
        )
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid {field}: {e}")))?;
    }
    Ok(())
}

fn validate_optional_redirect_sso_url(
    state: &AppState,
    field: &str,
    raw: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(url) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        crate::ssrf::validate_browser_redirect_url(url, state.config.is_production())
            .map_err(|e| ApiError::bad_request(format!("Invalid {field}: {e}")))?;
    }
    Ok(())
}

async fn discover_sso_by_email(
    State(state): State<Arc<AppState>>,
    ValidatedJson(req): ValidatedJson<DiscoverSsoRequest>,
) -> Result<Json<Value>, ApiError> {
    let clean = req.email.trim().to_lowercase();
    let Some((_, domain)) = clean.split_once('@') else {
        return Err(ApiError::bad_request("Valid email address required."));
    };
    let domain = domain.trim();
    if domain.is_empty() || !domain.contains('.') {
        return Err(ApiError::bad_request("Valid email domain required."));
    }

    let matched = state.store.find_sso_providers_by_domain(domain).await?;
    let issuer = state.config.public_issuer_url.trim_end_matches('/');
    let providers: Vec<Value> = matched
        .into_iter()
        .map(|p| {
            let login_url = if p.protocol == "saml" {
                format!("{issuer}/auth/saml/{}/login", p.slug)
            } else {
                format!("{issuer}/auth/oauth/{}/login", p.slug)
            };
            json!({
                "slug": p.slug,
                "display_name": p.display_name,
                "protocol": p.protocol,
                "workspace_id": p.workspace_id.map(|w| w.to_string()),
                "login_url": login_url,
            })
        })
        .collect();

    Ok(Json(json!({
        "status": "SUCCESS",
        "domain": domain,
        "matched": !providers.is_empty(),
        "providers": providers,
    })))
}

async fn list_sso_providers(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let list = state.store.list_sso_providers(None, false).await?;
    let items: Vec<Value> = list.iter().map(|p| p.to_public_json()).collect();
    Ok(Json(json!({
        "status": "SUCCESS",
        "count": items.len(),
        "providers": items,
    })))
}

async fn create_sso_provider(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<CreateSsoProviderRequest>,
) -> Result<Response, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }

    let slug = req.slug.trim().to_lowercase();
    if !is_valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "Invalid provider slug (use 1-64 lowercase alphanumeric, '-' or '_', not a reserved built-in name).",
        ));
    }

    let protocol = req.protocol.trim().to_lowercase();
    if !matches!(protocol.as_str(), "oidc" | "saml") {
        return Err(ApiError::bad_request(
            "protocol must be either 'oidc' or 'saml'.",
        ));
    }

    let encrypted_secret = match req.client_secret.as_deref().filter(|s| !s.is_empty()) {
        Some(sec) => Some(encrypt_secret(sec, &state.config.key_encryption_key)?),
        None => None,
    };

    if protocol == "oidc" {
        if req.client_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err(ApiError::bad_request("OIDC provider requires 'client_id'."));
        }
        let has_issuer = req
            .issuer_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_explicit = req
            .authorization_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && req
                .token_endpoint
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !has_issuer && !has_explicit {
            return Err(ApiError::bad_request(
                "OIDC provider requires 'issuer_url' or explicit 'authorization_endpoint' + 'token_endpoint'.",
            ));
        }
        validate_optional_outbound_sso_url(&state, "issuer_url", req.issuer_url.as_deref()).await?;
        validate_optional_outbound_sso_url(&state, "token_endpoint", req.token_endpoint.as_deref())
            .await?;
        validate_optional_outbound_sso_url(
            &state,
            "userinfo_endpoint",
            req.userinfo_endpoint.as_deref(),
        )
        .await?;
        validate_optional_outbound_sso_url(&state, "jwks_uri", req.jwks_uri.as_deref()).await?;
        validate_optional_redirect_sso_url(
            &state,
            "authorization_endpoint",
            req.authorization_endpoint.as_deref(),
        )?;
    } else {
        if req
            .idp_sso_url
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(ApiError::bad_request(
                "SAML provider requires 'idp_sso_url'.",
            ));
        }
        validate_optional_redirect_sso_url(&state, "idp_sso_url", req.idp_sso_url.as_deref())?;
        let cert = req
            .idp_certificate_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ApiError::bad_request("SAML provider requires 'idp_certificate_pem'.")
            })?;
        validate_idp_certificate_pem(cert)?;
    }

    let now = Utc::now();
    let rec = state
        .store
        .upsert_sso_provider(SsoProviderRecord {
            id: Uuid::new_v4(),
            slug: slug.clone(),
            display_name: req.display_name,
            protocol: protocol.clone(),
            workspace_id: req.workspace_id,
            email_domains: req.email_domains,
            is_active: req.is_active,
            issuer_url: req.issuer_url,
            client_id: req.client_id,
            client_secret_encrypted: encrypted_secret,
            scopes: req.scopes,
            authorization_endpoint: req.authorization_endpoint,
            token_endpoint: req.token_endpoint,
            userinfo_endpoint: req.userinfo_endpoint,
            jwks_uri: req.jwks_uri,
            idp_entity_id: req.idp_entity_id,
            idp_sso_url: req.idp_sso_url,
            idp_certificate_pem: req.idp_certificate_pem,
            sp_entity_id: req.sp_entity_id,
            allow_idp_initiated: req.allow_idp_initiated,
            attribute_mapping: req.attribute_mapping.unwrap_or_else(|| json!({})),
            created_at: now,
            updated_at: now,
        })
        .await?;

    let _ = state
        .store
        .record_audit(NewAuditEvent {
            workspace_id: rec.workspace_id,
            event_type: "SSO_PROVIDER_CONFIGURED".into(),
            severity: "WARNING".into(),
            subject_id: Some(principal.user.id.to_string()),
            action: Some("create_sso_provider".into()),
            resource: Some(format!("sso_providers/{slug}")),
            reason: None,
            ip_address: None,
            user_agent: None,
            metadata: json!({"slug": slug, "protocol": protocol}),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "SUCCESS",
            "provider": rec.to_public_json(),
        })),
    )
        .into_response())
}

async fn update_sso_provider(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(slug): Path<String>,
    ValidatedJson(req): ValidatedJson<UpdateSsoProviderRequest>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let clean_slug = slug.trim().to_lowercase();
    let Some(mut existing) = state.store.get_sso_provider(&clean_slug).await? else {
        return Err(ApiError::not_found(format!(
            "SSO provider '{clean_slug}' not found."
        )));
    };

    if let Some(name) = req.display_name {
        existing.display_name = name;
    }
    if req.workspace_id.is_some() {
        existing.workspace_id = req.workspace_id;
    }
    if let Some(domains) = req.email_domains {
        existing.email_domains = domains;
    }
    if let Some(active) = req.is_active {
        existing.is_active = active;
    }
    if req.issuer_url.is_some() {
        validate_optional_outbound_sso_url(&state, "issuer_url", req.issuer_url.as_deref()).await?;
        existing.issuer_url = req.issuer_url;
    }
    if req.client_id.is_some() {
        existing.client_id = req.client_id;
    }
    if let Some(sec) = req.client_secret.as_deref().filter(|s| !s.is_empty()) {
        existing.client_secret_encrypted =
            Some(encrypt_secret(sec, &state.config.key_encryption_key)?);
    }
    if let Some(scopes) = req.scopes {
        existing.scopes = scopes;
    }
    if req.authorization_endpoint.is_some() {
        validate_optional_redirect_sso_url(
            &state,
            "authorization_endpoint",
            req.authorization_endpoint.as_deref(),
        )?;
        existing.authorization_endpoint = req.authorization_endpoint;
    }
    if req.token_endpoint.is_some() {
        validate_optional_outbound_sso_url(&state, "token_endpoint", req.token_endpoint.as_deref())
            .await?;
        existing.token_endpoint = req.token_endpoint;
    }
    if req.userinfo_endpoint.is_some() {
        validate_optional_outbound_sso_url(
            &state,
            "userinfo_endpoint",
            req.userinfo_endpoint.as_deref(),
        )
        .await?;
        existing.userinfo_endpoint = req.userinfo_endpoint;
    }
    if req.jwks_uri.is_some() {
        validate_optional_outbound_sso_url(&state, "jwks_uri", req.jwks_uri.as_deref()).await?;
        existing.jwks_uri = req.jwks_uri;
    }
    if req.idp_entity_id.is_some() {
        existing.idp_entity_id = req.idp_entity_id;
    }
    if req.idp_sso_url.is_some() {
        validate_optional_redirect_sso_url(&state, "idp_sso_url", req.idp_sso_url.as_deref())?;
        existing.idp_sso_url = req.idp_sso_url;
    }
    if let Some(ref cert) = req.idp_certificate_pem {
        validate_idp_certificate_pem(cert)?;
        existing.idp_certificate_pem = Some(cert.clone());
    }
    if req.sp_entity_id.is_some() {
        existing.sp_entity_id = req.sp_entity_id;
    }
    if let Some(allow_idp) = req.allow_idp_initiated {
        existing.allow_idp_initiated = allow_idp;
    }
    if let Some(mapping) = req.attribute_mapping {
        existing.attribute_mapping = mapping;
    }

    let saved = state.store.upsert_sso_provider(existing).await?;
    Ok(Json(json!({
        "status": "SUCCESS",
        "provider": saved.to_public_json(),
    })))
}

async fn delete_sso_provider(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "superadmin").await {
        return Err(ApiError::forbidden("Superadmin role required."));
    }
    let clean = slug.trim().to_lowercase();
    let deleted = state.store.delete_sso_provider(&clean).await?;
    if !deleted {
        return Err(ApiError::not_found(format!(
            "SSO provider '{clean}' not found."
        )));
    }
    Ok(Json(json!({
        "status": "SUCCESS",
        "deleted": true,
        "slug": clean,
    })))
}
