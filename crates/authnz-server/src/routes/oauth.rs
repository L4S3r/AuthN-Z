use authnz_core::{crypto_box::decrypt_secret, token::verify_oidc_id_token};
use authnz_store::{CreateUserInput, NewAuditEvent, SsoProviderRecord, UpdateUserInput};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::{
    cookies::append_auth_cookies,
    extractors::client_ip_from_headers,
    http_error::{ApiError, ValidatedJson},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/oauth/providers", get(list_providers))
        .route("/auth/oauth/{provider}/login", get(oauth_login))
        .route("/auth/oauth/{provider}/callback", get(oauth_callback))
        .route("/auth/oauth/{provider}/exchange", post(oauth_exchange))
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
    redirect_uri: Option<String>,
    target_app_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct ExchangeRequest {
    code: String,
    code_verifier: Option<String>,
    redirect_uri: Option<String>,
}

pub(crate) fn configured_providers(state: &AppState) -> Vec<String> {
    let mut out = Vec::new();
    if state.config.google_client_id.is_some() && state.config.google_client_secret.is_some() {
        out.push("google".to_string());
    }
    if state.config.github_client_id.is_some() && state.config.github_client_secret.is_some() {
        out.push("github".to_string());
    }
    if state.config.microsoft_client_id.is_some() && state.config.microsoft_client_secret.is_some()
    {
        out.push("microsoft".to_string());
    }
    out
}

pub(crate) fn generate_pkce() -> (String, String) {
    let mut raw = [0u8; 64];
    OsRng.fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub(crate) fn random_state() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

const RFC3986_QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn pct(s: &str) -> String {
    utf8_percent_encode(s, RFC3986_QUERY_ENCODE_SET).to_string()
}

pub(crate) fn resolve_target_origin(state: &AppState, candidate: Option<&str>) -> String {
    if let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.trim_end_matches('/').to_lowercase();
        if state
            .config
            .allowed_frontend_origins
            .iter()
            .any(|o| lower.starts_with(o))
        {
            return raw.trim_end_matches('/').to_string();
        }
    }
    state.config.frontend_url.trim_end_matches('/').to_string()
}

pub(crate) async fn all_configured_oauth_providers(state: &AppState) -> Vec<String> {
    let mut out = configured_providers(state);
    if let Ok(dynamic) = state.store.list_sso_providers(Some("oidc"), true).await {
        for p in dynamic {
            if !out.iter().any(|existing| existing == &p.slug) {
                out.push(p.slug);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
struct ResolvedOidcEndpoints {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
    jwks_uri: Option<String>,
    issuer: Option<String>,
}

async fn resolve_oidc_endpoints(
    state: &AppState,
    provider: &SsoProviderRecord,
) -> Result<ResolvedOidcEndpoints, ApiError> {
    let mut auth_ep = provider.authorization_endpoint.clone();
    let mut token_ep = provider.token_endpoint.clone();
    let mut userinfo_ep = provider.userinfo_endpoint.clone();
    let mut jwks_uri = provider.jwks_uri.clone();
    let mut issuer = provider.issuer_url.clone();

    if (auth_ep.is_none() || token_ep.is_none() || jwks_uri.is_none())
        && provider
            .issuer_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        let cache_key = format!("oidc_disc:{}", provider.slug);
        let disc: Value = if let Some(cached) = state.cache.get_json(&cache_key).await {
            cached
        } else {
            let iss = provider
                .issuer_url
                .as_deref()
                .unwrap_or("")
                .trim_end_matches('/');
            let disc_url = format!("{iss}/.well-known/openid-configuration");
            let fetched: Value = state
                .http_client
                .get(&disc_url)
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("OIDC discovery request failed: {e}")))?
                .json()
                .await
                .map_err(|e| ApiError::bad_request(format!("Invalid OIDC discovery JSON: {e}")))?;
            state.cache.set_json(&cache_key, &fetched, 300).await;
            fetched
        };

        if auth_ep.is_none() {
            auth_ep = disc
                .get("authorization_endpoint")
                .and_then(Value::as_str)
                .map(String::from);
        }
        if token_ep.is_none() {
            token_ep = disc
                .get("token_endpoint")
                .and_then(Value::as_str)
                .map(String::from);
        }
        if userinfo_ep.is_none() {
            userinfo_ep = disc
                .get("userinfo_endpoint")
                .and_then(Value::as_str)
                .map(String::from);
        }
        if jwks_uri.is_none() {
            jwks_uri = disc
                .get("jwks_uri")
                .and_then(Value::as_str)
                .map(String::from);
        }
        if issuer.is_none() {
            issuer = disc.get("issuer").and_then(Value::as_str).map(String::from);
        }
    }

    Ok(ResolvedOidcEndpoints {
        authorization_endpoint: auth_ep.ok_or_else(|| {
            ApiError::bad_request(format!(
                "OIDC provider '{}' is missing authorization_endpoint.",
                provider.slug
            ))
        })?,
        token_endpoint: token_ep.ok_or_else(|| {
            ApiError::bad_request(format!(
                "OIDC provider '{}' is missing token_endpoint.",
                provider.slug
            ))
        })?,
        userinfo_endpoint: userinfo_ep,
        jwks_uri,
        issuer,
    })
}

pub(crate) async fn build_provider_auth_url(
    state: &AppState,
    prov: &str,
    redirect_uri: &str,
    oauth_state: &str,
    challenge: &str,
    nonce: Option<&str>,
) -> Result<String, ApiError> {
    match prov {
        "google" => {
            let cid = state.config.google_client_id.as_deref().unwrap_or("");
            Ok(format!(
                "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&response_type=code&redirect_uri={}&scope=openid%20email%20profile&state={}&access_type=offline&prompt=select_account&code_challenge={}&code_challenge_method=S256",
                pct(cid), pct(redirect_uri), pct(oauth_state), pct(challenge)
            ))
        }
        "github" => {
            let cid = state.config.github_client_id.as_deref().unwrap_or("");
            Ok(format!(
                "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&scope=read%3Auser%20user%3Aemail&state={}",
                pct(cid), pct(redirect_uri), pct(oauth_state)
            ))
        }
        "microsoft" => {
            let cid = state.config.microsoft_client_id.as_deref().unwrap_or("");
            let tenant = &state.config.microsoft_tenant_id;
            Ok(format!(
                "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?client_id={}&response_type=code&redirect_uri={}&scope=openid%20profile%20email%20User.Read&state={}&response_mode=query&code_challenge={}&code_challenge_method=S256",
                pct(cid), pct(redirect_uri), pct(oauth_state), pct(challenge)
            ))
        }
        other => {
            let Some(rec) = state.store.get_sso_provider(other).await? else {
                return Err(ApiError::not_found(format!(
                    "OAuth provider '{other}' not found."
                )));
            };
            if !rec.is_active || rec.protocol != "oidc" {
                return Err(ApiError::not_found(format!(
                    "OIDC provider '{other}' is not active."
                )));
            }
            let cid = rec.client_id.as_deref().ok_or_else(|| {
                ApiError::bad_request(format!("OIDC provider '{other}' missing client_id."))
            })?;
            let eps = resolve_oidc_endpoints(state, &rec).await?;
            let scope_str = if rec.scopes.is_empty() {
                "openid email profile".to_string()
            } else {
                rec.scopes.join(" ")
            };
            let sep = if eps.authorization_endpoint.contains('?') {
                '&'
            } else {
                '?'
            };
            let mut url = format!(
                "{}{}client_id={}&response_type=code&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
                eps.authorization_endpoint,
                sep,
                pct(cid),
                pct(redirect_uri),
                pct(&scope_str),
                pct(oauth_state),
                pct(challenge)
            );
            if let Some(n) = nonce.filter(|s| !s.is_empty()) {
                url.push_str(&format!("&nonce={}", pct(n)));
            }
            Ok(url)
        }
    }
}

async fn list_providers(State(state): State<Arc<AppState>>) -> Json<Value> {
    let available = all_configured_oauth_providers(&state).await;
    let sso_list: Vec<Value> = state
        .store
        .list_sso_providers(None, true)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let login_path = if p.protocol == "saml" {
                format!("/auth/saml/{}/login", p.slug)
            } else {
                format!("/auth/oauth/{}/login", p.slug)
            };
            json!({
                "slug": p.slug,
                "display_name": p.display_name,
                "protocol": p.protocol,
                "email_domains": p.email_domains,
                "login_path": login_path,
            })
        })
        .collect();
    Json(json!({
        "status": "SUCCESS",
        "available_providers": available,
        "sso_providers": sso_list,
    }))
}

async fn oauth_login(
    State(state): State<Arc<AppState>>,
    Path(provider): Path<String>,
    Query(q): Query<LoginQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let prov = provider.trim().to_lowercase();
    let available = all_configured_oauth_providers(&state).await;
    if !available.iter().any(|p| p == &prov) {
        return Err(ApiError::not_found(format!(
            "OAuth provider '{prov}' is not configured on this server."
        )));
    }

    let (verifier, challenge) = generate_pkce();
    let oauth_state = random_state();
    let nonce = random_state();
    let redirect_uri = q.redirect_uri.unwrap_or_else(|| {
        format!(
            "{}/api/v1/auth/oauth/{prov}/callback",
            state.config.public_issuer_url.trim_end_matches('/')
        )
    });
    let origin_hdr = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let target_app_url = resolve_target_origin(&state, q.target_app_url.as_deref().or(origin_hdr));

    state
        .cache
        .set_json(
            &format!("oauth_state:{oauth_state}"),
            &json!({
                "provider": prov,
                "code_verifier": verifier,
                "nonce": nonce,
                "redirect_uri": redirect_uri,
                "target_app_url": target_app_url,
            }),
            600,
        )
        .await;

    let auth_url = build_provider_auth_url(
        &state,
        &prov,
        &redirect_uri,
        &oauth_state,
        &challenge,
        Some(&nonce),
    )
    .await?;

    Ok(Json(json!({
        "status": "SUCCESS",
        "provider": prov,
        "authorization_url": auth_url,
        "state": oauth_state,
    })))
}

pub(crate) async fn exchange_provider_code(
    state: &AppState,
    provider: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: Option<&str>,
    expected_nonce: Option<&str>,
) -> Result<Value, ApiError> {
    let client = &state.http_client;
    match provider {
        "google" => {
            let cid = state
                .config
                .google_client_id
                .as_deref()
                .ok_or_else(|| ApiError::not_found("Google OAuth not configured."))?;
            let sec = state
                .config
                .google_client_secret
                .as_deref()
                .ok_or_else(|| ApiError::not_found("Google OAuth not configured."))?;
            let mut form = vec![
                ("code", code),
                ("client_id", cid),
                ("client_secret", sec),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
            ];
            if let Some(v) = code_verifier {
                form.push(("code_verifier", v));
            }
            let tok_res = client
                .post("https://oauth2.googleapis.com/token")
                .form(&form)
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("Google token exchange failed: {e}")))?;
            let tok_json: Value = tok_res.json().await.map_err(|e| {
                ApiError::bad_request(format!("Invalid Google token response: {e}"))
            })?;
            let at = tok_json
                .get("access_token")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::bad_request("Missing Google access_token."))?;
            let ui: Value = client
                .get("https://openidconnect.googleapis.com/v1/userinfo")
                .bearer_auth(at)
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("Google userinfo failed: {e}")))?
                .json()
                .await
                .map_err(|e| ApiError::bad_request(format!("Google userinfo JSON error: {e}")))?;
            Ok(json!({
                "provider": "google",
                "provider_user_id": ui.get("sub").and_then(Value::as_str),
                "email": ui.get("email").and_then(Value::as_str),
                "name": ui.get("name").and_then(Value::as_str),
                "picture": ui.get("picture").and_then(Value::as_str),
            }))
        }
        "github" => {
            let cid = state
                .config
                .github_client_id
                .as_deref()
                .ok_or_else(|| ApiError::not_found("GitHub OAuth not configured."))?;
            let sec = state
                .config
                .github_client_secret
                .as_deref()
                .ok_or_else(|| ApiError::not_found("GitHub OAuth not configured."))?;
            let tok_json: Value = client
                .post("https://github.com/login/oauth/access_token")
                .header(header::ACCEPT, "application/json")
                .form(&[
                    ("code", code),
                    ("client_id", cid),
                    ("client_secret", sec),
                    ("redirect_uri", redirect_uri),
                ])
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("GitHub token exchange failed: {e}")))?
                .json()
                .await
                .map_err(|e| {
                    ApiError::bad_request(format!("Invalid GitHub token response: {e}"))
                })?;
            let at = tok_json
                .get("access_token")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::bad_request("Missing GitHub access_token."))?;
            let ui: Value = client
                .get("https://api.github.com/user")
                .bearer_auth(at)
                .header(header::USER_AGENT, "AuthNZ-Gateway/2.0")
                .header(header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("GitHub userinfo failed: {e}")))?
                .json()
                .await
                .map_err(|e| ApiError::bad_request(format!("GitHub userinfo JSON error: {e}")))?;
            let mut email = ui.get("email").and_then(Value::as_str).map(String::from);
            if email.is_none() {
                if let Ok(resp) = client
                    .get("https://api.github.com/user/emails")
                    .bearer_auth(at)
                    .header(header::USER_AGENT, "AuthNZ-Gateway/2.0")
                    .header(header::ACCEPT, "application/json")
                    .send()
                    .await
                {
                    if let Ok(list) = resp.json::<Vec<Value>>().await {
                        for item in list {
                            if item.get("primary").and_then(Value::as_bool) == Some(true)
                                && item.get("verified").and_then(Value::as_bool) == Some(true)
                            {
                                email = item.get("email").and_then(Value::as_str).map(String::from);
                                break;
                            }
                        }
                    }
                }
            }
            Ok(json!({
                "provider": "github",
                "provider_user_id": ui.get("id").map(|v| v.to_string()),
                "email": email,
                "name": ui.get("name").or_else(|| ui.get("login")).and_then(Value::as_str),
                "picture": ui.get("avatar_url").and_then(Value::as_str),
            }))
        }
        "microsoft" => {
            let cid = state
                .config
                .microsoft_client_id
                .as_deref()
                .ok_or_else(|| ApiError::not_found("Microsoft OAuth not configured."))?;
            let sec = state
                .config
                .microsoft_client_secret
                .as_deref()
                .ok_or_else(|| ApiError::not_found("Microsoft OAuth not configured."))?;
            let tenant = &state.config.microsoft_tenant_id;
            let mut form = vec![
                ("code", code),
                ("client_id", cid),
                ("client_secret", sec),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
                ("scope", "openid profile email User.Read"),
            ];
            if let Some(v) = code_verifier {
                form.push(("code_verifier", v));
            }
            let tok_json: Value = client
                .post(format!(
                    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
                ))
                .form(&form)
                .send()
                .await
                .map_err(|e| {
                    ApiError::bad_request(format!("Microsoft token exchange failed: {e}"))
                })?
                .json()
                .await
                .map_err(|e| {
                    ApiError::bad_request(format!("Invalid Microsoft token response: {e}"))
                })?;
            let at = tok_json
                .get("access_token")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::bad_request("Missing Microsoft access_token."))?;
            let ui: Value = client
                .get("https://graph.microsoft.com/v1.0/me")
                .bearer_auth(at)
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("Microsoft userinfo failed: {e}")))?
                .json()
                .await
                .map_err(|e| {
                    ApiError::bad_request(format!("Microsoft userinfo JSON error: {e}"))
                })?;
            let email = ui
                .get("mail")
                .or_else(|| ui.get("userPrincipalName"))
                .and_then(Value::as_str);
            Ok(json!({
                "provider": "microsoft",
                "provider_user_id": ui.get("id").and_then(Value::as_str),
                "email": email,
                "name": ui.get("displayName").and_then(Value::as_str),
                "picture": Value::Null,
            }))
        }
        other => {
            let Some(rec) = state.store.get_sso_provider(other).await? else {
                return Err(ApiError::not_found(format!(
                    "OAuth provider '{other}' not configured."
                )));
            };
            if !rec.is_active || rec.protocol != "oidc" {
                return Err(ApiError::not_found(format!(
                    "OIDC provider '{other}' is not active."
                )));
            }
            exchange_generic_oidc_code(
                state,
                &rec,
                code,
                redirect_uri,
                code_verifier,
                expected_nonce,
            )
            .await
        }
    }
}

async fn exchange_generic_oidc_code(
    state: &AppState,
    rec: &SsoProviderRecord,
    code: &str,
    redirect_uri: &str,
    code_verifier: Option<&str>,
    expected_nonce: Option<&str>,
) -> Result<Value, ApiError> {
    let cid = rec.client_id.as_deref().ok_or_else(|| {
        ApiError::bad_request(format!("OIDC provider '{}' missing client_id.", rec.slug))
    })?;
    let eps = resolve_oidc_endpoints(state, rec).await?;

    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("client_id", cid.to_string()),
        ("redirect_uri", redirect_uri.to_string()),
    ];
    if let Some(ref enc_sec) = rec.client_secret_encrypted {
        let plain_sec = decrypt_secret(enc_sec, &state.config.key_encryption_key).map_err(|e| {
            ApiError::bad_request(format!("Failed to decrypt OIDC client secret: {e}"))
        })?;
        form.push(("client_secret", plain_sec));
    }
    if let Some(v) = code_verifier.filter(|s| !s.is_empty()) {
        form.push(("code_verifier", v.to_string()));
    }

    let tok_res = state
        .http_client
        .post(&eps.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("OIDC token exchange failed: {e}")))?;
    if !tok_res.status().is_success() {
        let status = tok_res.status();
        let err_txt = tok_res.text().await.unwrap_or_default();
        return Err(ApiError::bad_request(format!(
            "OIDC token endpoint returned HTTP {status}: {err_txt}"
        )));
    }
    let tok_json: Value = tok_res
        .json()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid OIDC token response JSON: {e}")))?;

    let mut merged_claims = Map::new();

    // 1. Cryptographically verify `id_token` against remote JWKS when present
    if let Some(id_token) = tok_json.get("id_token").and_then(Value::as_str) {
        let jwks_url = eps.jwks_uri.as_deref().ok_or_else(|| {
            ApiError::bad_request(format!(
                "OIDC provider '{}' returned id_token but has no jwks_uri configured.",
                rec.slug
            ))
        })?;
        let jwks_cache_key = format!("oidc_jwks:{}", rec.slug);
        let jwks_val: Value = if let Some(cached) = state.cache.get_json(&jwks_cache_key).await {
            cached
        } else {
            let fetched: Value = state
                .http_client
                .get(jwks_url)
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed to fetch OIDC JWKS: {e}")))?
                .json()
                .await
                .map_err(|e| ApiError::bad_request(format!("Invalid OIDC JWKS JSON: {e}")))?;
            state.cache.set_json(&jwks_cache_key, &fetched, 300).await;
            fetched
        };

        let verified_claims = verify_oidc_id_token(
            id_token,
            &jwks_val,
            eps.issuer.as_deref(),
            cid,
            expected_nonce,
        )
        .map_err(|e| ApiError::unauthorized(format!("OIDC id_token verification failed: {e}")))?;

        if let Some(obj) = verified_claims.as_object() {
            for (k, v) in obj {
                merged_claims.insert(k.clone(), v.clone());
            }
        }
    }

    // 2. Fetch `userinfo_endpoint` when access_token is present (fills missing profile/email claims)
    if let (Some(at), Some(ui_url)) = (
        tok_json.get("access_token").and_then(Value::as_str),
        eps.userinfo_endpoint.as_deref(),
    ) {
        if let Ok(resp) = state.http_client.get(ui_url).bearer_auth(at).send().await {
            if resp.status().is_success() {
                if let Ok(Value::Object(ui_map)) = resp.json::<Value>().await {
                    for (k, v) in ui_map {
                        merged_claims.entry(k).or_insert(v);
                    }
                }
            }
        }
    }

    let claims_val = Value::Object(merged_claims);
    let mapping = rec.attribute_mapping.as_object();
    let claim_str = |logical: &str, fallback_keys: &[&str]| -> Option<String> {
        if let Some(mapped_key) = mapping.and_then(|m| m.get(logical)).and_then(Value::as_str) {
            if let Some(val) = claims_val.get(mapped_key).and_then(Value::as_str) {
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
        for key in fallback_keys {
            if let Some(val) = claims_val.get(*key).and_then(Value::as_str) {
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
        None
    };

    let sub = claim_str("sub", &["sub", "id"]).ok_or_else(|| {
        ApiError::bad_request("OIDC provider response did not include a 'sub' claim.")
    })?;
    let email = claim_str("email", &["email", "preferred_username", "upn"]);
    let name = claim_str("name", &["name", "given_name", "preferred_username"]);
    let picture = claim_str("picture", &["picture", "avatar_url"]);

    Ok(json!({
        "provider": rec.slug,
        "provider_user_id": sub,
        "email": email,
        "name": name,
        "picture": picture,
    }))
}

pub(crate) async fn provision_and_issue(
    state: &Arc<AppState>,
    profile: Value,
    client_ip: &str,
) -> Result<(String, String, Value, bool), ApiError> {
    let email = profile
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("OAuth identity provider did not provide an email address.")
        })?;
    let provider = profile
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("oauth");
    let provider_uid = profile
        .get("provider_user_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let display_name = profile.get("name").and_then(Value::as_str);
    let avatar_url = profile.get("picture").and_then(Value::as_str);

    // 1. Resolve by normalized (provider, provider_user_id) in `user_identities` first
    let linked_user = if !provider_uid.is_empty() {
        if let Some(ident) = state
            .store
            .get_user_identity_by_provider(provider, provider_uid)
            .await?
        {
            state.get_user_cached(ident.user_id).await?
        } else {
            None
        }
    } else {
        None
    };

    // 2. Fallback to email matching (respecting OAUTH_AUTO_LINK_BY_EMAIL)
    let matched_existing = if let Some(u) = linked_user {
        Some(u)
    } else if let Some(by_email) = state.get_user_by_identifier_cached(&email).await? {
        if !state.config.oauth_auto_link_by_email {
            return Err(ApiError::custom(
                StatusCode::CONFLICT,
                "EMAIL_ALREADY_EXISTS",
                "Account Already Exists",
                "An account with this email already exists. Sign in first and link this provider under Account Identities.",
            ));
        }
        Some(by_email)
    } else {
        None
    };

    let (user, is_new) = if let Some(existing) = matched_existing {
        let mut meta = existing.metadata.as_object().cloned().unwrap_or_default();
        let mut providers_map = meta
            .get("oauth_providers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        providers_map.insert(provider.to_string(), json!(provider_uid));
        meta.insert("oauth_providers".into(), Value::Object(providers_map));
        if let Some(av) = avatar_url {
            meta.insert("avatar_url".into(), json!(av));
        }
        if let Some(dn) = display_name {
            meta.insert("name".into(), json!(dn));
        }
        let _ = state
            .store
            .update_user(
                existing.id,
                UpdateUserInput {
                    metadata: Some(Value::Object(meta)),
                    ..Default::default()
                },
            )
            .await;
        if !provider_uid.is_empty() {
            let _ = state
                .store
                .upsert_user_identity(
                    existing.id,
                    provider,
                    provider_uid,
                    Some(&email),
                    profile.clone(),
                )
                .await;
        }
        let _ = state.store.mark_user_email_verified(existing.id).await;
        state.cache.invalidate_user_cache(existing.id, true).await;
        let refreshed = state
            .get_user_cached(existing.id)
            .await?
            .unwrap_or(existing);
        (refreshed, false)
    } else {
        let mut rand_pw = [0u8; 32];
        OsRng.fill_bytes(&mut rand_pw);
        let hashed_pw = state
            .hash_password_blocking(URL_SAFE_NO_PAD.encode(rand_pw))
            .await?;
        let base_uname: String = email
            .split('@')
            .next()
            .unwrap_or("user")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let mut rand_hex = [0u8; 3];
        OsRng.fill_bytes(&mut rand_hex);
        let username = if base_uname.len() < 3
            || state
                .get_user_by_identifier_cached(&base_uname)
                .await?
                .is_some()
        {
            format!(
                "{}_{}",
                if base_uname.is_empty() {
                    "user"
                } else {
                    &base_uname
                },
                hex::encode(rand_hex)
            )
        } else {
            base_uname
        };

        let mut roles = vec!["viewer".to_string()];
        let mut meta = json!({
            "department": "General",
            "clearance": 1,
            "password_set": false,
            "name": display_name,
            "avatar_url": avatar_url,
            "oauth_providers": { provider: provider_uid },
        });

        // Invoke synchronous `oauth.provision` webhook hooks (can deny or enrich roles/metadata)
        if let Some(decision) = crate::webhooks::invoke_sync_oauth_provision(
            state,
            provider,
            json!({
                "email": &email,
                "username": &username,
                "name": &display_name,
                "avatar_url": &avatar_url,
                "provider_user_id": &provider_uid,
            }),
        )
        .await?
        {
            if let Some(enriched_roles) = decision.roles {
                roles = enriched_roles;
            }
            if let (Some(target), Some(Value::Object(extra))) =
                (meta.as_object_mut(), decision.metadata)
            {
                for (k, v) in extra {
                    target.insert(k, v);
                }
            }
        }

        let created = state
            .store
            .create_user(CreateUserInput {
                username,
                email: email.clone(),
                hashed_password: hashed_pw,
                is_active: true,
                roles,
                metadata: meta,
            })
            .await?;
        if !provider_uid.is_empty() {
            let _ = state
                .store
                .upsert_user_identity(
                    created.id,
                    provider,
                    provider_uid,
                    Some(&email),
                    profile.clone(),
                )
                .await;
        }
        let _ = state.store.mark_user_email_verified(created.id).await;
        state.cache.invalidate_user_cache(created.id, true).await;
        let created = state
            .store
            .get_user_by_id(created.id)
            .await?
            .unwrap_or(created);
        state.cache.cache_user(&created).await;
        crate::webhooks::emit_event(
            state,
            "user.created",
            json!({
                "user_id": created.id.to_string(),
                "username": created.username,
                "email": created.email,
                "roles": created.roles,
                "provider": provider,
            }),
        )
        .await;
        let _ = state
            .store
            .record_audit(NewAuditEvent {
                workspace_id: None,
                event_type: "USER_OAUTH_PROVISIONED".into(),
                severity: "INFO".into(),
                subject_id: Some(created.id.to_string()),
                action: Some("oauth_provision".into()),
                resource: Some(format!("oauth/{provider}")),
                reason: None,
                ip_address: Some(client_ip.to_string()),
                user_agent: None,
                metadata: json!({"provider": provider}),
            })
            .await;
        (created, true)
    };

    let uid_str = user.id.to_string();
    let mut claims = Map::new();
    claims.insert("roles".into(), json!(user.roles));
    let (at, rt) = {
        let jwt = state.jwt.read().await;
        (
            jwt.create_access_token(
                &uid_str,
                Some(claims.clone()),
                state.config.access_token_expire_minutes * 60,
            )?,
            jwt.create_refresh_token(
                &uid_str,
                Some(claims),
                state.config.refresh_token_expire_days * 86400,
                None,
            )?,
        )
    };
    let sid = state
        .cache
        .create_session(&uid_str, json!({"roles": user.roles}), 3600)
        .await;

    let payload = json!({
        "status": "SUCCESS",
        "is_new_user": is_new,
        "user_id": uid_str,
        "access_token": at,
        "refresh_token": rt,
        "session_id": sid,
        "user": user.to_public_json(),
    });
    Ok((at, rt, payload, is_new))
}

async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    Path(provider): Path<String>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let prov = provider.trim().to_lowercase();
    let saved = state
        .cache
        .consume_json(&format!("oauth_state:{}", q.state))
        .await
        .ok_or_else(|| ApiError::bad_request("Invalid or expired OAuth state parameter."))?;
    let redirect_uri = saved
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("");
    let verifier = saved.get("code_verifier").and_then(Value::as_str);
    let expected_nonce = saved.get("nonce").and_then(Value::as_str);
    let target_app = saved
        .get("target_app_url")
        .and_then(Value::as_str)
        .unwrap_or(&state.config.frontend_url);

    let profile = exchange_provider_code(
        &state,
        &prov,
        &q.code,
        redirect_uri,
        verifier,
        expected_nonce,
    )
    .await?;
    let client_ip = client_ip_from_headers(&headers);

    if saved.get("mode").and_then(Value::as_str) == Some("link") {
        let link_uid = saved
            .get("link_user_id")
            .and_then(Value::as_str)
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .ok_or_else(|| ApiError::bad_request("Invalid account-link OAuth state."))?;
        let user = state
            .store
            .get_user_by_id(link_uid)
            .await?
            .ok_or_else(|| ApiError::not_found("Target user for account linking not found."))?;
        crate::routes::identities::link_provider_profile(&state, &user, profile, &client_ip)
            .await?;

        let redirect_target = format!(
            "{}/auth/callback?provider={}&linked=true",
            target_app.trim_end_matches('/'),
            prov,
        );
        let mut resp = StatusCode::FOUND.into_response();
        if let Ok(loc) = HeaderValue::from_str(&redirect_target) {
            resp.headers_mut().insert(header::LOCATION, loc);
        }
        return Ok(resp);
    }

    let (at, rt, _, is_new) = provision_and_issue(&state, profile, &client_ip).await?;

    let redirect_target = format!(
        "{}/auth/callback?provider={}&is_new_user={}",
        target_app.trim_end_matches('/'),
        prov,
        is_new
    );
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(loc) = HeaderValue::from_str(&redirect_target) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    append_auth_cookies(resp.headers_mut(), &state.config, &headers, &at, Some(&rt));
    Ok(resp)
}

async fn oauth_exchange(
    State(state): State<Arc<AppState>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<ExchangeRequest>,
) -> Result<Response, ApiError> {
    let prov = provider.trim().to_lowercase();
    let redirect_uri = req.redirect_uri.unwrap_or_else(|| {
        format!(
            "{}/api/v1/auth/oauth/{prov}/callback",
            state.config.public_issuer_url.trim_end_matches('/')
        )
    });
    let profile = exchange_provider_code(
        &state,
        &prov,
        &req.code,
        &redirect_uri,
        req.code_verifier.as_deref(),
        None,
    )
    .await?;
    let client_ip = client_ip_from_headers(&headers);
    let (at, rt, payload, _) = provision_and_issue(&state, profile, &client_ip).await?;

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    append_auth_cookies(resp.headers_mut(), &state.config, &headers, &at, Some(&rt));
    Ok(resp)
}
