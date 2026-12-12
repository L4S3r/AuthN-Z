use authnz_core::{DeclarativePolicyEngine, RoutePolicySet};
use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    extractors::AuthPrincipal,
    http_error::{ApiError, ValidatedJson},
    rego::{build_rego_input, EmbeddedRegoEngine},
    AppState,
};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/policies", get(inspect_policies))
        .route("/admin/policies/reload", post(reload_policies))
        .route("/admin/policies/simulate", post(simulate_policy))
}

#[derive(Debug, Deserialize)]
struct PolicySimulateRequest {
    subject_id: Option<String>,
    subject: Option<Value>,
    action: String,
    resource_type: String,
    #[serde(default = "default_res_id")]
    resource_id: String,
    #[serde(default = "default_empty_obj")]
    resource_attributes: Value,
    #[serde(default = "default_empty_obj")]
    context: Value,
    /// Optional ad-hoc Rego v1 policy source evaluated in a sandbox without mutating live policies.
    #[serde(default)]
    rego_override: Option<String>,
    /// Optional Rego query path used with `rego_override` (defaults to configured `REGO_QUERY`).
    #[serde(default)]
    rego_query: Option<String>,
}

fn default_res_id() -> String {
    "sample_res_id".to_string()
}
fn default_empty_obj() -> Value {
    json!({})
}

async fn inspect_policies(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "admin").await {
        return Err(ApiError::forbidden(
            "Access denied: Admin or Superadmin role required to inspect policies.",
        ));
    }

    let engine = state.policy_engine.read().await;
    let rego = state.rego_status().await;
    Ok(Json(json!({
        "status": "SUCCESS",
        "policy_file": state.config.policy_file_path,
        "policy_hash": engine.policy_hash(),
        "role_hierarchy": engine.role_hierarchy(),
        "defined_roles": engine.defined_roles(),
        "abac_rules_count": engine.abac_rules().len(),
        "abac_rules": engine.abac_rules(),
        "rego_engine": {
            "enabled": rego.enabled,
            "loaded": rego.loaded,
            "policy_path": rego.policy_path,
            "query": rego.query,
            "policy_hash": rego.policy_hash,
            "load_error": rego.load_error,
        },
        "opa_integration": {
            "enabled": state.config.opa_enabled,
            "endpoint_url": state.config.opa_url,
            "circuit_breaker_open": state.opa_breaker.is_open(),
            "consecutive_failures": state.opa_breaker.consecutive_failures(),
        },
    })))
}

async fn reload_policies(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "admin").await {
        return Err(ApiError::forbidden(
            "Access denied: Admin or Superadmin role required to reload policies.",
        ));
    }

    let (new_engine, loaded_from_disk) =
        match std::fs::read_to_string(&state.config.policy_file_path) {
            Ok(raw) => match DeclarativePolicyEngine::from_json_str(&raw) {
                Ok(eng) => (eng, true),
                Err(e) => {
                    return Err(ApiError::bad_request(format!(
                        "Failed to validate policy file '{}': {e}",
                        state.config.policy_file_path
                    )));
                }
            },
            Err(_) => (DeclarativePolicyEngine::built_in_defaults(), false),
        };

    let new_route_policies =
        if let Ok(raw_routes) = std::fs::read_to_string(&state.config.route_policy_file_path) {
            let parsed = RoutePolicySet::parse(&raw_routes);
            parsed
                .validate_roles(new_engine.role_hierarchy())
                .map_err(|e| {
                    ApiError::bad_request(format!(
                        "Failed to validate route policy file '{}': {e}",
                        state.config.route_policy_file_path
                    ))
                })?;
            Some(parsed)
        } else {
            None
        };

    let policy_hash = new_engine.policy_hash().to_string();
    let abac_count = new_engine.abac_rules().len();
    *state.policy_engine.write().await = new_engine;

    if let Some(rp) = new_route_policies {
        *state.route_policies.write().await = rp;
    }
    let rego_status = state.reload_rego_policy().await;
    state.cache.invalidate_policy_cache().await;

    Ok(Json(json!({
        "status": if loaded_from_disk { "SUCCESS" } else { "FALLBACK_LOADED" },
        "message": "Policy definitions (JSON, embedded Rego, and route policies) reloaded and distributed caches evicted.",
        "policy_hash": policy_hash,
        "abac_rules_count": abac_count,
        "rego_engine": {
            "enabled": rego_status.enabled,
            "loaded": rego_status.loaded,
            "policy_path": rego_status.policy_path,
            "query": rego_status.query,
            "policy_hash": rego_status.policy_hash,
            "load_error": rego_status.load_error,
        },
    })))
}

async fn simulate_policy(
    State(state): State<Arc<AppState>>,
    principal: AuthPrincipal,
    ValidatedJson(req): ValidatedJson<PolicySimulateRequest>,
) -> Result<Json<Value>, ApiError> {
    if !state.has_global_role(&principal.user, "admin").await {
        return Err(ApiError::forbidden(
            "Access denied: Admin or Superadmin role required to simulate policies.",
        ));
    }

    let subject = if let Some(s) = req.subject {
        s
    } else if let Some(ref sid) = req.subject_id {
        if let Ok(uid) = Uuid::parse_str(sid) {
            if let Some(u) = state.get_user_cached(uid).await? {
                json!({
                    "id": u.id.to_string(),
                    "username": u.username,
                    "email": u.email,
                    "roles": u.roles,
                    "clearance": u.metadata.get("clearance").and_then(Value::as_i64).unwrap_or(1),
                    "department": u.metadata.get("department").and_then(Value::as_str).unwrap_or("General"),
                    "is_superadmin": u.roles.iter().any(|r| r.eq_ignore_ascii_case("superadmin")),
                })
            } else {
                default_simulated_subject(Some(sid))
            }
        } else {
            default_simulated_subject(Some(sid))
        }
    } else {
        default_simulated_subject(None)
    };

    let (allowed, engine_used) = if let Some(ref rego_src) = req.rego_override {
        if !state.has_global_role(&principal.user, "superadmin").await {
            return Err(ApiError::forbidden(
                "Superadmin role required to evaluate ad-hoc Rego policy overrides.",
            ));
        }
        let query = req
            .rego_query
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&state.config.rego_query);
        let declarative = state.policy_engine.read().await;
        let rego_input = build_rego_input(
            &declarative,
            &subject,
            &req.action,
            &req.resource_type,
            &req.resource_id,
            &req.resource_attributes,
            &req.context,
        );
        let decision = EmbeddedRegoEngine::evaluate_ad_hoc(rego_src, query, &rego_input)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        (decision, "embedded_rego_sandbox")
    } else {
        state
            .evaluate_policy_detailed(
                &subject,
                &req.action,
                &req.resource_type,
                &req.resource_id,
                &req.resource_attributes,
                &req.context,
                false,
            )
            .await
    };

    let mut res_obj = req
        .resource_attributes
        .as_object()
        .cloned()
        .unwrap_or_default();
    res_obj.insert("type".into(), json!(req.resource_type));
    res_obj.insert("id".into(), json!(req.resource_id));

    Ok(Json(json!({
        "status": "SUCCESS",
        "allowed": allowed,
        "engine": engine_used,
        "evaluation_input": {
            "subject": subject,
            "action": req.action,
            "resource": Value::Object(res_obj),
            "context": req.context,
        },
    })))
}

fn default_simulated_subject(id: Option<&str>) -> Value {
    json!({
        "id": id.unwrap_or("simulated_user"),
        "username": "simulated_user",
        "email": "simulated@example.com",
        "roles": ["viewer"],
        "clearance": 1,
        "department": "General",
        "is_superadmin": false,
    })
}
