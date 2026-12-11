//! Embedded Pure-Rust OPA Rego v1 Policy Engine (`regorus`)
//!
//! Evaluates standard OPA Rego policies (such as `policies/authnz.rego`) in-process
//! in microseconds with zero external Go OPA sidecar, supporting hot-reload and
//! ad-hoc sandbox simulation.

use std::collections::{HashMap, HashSet};

use authnz_core::{AuthNZError, DeclarativePolicyEngine, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Compiled, thread-safe in-process Rego v1 engine template.
#[derive(Clone)]
pub struct EmbeddedRegoEngine {
    template: regorus::Engine,
    policy_path: String,
    query: String,
    policy_hash: String,
}

/// Snapshot metadata exposed by `GET /admin/policies` and `/health`.
#[derive(Debug, Clone)]
pub struct RegoStatus {
    pub enabled: bool,
    pub loaded: bool,
    pub policy_path: String,
    pub query: String,
    pub policy_hash: Option<String>,
    pub load_error: Option<String>,
}

impl EmbeddedRegoEngine {
    /// Compile and validate a Rego policy from source text.
    pub fn from_source(policy_path: &str, source: &str, query: &str) -> Result<Self> {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy(policy_path.to_string(), source.to_string())
            .map_err(|e| AuthNZError::Policy(format!("Failed to compile Rego policy: {e}")))?;

        let mut hasher = Sha256::new();
        hasher.update(source.as_bytes());
        let policy_hash = hex::encode(hasher.finalize())[..16].to_string();

        // Dry-run compile check against an empty object so malformed queries fail eagerly.
        let mut probe = engine.clone();
        probe.set_input(regorus::Value::new_object());
        probe.eval_rule(query.to_string()).map_err(|e| {
            AuthNZError::Policy(format!("Rego query '{query}' validation failed: {e}"))
        })?;

        Ok(Self {
            template: engine,
            policy_path: policy_path.to_string(),
            query: query.to_string(),
            policy_hash,
        })
    }

    /// Load and compile a `.rego` file from disk.
    pub fn from_file(policy_path: &str, query: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(policy_path).map_err(|e| {
            AuthNZError::Policy(format!("Failed to read Rego policy '{policy_path}': {e}"))
        })?;
        Self::from_source(policy_path, &raw, query)
    }

    pub fn policy_path(&self) -> &str {
        &self.policy_path
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }

    /// Evaluate the compiled Rego policy against a JSON input document.
    pub fn evaluate(&self, input: &Value) -> Result<bool> {
        let mut eng = self.template.clone();
        let raw = serde_json::to_string(input)
            .map_err(|e| AuthNZError::Policy(format!("Failed to serialize Rego input: {e}")))?;
        let rego_input = regorus::Value::from_json_str(&raw)
            .map_err(|e| AuthNZError::Policy(format!("Failed to convert Rego input: {e}")))?;
        eng.set_input(rego_input);

        let result = eng
            .eval_rule(self.query.clone())
            .map_err(|e| AuthNZError::Policy(format!("Rego evaluation error: {e}")))?;
        Ok(matches!(result, regorus::Value::Bool(true)))
    }

    /// Compile and evaluate an ad-hoc Rego snippet without mutating live policy state.
    pub fn evaluate_ad_hoc(source: &str, query: &str, input: &Value) -> Result<bool> {
        let temp = Self::from_source("sandbox.rego", source, query)?;
        temp.evaluate(input)
    }
}

/// Construct a unified OPA/Rego input document compatible with BOTH `policies/authnz.rego`
/// (`input.user.*`, `input.permission`, `input.resource.owner_id`, etc.) AND generic
/// `input.subject` / `input.resource.attributes` / `input.context` policies.
pub fn build_rego_input(
    declarative: &DeclarativePolicyEngine,
    subject: &Value,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    resource_attributes: &Value,
    context: &Value,
) -> Value {
    let mut user_obj = subject.as_object().cloned().unwrap_or_default();

    let mut roles: Vec<String> = user_obj
        .get("roles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    if let Some(single) = user_obj.get("role").and_then(Value::as_str) {
        let lower = single.to_lowercase();
        if !roles.contains(&lower) {
            roles.push(lower);
        }
    }
    if let Some(ws_role) = context
        .get("workspace_role")
        .or_else(|| user_obj.get("workspace_role"))
        .and_then(Value::as_str)
    {
        let lower = ws_role.to_lowercase();
        if !roles.contains(&lower) {
            roles.push(lower);
        }
    }

    let is_super = user_obj
        .get("is_superadmin")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || roles.iter().any(|r| r == "superadmin");
    user_obj.insert("roles".into(), json!(roles));
    user_obj.insert("is_superadmin".into(), json!(is_super));

    // Merge explicit subject permissions with role-expanded permissions from rules.json.
    let mut perms_set: HashSet<String> = declarative
        .permissions_for_roles(&roles)
        .into_iter()
        .collect();
    if let Some(existing_perms) = user_obj.get("permissions").and_then(Value::as_array) {
        for p in existing_perms.iter().filter_map(Value::as_str) {
            perms_set.insert(p.to_string());
        }
    }
    let mut perms: Vec<String> = perms_set.into_iter().collect();
    perms.sort();
    user_obj.insert("permissions".into(), json!(perms));

    // Ensure `workspace_role` is populated (from context, subject, or highest-ranked global role).
    if !user_obj
        .get("workspace_role")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        let hierarchy: &HashMap<String, i64> = declarative.role_hierarchy();
        let best_role = context
            .get("workspace_role")
            .and_then(Value::as_str)
            .map(str::to_lowercase)
            .or_else(|| {
                roles
                    .iter()
                    .max_by_key(|r| hierarchy.get(r.as_str()).copied().unwrap_or(0))
                    .cloned()
            });
        if let Some(role) = best_role {
            user_obj.insert("workspace_role".into(), json!(role));
        }
    }

    // Build `resource` with both flattened attributes and nested `attributes` map.
    let mut resource_obj = Map::new();
    if let Some(attrs) = resource_attributes.as_object() {
        for (k, v) in attrs {
            resource_obj.insert(k.clone(), v.clone());
        }
    }
    resource_obj.insert("type".into(), json!(resource_type));
    resource_obj.insert("id".into(), json!(resource_id));
    resource_obj.insert("attributes".into(), resource_attributes.clone());

    let permission = format!("{}:{}", resource_type.to_lowercase(), action.to_lowercase());

    let mut input = Map::new();
    input.insert("subject".into(), subject.clone());
    input.insert("user".into(), Value::Object(user_obj));
    input.insert("action".into(), json!(action));
    input.insert("permission".into(), json!(permission));
    input.insert("resource".into(), Value::Object(resource_obj));
    input.insert("context".into(), context.clone());

    if let Some(req_role) = context.get("required_role").and_then(Value::as_str) {
        input.insert("required_role".into(), json!(req_role));
    }

    Value::Object(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_repo_authnz_rego_rbac_and_abac_rules() {
        let rego_src = include_str!("../../../policies/authnz.rego");
        let rules_src = include_str!("../../../policies/rules.json");
        let declarative = DeclarativePolicyEngine::from_json_str(rules_src).unwrap();
        let engine =
            EmbeddedRegoEngine::from_source("policies/authnz.rego", rego_src, "data.authnz.allow")
                .expect("compile repo authnz.rego");

        // 1. Superadmin bypass
        let super_in = build_rego_input(
            &declarative,
            &json!({"id": "u-super", "roles": ["superadmin"]}),
            "purge",
            "billing",
            "b-1",
            &json!({}),
            &json!({}),
        );
        assert!(engine.evaluate(&super_in).unwrap());

        // 2. Viewer can read tasks, cannot delete workspaces
        let viewer_read = build_rego_input(
            &declarative,
            &json!({"id": "u-view", "roles": ["viewer"]}),
            "read",
            "tasks",
            "t-1",
            &json!({}),
            &json!({}),
        );
        assert!(engine.evaluate(&viewer_read).unwrap());

        let viewer_delete_ws = build_rego_input(
            &declarative,
            &json!({"id": "u-view", "roles": ["viewer"]}),
            "delete",
            "workspaces",
            "ws-1",
            &json!({}),
            &json!({}),
        );
        assert!(!engine.evaluate(&viewer_delete_ws).unwrap());

        // 3. ABAC: Document ownership & clearance + department matching
        let own_doc = build_rego_input(
            &declarative,
            &json!({"id": "u-42", "roles": []}),
            "read",
            "documents",
            "doc-1",
            &json!({"owner_id": "u-42"}),
            &json!({}),
        );
        assert!(engine.evaluate(&own_doc).unwrap());

        let clearance_ok = build_rego_input(
            &declarative,
            &json!({"id": "u-43", "roles": [], "clearance": 3, "department": "Security"}),
            "read",
            "documents",
            "doc-2",
            &json!({"required_clearance": 2, "department": "Security"}),
            &json!({}),
        );
        assert!(engine.evaluate(&clearance_ok).unwrap());

        let clearance_deny = build_rego_input(
            &declarative,
            &json!({"id": "u-43", "roles": [], "clearance": 1, "department": "Security"}),
            "read",
            "documents",
            "doc-2",
            &json!({"required_clearance": 3, "department": "Security"}),
            &json!({}),
        );
        assert!(!engine.evaluate(&clearance_deny).unwrap());

        // 4. ABAC: Editor deleting own task
        let task_del_own = build_rego_input(
            &declarative,
            &json!({"id": "u-ed", "email": "ed@example.com", "roles": ["editor"]}),
            "delete",
            "tasks",
            "t-9",
            &json!({"created_by": "ed@example.com"}),
            &json!({}),
        );
        assert!(engine.evaluate(&task_del_own).unwrap());

        let task_del_other = build_rego_input(
            &declarative,
            &json!({"id": "u-ed", "email": "ed@example.com", "roles": ["editor"]}),
            "delete",
            "tasks",
            "t-9",
            &json!({"created_by": "someone-else@example.com"}),
            &json!({}),
        );
        assert!(!engine.evaluate(&task_del_other).unwrap());

        // 5. Ad-hoc custom Rego policy evaluation
        let custom_rego = r#"
package custom
import rego.v1
default allow := false
allow if {
    input.action == "deploy"
    input.user.department == "Platform"
}
"#;
        let deploy_ok = build_rego_input(
            &declarative,
            &json!({"id": "u-ops", "roles": ["viewer"], "department": "Platform"}),
            "deploy",
            "releases",
            "r-1",
            &json!({}),
            &json!({}),
        );
        assert!(
            EmbeddedRegoEngine::evaluate_ad_hoc(custom_rego, "data.custom.allow", &deploy_ok)
                .unwrap()
        );
    }
}
