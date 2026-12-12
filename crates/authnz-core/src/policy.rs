use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::error::{AuthNZError, Result};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RoleDefinition {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyDocument {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub role_hierarchy: HashMap<String, i64>,
    #[serde(default)]
    pub roles: HashMap<String, RoleDefinition>,
    #[serde(default)]
    pub abac_rules: Vec<Value>,
}

#[derive(Debug, Clone)]
pub struct DeclarativePolicyEngine {
    role_hierarchy: HashMap<String, i64>,
    role_permissions: HashMap<String, HashSet<String>>,
    abac_rules: Vec<Value>,
    policy_hash: String,
}

impl Default for DeclarativePolicyEngine {
    fn default() -> Self {
        Self::built_in_defaults()
    }
}

impl DeclarativePolicyEngine {
    /// Load policy rules from a JSON string (same format as `policies/rules.json`).
    pub fn from_json_str(content: &str) -> Result<Self> {
        let doc: PolicyDocument = serde_json::from_str(content)
            .map_err(|e| AuthNZError::Policy(format!("Failed to parse policy JSON: {e}")))?;

        let mut role_hierarchy = default_role_hierarchy();
        if !doc.role_hierarchy.is_empty() {
            role_hierarchy = doc
                .role_hierarchy
                .into_iter()
                .map(|(k, v)| (k.trim().to_lowercase(), v))
                .collect();
        }
        for (role, level) in &role_hierarchy {
            if role.is_empty() {
                return Err(AuthNZError::Policy(
                    "Policy role_hierarchy contains an empty role name.".into(),
                ));
            }
            if *level <= 0 {
                return Err(AuthNZError::Policy(format!(
                    "Policy role_hierarchy level for '{role}' must be > 0 (got {level})."
                )));
            }
        }

        let mut role_permissions = HashMap::new();
        for (name, def) in doc.roles {
            let norm = name.trim().to_lowercase();
            if !role_hierarchy.contains_key(&norm) {
                return Err(AuthNZError::Policy(format!(
                    "Policy defines permissions for unknown role '{name}' not present in role_hierarchy."
                )));
            }
            let perms: HashSet<String> = def.permissions.into_iter().collect();
            role_permissions.insert(norm, perms);
        }

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let policy_hash = hex::encode(hasher.finalize())[..16].to_string();

        Ok(Self {
            role_hierarchy,
            role_permissions,
            abac_rules: doc.abac_rules,
            policy_hash,
        })
    }

    pub fn built_in_defaults() -> Self {
        let mut role_permissions = HashMap::new();
        role_permissions.insert("superadmin".into(), HashSet::from(["*".into()]));
        role_permissions.insert(
            "admin".into(),
            [
                "workspaces:read",
                "workspaces:update",
                "workspaces:delete",
                "workspaces:invite",
                "workspaces:manage_members",
                "workspaces:audit_logs",
                "tasks:create",
                "tasks:read",
                "tasks:update",
                "tasks:delete",
                "team:invite",
                "team:manage",
                "documents:read",
                "documents:write",
                "documents:delete",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
        role_permissions.insert(
            "developer".into(),
            [
                "code:read",
                "code:write",
                "code:commit",
                "workspaces:read",
                "tasks:create",
                "tasks:read",
                "tasks:update",
                "documents:read",
                "documents:write",
                "reports:read",
                "team:read",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
        role_permissions.insert(
            "editor".into(),
            [
                "workspaces:read",
                "tasks:create",
                "tasks:read",
                "tasks:update",
                "documents:read",
                "documents:write",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        );
        role_permissions.insert(
            "viewer".into(),
            ["workspaces:read", "tasks:read", "documents:read"]
                .into_iter()
                .map(String::from)
                .collect(),
        );

        Self {
            role_hierarchy: default_role_hierarchy(),
            role_permissions,
            abac_rules: Vec::new(),
            policy_hash: "built-in-defaults".into(),
        }
    }

    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }

    pub fn role_hierarchy(&self) -> &HashMap<String, i64> {
        &self.role_hierarchy
    }

    pub fn abac_rules(&self) -> &[Value] {
        &self.abac_rules
    }

    pub fn defined_roles(&self) -> Vec<String> {
        self.role_permissions.keys().cloned().collect()
    }

    /// Evaluate role hierarchy comparison (`caller_level >= required_level`).
    /// Fails closed: unknown `required_role` or unknown `caller_role` always returns `false`.
    pub fn has_role(&self, caller_role: &str, required_role: &str) -> bool {
        let Some(&r_level) = self
            .role_hierarchy
            .get(&required_role.trim().to_lowercase())
        else {
            return false;
        };
        let Some(&c_level) = self.role_hierarchy.get(&caller_role.trim().to_lowercase()) else {
            return false;
        };
        c_level >= r_level
    }

    /// Expand all permissions granted by a list of role names (sorted & deduplicated).
    pub fn permissions_for_roles<S: AsRef<str>>(&self, caller_roles: &[S]) -> Vec<String> {
        let mut out: HashSet<String> = HashSet::new();
        for role in caller_roles {
            if let Some(perms) = self.role_permissions.get(&role.as_ref().to_lowercase()) {
                for perm in perms {
                    out.insert(perm.clone());
                }
            }
        }
        let mut list: Vec<String> = out.into_iter().collect();
        list.sort();
        list
    }

    /// Evaluate if any caller role grants `required_permission` (supporting `*` and `<domain>:*`).
    pub fn has_permission<S: AsRef<str>>(
        &self,
        caller_roles: &[S],
        required_permission: &str,
    ) -> bool {
        let req_perm = required_permission.to_lowercase();
        let domain_wildcard = req_perm
            .split_once(':')
            .map(|(domain, _)| format!("{domain}:*"));

        for role in caller_roles {
            if let Some(perms) = self.role_permissions.get(&role.as_ref().to_lowercase()) {
                if perms.contains("*") || perms.contains(&req_perm) {
                    return true;
                }
                if let Some(ref dw) = domain_wildcard {
                    if perms.contains(dw) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluate declarative ABAC rules matching Python `DeclarativePolicyEngine.evaluate_abac`.
    pub fn evaluate_abac(
        &self,
        subject: &Value,
        action: &str,
        resource_type: &str,
        resource_attributes: &Value,
    ) -> bool {
        let mut roles: Vec<String> = subject
            .get("roles")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        if let Some(single_role) = subject.get("role").and_then(Value::as_str) {
            let lower = single_role.to_lowercase();
            if !roles.contains(&lower) {
                roles.push(lower);
            }
        }

        if roles.iter().any(|r| r == "superadmin" || r == "admin")
            || subject
                .get("is_superadmin")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return true;
        }

        let sub_id = subject
            .get("id")
            .or_else(|| subject.get("user_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let sub_email = subject
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let sub_clearance = subject
            .get("clearance")
            .and_then(Value::as_i64)
            .or_else(|| {
                subject
                    .get("metadata")
                    .and_then(|m| m.get("clearance"))
                    .and_then(Value::as_i64)
            })
            .unwrap_or(1);
        let sub_department = subject
            .get("department")
            .and_then(Value::as_str)
            .or_else(|| {
                subject
                    .get("metadata")
                    .and_then(|m| m.get("department"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("General");

        let res_owner = resource_attributes
            .get("owner_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let res_created_by = resource_attributes
            .get("created_by")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let res_public = resource_attributes
            .get("is_public")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let res_clearance = resource_attributes
            .get("required_clearance")
            .and_then(Value::as_i64);
        let res_dept = resource_attributes
            .get("department")
            .and_then(Value::as_str);

        // 1. Ownership rule
        if !res_owner.is_empty() && res_owner == sub_id {
            return true;
        }

        // 2. Public resource rule
        if res_public && matches!(action, "read" | "view") {
            return true;
        }

        // 3. Clearance & department rule
        if res_clearance.is_some() || res_dept.is_some() {
            if let Some(dept) = res_dept {
                if dept.eq_ignore_ascii_case(sub_department) {
                    let req_clear = res_clearance.unwrap_or(1);
                    if sub_clearance >= req_clear {
                        return true;
                    }
                }
            }
        }

        // 4. Task creator rule
        resource_type == "tasks"
            && !res_created_by.is_empty()
            && res_created_by == sub_email
            && roles.iter().any(|r| self.has_role(r, "editor"))
    }

    /// Evaluate combined RBAC + ABAC access check.
    pub fn evaluate_access(
        &self,
        subject: &Value,
        action: &str,
        resource_type: &str,
        resource_attributes: &Value,
    ) -> bool {
        let roles: Vec<String> = subject
            .get("roles")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        if self.has_permission(&roles, &format!("{resource_type}:{action}")) {
            return true;
        }

        self.evaluate_abac(subject, action, resource_type, resource_attributes)
    }
}

/// Deterministic Redis policy decision cache key matching Python `DistributedPolicyManager._cache_key`.
pub fn policy_cache_key(
    subject_id: &str,
    action: &str,
    resource: &str,
    scope: Option<&str>,
) -> String {
    let scope_val = scope.unwrap_or("global");
    let raw = format!("{subject_id}:{scope_val}:{action}:{resource}");
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("authnz:perm_cache:{}", &digest[..16])
}

fn default_role_hierarchy() -> HashMap<String, i64> {
    HashMap::from([
        ("superadmin".into(), 5),
        ("admin".into(), 4),
        ("developer".into(), 3),
        ("editor".into(), 2),
        ("viewer".into(), 1),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_role_fails_closed_for_unknown_roles() {
        let engine = DeclarativePolicyEngine::built_in_defaults();
        assert!(engine.has_role("admin", "editor"));
        assert!(engine.has_role("ADMIN", "viewer"));
        assert!(!engine.has_role("viewer", "admin"));

        // Unknown required role MUST be denied even for superadmin
        assert!(!engine.has_role("superadmin", "admn"));
        assert!(!engine.has_role("viewer", ""));
        // Unknown caller role MUST be denied even for lowest role
        assert!(!engine.has_role("guest", "viewer"));
        assert!(!engine.has_role("unknown", "unknown"));
    }

    #[test]
    fn from_json_str_validates_role_hierarchy_and_defined_roles() {
        let bad_level = r#"{"role_hierarchy":{"viewer":0},"roles":{}}"#;
        assert!(DeclarativePolicyEngine::from_json_str(bad_level).is_err());

        let unknown_role_perm =
            r#"{"role_hierarchy":{"viewer":1},"roles":{"admn":{"permissions":["*"]}}}"#;
        assert!(DeclarativePolicyEngine::from_json_str(unknown_role_perm).is_err());

        let valid =
            r#"{"role_hierarchy":{"viewer":1},"roles":{"viewer":{"permissions":["tasks:read"]}}}"#;
        assert!(DeclarativePolicyEngine::from_json_str(valid).is_ok());
    }
}
