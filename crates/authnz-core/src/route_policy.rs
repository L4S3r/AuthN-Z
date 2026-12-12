//! Route-to-permission policy matcher for `GET /authz/forward` (`policies/routes.yaml`).
//! Zero external YAML dependencies: parses clean declarative YAML route lists directly.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRule {
    /// HTTP method (`GET`, `POST`, `*`, etc.)
    pub method: String,
    /// Path pattern supporting trailing `/*`, exact paths, or single-segment `*` wildcards.
    pub path: String,
    /// Required permission (e.g. `tasks:create`, `admin:*`) if authenticated.
    pub permission: Option<String>,
    /// Required minimum role (e.g. `admin`, `developer`) if authenticated.
    pub role: Option<String>,
    /// When `true`, anonymous requests are allowed through `GET /authz/forward`.
    pub public: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RoutePolicySet {
    pub rules: Vec<RouteRule>,
}

impl RoutePolicySet {
    /// Parse a `policies/routes.yaml` file (or JSON array/object).
    /// Supports standard YAML structure:
    /// ```yaml
    /// routes:
    ///   - method: GET
    ///     path: /public/*
    ///     public: true
    ///   - method: POST
    ///     path: /api/tasks
    ///     permission: tasks:create
    /// ```
    pub fn parse(content: &str) -> Self {
        let trimmed = content.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(rules) = serde_json::from_str::<Vec<RouteRule>>(trimmed) {
                return Self { rules };
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(arr) = val.get("routes") {
                    if let Ok(rules) = serde_json::from_value::<Vec<RouteRule>>(arr.clone()) {
                        return Self { rules };
                    }
                }
            }
        }

        let mut rules = Vec::new();
        let mut current: Option<RouteRule> = None;

        for raw_line in content.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() || line == "routes:" {
                continue;
            }
            if let Some(rest) = line.strip_prefix('-') {
                if let Some(rule) = current.take() {
                    rules.push(rule);
                }
                let mut rule = RouteRule {
                    method: "*".into(),
                    path: "/".into(),
                    permission: None,
                    role: None,
                    public: false,
                };
                apply_kv(&mut rule, rest.trim());
                current = Some(rule);
            } else if let Some(ref mut rule) = current {
                apply_kv(rule, line);
            }
        }
        if let Some(rule) = current.take() {
            rules.push(rule);
        }

        Self { rules }
    }

    /// Find the first route rule matching the HTTP method and request URI path.
    pub fn match_route(&self, method: &str, uri: &str) -> Option<&RouteRule> {
        let path_only = uri.split('?').next().unwrap_or(uri);
        self.rules.iter().find(|r| {
            let method_ok = r.method == "*" || r.method.eq_ignore_ascii_case(method);
            method_ok && path_matches(&r.path, path_only)
        })
    }

    /// Validate that every route rule's `role` references a known role in the active role hierarchy.
    pub fn validate_roles(
        &self,
        role_hierarchy: &std::collections::HashMap<String, i64>,
    ) -> crate::Result<()> {
        for rule in &self.rules {
            if let Some(ref role) = rule.role {
                let norm = role.trim().to_lowercase();
                if !role_hierarchy.contains_key(&norm) {
                    return Err(crate::AuthNZError::Policy(format!(
                        "Route policy '{} {}' references unknown role '{role}'.",
                        rule.method, rule.path
                    )));
                }
            }
        }
        Ok(())
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote(val: &str) -> String {
    let v = val.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        return v[1..v.len() - 1].to_string();
    }
    v.to_string()
}

fn apply_kv(rule: &mut RouteRule, pair: &str) {
    let Some((k, v)) = pair.split_once(':') else {
        return;
    };
    let key = k.trim();
    let val = unquote(v);
    match key {
        "method" => rule.method = val.to_uppercase(),
        "path" => rule.path = val,
        "permission" => {
            if !val.is_empty() && val != "null" {
                rule.permission = Some(val);
            }
        }
        "role" => {
            if !val.is_empty() && val != "null" {
                rule.role = Some(val);
            }
        }
        "public" => {
            rule.public = matches!(val.to_lowercase().as_str(), "true" | "yes" | "1");
        }
        _ => {}
    }
}

fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" || pattern == "/*" || pattern == "/**" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    let pat_segs: Vec<&str> = pattern.trim_matches('/').split('/').collect();
    let path_segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    if pat_segs.len() != path_segs.len() {
        return false;
    }
    pat_segs.iter().zip(path_segs.iter()).all(|(p, s)| {
        *p == "*" || p.starts_with(':') || (p.starts_with('{') && p.ends_with('}')) || p == s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_matches_routes() {
        let yaml = r#"
# Forward-auth route authorization policy
routes:
  - method: GET
    path: /public/*
    public: true
  - method: POST
    path: /api/tasks
    permission: tasks:create
  - method: DELETE
    path: /api/admin/*
    role: admin
  - method: GET
    path: /api/docs/{id}
    permission: documents:read
"#;
        let set = RoutePolicySet::parse(yaml);
        assert_eq!(set.rules.len(), 4);

        let r1 = set.match_route("GET", "/public/logo.png?v=2").unwrap();
        assert!(r1.public);

        let r2 = set.match_route("post", "/api/tasks").unwrap();
        assert_eq!(r2.permission.as_deref(), Some("tasks:create"));

        let r3 = set.match_route("DELETE", "/api/admin/users/123").unwrap();
        assert_eq!(r3.role.as_deref(), Some("admin"));

        let r4 = set.match_route("GET", "/api/docs/doc-42").unwrap();
        assert_eq!(r4.permission.as_deref(), Some("documents:read"));

        assert!(set.match_route("GET", "/api/unknown").is_none());
    }

    #[test]
    fn validates_route_roles_against_hierarchy() {
        let engine = crate::DeclarativePolicyEngine::built_in_defaults();
        let valid = RoutePolicySet::parse(
            "routes:\n  - method: GET\n    path: /api/admin/*\n    role: admin\n",
        );
        assert!(valid.validate_roles(engine.role_hierarchy()).is_ok());

        let typo = RoutePolicySet::parse(
            "routes:\n  - method: GET\n    path: /api/admin/*\n    role: admn\n",
        );
        assert!(typo.validate_roles(engine.role_hierarchy()).is_err());
    }
}
