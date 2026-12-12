use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Default)]
struct MetricState {
    auth_attempts: HashMap<(String, String), u64>,
    token_validations: HashMap<String, u64>,
    security_events: HashMap<(String, String), u64>,
    http_requests: HashMap<(String, String, u16), u64>,
    http_latencies: HashMap<(String, String), f64>,
    cache_errors: HashMap<String, u64>,
    active_sessions: u64,
}

/// Thread-safe Prometheus text exposition collector matching `metrics.py` metric names verbatim.
pub struct MetricsCollector {
    start_time: Instant,
    state: Mutex<MetricState>,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            state: Mutex::new(MetricState::default()),
        }
    }

    pub fn record_auth_attempt(&self, status: &str, method: &str) {
        if let Ok(mut g) = self.state.lock() {
            *g.auth_attempts
                .entry((status.to_lowercase(), method.to_lowercase()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_token_validation(&self, status: &str) {
        if let Ok(mut g) = self.state.lock() {
            *g.token_validations
                .entry(status.to_lowercase())
                .or_insert(0) += 1;
        }
    }

    pub fn record_security_event(&self, severity: &str, event_name: &str) {
        if let Ok(mut g) = self.state.lock() {
            *g.security_events
                .entry((severity.to_uppercase(), event_name.to_uppercase()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_http_request(
        &self,
        method: &str,
        path: &str,
        status_code: u16,
        duration_secs: f64,
    ) {
        let clean = sanitize_path(path);
        if let Ok(mut g) = self.state.lock() {
            *g.http_requests
                .entry((method.to_uppercase(), clean.clone(), status_code))
                .or_insert(0) += 1;
            *g.http_latencies
                .entry((method.to_uppercase(), clean))
                .or_insert(0.0) += duration_secs;
        }
    }

    pub fn set_active_sessions(&self, count: u64) {
        if let Ok(mut g) = self.state.lock() {
            g.active_sessions = count;
        }
    }

    pub fn record_cache_error(&self, operation: &str) {
        if let Ok(mut g) = self.state.lock() {
            *g.cache_errors.entry(operation.to_lowercase()).or_insert(0) += 1;
        }
    }

    pub fn render_prometheus(&self) -> String {
        let uptime = self.start_time.elapsed().as_secs();
        let mut lines = Vec::new();

        lines.push(
            "# HELP authnz_uptime_seconds Total runtime of the Auth N&Z gateway in seconds."
                .to_string(),
        );
        lines.push("# TYPE authnz_uptime_seconds gauge".to_string());
        lines.push(format!("authnz_uptime_seconds {uptime}"));

        if let Ok(g) = self.state.lock() {
            lines.push("# HELP authnz_auth_attempts_total Total authentication attempts partitioned by status and method.".to_string());
            lines.push("# TYPE authnz_auth_attempts_total counter".to_string());
            for ((status, method), count) in &g.auth_attempts {
                lines.push(format!(
                    "authnz_auth_attempts_total{{status=\"{status}\",method=\"{method}\"}} {count}"
                ));
            }

            lines.push("# HELP authnz_token_validations_total Total token verification checks partitioned by outcome.".to_string());
            lines.push("# TYPE authnz_token_validations_total counter".to_string());
            for (status, count) in &g.token_validations {
                lines.push(format!(
                    "authnz_token_validations_total{{status=\"{status}\"}} {count}"
                ));
            }

            lines.push("# HELP authnz_security_events_total Security audit events and alerts partitioned by severity.".to_string());
            lines.push("# TYPE authnz_security_events_total counter".to_string());
            for ((severity, event), count) in &g.security_events {
                lines.push(format!(
                    "authnz_security_events_total{{severity=\"{severity}\",event=\"{event}\"}} {count}"
                ));
            }

            lines.push(
                "# HELP authnz_active_sessions Active authenticated user sessions.".to_string(),
            );
            lines.push("# TYPE authnz_active_sessions gauge".to_string());
            lines.push(format!("authnz_active_sessions {}", g.active_sessions));

            lines.push("# HELP authnz_http_requests_total Total HTTP requests handled partitioned by method, path, and status code.".to_string());
            lines.push("# TYPE authnz_http_requests_total counter".to_string());
            for ((method, path, status_code), count) in &g.http_requests {
                lines.push(format!(
                    "authnz_http_requests_total{{method=\"{method}\",path=\"{path}\",status=\"{status_code}\"}} {count}"
                ));
            }

            lines.push("# HELP authnz_http_request_duration_seconds_total Total duration of HTTP requests in seconds.".to_string());
            lines.push("# TYPE authnz_http_request_duration_seconds_total counter".to_string());
            for ((method, path), total) in &g.http_latencies {
                lines.push(format!(
                    "authnz_http_request_duration_seconds_total{{method=\"{method}\",path=\"{path}\"}} {total:.6}"
                ));
            }

            lines.push("# HELP authnz_cache_errors_total Total Redis/ephemeral cache backend errors partitioned by operation.".to_string());
            lines.push("# TYPE authnz_cache_errors_total counter".to_string());
            for (op, count) in &g.cache_errors {
                lines.push(format!(
                    "authnz_cache_errors_total{{operation=\"{op}\"}} {count}"
                ));
            }
        }

        lines.push(String::new());
        lines.join("\n")
    }
}

fn sanitize_path(path: &str) -> String {
    let base = path.split('?').next().unwrap_or("/");
    let parts: Vec<&str> = base
        .split('/')
        .map(|seg| {
            if seg.len() >= 32
                && (seg.contains('-') || seg.chars().all(|c| c.is_ascii_alphanumeric()))
            {
                "{id}"
            } else {
                seg
            }
        })
        .collect();
    let joined = parts.join("/");
    if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}
