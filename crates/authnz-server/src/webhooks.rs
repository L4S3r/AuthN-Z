//! Standard Webhooks delivery engine:
//! - Transactional outbox enqueueing & retry worker with exponential backoff
//! - Standard Webhooks headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`)
//! - Synchronous `oauth.provision` hook (replaces Python's in-process `oauth_provision_hook`)

use authnz_core::{webhook::sign_webhook, AuthNZError, Result};
use authnz_store::{WebhookEndpointRecord, WebhookOutboxRecord};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::AppState;

/// Check whether a webhook endpoint subscribes to `event_type` (supports `"*"` and `"prefix.*"`).
pub fn endpoint_matches_event(events: &[String], event_type: &str) -> bool {
    events.iter().any(|pattern| {
        if pattern == "*" || pattern == event_type {
            return true;
        }
        if let Some(prefix) = pattern.strip_suffix(".*") {
            return event_type.starts_with(&format!("{prefix}."));
        }
        false
    })
}

/// Enqueue an asynchronous lifecycle event into `webhook_outbox` for every matching active endpoint,
/// and opportunistically attempt immediate first delivery in the background.
pub async fn emit_event(state: &Arc<AppState>, event_type: &str, data: Value) {
    let Ok(endpoints) = state.store.list_active_webhook_endpoints().await else {
        return;
    };
    let envelope = json!({
        "type": event_type,
        "timestamp": Utc::now().to_rfc3339(),
        "data": data,
    });

    let mut queued = Vec::new();
    for ep in endpoints {
        if ep.is_sync || !endpoint_matches_event(&ep.events, event_type) {
            continue;
        }
        if let Ok(rec) = state
            .store
            .enqueue_webhook(ep.id, event_type, envelope.clone())
            .await
        {
            queued.push((ep, rec));
        }
    }

    if !queued.is_empty() {
        let state_clone = state.clone();
        tokio::spawn(async move {
            for (ep, rec) in queued {
                let _ = deliver_one(&state_clone, &ep, &rec).await;
            }
        });
    }
}

/// Deliver one outbox message using Standard Webhooks headers.
pub async fn deliver_one(
    state: &AppState,
    endpoint: &WebhookEndpointRecord,
    item: &WebhookOutboxRecord,
) -> bool {
    let msg_id = format!("msg_{}", item.id.simple());
    let ts = Utc::now().timestamp();
    let body = serde_json::to_string(&item.payload).unwrap_or_else(|_| "{}".into());

    let sig = match sign_webhook(&endpoint.signing_secret, &msg_id, ts, &body) {
        Ok(s) => s,
        Err(e) => {
            let next_attempt = Utc::now() + Duration::seconds(60);
            let _ = state
                .store
                .mark_webhook_failed(item.id, item.attempts + 1, next_attempt, &e.to_string())
                .await;
            return false;
        }
    };

    if let Err(reason) = crate::ssrf::validate_outbound_url_syntax(
        &endpoint.url,
        state.config.is_production(),
        state.config.allow_private_outbound_urls,
    ) {
        let next_attempt = Utc::now() + Duration::seconds(60);
        let _ = state
            .store
            .mark_webhook_failed(item.id, item.attempts + 1, next_attempt, &reason)
            .await;
        return false;
    }

    let timeout = std::time::Duration::from_millis(endpoint.timeout_ms.clamp(250, 30_000) as u64);
    let resp = state
        .outbound_http_client
        .post(&endpoint.url)
        .timeout(timeout)
        .header("Content-Type", "application/json")
        .header("webhook-id", &msg_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .body(body)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => {
            let _ = state.store.mark_webhook_delivered(item.id).await;
            true
        }
        Ok(r) => {
            let next_attempts = item.attempts + 1;
            let backoff_secs = 5_i64.saturating_pow(next_attempts.clamp(1, 5) as u32);
            let next_at = Utc::now() + Duration::seconds(backoff_secs);
            let _ = state
                .store
                .mark_webhook_failed(
                    item.id,
                    next_attempts,
                    next_at,
                    &format!("HTTP {}", r.status().as_u16()),
                )
                .await;
            false
        }
        Err(err) => {
            let next_attempts = item.attempts + 1;
            let backoff_secs = 5_i64.saturating_pow(next_attempts.clamp(1, 5) as u32);
            let next_at = Utc::now() + Duration::seconds(backoff_secs);
            let _ = state
                .store
                .mark_webhook_failed(item.id, next_attempts, next_at, &err.to_string())
                .await;
            false
        }
    }
}

/// Spawn a background worker that drains and retries pending `webhook_outbox` deliveries.
pub fn spawn_outbox_worker(state: Arc<AppState>) {
    let interval_ms = state.config.webhook_worker_interval_ms.max(100);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
        loop {
            ticker.tick().await;
            let Ok(pending) = state.store.fetch_pending_webhooks(25).await else {
                continue;
            };
            if pending.is_empty() {
                continue;
            }
            let Ok(endpoints) = state.store.list_active_webhook_endpoints().await else {
                continue;
            };
            for item in pending {
                if let Some(ep) = endpoints.iter().find(|e| e.id == item.endpoint_id) {
                    let _ = deliver_one(&state, ep, &item).await;
                }
            }
        }
    });
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthProvisionDecision {
    #[serde(default = "default_true")]
    pub allow: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

fn default_true() -> bool {
    true
}

/// Synchronously call any registered `oauth.provision` webhook (`is_sync = true`) before creating
/// or signing in an OAuth user. Returns `Ok(Some(decision))` if at least one hook responded.
pub async fn invoke_sync_oauth_provision(
    state: &AppState,
    provider: &str,
    profile: Value,
) -> Result<Option<OAuthProvisionDecision>> {
    let endpoints = state.store.list_active_webhook_endpoints().await?;
    let sync_hooks: Vec<WebhookEndpointRecord> = endpoints
        .into_iter()
        .filter(|ep| ep.is_sync && endpoint_matches_event(&ep.events, "oauth.provision"))
        .collect();
    if sync_hooks.is_empty() {
        return Ok(None);
    }

    let mut merged_roles: Option<Vec<String>> = None;
    let mut merged_meta = serde_json::Map::new();

    for ep in sync_hooks {
        let msg_id = format!("msg_{}", Uuid::new_v4().simple());
        let ts = Utc::now().timestamp();
        let payload = json!({
            "type": "oauth.provision",
            "timestamp": Utc::now().to_rfc3339(),
            "data": {
                "provider": provider,
                "profile": profile,
            }
        });
        let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
        let sig = sign_webhook(&ep.signing_secret, &msg_id, ts, &body)?;
        let timeout = std::time::Duration::from_millis(ep.timeout_ms.clamp(250, 15_000) as u64);

        crate::ssrf::validate_outbound_url_syntax(
            &ep.url,
            state.config.is_production(),
            state.config.allow_private_outbound_urls,
        )
        .map_err(|e| AuthNZError::BadRequest(format!("Sync oauth.provision URL blocked: {e}")))?;

        let resp = state
            .outbound_http_client
            .post(&ep.url)
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .header("webhook-id", &msg_id)
            .header("webhook-timestamp", ts.to_string())
            .header("webhook-signature", &sig)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                AuthNZError::BadRequest(format!("Sync oauth.provision webhook failed: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(AuthNZError::BadRequest(format!(
                "OAuth provisioning denied by hook (HTTP {}).",
                resp.status().as_u16()
            )));
        }

        if let Ok(decision) = resp.json::<OAuthProvisionDecision>().await {
            if !decision.allow {
                return Err(AuthNZError::BadRequest(decision.reason.unwrap_or_else(
                    || "OAuth provisioning denied by policy hook.".into(),
                )));
            }
            if let Some(roles) = decision.roles {
                merged_roles = Some(roles);
            }
            if let Some(Value::Object(m)) = decision.metadata {
                for (k, v) in m {
                    merged_meta.insert(k, v);
                }
            }
        }
    }

    Ok(Some(OAuthProvisionDecision {
        allow: true,
        reason: None,
        roles: merged_roles,
        metadata: if merged_meta.is_empty() {
            None
        } else {
            Some(Value::Object(merged_meta))
        },
    }))
}
