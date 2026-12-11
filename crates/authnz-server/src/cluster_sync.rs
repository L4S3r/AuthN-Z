//! Cluster synchronization background tasks:
//! 1. Redis Pub/Sub subscriber for:
//!    - `authnz:keys:rotated` -> immediate zero-downtime `JwtService` hot-reload
//!    - `authnz:cache:invalidate` -> cross-node L1 moka user profile cache eviction
//! 2. Periodic fallback signing-key refresh ticker (handles Redis-less deployments,
//!    missed Pub/Sub events, and pruning of retired keys past the grace window).

use std::sync::Arc;
use std::time::Duration;

use authnz_store::{CHANNEL_CACHE_INVALIDATE, CHANNEL_KEYS_ROTATED};
use futures_util::StreamExt;
use serde_json::Value;

use crate::AppState;

/// Spawn background cluster synchronization tasks (Redis Pub/Sub + periodic signing-key refresh).
pub fn spawn_cluster_sync_worker(state: Arc<AppState>) {
    if let Some(redis_url) = state.cache.redis_url().map(String::from) {
        let pubsub_state = state.clone();
        tokio::spawn(async move {
            run_redis_pubsub_loop(pubsub_state, redis_url).await;
        });
    }

    let refresh_secs = state.config.signing_keys_refresh_interval_seconds;
    if state.config.jwt_use_ed25519 && refresh_secs > 0 {
        let poll_state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(refresh_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate first tick since AppState::from_config already loaded keys.
            interval.tick().await;
            loop {
                interval.tick().await;
                match poll_state.reload_signing_keys().await {
                    Ok(true) => {
                        tracing::info!("Periodic sync applied updated Ed25519 signing keys.");
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            "Periodic signing-key reload failed (retaining current keys): {err}"
                        );
                    }
                }
            }
        });
    }
}

async fn run_redis_pubsub_loop(state: Arc<AppState>, redis_url: String) {
    let mut backoff_secs = 1_u64;

    loop {
        match connect_and_listen(&state, &redis_url).await {
            Ok(()) => {
                backoff_secs = 1;
                tracing::warn!("Redis Pub/Sub stream closed; reconnecting...");
            }
            Err(err) => {
                tracing::warn!(
                    "Redis Pub/Sub listener error ({err}); retrying in {backoff_secs}s..."
                );
            }
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

async fn connect_and_listen(
    state: &Arc<AppState>,
    redis_url: &str,
) -> std::result::Result<(), String> {
    let client = redis::Client::open(redis_url).map_err(|e| format!("invalid URL: {e}"))?;
    let mut pubsub = client
        .get_async_pubsub()
        .await
        .map_err(|e| format!("connect failed: {e}"))?;

    pubsub
        .subscribe(CHANNEL_KEYS_ROTATED)
        .await
        .map_err(|e| format!("subscribe {CHANNEL_KEYS_ROTATED} failed: {e}"))?;
    pubsub
        .subscribe(CHANNEL_CACHE_INVALIDATE)
        .await
        .map_err(|e| format!("subscribe {CHANNEL_CACHE_INVALIDATE} failed: {e}"))?;

    tracing::info!(
        "Cluster sync subscribed to Redis Pub/Sub channels ({CHANNEL_KEYS_ROTATED}, {CHANNEL_CACHE_INVALIDATE})"
    );

    let mut stream = pubsub.on_message();
    while let Some(msg) = stream.next().await {
        let channel = msg.get_channel_name();
        let Ok(payload) = msg.get_payload::<String>() else {
            continue;
        };

        if channel == CHANNEL_KEYS_ROTATED {
            let is_self_origin = serde_json::from_str::<Value>(&payload)
                .ok()
                .and_then(|v| {
                    v.get("_origin_node_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .is_some_and(|origin| origin == state.cache.node_id());

            if !is_self_origin {
                match state.reload_signing_keys().await {
                    Ok(changed) => {
                        tracing::info!(
                            changed,
                            "Processed Redis signing-key rotation notification."
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            "Failed to hot-reload signing keys after Pub/Sub event: {err}"
                        );
                    }
                }
            }
        } else if channel == CHANNEL_CACHE_INVALIDATE {
            let evicted = state.cache.apply_remote_user_invalidation(&payload).await;
            if evicted {
                tracing::debug!("Evicted L1 user cache entry from remote Pub/Sub invalidation.");
            }
        }
    }

    Ok(())
}
