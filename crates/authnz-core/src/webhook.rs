//! Standard Webhooks specification signing & verification (HMAC-SHA256).
//! Spec: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
//! Headers:
//!   - `webhook-id`: `msg_<uuid>`
//!   - `webhook-timestamp`: Unix timestamp in seconds
//!   - `webhook-signature`: `v1,<base64(HMAC-SHA256(secret_bytes, "{id}.{timestamp}.{payload}"))>`

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{AuthNZError, Result};

type HmacSha256 = Hmac<Sha256>;

/// Decode a Standard Webhooks signing secret (`whsec_<base64>` or raw UTF-8 bytes).
pub fn decode_webhook_secret(secret: &str) -> Result<Vec<u8>> {
    if let Some(stripped) = secret.strip_prefix("whsec_") {
        STANDARD
            .decode(stripped)
            .map_err(|e| AuthNZError::Crypto(format!("Invalid whsec_ base64 secret: {e}")))
    } else if !secret.is_empty() {
        Ok(secret.as_bytes().to_vec())
    } else {
        Err(AuthNZError::Crypto(
            "Webhook signing secret cannot be empty.".into(),
        ))
    }
}

/// Sign a payload according to Standard Webhooks v1 (`v1,<base64>`).
pub fn sign_webhook(
    secret: &str,
    msg_id: &str,
    timestamp_secs: i64,
    payload: &str,
) -> Result<String> {
    let key = decode_webhook_secret(secret)?;
    let mut mac = HmacSha256::new_from_slice(&key)
        .map_err(|e| AuthNZError::Crypto(format!("HMAC init failed: {e}")))?;
    let signed_content = format!("{msg_id}.{timestamp_secs}.{payload}");
    mac.update(signed_content.as_bytes());
    let sig_bytes = mac.finalize().into_bytes();
    Ok(format!("v1,{}", STANDARD.encode(sig_bytes)))
}

/// Verify a `webhook-signature` header (may contain space-separated versioned signatures).
/// Checks replay tolerance against `tolerance_secs` (default 300s if `now_secs` is provided).
pub fn verify_webhook_signature(
    secret: &str,
    msg_id: &str,
    timestamp_secs: i64,
    payload: &str,
    signature_header: &str,
    tolerance_secs: i64,
    now_secs: Option<i64>,
) -> bool {
    let now = now_secs.unwrap_or_else(|| Utc::now().timestamp());
    if tolerance_secs > 0 && (now - timestamp_secs).abs() > tolerance_secs {
        return false;
    }

    let Ok(expected) = sign_webhook(secret, msg_id, timestamp_secs, payload) else {
        return false;
    };
    let expected_b64 = expected.strip_prefix("v1,").unwrap_or("");

    for entry in signature_header.split_whitespace() {
        if let Some(candidate_b64) = entry.strip_prefix("v1,") {
            if candidate_b64.len() == expected_b64.len()
                && candidate_b64
                    .as_bytes()
                    .ct_eq(expected_b64.as_bytes())
                    .unwrap_u8()
                    == 1
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_standard_webhooks() {
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let msg_id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
        let ts = 1_700_000_000_i64;
        let body = r#"{"type":"user.created","data":{"id":"u-1"}}"#;

        let sig = sign_webhook(secret, msg_id, ts, body).expect("sign");
        assert!(sig.starts_with("v1,"));
        assert!(verify_webhook_signature(
            secret,
            msg_id,
            ts,
            body,
            &sig,
            300,
            Some(ts + 10)
        ));
        // Multiple signatures (rotation)
        let rotated = format!("v1,AAAA {sig}");
        assert!(verify_webhook_signature(
            secret,
            msg_id,
            ts,
            body,
            &rotated,
            300,
            Some(ts)
        ));
        // Replay expired
        assert!(!verify_webhook_signature(
            secret,
            msg_id,
            ts,
            body,
            &sig,
            300,
            Some(ts + 500)
        ));
        // Tampered payload
        assert!(!verify_webhook_signature(
            secret,
            msg_id,
            ts,
            r#"{"type":"user.deleted"}"#,
            &sig,
            300,
            Some(ts)
        ));
    }
}
