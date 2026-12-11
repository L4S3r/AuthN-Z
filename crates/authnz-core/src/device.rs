use sha2::{Digest, Sha256};

/// Parse a User-Agent string into a human-readable device label matching Python `parse_device_label`.
pub fn parse_device_label(user_agent: Option<&str>) -> String {
    let Some(raw) = user_agent.filter(|s| !s.is_empty()) else {
        return "Unknown Browser / Device".to_string();
    };
    let ua = raw.to_lowercase();

    let os_name =
        if ua.contains("windows nt 10") || ua.contains("windows nt 11") || ua.contains("windows") {
            "Windows"
        } else if ua.contains("macintosh") || ua.contains("mac os x") {
            "macOS"
        } else if ua.contains("iphone") || ua.contains("ipad") {
            "iOS"
        } else if ua.contains("android") {
            "Android"
        } else if ua.contains("linux") {
            "Linux"
        } else {
            "Unknown OS"
        };

    let browser_name = if ua.contains("edg/") || ua.contains("edge") {
        "Microsoft Edge"
    } else if ua.contains("chrome") && ua.contains("safari") && !ua.contains("edg") {
        "Google Chrome"
    } else if ua.contains("safari") && !ua.contains("chrome") {
        "Apple Safari"
    } else if ua.contains("firefox") {
        "Mozilla Firefox"
    } else if ua.contains("opera") || ua.contains("opr/") {
        "Opera"
    } else {
        "Browser"
    };

    format!("{browser_name} on {os_name}")
}

/// Compute lowercase SHA-256 hex digest of a raw device or password-reset token.
pub fn hash_token_sha256(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Fail-closed exact User-Agent binding verification for trusted devices.
pub fn verify_user_agent_binding(stored_ua: Option<&str>, presented_ua: Option<&str>) -> bool {
    match (stored_ua, presented_ua) {
        (Some(s), Some(p)) if !s.is_empty() && !p.is_empty() => s == p,
        _ => false,
    }
}
