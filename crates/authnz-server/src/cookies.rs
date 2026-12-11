use axum::http::{header, HeaderMap, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};

use crate::config::AppConfig;

pub fn resolve_cookie_domain_and_tls(
    config: &AppConfig,
    headers: &HeaderMap,
) -> (Option<String>, bool) {
    let proto = if config.trusted_proxy_headers {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("http")
            .to_lowercase()
    } else {
        "http".to_string()
    };

    let is_https = config.cookie_secure.unwrap_or(proto == "https");
    (config.cookie_domain.clone(), is_https)
}

fn format_cookie(
    name: &str,
    value: &str,
    max_age: i64,
    path: &str,
    domain: Option<&str>,
    http_only: bool,
    secure: bool,
) -> String {
    let mut parts = vec![
        format!("{name}={value}"),
        format!("Max-Age={max_age}"),
        format!("Path={path}"),
        "SameSite=Lax".to_string(),
    ];
    if let Some(d) = domain {
        parts.push(format!("Domain={d}"));
    }
    if http_only {
        parts.push("HttpOnly".to_string());
    }
    if secure {
        parts.push("Secure".to_string());
    }
    parts.join("; ")
}

pub fn append_auth_cookies(
    resp_headers: &mut HeaderMap,
    config: &AppConfig,
    req_headers: &HeaderMap,
    access_token: &str,
    refresh_token: Option<&str>,
) {
    let (domain, is_https) = resolve_cookie_domain_and_tls(config, req_headers);
    let access_cookie = format_cookie(
        "access_token",
        access_token,
        config.access_token_expire_minutes * 60,
        "/",
        domain.as_deref(),
        true,
        is_https,
    );
    if let Ok(v) = HeaderValue::from_str(&access_cookie) {
        resp_headers.append(header::SET_COOKIE, v);
    }

    if let Some(rt) = refresh_token {
        let refresh_cookie = format_cookie(
            "refresh_token",
            rt,
            config.refresh_token_expire_days * 86400,
            "/",
            domain.as_deref(),
            true,
            is_https,
        );
        if let Ok(v) = HeaderValue::from_str(&refresh_cookie) {
            resp_headers.append(header::SET_COOKIE, v);
        }
    }

    let mut csrf_raw = [0u8; 32];
    OsRng.fill_bytes(&mut csrf_raw);
    let csrf = URL_SAFE_NO_PAD.encode(csrf_raw);
    let csrf_cookie = format_cookie(
        "csrf_token",
        &csrf,
        config.refresh_token_expire_days * 86400,
        "/",
        domain.as_deref(),
        false,
        is_https,
    );
    if let Ok(v) = HeaderValue::from_str(&csrf_cookie) {
        resp_headers.append(header::SET_COOKIE, v);
    }
}

pub fn append_clear_auth_cookies(
    resp_headers: &mut HeaderMap,
    config: &AppConfig,
    req_headers: &HeaderMap,
) {
    let (domain, is_https) = resolve_cookie_domain_and_tls(config, req_headers);
    for (key, path) in [
        ("access_token", "/"),
        ("refresh_token", "/auth"),
        ("refresh_token", "/"),
        ("csrf_token", "/"),
    ] {
        for dom in [domain.as_deref(), None] {
            let c = format_cookie(key, "", 0, path, dom, false, is_https);
            if let Ok(v) = HeaderValue::from_str(&c) {
                resp_headers.append(header::SET_COOKIE, v);
            }
        }
    }
}

pub fn append_trusted_device_cookie(
    resp_headers: &mut HeaderMap,
    config: &AppConfig,
    req_headers: &HeaderMap,
    raw_token: &str,
) {
    let (domain, is_https) = resolve_cookie_domain_and_tls(config, req_headers);
    for dom in [domain.as_deref(), None] {
        let del = format_cookie("trusted_device", "", 0, "/auth", dom, false, is_https);
        if let Ok(v) = HeaderValue::from_str(&del) {
            resp_headers.append(header::SET_COOKIE, v);
        }
    }
    let set = format_cookie(
        "trusted_device",
        raw_token,
        30 * 86400,
        "/",
        domain.as_deref(),
        true,
        is_https,
    );
    if let Ok(v) = HeaderValue::from_str(&set) {
        resp_headers.append(header::SET_COOKIE, v);
    }
}

pub fn append_clear_trusted_device_cookie(
    resp_headers: &mut HeaderMap,
    config: &AppConfig,
    req_headers: &HeaderMap,
) {
    let (domain, is_https) = resolve_cookie_domain_and_tls(config, req_headers);
    for path in ["/", "/auth"] {
        for dom in [domain.as_deref(), None] {
            let del = format_cookie("trusted_device", "", 0, path, dom, false, is_https);
            if let Ok(v) = HeaderValue::from_str(&del) {
                resp_headers.append(header::SET_COOKIE, v);
            }
        }
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        let clean = v.trim().trim_matches('"').trim_matches('\'');
                        if !clean.is_empty() {
                            return Some(clean.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}
