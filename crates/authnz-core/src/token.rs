use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use jsonwebtoken::{
    decode, decode_header, encode, errors::ErrorKind, Algorithm, DecodingKey, EncodingKey, Header,
    Validation,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{AuthNZError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenType {
    Access,
    Refresh,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TokenClaims {
    pub sub: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(rename = "type")]
    pub token_type: TokenType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
    #[serde(flatten, default)]
    pub extra: Map<String, Value>,
}

/// RFC 7517 JSON Web Key (public key only) for `/.well-known/jwks.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// Asymmetric Ed25519 signing key pair with `kid` and PEM/JWK export.
pub struct Ed25519KeyPair {
    pub kid: String,
    pkcs8_pem: Zeroizing<String>,
    public_raw: [u8; 32],
}

impl Ed25519KeyPair {
    pub fn generate(kid: Option<String>) -> Result<Self> {
        let signing = SigningKey::generate(&mut OsRng);
        let pkcs8 = signing
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .map_err(|e| AuthNZError::Crypto(format!("Ed25519 PKCS#8 encode failed: {e}")))?;
        let public_raw = signing.verifying_key().to_bytes();
        let kid = kid
            .unwrap_or_else(|| format!("ed25519-{}", &Uuid::new_v4().simple().to_string()[..12]));
        Ok(Self {
            kid,
            pkcs8_pem: Zeroizing::new(pkcs8.to_string()),
            public_raw,
        })
    }

    pub fn from_pkcs8_pem(kid: impl Into<String>, pem: &str) -> Result<Self> {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        let signing = SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| AuthNZError::Crypto(format!("Invalid Ed25519 PKCS#8 PEM: {e}")))?;
        Ok(Self {
            kid: kid.into(),
            pkcs8_pem: Zeroizing::new(pem.to_string()),
            public_raw: signing.verifying_key().to_bytes(),
        })
    }

    pub fn pkcs8_pem(&self) -> &str {
        self.pkcs8_pem.as_str()
    }

    pub fn encoding_key(&self) -> Result<EncodingKey> {
        EncodingKey::from_ed_pem(self.pkcs8_pem.as_bytes())
            .map_err(|e| AuthNZError::Crypto(format!("Ed25519 encoding key error: {e}")))
    }

    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kty: "OKP".to_string(),
            key_use: "sig".to_string(),
            alg: "EdDSA".to_string(),
            kid: self.kid.clone(),
            crv: Some("Ed25519".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(self.public_raw)),
            n: None,
            e: None,
        }
    }
}

/// Stateless JWT minting & verification service supporting legacy HS256 and v2 EdDSA + JWKS.
pub struct JwtService {
    hs256_secret: Option<Zeroizing<String>>,
    hs256_accept_until: Option<i64>,
    ed25519_primary: Option<Ed25519KeyPair>,
    extra_public_jwks: Vec<Jwk>,
    issuer: Option<String>,
    audience: Option<String>,
}

impl JwtService {
    /// Construct a legacy HS256-compatible service (matches Python v1 `TokenService`).
    pub fn hs256(secret: impl Into<String>) -> Self {
        Self {
            hs256_secret: Some(Zeroizing::new(secret.into())),
            hs256_accept_until: None,
            ed25519_primary: None,
            extra_public_jwks: Vec::new(),
            issuer: None,
            audience: None,
        }
    }

    /// Construct a v2 asymmetric EdDSA service with optional legacy HS256 verification fallback.
    pub fn ed25519(primary: Ed25519KeyPair, legacy_hs256_secret: Option<String>) -> Self {
        Self {
            hs256_secret: legacy_hs256_secret.map(Zeroizing::new),
            hs256_accept_until: None,
            ed25519_primary: Some(primary),
            extra_public_jwks: Vec::new(),
            issuer: None,
            audience: None,
        }
    }

    /// Configure the default `iss` (issuer) and `aud` (audience) stamped on minted JWTs
    /// and enforced by `decode_and_verify`.
    pub fn with_issuer_audience(
        mut self,
        issuer: Option<String>,
        audience: Option<String>,
    ) -> Self {
        self.issuer = issuer
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        self.audience = audience
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Set a UTC Unix timestamp cutoff after which legacy HS256 tokens are no longer accepted.
    pub fn with_legacy_hs256_accept_until(mut self, cutoff_unix_secs: Option<i64>) -> Self {
        self.hs256_accept_until = cutoff_unix_secs;
        self
    }

    pub fn add_verifying_jwk(&mut self, jwk: Jwk) {
        if !self.extra_public_jwks.iter().any(|k| k.kid == jwk.kid) {
            self.extra_public_jwks.push(jwk);
        }
    }

    /// Active asymmetric Ed25519 signing key identifier (`kid`), if configured.
    pub fn active_kid(&self) -> Option<&str> {
        self.ed25519_primary.as_ref().map(|p| p.kid.as_str())
    }

    pub fn jwks(&self) -> Jwks {
        let mut keys = Vec::new();
        if let Some(primary) = &self.ed25519_primary {
            keys.push(primary.to_jwk());
        }
        keys.extend(self.extra_public_jwks.iter().cloned());
        Jwks { keys }
    }

    pub fn create_access_token(
        &self,
        subject_id: &str,
        extra_claims: Option<Map<String, Value>>,
        lifetime_seconds: i64,
    ) -> Result<String> {
        self.create_access_token_with_family(subject_id, extra_claims, lifetime_seconds, None)
    }

    pub fn create_access_token_with_family(
        &self,
        subject_id: &str,
        extra_claims: Option<Map<String, Value>>,
        lifetime_seconds: i64,
        family_id: Option<String>,
    ) -> Result<String> {
        let now = Utc::now().timestamp();
        let claims = self.build_claims(
            subject_id,
            now,
            now + lifetime_seconds,
            TokenType::Access,
            family_id,
            extra_claims,
        );
        self.sign(&claims)
    }

    /// Mint a paired access + refresh JWT sharing the same `family_id` so family revocation
    /// (single-session logout or refresh token theft cascade) revokes active access tokens too.
    pub fn create_token_pair(
        &self,
        subject_id: &str,
        extra_claims: Option<Map<String, Value>>,
        access_lifetime_seconds: i64,
        refresh_lifetime_seconds: i64,
        family_id: Option<String>,
    ) -> Result<(String, String)> {
        let fid = family_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let access = self.create_access_token_with_family(
            subject_id,
            extra_claims.clone(),
            access_lifetime_seconds,
            Some(fid.clone()),
        )?;
        let refresh = self.create_refresh_token(
            subject_id,
            extra_claims,
            refresh_lifetime_seconds,
            Some(fid),
        )?;
        Ok((access, refresh))
    }

    pub fn create_refresh_token(
        &self,
        subject_id: &str,
        extra_claims: Option<Map<String, Value>>,
        lifetime_seconds: i64,
        family_id: Option<String>,
    ) -> Result<String> {
        let now = Utc::now().timestamp();
        let fid = family_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let claims = self.build_claims(
            subject_id,
            now,
            now + lifetime_seconds,
            TokenType::Refresh,
            Some(fid),
            extra_claims,
        );
        self.sign(&claims)
    }

    fn build_claims(
        &self,
        subject_id: &str,
        iat: i64,
        exp: i64,
        token_type: TokenType,
        family_id: Option<String>,
        extra_claims: Option<Map<String, Value>>,
    ) -> TokenClaims {
        let mut extra = Map::new();
        if let Some(map) = extra_claims {
            for (k, v) in map {
                if !matches!(
                    k.as_str(),
                    "sub" | "iat" | "exp" | "jti" | "type" | "family_id"
                ) {
                    extra.insert(k, v);
                }
            }
        }
        if let Some(iss) = self.issuer.as_deref() {
            extra
                .entry("iss".to_string())
                .or_insert_with(|| Value::String(iss.to_string()));
        }
        if let Some(aud) = self.audience.as_deref() {
            extra
                .entry("aud".to_string())
                .or_insert_with(|| Value::String(aud.to_string()));
        }
        TokenClaims {
            sub: subject_id.to_string(),
            iat,
            exp,
            jti: Uuid::new_v4().to_string(),
            token_type,
            family_id,
            extra,
        }
    }

    fn sign(&self, claims: &TokenClaims) -> Result<String> {
        if let Some(primary) = &self.ed25519_primary {
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some(primary.kid.clone());
            let key = primary.encoding_key()?;
            return encode(&header, claims, &key)
                .map_err(|e| AuthNZError::Crypto(format!("EdDSA JWT signing failed: {e}")));
        }
        if let Some(secret) = &self.hs256_secret {
            let header = Header::new(Algorithm::HS256);
            let key = EncodingKey::from_secret(secret.as_str().as_bytes());
            return encode(&header, claims, &key)
                .map_err(|e| AuthNZError::Crypto(format!("HS256 JWT signing failed: {e}")));
        }
        Err(AuthNZError::Crypto("No JWT signing key configured.".into()))
    }

    /// Decode and verify a JWT signed with EdDSA (using configured JWKS) or legacy HS256,
    /// enforcing configured `iss` and `aud` claims.
    pub fn decode_and_verify(&self, token: &str) -> Result<TokenClaims> {
        self.decode_with_policy(token, true)
    }

    /// Decode and verify a JWT enforcing `iss` (when configured) but allowing any `aud`
    /// (used by RFC 7662 `/oauth/introspect` so downstream service M2M tokens can be introspected).
    pub fn decode_and_verify_any_audience(&self, token: &str) -> Result<TokenClaims> {
        self.decode_with_policy(token, false)
    }

    fn decode_with_policy(&self, token: &str, enforce_audience: bool) -> Result<TokenClaims> {
        let header = decode_header(token)
            .map_err(|e| AuthNZError::InvalidToken(format!("Malformed JWT header: {e}")))?;

        let claims = match header.alg {
            Algorithm::EdDSA => {
                let jwks = self.jwks();
                verify_token_with_jwks(token, &jwks)?
            }
            Algorithm::HS256 => {
                if let Some(cutoff) = self.hs256_accept_until {
                    if Utc::now().timestamp() > cutoff {
                        return Err(AuthNZError::InvalidToken(
                            "Legacy HS256 acceptance window has expired.".into(),
                        ));
                    }
                }
                let secret = self.hs256_secret.as_deref().ok_or_else(|| {
                    AuthNZError::InvalidToken("HS256 verification is not enabled.".into())
                })?;
                let mut validation = Validation::new(Algorithm::HS256);
                validation.leeway = 0;
                validation.validate_aud = false;
                validation.set_required_spec_claims(&["sub", "exp", "iat", "jti"]);
                decode::<TokenClaims>(
                    token,
                    &DecodingKey::from_secret(secret.as_str().as_bytes()),
                    &validation,
                )
                .map(|data| data.claims)
                .map_err(map_jwt_error)?
            }
            other => {
                return Err(AuthNZError::InvalidToken(format!(
                    "Unsupported JWT algorithm: {other:?}"
                )));
            }
        };

        let expected_aud = if enforce_audience {
            self.audience.as_deref()
        } else {
            None
        };
        validate_issuer_and_audience(&claims, self.issuer.as_deref(), expected_aud)?;
        Ok(claims)
    }
}

/// Validate optional `iss` and `aud` claims on decoded `TokenClaims`.
pub fn validate_issuer_and_audience(
    claims: &TokenClaims,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> Result<()> {
    if let Some(exp_iss) = expected_issuer
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
    {
        let actual_iss = claims
            .extra
            .get("iss")
            .and_then(Value::as_str)
            .map(|s| s.trim().trim_end_matches('/'))
            .unwrap_or("");
        if actual_iss != exp_iss {
            return Err(AuthNZError::InvalidToken(format!(
                "JWT issuer mismatch: expected '{exp_iss}', got '{actual_iss}'."
            )));
        }
    }

    if let Some(exp_aud) = expected_audience.map(str::trim).filter(|s| !s.is_empty()) {
        let aud_ok = match claims.extra.get("aud") {
            Some(Value::String(s)) => s == exp_aud,
            Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str().is_some_and(|s| s == exp_aud)),
            _ => false,
        };
        if !aud_ok {
            return Err(AuthNZError::InvalidToken(format!(
                "JWT audience mismatch: expected '{exp_aud}'."
            )));
        }
    }
    Ok(())
}

/// Strict access-token JWKS verification for SDKs and native bindings (C, Node, WASM, Python):
/// pins `alg == EdDSA`, `kty == OKP`, `crv == Ed25519`, enforces `type == "access"`,
/// requires `sub`, `exp`, `iat`, `jti`, and validates optional `iss` and `aud`.
pub fn verify_access_token_with_jwks(
    token: &str,
    jwks: &Jwks,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> Result<TokenClaims> {
    let header = decode_header(token)
        .map_err(|e| AuthNZError::InvalidToken(format!("Malformed JWT header: {e}")))?;
    if header.alg != Algorithm::EdDSA {
        return Err(AuthNZError::InvalidToken(format!(
            "Unsupported JWT algorithm '{:?}'; EdDSA is required.",
            header.alg
        )));
    }

    let candidate = if let Some(kid) = header.kid.as_deref() {
        jwks.keys.iter().find(|k| k.kid == kid)
    } else if jwks.keys.len() == 1 {
        jwks.keys.first()
    } else {
        None
    }
    .ok_or_else(|| AuthNZError::InvalidToken("No matching signing key in JWKS.".into()))?;

    if candidate.kty != "OKP"
        || candidate.alg != "EdDSA"
        || candidate.crv.as_deref() != Some("Ed25519")
    {
        return Err(AuthNZError::InvalidToken(format!(
            "Unsupported JWK key parameters: kty='{}', alg='{}', crv='{:?}'.",
            candidate.kty, candidate.alg, candidate.crv
        )));
    }

    let x = candidate
        .x
        .as_deref()
        .ok_or_else(|| AuthNZError::InvalidToken("EdDSA JWK missing 'x' coordinate.".into()))?;
    let raw = URL_SAFE_NO_PAD
        .decode(x)
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid EdDSA JWK 'x': {e}")))?;
    let decoding_key = DecodingKey::from_ed_der(&raw);

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 0;
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["sub", "exp", "iat", "jti"]);

    let claims = decode::<TokenClaims>(token, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(map_jwt_error)?;

    if claims.token_type != TokenType::Access {
        return Err(AuthNZError::InvalidToken(
            "Invalid token type: expected 'access' token.".into(),
        ));
    }

    validate_issuer_and_audience(&claims, expected_issuer, expected_audience)?;
    Ok(claims)
}

/// Generic stateless JWKS verification for any token type (`access` or `refresh`, used internally
/// by `JwtService::decode_and_verify` and tests). External SDKs/bindings should call
/// `verify_access_token_with_jwks`.
pub fn verify_token_with_jwks(token: &str, jwks: &Jwks) -> Result<TokenClaims> {
    let header = decode_header(token)
        .map_err(|e| AuthNZError::InvalidToken(format!("Malformed JWT header: {e}")))?;

    let candidate = if let Some(kid) = header.kid.as_deref() {
        jwks.keys.iter().find(|k| k.kid == kid)
    } else if jwks.keys.len() == 1 {
        jwks.keys.first()
    } else {
        None
    }
    .ok_or_else(|| AuthNZError::InvalidToken("No matching signing key in JWKS.".into()))?;

    let (alg, decoding_key) = match (candidate.kty.as_str(), candidate.alg.as_str()) {
        ("OKP", "EdDSA") => {
            if candidate.crv.as_deref().is_some_and(|c| c != "Ed25519") {
                return Err(AuthNZError::InvalidToken(
                    "Unsupported OKP curve; only Ed25519 is supported.".into(),
                ));
            }
            let x = candidate.x.as_deref().ok_or_else(|| {
                AuthNZError::InvalidToken("EdDSA JWK missing 'x' coordinate.".into())
            })?;
            let raw = URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|e| AuthNZError::InvalidToken(format!("Invalid EdDSA JWK 'x': {e}")))?;
            (Algorithm::EdDSA, DecodingKey::from_ed_der(&raw))
        }
        ("RSA", "RS256") => {
            let n = candidate
                .n
                .as_deref()
                .ok_or_else(|| AuthNZError::InvalidToken("RSA JWK missing 'n'.".into()))?;
            let e = candidate
                .e
                .as_deref()
                .ok_or_else(|| AuthNZError::InvalidToken("RSA JWK missing 'e'.".into()))?;
            let dk = DecodingKey::from_rsa_components(n, e)
                .map_err(|err| AuthNZError::InvalidToken(format!("Invalid RSA JWK: {err}")))?;
            (Algorithm::RS256, dk)
        }
        (kty, alg) => {
            return Err(AuthNZError::InvalidToken(format!(
                "Unsupported JWK kty/alg pair: {kty}/{alg}"
            )));
        }
    };
    if header.alg != alg {
        return Err(AuthNZError::InvalidToken(format!(
            "JWT header algorithm '{:?}' does not match JWK algorithm '{alg:?}'.",
            header.alg
        )));
    }

    let mut validation = Validation::new(alg);
    validation.leeway = 0;
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["sub", "exp", "iat", "jti"]);

    decode::<TokenClaims>(token, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(map_jwt_error)
}

/// Verify an external OIDC provider's `id_token` against its remote JWKS JSON document.
/// Supports asymmetric `EdDSA`, `RS256`, `RS384`, `RS512`, `ES256`, and `ES384` (strictly
/// rejects symmetric/unsigned algorithms), validates `exp`, `aud`, optional `iss`, and `nonce`.
pub fn verify_oidc_id_token(
    id_token: &str,
    jwks_json: &Value,
    expected_issuer: Option<&str>,
    expected_audience: &str,
    expected_nonce: Option<&str>,
) -> Result<Value> {
    let header = decode_header(id_token)
        .map_err(|e| AuthNZError::InvalidToken(format!("Malformed OIDC id_token header: {e}")))?;

    let alg = header.alg;
    let required_kty = match alg {
        Algorithm::EdDSA => "OKP",
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => "RSA",
        Algorithm::ES256 | Algorithm::ES384 => "EC",
        other => {
            return Err(AuthNZError::InvalidToken(format!(
                "Unsupported OIDC id_token algorithm: {other:?}"
            )));
        }
    };

    let keys = jwks_json
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| AuthNZError::InvalidToken("Remote JWKS missing 'keys' array.".into()))?;

    let candidate = if let Some(kid) = header.kid.as_deref() {
        keys.iter()
            .find(|k| k.get("kid").and_then(Value::as_str) == Some(kid))
    } else {
        let matching: Vec<&Value> = keys
            .iter()
            .filter(|k| k.get("kty").and_then(Value::as_str) == Some(required_kty))
            .collect();
        if matching.len() == 1 {
            Some(matching[0])
        } else {
            None
        }
    }
    .ok_or_else(|| AuthNZError::InvalidToken("No matching key in OIDC provider JWKS.".into()))?;

    let kty = candidate.get("kty").and_then(Value::as_str).unwrap_or("");
    if kty != required_kty {
        return Err(AuthNZError::InvalidToken(format!(
            "OIDC JWK key type '{kty}' does not match token algorithm {alg:?}."
        )));
    }

    let decoding_key = match kty {
        "OKP" => {
            let x = candidate
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthNZError::InvalidToken("OIDC OKP JWK missing 'x'.".into()))?;
            let raw = URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|e| AuthNZError::InvalidToken(format!("Invalid OIDC OKP JWK 'x': {e}")))?;
            DecodingKey::from_ed_der(&raw)
        }
        "RSA" => {
            let n = candidate
                .get("n")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthNZError::InvalidToken("OIDC RSA JWK missing 'n'.".into()))?;
            let e = candidate
                .get("e")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthNZError::InvalidToken("OIDC RSA JWK missing 'e'.".into()))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|err| AuthNZError::InvalidToken(format!("Invalid OIDC RSA JWK: {err}")))?
        }
        "EC" => {
            let x = candidate
                .get("x")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthNZError::InvalidToken("OIDC EC JWK missing 'x'.".into()))?;
            let y = candidate
                .get("y")
                .and_then(Value::as_str)
                .ok_or_else(|| AuthNZError::InvalidToken("OIDC EC JWK missing 'y'.".into()))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|err| AuthNZError::InvalidToken(format!("Invalid OIDC EC JWK: {err}")))?
        }
        _ => {
            return Err(AuthNZError::InvalidToken(format!(
                "Unsupported OIDC JWK kty '{kty}'."
            )));
        }
    };

    let mut validation = Validation::new(alg);
    validation.leeway = 60;
    validation.validate_aud = false; // validated explicitly below for flexible string/array `aud`
    validation.set_required_spec_claims(&["sub", "exp"]);

    let data = decode::<Value>(id_token, &decoding_key, &validation).map_err(map_jwt_error)?;
    let claims = data.claims;

    // Validate `aud` (either string == client_id or array containing client_id)
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_audience,
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == expected_audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(AuthNZError::InvalidToken(
            "OIDC id_token 'aud' claim does not match client_id.".into(),
        ));
    }

    // Validate `iss` if expected_issuer is provided
    if let Some(exp_iss) = expected_issuer {
        let actual_iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim_end_matches('/');
        if actual_iss != exp_iss.trim_end_matches('/') {
            return Err(AuthNZError::InvalidToken(format!(
                "OIDC id_token issuer mismatch: expected '{exp_iss}', got '{actual_iss}'."
            )));
        }
    }

    // Validate `nonce` if expected_nonce is provided
    if let Some(exp_nonce) = expected_nonce {
        let actual_nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
        if actual_nonce != exp_nonce {
            return Err(AuthNZError::InvalidToken(
                "OIDC id_token 'nonce' claim mismatch.".into(),
            ));
        }
    }

    Ok(claims)
}

fn map_jwt_error(err: jsonwebtoken::errors::Error) -> AuthNZError {
    match err.kind() {
        ErrorKind::ExpiredSignature => AuthNZError::TokenExpired("Token has expired".into()),
        _ => AuthNZError::InvalidToken(format!("Invalid token: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave4_verify_access_token_with_jwks_enforces_type_eddsa_iss_aud_and_expiry() {
        let kp = Ed25519KeyPair::generate(Some("ed-w4".into())).unwrap();
        let svc = JwtService::ed25519(kp, None).with_issuer_audience(
            Some("https://auth.example.com".into()),
            Some("https://api.example.com".into()),
        );
        let jwks = svc.jwks();

        let access = svc.create_access_token("u-1", None, 300).unwrap();
        let refresh = svc.create_refresh_token("u-1", None, 3600, None).unwrap();
        let expired = svc.create_access_token("u-1", None, -30).unwrap();

        // Valid access token with matching iss & aud passes
        let claims = verify_access_token_with_jwks(
            &access,
            &jwks,
            Some("https://auth.example.com/"),
            Some("https://api.example.com"),
        )
        .unwrap();
        assert_eq!(claims.sub, "u-1");
        assert_eq!(claims.token_type, TokenType::Access);

        // Refresh token MUST be rejected by verify_access_token_with_jwks (#21)
        let err_ref = verify_access_token_with_jwks(&refresh, &jwks, None, None).unwrap_err();
        assert!(matches!(err_ref, AuthNZError::InvalidToken(_)));

        // Wrong issuer / audience MUST be rejected (#18)
        assert!(verify_access_token_with_jwks(
            &access,
            &jwks,
            Some("https://other-issuer.example.com"),
            Some("https://api.example.com"),
        )
        .is_err());
        assert!(verify_access_token_with_jwks(
            &access,
            &jwks,
            Some("https://auth.example.com"),
            Some("https://billing.example.com"),
        )
        .is_err());

        // Expired token reports AuthNZError::TokenExpired (#24)
        let err_exp = verify_access_token_with_jwks(&expired, &jwks, None, None).unwrap_err();
        assert!(matches!(err_exp, AuthNZError::TokenExpired(_)));

        // Non-OKP / RS256 JWK MUST be rejected even if kid matches (#21)
        let mut fake_jwks = jwks.clone();
        fake_jwks.keys[0].kty = "RSA".into();
        fake_jwks.keys[0].alg = "RS256".into();
        assert!(verify_access_token_with_jwks(&access, &fake_jwks, None, None).is_err());
    }
}
