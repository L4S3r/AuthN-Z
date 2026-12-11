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
    pkcs8_pem: String,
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
            pkcs8_pem: pkcs8.to_string(),
            public_raw,
        })
    }

    pub fn from_pkcs8_pem(kid: impl Into<String>, pem: &str) -> Result<Self> {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        let signing = SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| AuthNZError::Crypto(format!("Invalid Ed25519 PKCS#8 PEM: {e}")))?;
        Ok(Self {
            kid: kid.into(),
            pkcs8_pem: pem.to_string(),
            public_raw: signing.verifying_key().to_bytes(),
        })
    }

    pub fn pkcs8_pem(&self) -> &str {
        &self.pkcs8_pem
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
    hs256_secret: Option<String>,
    hs256_accept_until: Option<i64>,
    ed25519_primary: Option<Ed25519KeyPair>,
    extra_public_jwks: Vec<Jwk>,
}

impl JwtService {
    /// Construct a legacy HS256-compatible service (matches Python v1 `TokenService`).
    pub fn hs256(secret: impl Into<String>) -> Self {
        Self {
            hs256_secret: Some(secret.into()),
            hs256_accept_until: None,
            ed25519_primary: None,
            extra_public_jwks: Vec::new(),
        }
    }

    /// Construct a v2 asymmetric EdDSA service with optional legacy HS256 verification fallback.
    pub fn ed25519(primary: Ed25519KeyPair, legacy_hs256_secret: Option<String>) -> Self {
        Self {
            hs256_secret: legacy_hs256_secret,
            hs256_accept_until: None,
            ed25519_primary: Some(primary),
            extra_public_jwks: Vec::new(),
        }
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
        let now = Utc::now().timestamp();
        let claims = build_claims(
            subject_id,
            now,
            now + lifetime_seconds,
            TokenType::Access,
            None,
            extra_claims,
        );
        self.sign(&claims)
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
        let claims = build_claims(
            subject_id,
            now,
            now + lifetime_seconds,
            TokenType::Refresh,
            Some(fid),
            extra_claims,
        );
        self.sign(&claims)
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
            let key = EncodingKey::from_secret(secret.as_bytes());
            return encode(&header, claims, &key)
                .map_err(|e| AuthNZError::Crypto(format!("HS256 JWT signing failed: {e}")));
        }
        Err(AuthNZError::Crypto("No JWT signing key configured.".into()))
    }

    /// Decode and verify a JWT signed with EdDSA (using configured JWKS) or legacy HS256.
    pub fn decode_and_verify(&self, token: &str) -> Result<TokenClaims> {
        let header = decode_header(token)
            .map_err(|e| AuthNZError::InvalidToken(format!("Malformed JWT header: {e}")))?;

        match header.alg {
            Algorithm::EdDSA => {
                let jwks = self.jwks();
                verify_token_with_jwks(token, &jwks)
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
                    &DecodingKey::from_secret(secret.as_bytes()),
                    &validation,
                )
                .map(|data| data.claims)
                .map_err(map_jwt_error)
            }
            other => Err(AuthNZError::InvalidToken(format!(
                "Unsupported JWT algorithm: {other:?}"
            ))),
        }
    }
}

/// Standalone stateless verification against a JWKS document (used by SDKs, PyO3, napi-rs, WASM).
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

fn build_claims(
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

fn map_jwt_error(err: jsonwebtoken::errors::Error) -> AuthNZError {
    match err.kind() {
        ErrorKind::ExpiredSignature => AuthNZError::TokenExpired("Token has expired".into()),
        _ => AuthNZError::InvalidToken(format!("Invalid token: {err}")),
    }
}
