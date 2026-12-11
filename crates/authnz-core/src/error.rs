use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, AuthNZError>;

/// RFC 7807 Problem Details wire representation matching Python `exceptions.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub code: String,
    #[serde(flatten, default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

impl ProblemDetails {
    pub fn new(
        status: u16,
        code: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        let code_str = code.into();
        let slug = code_str.to_lowercase().replace('_', "-");
        Self {
            type_uri: format!("https://errors.authnz.dev/{slug}"),
            title: title.into(),
            status,
            detail: detail.into(),
            code: code_str,
            extra: Map::new(),
        }
    }

    pub fn with_extra(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }
}

#[derive(Debug, Error)]
pub enum AuthNZError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    InvalidCredentials(String),

    #[error("Account is temporarily locked for {retry_after_seconds} seconds: {detail}")]
    AccountLocked {
        retry_after_seconds: u64,
        detail: String,
    },

    #[error("Multi-Factor Authentication challenge required.")]
    MfaRequired {
        challenge_id: String,
        user_id: String,
    },

    #[error("{0}")]
    TokenRevoked(String),

    #[error("{0}")]
    TokenExpired(String),

    #[error("{0}")]
    InvalidToken(String),

    #[error("{detail}")]
    PermissionDenied {
        detail: String,
        required_permission: Option<String>,
        required_role: Option<String>,
    },

    #[error("{0}")]
    NotFound(String),

    #[error("Workspace '{0}' not found.")]
    WorkspaceNotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("Rate limit exceeded. Try again in {retry_after_seconds} seconds.")]
    RateLimitExceeded { retry_after_seconds: u64 },

    #[error("{0}")]
    WebAuthnVerificationFailed(String),

    #[error("{0}")]
    WebAuthnCloneDetected(String),

    #[error("Cryptography error: {0}")]
    Crypto(String),

    #[error("Policy error: {0}")]
    Policy(String),
}

impl AuthNZError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::InvalidCredentials(_)
            | Self::TokenRevoked(_)
            | Self::TokenExpired(_)
            | Self::InvalidToken(_)
            | Self::WebAuthnVerificationFailed(_)
            | Self::WebAuthnCloneDetected(_) => 401,
            Self::MfaRequired { .. } | Self::PermissionDenied { .. } => 403,
            Self::NotFound(_) | Self::WorkspaceNotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::AccountLocked { .. } => 423,
            Self::RateLimitExceeded { .. } => 429,
            Self::Crypto(_) | Self::Policy(_) => 500,
        }
    }

    pub fn to_problem_details(&self) -> ProblemDetails {
        match self {
            Self::BadRequest(msg) => ProblemDetails::new(400, "BAD_REQUEST", "Bad Request", msg),
            Self::InvalidCredentials(msg) => {
                ProblemDetails::new(401, "INVALID_CREDENTIALS", "Invalid Credentials", msg)
            }
            Self::AccountLocked {
                retry_after_seconds,
                detail,
            } => ProblemDetails::new(423, "ACCOUNT_LOCKED", "Account Locked", detail)
                .with_extra("retry_after_seconds", Value::from(*retry_after_seconds)),
            Self::MfaRequired {
                challenge_id,
                user_id,
            } => ProblemDetails::new(
                403,
                "MFA_REQUIRED",
                "MFA Required",
                "Multi-Factor Authentication challenge required.",
            )
            .with_extra("challenge_id", Value::from(challenge_id.clone()))
            .with_extra("user_id", Value::from(user_id.clone())),
            Self::TokenRevoked(msg) => {
                ProblemDetails::new(401, "TOKEN_REVOKED", "Token Revoked", msg)
            }
            Self::TokenExpired(msg) => {
                ProblemDetails::new(401, "TOKEN_EXPIRED", "Token Expired", msg)
            }
            Self::InvalidToken(msg) => {
                ProblemDetails::new(401, "INVALID_TOKEN", "Invalid Token", msg)
            }
            Self::PermissionDenied {
                detail,
                required_permission,
                required_role,
            } => {
                let mut pd =
                    ProblemDetails::new(403, "PERMISSION_DENIED", "Permission Denied", detail);
                if let Some(p) = required_permission {
                    pd = pd.with_extra("required_permission", Value::from(p.clone()));
                }
                if let Some(r) = required_role {
                    pd = pd.with_extra("required_role", Value::from(r.clone()));
                }
                pd
            }
            Self::NotFound(msg) => ProblemDetails::new(404, "NOT_FOUND", "Resource Not Found", msg),
            Self::WorkspaceNotFound(id) => ProblemDetails::new(
                404,
                "WORKSPACE_NOT_FOUND",
                "Workspace Not Found",
                format!("Workspace '{id}' not found."),
            ),
            Self::Conflict(msg) => ProblemDetails::new(409, "CONFLICT", "Resource Conflict", msg),
            Self::RateLimitExceeded {
                retry_after_seconds,
            } => ProblemDetails::new(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Rate Limit Exceeded",
                format!("Rate limit exceeded. Please try again in {retry_after_seconds} seconds."),
            )
            .with_extra("retry_after_seconds", Value::from(*retry_after_seconds)),
            Self::WebAuthnVerificationFailed(msg) => ProblemDetails::new(
                401,
                "WEBAUTHN_VERIFICATION_FAILED",
                "WebAuthn Verification Failed",
                msg,
            ),
            Self::WebAuthnCloneDetected(msg) => ProblemDetails::new(
                401,
                "WEBAUTHN_CLONE_DETECTED",
                "WebAuthn Clone Detected",
                msg,
            ),
            Self::Crypto(msg) => ProblemDetails::new(500, "CRYPTO_ERROR", "Crypto Error", msg),
            Self::Policy(msg) => ProblemDetails::new(500, "POLICY_ERROR", "Policy Error", msg),
        }
    }
}
