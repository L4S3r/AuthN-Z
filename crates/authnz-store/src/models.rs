use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

fn default_tokens_valid_after() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH
}

fn default_token_version() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub hashed_password: String,
    pub is_active: bool,
    #[serde(default)]
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub roles: Vec<String>,
    pub metadata: Value,
    #[serde(default = "default_tokens_valid_after")]
    pub tokens_valid_after: DateTime<Utc>,
    #[serde(default = "default_token_version")]
    pub token_version: i64,
    #[serde(default)]
    pub mfa_last_totp_step: Option<i64>,
}

impl UserRecord {
    /// Strip sensitive MFA fields (`mfa_secret`, `backup_codes`, `pending_*`) before returning over HTTP.
    pub fn safe_metadata(&self) -> Map<String, Value> {
        let mut map = self.metadata.as_object().cloned().unwrap_or_default();
        map.remove("mfa_secret");
        map.remove("backup_codes");
        map.remove("pending_mfa_secret");
        map.remove("pending_backup_codes");
        map
    }

    pub fn display_name(&self) -> String {
        self.metadata
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| self.username.clone())
    }

    pub fn avatar_url(&self) -> Option<String> {
        self.metadata
            .get("avatar_url")
            .and_then(Value::as_str)
            .map(String::from)
    }

    pub fn is_email_verified(&self) -> bool {
        self.email_verified_at.is_some()
    }

    /// True if the user has a real password (false only when explicitly marked passwordless on OAuth/magic-link auto-signup).
    pub fn has_password(&self) -> bool {
        self.metadata
            .get("password_set")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }

    pub fn passkey_count(&self) -> usize {
        self.metadata
            .get("passkeys")
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    }

    pub fn to_public_json(&self) -> Value {
        let safe_meta = self.safe_metadata();
        serde_json::json!({
            "id": self.id.to_string(),
            "name": self.display_name(),
            "username": self.username,
            "email": self.email,
            "email_verified": self.email_verified_at.is_some(),
            "email_verified_at": self.email_verified_at.map(|d| d.to_rfc3339()),
            "avatar_url": self.avatar_url(),
            "is_active": if self.is_active { 1 } else { 0 },
            "roles": self.roles,
            "metadata": safe_meta,
            "created_at": self.created_at.to_rfc3339(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateUserInput {
    pub username: String,
    pub email: String,
    pub hashed_password: String,
    pub is_active: bool,
    pub roles: Vec<String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateUserInput {
    pub username: Option<String>,
    pub email: Option<String>,
    pub hashed_password: Option<String>,
    pub is_active: Option<bool>,
    pub roles: Option<Vec<String>>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDeviceRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub device_label: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
}

impl TrustedDeviceRecord {
    pub fn to_public_json(&self, is_current: bool) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "user_id": self.user_id.to_string(),
            "device_label": self.device_label,
            "ip_address": self.ip_address,
            "created_at": self.created_at.to_rfc3339(),
            "expires_at": self.expires_at.to_rfc3339(),
            "last_used_at": self.last_used_at.to_rfc3339(),
            "is_current_device": is_current,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRecord {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl WorkspaceRecord {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "name": self.name,
            "slug": self.slug,
            "description": self.description.clone().unwrap_or_default(),
            "created_by": self.created_by,
            "created_at": self.created_at.to_rfc3339(),
            "updated_at": self.updated_at.to_rfc3339(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMemberRecord {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub user_id: Option<Uuid>,
    pub email: String,
    pub name: Option<String>,
    pub role: String,
    pub department: String,
    pub status: String,
    pub invited_by: Option<String>,
    pub invite_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub invited_at: DateTime<Utc>,
}

impl WorkspaceMemberRecord {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "workspace_id": self.workspace_id.to_string(),
            "user_id": self.user_id.map(|u| u.to_string()),
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "department": self.department,
            "status": self.status,
            "invited_by": self.invited_by,
            "expires_at": self.expires_at.map(|d| d.to_rfc3339()),
            "invited_at": self.invited_at.to_rfc3339(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub event_type: String,
    pub severity: String,
    pub subject_id: Option<String>,
    pub action: Option<String>,
    pub resource: Option<String>,
    pub reason: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Value,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub workspace_id: Option<Uuid>,
    pub include_global: bool,
    pub event_type: Option<String>,
    pub severity: Option<String>,
    pub subject_id: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub workspace_id: Option<Uuid>,
    pub event_type: String,
    pub severity: String,
    pub subject_id: Option<String>,
    pub action: Option<String>,
    pub resource: Option<String>,
    pub reason: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStats {
    pub users: i64,
    pub workspaces: i64,
    pub workspace_members: i64,
    pub trusted_devices: i64,
    pub password_reset_tokens: i64,
    pub audit_logs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKeyRecord {
    pub kid: String,
    pub algorithm: String,
    pub public_jwk: Value,
    pub encrypted_private_key: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceClientRecord {
    pub id: Uuid,
    pub client_id: String,
    pub client_secret_hash: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEndpointRecord {
    pub id: Uuid,
    pub url: String,
    pub signing_secret: String,
    pub events: Vec<String>,
    pub is_sync: bool,
    pub timeout_ms: i32,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookOutboxRecord {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_type: String,
    pub payload: Value,
    pub attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Single-use SHA-256 hashed verification token or email-salted 6-digit OTP (`email_verify`, `magic_link`, `email_otp`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationTokenRecord {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub email: String,
    pub purpose: String,
    pub token_hash: String,
    pub attempts: i32,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum OtpVerifyOutcome {
    Verified(VerificationTokenRecord),
    Invalid { remaining_attempts: i32 },
    ExhaustedOrExpired,
}

/// First-class external OAuth/OIDC/SAML identity linked to a local Auth N&Z user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIdentityRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    pub email: Option<String>,
    pub profile: Value,
    pub created_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
}

impl UserIdentityRecord {
    pub fn to_public_json(&self) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "user_id": self.user_id.to_string(),
            "provider": self.provider,
            "provider_user_id": self.provider_user_id,
            "email": self.email,
            "profile": self.profile,
            "created_at": self.created_at.to_rfc3339(),
            "last_used_at": self.last_used_at.to_rfc3339(),
        })
    }
}

/// First-class indexed WebAuthn Level 3 passkey credential record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredentialRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: String,
    pub public_key: String,
    pub cose_alg: i32,
    pub aaguid: String,
    pub sign_count: u32,
    pub device_label: String,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub user_verified: bool,
    pub attestation_format: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
}

impl WebAuthnCredentialRecord {
    pub fn to_public_json(&self) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "credential_id": self.credential_id,
            "public_key": self.public_key,
            "cose_alg": self.cose_alg,
            "aaguid": self.aaguid,
            "sign_count": self.sign_count,
            "device_label": self.device_label,
            "transports": self.transports,
            "backup_eligible": self.backup_eligible,
            "backup_state": self.backup_state,
            "user_verified": self.user_verified,
            "attestation_format": self.attestation_format,
            "created_at": self.created_at.to_rfc3339(),
            "last_used_at": self.last_used_at.to_rfc3339(),
        })
    }
}

/// Runtime-configurable generic OIDC or SAML 2.0 enterprise SSO provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoProviderRecord {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub protocol: String, // "oidc" | "saml"
    pub workspace_id: Option<Uuid>,
    pub email_domains: Vec<String>,
    pub is_active: bool,

    // OIDC fields
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_encrypted: Option<String>,
    pub scopes: Vec<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: Option<String>,

    // SAML 2.0 fields
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_certificate_pem: Option<String>,
    pub sp_entity_id: Option<String>,
    pub allow_idp_initiated: bool,

    pub attribute_mapping: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SsoProviderRecord {
    /// Public/admin representation — NEVER exposes encrypted or plaintext client secrets.
    pub fn to_public_json(&self) -> Value {
        serde_json::json!({
            "id": self.id.to_string(),
            "slug": self.slug,
            "display_name": self.display_name,
            "protocol": self.protocol,
            "workspace_id": self.workspace_id.map(|w| w.to_string()),
            "email_domains": self.email_domains,
            "is_active": self.is_active,
            "issuer_url": self.issuer_url,
            "client_id": self.client_id,
            "has_client_secret": self.client_secret_encrypted.is_some(),
            "scopes": self.scopes,
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "userinfo_endpoint": self.userinfo_endpoint,
            "jwks_uri": self.jwks_uri,
            "idp_entity_id": self.idp_entity_id,
            "idp_sso_url": self.idp_sso_url,
            "has_idp_certificate": self.idp_certificate_pem.is_some(),
            "sp_entity_id": self.sp_entity_id,
            "allow_idp_initiated": self.allow_idp_initiated,
            "attribute_mapping": self.attribute_mapping,
            "created_at": self.created_at.to_rfc3339(),
            "updated_at": self.updated_at.to_rfc3339(),
        })
    }
}
