use async_trait::async_trait;
use authnz_core::Result;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::models::{
    AuditLogRecord, AuditQuery, CreateUserInput, DbStats, NewAuditEvent, OtpVerifyOutcome,
    PasswordResetRecord, ServiceClientRecord, SigningKeyRecord, SsoProviderRecord,
    TrustedDeviceRecord, UpdateUserInput, UserIdentityRecord, UserRecord, VerificationTokenRecord,
    WebAuthnCredentialRecord, WebhookEndpointRecord, WebhookOutboxRecord, WorkspaceMemberRecord,
    WorkspaceRecord,
};

#[async_trait]
pub trait IdentityStore: Send + Sync {
    async fn ping(&self) -> Result<()>;
    async fn stats(&self) -> Result<DbStats>;

    // --- Users ---
    async fn create_user(&self, input: CreateUserInput) -> Result<UserRecord>;
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>>;
    async fn get_user_by_identifier(&self, identifier: &str) -> Result<Option<UserRecord>>;
    async fn update_user(&self, id: Uuid, updates: UpdateUserInput) -> Result<bool>;
    async fn delete_user(&self, id: Uuid) -> Result<bool>;
    async fn list_users(
        &self,
        is_active: Option<bool>,
        role: Option<&str>,
    ) -> Result<Vec<UserRecord>>;
    async fn mark_user_email_verified(&self, user_id: Uuid) -> Result<bool>;
    /// Atomically bump `tokens_valid_after = NOW()` and increment `token_version` so all
    /// previously issued access and refresh tokens for `user_id` are immediately invalidated.
    async fn revoke_all_user_tokens(&self, user_id: Uuid) -> Result<(DateTime<Utc>, i64)>;
    /// Atomically advance `mfa_last_totp_step` if `step > previous`; returns `false` on replay.
    async fn record_mfa_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool>;
    /// Clear `mfa_last_totp_step` (on MFA disable or fresh re-enrollment).
    async fn reset_mfa_totp_step(&self, user_id: Uuid) -> Result<()>;
    /// Replace all stored MFA backup code hashes for `user_id` atomically.
    async fn replace_mfa_backup_codes(&self, user_id: Uuid, code_hashes: &[String]) -> Result<()>;
    /// Atomically backfill legacy `users.metadata.backup_codes` into `user_mfa_backup_codes`
    /// and remove the legacy metadata key in a single transaction/lock (N7).
    /// Returns `true` iff this call performed the one-time migration.
    async fn migrate_legacy_mfa_backup_codes(
        &self,
        user_id: Uuid,
        code_hashes: &[String],
    ) -> Result<bool>;
    /// Atomically delete one matching MFA backup code hash for `user_id`; returns `true` iff consumed.
    async fn consume_mfa_backup_code(&self, user_id: Uuid, code_hash: &str) -> Result<bool>;
    /// Count remaining single-use backup codes stored in `user_mfa_backup_codes` for `user_id`.
    async fn count_mfa_backup_codes(&self, user_id: Uuid) -> Result<usize>;

    // --- Email Verification, Magic Link & Email OTP Tokens ---
    async fn create_verification_token(
        &self,
        user_id: Option<Uuid>,
        email: &str,
        purpose: &str,
        token_hash: &str,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationTokenRecord>;
    async fn consume_verification_token(
        &self,
        purpose: &str,
        token_hash: &str,
    ) -> Result<Option<VerificationTokenRecord>>;
    async fn verify_and_consume_email_otp(
        &self,
        email: &str,
        token_hash: &str,
        max_attempts: i32,
    ) -> Result<OtpVerifyOutcome>;

    // --- External Linked Identities (Account Linking) ---
    async fn upsert_user_identity(
        &self,
        user_id: Uuid,
        provider: &str,
        provider_user_id: &str,
        email: Option<&str>,
        profile: serde_json::Value,
    ) -> Result<UserIdentityRecord>;
    async fn get_user_identity_by_provider(
        &self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentityRecord>>;
    async fn list_user_identities(&self, user_id: Uuid) -> Result<Vec<UserIdentityRecord>>;
    async fn delete_user_identity(
        &self,
        user_id: Uuid,
        id_or_provider: &str,
    ) -> Result<Option<UserIdentityRecord>>;

    // --- WebAuthn Level 3 Passkey Credentials ---
    async fn create_webauthn_credential(
        &self,
        record: WebAuthnCredentialRecord,
    ) -> Result<WebAuthnCredentialRecord>;
    async fn get_webauthn_credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>>;
    async fn list_webauthn_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<WebAuthnCredentialRecord>>;
    async fn update_webauthn_credential_usage(
        &self,
        credential_id: &str,
        new_sign_count: u32,
        backup_state: bool,
        user_verified: bool,
    ) -> Result<bool>;
    async fn rename_webauthn_credential(
        &self,
        user_id: Uuid,
        credential_id: &str,
        device_label: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>>;
    async fn delete_webauthn_credential(&self, user_id: Uuid, credential_id: &str) -> Result<bool>;

    // --- Password Resets ---
    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &str,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<()>;
    async fn verify_password_reset_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<PasswordResetRecord>>;
    async fn consume_password_reset_token(
        &self,
        token_hash: &str,
        new_hashed_password: &str,
    ) -> Result<Option<Uuid>>;

    // --- Trusted Devices ---
    async fn create_trusted_device(
        &self,
        user_id: Uuid,
        token_hash: &str,
        device_label: &str,
        user_agent: Option<&str>,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<TrustedDeviceRecord>;
    async fn verify_trusted_device(
        &self,
        user_id: Uuid,
        token_hash: &str,
        user_agent: Option<&str>,
        ip_address: Option<&str>,
    ) -> Result<Option<TrustedDeviceRecord>>;
    async fn list_trusted_devices(&self, user_id: Uuid) -> Result<Vec<TrustedDeviceRecord>>;
    async fn revoke_trusted_device(&self, user_id: Uuid, device_id: Uuid) -> Result<bool>;
    async fn revoke_all_trusted_devices(&self, user_id: Uuid) -> Result<u64>;

    // --- Workspaces & Members ---
    async fn create_workspace(
        &self,
        name: &str,
        slug: &str,
        description: Option<&str>,
        created_by_user: &UserRecord,
    ) -> Result<WorkspaceRecord>;
    async fn get_workspace(&self, id_or_slug: &str) -> Result<Option<WorkspaceRecord>>;
    async fn list_workspaces_for_user(
        &self,
        user_id: Uuid,
        email: &str,
        is_superadmin: bool,
    ) -> Result<Vec<(WorkspaceRecord, String)>>;
    async fn update_workspace(
        &self,
        id: Uuid,
        name: Option<&str>,
        slug: Option<&str>,
        description: Option<&str>,
    ) -> Result<Option<WorkspaceRecord>>;
    async fn delete_workspace(&self, id: Uuid) -> Result<bool>;
    async fn list_workspace_members(
        &self,
        workspace_id: Uuid,
    ) -> Result<Vec<WorkspaceMemberRecord>>;
    async fn get_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id: Option<Uuid>,
        email: Option<&str>,
    ) -> Result<Option<WorkspaceMemberRecord>>;
    #[allow(clippy::too_many_arguments)]
    async fn invite_workspace_member(
        &self,
        workspace_id: Uuid,
        email: &str,
        name: Option<&str>,
        role: &str,
        department: &str,
        invited_by: &str,
        invite_token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<WorkspaceMemberRecord>;
    async fn get_workspace_invite_by_token(
        &self,
        token: &str,
    ) -> Result<Option<(WorkspaceMemberRecord, WorkspaceRecord)>>;
    async fn accept_workspace_invite(&self, token: &str, user_id: Uuid) -> Result<bool>;
    async fn update_workspace_member_role(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
        role: &str,
    ) -> Result<bool>;
    async fn remove_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
    ) -> Result<bool>;

    // --- Audit Logs ---
    async fn record_audit(&self, event: NewAuditEvent) -> Result<()>;
    async fn query_audit(&self, query: AuditQuery) -> Result<Vec<AuditLogRecord>>;
    async fn purge_audit_logs(&self) -> Result<u64>;

    // --- Signing Keys (v2 JWKS & Rotation) ---
    async fn insert_signing_key(&self, record: SigningKeyRecord) -> Result<()>;
    async fn list_signing_keys(&self) -> Result<Vec<SigningKeyRecord>>;
    async fn retire_other_signing_keys(&self, keep_kid: &str) -> Result<u64>;

    // --- Service Clients (v2 RFC 7662 Introspection Auth) ---
    async fn create_service_client(
        &self,
        record: ServiceClientRecord,
    ) -> Result<ServiceClientRecord>;
    async fn get_service_client(&self, client_id: &str) -> Result<Option<ServiceClientRecord>>;
    async fn list_service_clients(&self) -> Result<Vec<ServiceClientRecord>>;
    async fn delete_service_client(&self, client_id: &str) -> Result<bool>;

    // --- Dynamic OIDC & SAML 2.0 SSO Providers ---
    async fn upsert_sso_provider(&self, record: SsoProviderRecord) -> Result<SsoProviderRecord>;
    async fn get_sso_provider(&self, slug: &str) -> Result<Option<SsoProviderRecord>>;
    async fn list_sso_providers(
        &self,
        protocol: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<SsoProviderRecord>>;
    async fn find_sso_providers_by_domain(&self, domain: &str) -> Result<Vec<SsoProviderRecord>>;
    async fn delete_sso_provider(&self, slug: &str) -> Result<bool>;

    // --- Webhooks & Transactional Outbox ---
    async fn create_webhook_endpoint(
        &self,
        record: WebhookEndpointRecord,
    ) -> Result<WebhookEndpointRecord>;
    async fn list_active_webhook_endpoints(&self) -> Result<Vec<WebhookEndpointRecord>>;
    async fn enqueue_webhook(
        &self,
        endpoint_id: Uuid,
        event_type: &str,
        payload: serde_json::Value,
    ) -> Result<WebhookOutboxRecord>;
    async fn fetch_pending_webhooks(&self, limit: i64) -> Result<Vec<WebhookOutboxRecord>>;
    async fn mark_webhook_delivered(&self, id: Uuid) -> Result<()>;
    async fn mark_webhook_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_attempt_at: DateTime<Utc>,
        last_error: &str,
    ) -> Result<()>;
}
