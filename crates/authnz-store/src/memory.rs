use async_trait::async_trait;
use authnz_core::{device::verify_user_agent_binding, AuthNZError, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::models::{
    AuditLogRecord, AuditQuery, CreateUserInput, DbStats, NewAuditEvent, OtpVerifyOutcome,
    PasswordResetRecord, ServiceClientRecord, SigningKeyRecord, SsoProviderRecord,
    TrustedDeviceRecord, UpdateUserInput, UserIdentityRecord, UserRecord, VerificationTokenRecord,
    WebAuthnCredentialRecord, WebhookEndpointRecord, WebhookOutboxRecord, WorkspaceMemberRecord,
    WorkspaceRecord,
};
use crate::traits::IdentityStore;

#[derive(Default)]
struct MemoryData {
    users: HashMap<Uuid, UserRecord>,
    reset_tokens: Vec<(String, PasswordResetRecord)>,
    devices: HashMap<Uuid, TrustedDeviceRecord>,
    workspaces: HashMap<Uuid, WorkspaceRecord>,
    members: HashMap<Uuid, WorkspaceMemberRecord>,
    audits: Vec<AuditLogRecord>,
    signing_keys: Vec<SigningKeyRecord>,
    service_clients: HashMap<String, ServiceClientRecord>,
    webhook_endpoints: Vec<WebhookEndpointRecord>,
    webhook_outbox: Vec<WebhookOutboxRecord>,
    verification_tokens: Vec<VerificationTokenRecord>,
    user_identities: Vec<UserIdentityRecord>,
    webauthn_credentials: Vec<WebAuthnCredentialRecord>,
    sso_providers: HashMap<String, SsoProviderRecord>,
    mfa_backup_codes: HashMap<Uuid, Vec<String>>,
}

/// Thread-safe in-memory `IdentityStore` for fast tests and zero-DB local contract runs.
#[derive(Default)]
pub struct MemoryStore {
    inner: RwLock<MemoryData>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl IdentityStore for MemoryStore {
    async fn ping(&self) -> Result<()> {
        Ok(())
    }

    async fn stats(&self) -> Result<DbStats> {
        let g = self.inner.read().await;
        Ok(DbStats {
            users: g.users.len() as i64,
            workspaces: g.workspaces.len() as i64,
            workspace_members: g.members.len() as i64,
            trusted_devices: g.devices.len() as i64,
            password_reset_tokens: g.reset_tokens.len() as i64,
            audit_logs: g.audits.len() as i64,
        })
    }

    async fn create_user(&self, input: CreateUserInput) -> Result<UserRecord> {
        let mut g = self.inner.write().await;
        let clean_username = input.username.trim().to_string();
        let clean_email = input.email.trim().to_lowercase();

        if g.users.values().any(|u| {
            u.email.eq_ignore_ascii_case(&clean_email)
                || u.username.eq_ignore_ascii_case(&clean_username)
        }) {
            return Err(AuthNZError::Conflict(
                "User with this username or email address already exists.".into(),
            ));
        }

        let user = UserRecord {
            id: Uuid::new_v4(),
            username: clean_username,
            email: clean_email,
            hashed_password: input.hashed_password,
            is_active: input.is_active,
            email_verified_at: None,
            created_at: Utc::now(),
            roles: input.roles,
            metadata: input.metadata,
            tokens_valid_after: DateTime::UNIX_EPOCH,
            token_version: 1,
            mfa_last_totp_step: None,
        };
        g.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>> {
        let g = self.inner.read().await;
        Ok(g.users.get(&id).cloned())
    }

    async fn get_user_by_identifier(&self, identifier: &str) -> Result<Option<UserRecord>> {
        let clean = identifier.trim().to_lowercase();
        let g = self.inner.read().await;
        Ok(g.users
            .values()
            .find(|u| u.username.to_lowercase() == clean || u.email.to_lowercase() == clean)
            .cloned())
    }

    async fn update_user(&self, id: Uuid, updates: UpdateUserInput) -> Result<bool> {
        let mut g = self.inner.write().await;
        let Some(u) = g.users.get_mut(&id) else {
            return Ok(false);
        };
        if let Some(username) = updates.username {
            u.username = username;
        }
        if let Some(email) = updates.email {
            u.email = email.trim().to_lowercase();
        }
        if let Some(hp) = updates.hashed_password {
            u.hashed_password = hp;
        }
        if let Some(active) = updates.is_active {
            u.is_active = active;
        }
        if let Some(roles) = updates.roles {
            u.roles = roles;
        }
        if let Some(meta) = updates.metadata {
            u.metadata = meta;
        }
        Ok(true)
    }

    async fn delete_user(&self, id: Uuid) -> Result<bool> {
        let mut g = self.inner.write().await;
        let removed = g.users.remove(&id).is_some();
        if removed {
            g.verification_tokens.retain(|t| t.user_id != Some(id));
            g.user_identities.retain(|i| i.user_id != id);
            g.webauthn_credentials.retain(|c| c.user_id != id);
            g.mfa_backup_codes.remove(&id);
        }
        Ok(removed)
    }

    async fn list_users(
        &self,
        is_active: Option<bool>,
        role: Option<&str>,
    ) -> Result<Vec<UserRecord>> {
        let g = self.inner.read().await;
        let mut out: Vec<UserRecord> = g
            .users
            .values()
            .filter(|u| is_active.is_none_or(|a| u.is_active == a))
            .filter(|u| {
                role.is_none_or(|r| {
                    let lr = r.trim().to_lowercase();
                    u.roles.iter().any(|ur| ur.to_lowercase() == lr)
                })
            })
            .cloned()
            .collect();
        out.sort_by_key(|u| u.created_at);
        Ok(out)
    }

    async fn mark_user_email_verified(&self, user_id: Uuid) -> Result<bool> {
        let mut g = self.inner.write().await;
        let Some(u) = g.users.get_mut(&user_id) else {
            return Ok(false);
        };
        if u.email_verified_at.is_none() {
            u.email_verified_at = Some(Utc::now());
        }
        Ok(true)
    }

    async fn revoke_all_user_tokens(&self, user_id: Uuid) -> Result<(DateTime<Utc>, i64)> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        if let Some(u) = g.users.get_mut(&user_id) {
            u.tokens_valid_after = now;
            u.token_version = u.token_version.saturating_add(1);
            return Ok((u.tokens_valid_after, u.token_version));
        }
        Ok((now, 1))
    }

    async fn record_mfa_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let mut g = self.inner.write().await;
        let Some(u) = g.users.get_mut(&user_id) else {
            return Ok(false);
        };
        if u.mfa_last_totp_step.is_some_and(|prev| step <= prev) {
            return Ok(false);
        }
        u.mfa_last_totp_step = Some(step);
        Ok(true)
    }

    async fn reset_mfa_totp_step(&self, user_id: Uuid) -> Result<()> {
        let mut g = self.inner.write().await;
        if let Some(u) = g.users.get_mut(&user_id) {
            u.mfa_last_totp_step = None;
        }
        Ok(())
    }

    async fn replace_mfa_backup_codes(&self, user_id: Uuid, code_hashes: &[String]) -> Result<()> {
        let mut g = self.inner.write().await;
        if code_hashes.is_empty() {
            g.mfa_backup_codes.remove(&user_id);
        } else {
            g.mfa_backup_codes.insert(user_id, code_hashes.to_vec());
        }
        Ok(())
    }

    async fn migrate_legacy_mfa_backup_codes(
        &self,
        user_id: Uuid,
        code_hashes: &[String],
    ) -> Result<bool> {
        if code_hashes.is_empty() {
            return Ok(false);
        }
        let mut g = self.inner.write().await;
        let has_legacy = g
            .users
            .get(&user_id)
            .and_then(|u| u.metadata.as_object())
            .and_then(|m| m.get("backup_codes"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if !has_legacy {
            return Ok(false);
        }
        let already_present = g
            .mfa_backup_codes
            .get(&user_id)
            .is_some_and(|v| !v.is_empty());
        if !already_present {
            g.mfa_backup_codes.insert(user_id, code_hashes.to_vec());
        }
        if let Some(u) = g.users.get_mut(&user_id) {
            if let Some(obj) = u.metadata.as_object_mut() {
                obj.remove("backup_codes");
            }
        }
        Ok(!already_present)
    }

    async fn consume_mfa_backup_code(&self, user_id: Uuid, code_hash: &str) -> Result<bool> {
        let mut g = self.inner.write().await;
        let Some(codes) = g.mfa_backup_codes.get_mut(&user_id) else {
            return Ok(false);
        };
        let mut matched_idx: Option<usize> = None;
        for (idx, stored) in codes.iter().enumerate() {
            if code_hash.as_bytes().ct_eq(stored.as_bytes()).into() && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        if let Some(idx) = matched_idx {
            codes.remove(idx);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn count_mfa_backup_codes(&self, user_id: Uuid) -> Result<usize> {
        let g = self.inner.read().await;
        Ok(g.mfa_backup_codes.get(&user_id).map_or(0, Vec::len))
    }

    async fn create_verification_token(
        &self,
        user_id: Option<Uuid>,
        email: &str,
        purpose: &str,
        token_hash: &str,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<VerificationTokenRecord> {
        let mut g = self.inner.write().await;
        let clean_email = email.trim().to_lowercase();
        let now = Utc::now();
        for existing in g.verification_tokens.iter_mut() {
            if existing.email == clean_email
                && existing.purpose == purpose
                && existing.used_at.is_none()
            {
                existing.used_at = Some(now);
            }
        }
        let rec = VerificationTokenRecord {
            id: Uuid::new_v4(),
            user_id,
            email: clean_email,
            purpose: purpose.to_string(),
            token_hash: token_hash.to_string(),
            attempts: 0,
            expires_at,
            used_at: None,
            ip_address: ip_address.map(String::from),
            created_at: now,
        };
        g.verification_tokens.push(rec.clone());
        Ok(rec)
    }

    async fn consume_verification_token(
        &self,
        purpose: &str,
        token_hash: &str,
    ) -> Result<Option<VerificationTokenRecord>> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        for rec in g.verification_tokens.iter_mut() {
            if rec.purpose == purpose
                && rec.token_hash == token_hash
                && rec.used_at.is_none()
                && now < rec.expires_at
            {
                rec.used_at = Some(now);
                return Ok(Some(rec.clone()));
            }
        }
        Ok(None)
    }

    async fn verify_and_consume_email_otp(
        &self,
        email: &str,
        token_hash: &str,
        max_attempts: i32,
    ) -> Result<OtpVerifyOutcome> {
        let mut g = self.inner.write().await;
        let clean_email = email.trim().to_lowercase();
        let now = Utc::now();

        let Some(rec) = g.verification_tokens.iter_mut().rev().find(|r| {
            r.purpose == "email_otp"
                && r.email == clean_email
                && r.used_at.is_none()
                && now < r.expires_at
                && r.attempts < max_attempts
        }) else {
            return Ok(OtpVerifyOutcome::ExhaustedOrExpired);
        };

        let matched = bool::from(rec.token_hash.as_bytes().ct_eq(token_hash.as_bytes()));
        if matched {
            rec.used_at = Some(now);
            return Ok(OtpVerifyOutcome::Verified(rec.clone()));
        }

        rec.attempts += 1;
        let remaining = (max_attempts - rec.attempts).max(0);
        if remaining == 0 {
            rec.used_at = Some(now);
            Ok(OtpVerifyOutcome::ExhaustedOrExpired)
        } else {
            Ok(OtpVerifyOutcome::Invalid {
                remaining_attempts: remaining,
            })
        }
    }

    async fn upsert_user_identity(
        &self,
        user_id: Uuid,
        provider: &str,
        provider_user_id: &str,
        email: Option<&str>,
        profile: Value,
    ) -> Result<UserIdentityRecord> {
        let mut g = self.inner.write().await;
        let clean_provider = provider.trim().to_lowercase();
        let now = Utc::now();

        if let Some(existing) = g
            .user_identities
            .iter_mut()
            .find(|i| i.provider == clean_provider && i.provider_user_id == provider_user_id)
        {
            if existing.user_id != user_id {
                return Err(AuthNZError::Conflict(
                    "This external identity is already linked to another account.".into(),
                ));
            }
            if let Some(e) = email {
                existing.email = Some(e.trim().to_lowercase());
            }
            existing.profile = profile;
            existing.last_used_at = now;
            return Ok(existing.clone());
        }

        let rec = UserIdentityRecord {
            id: Uuid::new_v4(),
            user_id,
            provider: clean_provider,
            provider_user_id: provider_user_id.to_string(),
            email: email.map(|e| e.trim().to_lowercase()),
            profile,
            created_at: now,
            last_used_at: now,
        };
        g.user_identities.push(rec.clone());
        Ok(rec)
    }

    async fn get_user_identity_by_provider(
        &self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentityRecord>> {
        let g = self.inner.read().await;
        let clean_provider = provider.trim().to_lowercase();
        Ok(g.user_identities
            .iter()
            .find(|i| i.provider == clean_provider && i.provider_user_id == provider_user_id)
            .cloned())
    }

    async fn list_user_identities(&self, user_id: Uuid) -> Result<Vec<UserIdentityRecord>> {
        let g = self.inner.read().await;
        let mut out: Vec<UserIdentityRecord> = g
            .user_identities
            .iter()
            .filter(|i| i.user_id == user_id)
            .cloned()
            .collect();
        out.sort_by_key(|i| i.created_at);
        Ok(out)
    }

    async fn delete_user_identity(
        &self,
        user_id: Uuid,
        id_or_provider: &str,
    ) -> Result<Option<UserIdentityRecord>> {
        let mut g = self.inner.write().await;
        let idx = if let Ok(target_id) = Uuid::parse_str(id_or_provider.trim()) {
            g.user_identities
                .iter()
                .position(|i| i.user_id == user_id && i.id == target_id)
        } else {
            let clean_provider = id_or_provider.trim().to_lowercase();
            g.user_identities
                .iter()
                .position(|i| i.user_id == user_id && i.provider == clean_provider)
        };
        Ok(idx.map(|pos| g.user_identities.remove(pos)))
    }

    async fn create_webauthn_credential(
        &self,
        record: WebAuthnCredentialRecord,
    ) -> Result<WebAuthnCredentialRecord> {
        let mut g = self.inner.write().await;
        if g.webauthn_credentials
            .iter()
            .any(|c| c.credential_id == record.credential_id)
        {
            return Err(AuthNZError::Conflict(
                "This passkey credential is already registered.".into(),
            ));
        }
        g.webauthn_credentials.push(record.clone());
        Ok(record)
    }

    async fn get_webauthn_credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>> {
        let g = self.inner.read().await;
        Ok(g.webauthn_credentials
            .iter()
            .find(|c| c.credential_id == credential_id)
            .cloned())
    }

    async fn list_webauthn_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<WebAuthnCredentialRecord>> {
        let g = self.inner.read().await;
        let mut out: Vec<WebAuthnCredentialRecord> = g
            .webauthn_credentials
            .iter()
            .filter(|c| c.user_id == user_id)
            .cloned()
            .collect();
        out.sort_by_key(|c| c.created_at);
        Ok(out)
    }

    async fn update_webauthn_credential_usage(
        &self,
        credential_id: &str,
        new_sign_count: u32,
        backup_state: bool,
        user_verified: bool,
    ) -> Result<bool> {
        let mut g = self.inner.write().await;
        let Some(rec) = g
            .webauthn_credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
        else {
            return Ok(false);
        };
        rec.sign_count = new_sign_count;
        rec.backup_state = backup_state;
        rec.user_verified = user_verified;
        rec.last_used_at = Utc::now();
        Ok(true)
    }

    async fn rename_webauthn_credential(
        &self,
        user_id: Uuid,
        credential_id: &str,
        device_label: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>> {
        let mut g = self.inner.write().await;
        let Some(rec) = g
            .webauthn_credentials
            .iter_mut()
            .find(|c| c.user_id == user_id && c.credential_id == credential_id)
        else {
            return Ok(None);
        };
        rec.device_label = device_label.to_string();
        Ok(Some(rec.clone()))
    }

    async fn delete_webauthn_credential(&self, user_id: Uuid, credential_id: &str) -> Result<bool> {
        let mut g = self.inner.write().await;
        let before = g.webauthn_credentials.len();
        g.webauthn_credentials
            .retain(|c| !(c.user_id == user_id && c.credential_id == credential_id));
        Ok(g.webauthn_credentials.len() < before)
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &str,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        for (_, rec) in g.reset_tokens.iter_mut() {
            if rec.user_id == user_id && rec.used_at.is_none() {
                rec.used_at = Some(now);
            }
        }
        let Some(u) = g.users.get(&user_id).cloned() else {
            return Err(AuthNZError::NotFound("User not found.".into()));
        };
        g.reset_tokens.push((
            token_hash.to_string(),
            PasswordResetRecord {
                id: Uuid::new_v4(),
                user_id,
                username: u.username,
                email: u.email,
                expires_at,
                created_at: now,
                used_at: None,
                ip_address: ip_address.map(String::from),
            },
        ));
        Ok(())
    }

    async fn verify_password_reset_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<PasswordResetRecord>> {
        let g = self.inner.read().await;
        let now = Utc::now();
        for (h, rec) in &g.reset_tokens {
            if h == token_hash && rec.used_at.is_none() && now <= rec.expires_at {
                if let Some(u) = g.users.get(&rec.user_id) {
                    if u.is_active {
                        return Ok(Some(rec.clone()));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &str,
        new_hashed_password: &str,
    ) -> Result<Option<Uuid>> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        let mut target_user: Option<Uuid> = None;
        for (h, rec) in g.reset_tokens.iter_mut() {
            if h == token_hash && rec.used_at.is_none() && now <= rec.expires_at {
                rec.used_at = Some(now);
                target_user = Some(rec.user_id);
                break;
            }
        }
        if let Some(uid) = target_user {
            if let Some(u) = g.users.get_mut(&uid) {
                u.hashed_password = new_hashed_password.to_string();
                return Ok(Some(uid));
            }
        }
        Ok(None)
    }

    async fn create_trusted_device(
        &self,
        user_id: Uuid,
        token_hash: &str,
        device_label: &str,
        user_agent: Option<&str>,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<TrustedDeviceRecord> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        let rec = TrustedDeviceRecord {
            id: Uuid::new_v4(),
            user_id,
            token_hash: token_hash.to_string(),
            device_label: device_label.to_string(),
            user_agent: user_agent.map(String::from),
            ip_address: ip_address.map(String::from),
            created_at: now,
            expires_at,
            last_used_at: now,
        };
        g.devices.insert(rec.id, rec.clone());
        Ok(rec)
    }

    async fn verify_trusted_device(
        &self,
        user_id: Uuid,
        token_hash: &str,
        user_agent: Option<&str>,
        ip_address: Option<&str>,
    ) -> Result<Option<TrustedDeviceRecord>> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        let found_id = g
            .devices
            .values()
            .find(|d| d.user_id == user_id && d.token_hash == token_hash)
            .map(|d| d.id);
        let Some(id) = found_id else {
            return Ok(None);
        };
        if let Some(dev) = g.devices.get_mut(&id) {
            if now > dev.expires_at {
                g.devices.remove(&id);
                return Ok(None);
            }
            if !verify_user_agent_binding(dev.user_agent.as_deref(), user_agent) {
                return Ok(None);
            }
            dev.last_used_at = now;
            if let Some(ip) = ip_address.filter(|s| !s.is_empty()) {
                dev.ip_address = Some(ip.to_string());
            }
            return Ok(Some(dev.clone()));
        }
        Ok(None)
    }

    async fn list_trusted_devices(&self, user_id: Uuid) -> Result<Vec<TrustedDeviceRecord>> {
        let g = self.inner.read().await;
        let now = Utc::now();
        let mut list: Vec<TrustedDeviceRecord> = g
            .devices
            .values()
            .filter(|d| d.user_id == user_id && now <= d.expires_at)
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_used_at));
        Ok(list)
    }

    async fn revoke_trusted_device(&self, user_id: Uuid, device_id: Uuid) -> Result<bool> {
        let mut g = self.inner.write().await;
        if let Some(d) = g.devices.get(&device_id) {
            if d.user_id == user_id {
                g.devices.remove(&device_id);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn revoke_all_trusted_devices(&self, user_id: Uuid) -> Result<u64> {
        let mut g = self.inner.write().await;
        let before = g.devices.len();
        g.devices.retain(|_, d| d.user_id != user_id);
        Ok((before - g.devices.len()) as u64)
    }

    async fn create_workspace(
        &self,
        name: &str,
        slug: &str,
        description: Option<&str>,
        created_by_user: &UserRecord,
    ) -> Result<WorkspaceRecord> {
        let mut g = self.inner.write().await;
        let clean_slug = slug.trim().to_lowercase();
        if g.workspaces.values().any(|w| w.slug == clean_slug) {
            return Err(AuthNZError::Conflict(format!(
                "Workspace slug '{clean_slug}' already exists."
            )));
        }
        let now = Utc::now();
        let ws = WorkspaceRecord {
            id: Uuid::new_v4(),
            name: name.trim().to_string(),
            slug: clean_slug,
            description: description.map(String::from),
            created_by: created_by_user.email.clone(),
            created_at: now,
            updated_at: now,
        };
        g.workspaces.insert(ws.id, ws.clone());

        let member = WorkspaceMemberRecord {
            id: Uuid::new_v4(),
            workspace_id: ws.id,
            user_id: Some(created_by_user.id),
            email: created_by_user.email.to_lowercase(),
            name: Some(created_by_user.display_name()),
            role: "admin".to_string(),
            department: "General".to_string(),
            status: "active".to_string(),
            invited_by: Some(created_by_user.username.clone()),
            invite_token: None,
            expires_at: None,
            invited_at: now,
        };
        g.members.insert(member.id, member);
        Ok(ws)
    }

    async fn get_workspace(&self, id_or_slug: &str) -> Result<Option<WorkspaceRecord>> {
        let clean = id_or_slug.trim();
        let g = self.inner.read().await;
        if let Ok(uid) = Uuid::parse_str(clean) {
            return Ok(g.workspaces.get(&uid).cloned());
        }
        let lower = clean.to_lowercase();
        Ok(g.workspaces.values().find(|w| w.slug == lower).cloned())
    }

    async fn list_workspaces_for_user(
        &self,
        user_id: Uuid,
        email: &str,
        is_superadmin: bool,
    ) -> Result<Vec<(WorkspaceRecord, String)>> {
        let g = self.inner.read().await;
        if is_superadmin {
            return Ok(g
                .workspaces
                .values()
                .cloned()
                .map(|w| (w, "superadmin".to_string()))
                .collect());
        }
        let lower_email = email.trim().to_lowercase();
        let mut res = Vec::new();
        for m in g.members.values() {
            if m.status == "active"
                && (m.user_id == Some(user_id) || m.email.to_lowercase() == lower_email)
            {
                if let Some(ws) = g.workspaces.get(&m.workspace_id) {
                    res.push((ws.clone(), m.role.clone()));
                }
            }
        }
        Ok(res)
    }

    async fn update_workspace(
        &self,
        id: Uuid,
        name: Option<&str>,
        slug: Option<&str>,
        description: Option<&str>,
    ) -> Result<Option<WorkspaceRecord>> {
        let mut g = self.inner.write().await;
        let Some(ws) = g.workspaces.get_mut(&id) else {
            return Ok(None);
        };
        if let Some(n) = name {
            ws.name = n.trim().to_string();
        }
        if let Some(s) = slug {
            ws.slug = s.trim().to_lowercase();
        }
        if let Some(d) = description {
            ws.description = Some(d.to_string());
        }
        ws.updated_at = Utc::now();
        Ok(Some(ws.clone()))
    }

    async fn delete_workspace(&self, id: Uuid) -> Result<bool> {
        let mut g = self.inner.write().await;
        let removed = g.workspaces.remove(&id).is_some();
        if removed {
            g.members.retain(|_, m| m.workspace_id != id);
        }
        Ok(removed)
    }

    async fn list_workspace_members(
        &self,
        workspace_id: Uuid,
    ) -> Result<Vec<WorkspaceMemberRecord>> {
        let g = self.inner.read().await;
        Ok(g.members
            .values()
            .filter(|m| m.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    async fn get_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id: Option<Uuid>,
        email: Option<&str>,
    ) -> Result<Option<WorkspaceMemberRecord>> {
        let g = self.inner.read().await;
        let lower_email = email.map(|e| e.trim().to_lowercase());
        Ok(g.members
            .values()
            .find(|m| {
                m.workspace_id == workspace_id
                    && (user_id.is_some_and(|u| m.user_id == Some(u))
                        || lower_email.as_deref().is_some_and(|e| m.email == e))
            })
            .cloned())
    }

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
    ) -> Result<WorkspaceMemberRecord> {
        let mut g = self.inner.write().await;
        let clean_email = email.trim().to_lowercase();
        let now = Utc::now();
        if let Some(existing) = g
            .members
            .values_mut()
            .find(|m| m.workspace_id == workspace_id && m.email == clean_email)
        {
            existing.name = name.map(String::from);
            existing.role = role.to_string();
            existing.department = department.to_string();
            existing.status = "invited".to_string();
            existing.invited_by = Some(invited_by.to_string());
            existing.invite_token = Some(invite_token.to_string());
            existing.expires_at = Some(expires_at);
            existing.invited_at = now;
            return Ok(existing.clone());
        }
        let rec = WorkspaceMemberRecord {
            id: Uuid::new_v4(),
            workspace_id,
            user_id: None,
            email: clean_email,
            name: name.map(String::from),
            role: role.to_string(),
            department: department.to_string(),
            status: "invited".to_string(),
            invited_by: Some(invited_by.to_string()),
            invite_token: Some(invite_token.to_string()),
            expires_at: Some(expires_at),
            invited_at: now,
        };
        g.members.insert(rec.id, rec.clone());
        Ok(rec)
    }

    async fn get_workspace_invite_by_token(
        &self,
        token: &str,
    ) -> Result<Option<(WorkspaceMemberRecord, WorkspaceRecord)>> {
        let g = self.inner.read().await;
        let clean = token.trim();
        for m in g.members.values() {
            if m.invite_token.as_deref() == Some(clean) {
                if let Some(ws) = g.workspaces.get(&m.workspace_id) {
                    return Ok(Some((m.clone(), ws.clone())));
                }
            }
        }
        Ok(None)
    }

    async fn accept_workspace_invite(&self, token: &str, user_id: Uuid) -> Result<bool> {
        let mut g = self.inner.write().await;
        let clean = token.trim();
        for m in g.members.values_mut() {
            if m.invite_token.as_deref() == Some(clean) {
                m.status = "active".to_string();
                m.user_id = Some(user_id);
                m.invite_token = None;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn update_workspace_member_role(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
        role: &str,
    ) -> Result<bool> {
        let mut g = self.inner.write().await;
        let clean = user_id_or_email.trim();
        let uid = Uuid::parse_str(clean).ok();
        let lower = clean.to_lowercase();
        for m in g.members.values_mut() {
            if m.workspace_id == workspace_id
                && (uid.is_some_and(|u| m.user_id == Some(u)) || m.email == lower)
            {
                m.role = role.to_string();
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn remove_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
    ) -> Result<bool> {
        let mut g = self.inner.write().await;
        let clean = user_id_or_email.trim();
        let uid = Uuid::parse_str(clean).ok();
        let lower = clean.to_lowercase();
        let before = g.members.len();
        g.members.retain(|_, m| {
            !(m.workspace_id == workspace_id
                && (uid.is_some_and(|u| m.user_id == Some(u)) || m.email == lower))
        });
        Ok(g.members.len() < before)
    }

    async fn record_audit(&self, event: NewAuditEvent) -> Result<()> {
        let mut g = self.inner.write().await;
        g.audits.push(AuditLogRecord {
            id: Uuid::new_v4(),
            workspace_id: event.workspace_id,
            event_type: event.event_type,
            severity: event.severity,
            subject_id: event.subject_id,
            action: event.action,
            resource: event.resource,
            reason: event.reason,
            ip_address: event.ip_address,
            user_agent: event.user_agent,
            metadata: event.metadata,
            timestamp: Utc::now(),
        });
        Ok(())
    }

    async fn query_audit(&self, query: AuditQuery) -> Result<Vec<AuditLogRecord>> {
        let g = self.inner.read().await;
        let mut matches: Vec<AuditLogRecord> = g
            .audits
            .iter()
            .filter(|a| match query.workspace_id {
                Some(ws) => {
                    a.workspace_id == Some(ws) || (query.include_global && a.workspace_id.is_none())
                }
                None => true,
            })
            .filter(|a| {
                query
                    .event_type
                    .as_deref()
                    .is_none_or(|et| a.event_type.to_lowercase().contains(&et.to_lowercase()))
            })
            .filter(|a| {
                query
                    .severity
                    .as_deref()
                    .is_none_or(|s| a.severity.eq_ignore_ascii_case(s))
            })
            .filter(|a| {
                query
                    .subject_id
                    .as_deref()
                    .is_none_or(|sub| a.subject_id.as_deref() == Some(sub))
            })
            .cloned()
            .collect();
        matches.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        let start = query.offset.max(0) as usize;
        let take = query.limit.clamp(1, 200) as usize;
        Ok(matches.into_iter().skip(start).take(take).collect())
    }

    async fn purge_audit_logs(&self) -> Result<u64> {
        let mut g = self.inner.write().await;
        let count = g.audits.len() as u64;
        g.audits.clear();
        Ok(count)
    }

    async fn insert_signing_key(&self, record: SigningKeyRecord) -> Result<()> {
        let mut g = self.inner.write().await;
        g.signing_keys.retain(|k| k.kid != record.kid);
        g.signing_keys.push(record);
        Ok(())
    }

    async fn list_signing_keys(&self) -> Result<Vec<SigningKeyRecord>> {
        let g = self.inner.read().await;
        let mut keys = g.signing_keys.clone();
        keys.sort_by_key(|k| std::cmp::Reverse(k.created_at));
        Ok(keys)
    }

    async fn retire_other_signing_keys(&self, keep_kid: &str) -> Result<u64> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        let mut retired = 0_u64;
        for k in g.signing_keys.iter_mut() {
            if k.kid != keep_kid && k.is_active {
                k.is_active = false;
                k.retired_at = Some(now);
                retired += 1;
            }
        }
        Ok(retired)
    }

    async fn create_service_client(
        &self,
        record: ServiceClientRecord,
    ) -> Result<ServiceClientRecord> {
        let mut g = self.inner.write().await;
        if g.service_clients.contains_key(&record.client_id) {
            return Err(AuthNZError::Conflict(format!(
                "Service client '{}' already exists.",
                record.client_id
            )));
        }
        g.service_clients
            .insert(record.client_id.clone(), record.clone());
        Ok(record)
    }

    async fn get_service_client(&self, client_id: &str) -> Result<Option<ServiceClientRecord>> {
        let g = self.inner.read().await;
        Ok(g.service_clients.get(client_id).cloned())
    }

    async fn list_service_clients(&self) -> Result<Vec<ServiceClientRecord>> {
        let g = self.inner.read().await;
        Ok(g.service_clients.values().cloned().collect())
    }

    async fn delete_service_client(&self, client_id: &str) -> Result<bool> {
        let mut g = self.inner.write().await;
        Ok(g.service_clients.remove(client_id).is_some())
    }

    async fn upsert_sso_provider(
        &self,
        mut record: SsoProviderRecord,
    ) -> Result<SsoProviderRecord> {
        let mut g = self.inner.write().await;
        record.slug = record.slug.trim().to_lowercase();
        record.protocol = record.protocol.trim().to_lowercase();
        record.email_domains = record
            .email_domains
            .into_iter()
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        record.updated_at = Utc::now();
        g.sso_providers.insert(record.slug.clone(), record.clone());
        Ok(record)
    }

    async fn get_sso_provider(&self, slug: &str) -> Result<Option<SsoProviderRecord>> {
        let g = self.inner.read().await;
        Ok(g.sso_providers.get(&slug.trim().to_lowercase()).cloned())
    }

    async fn list_sso_providers(
        &self,
        protocol: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<SsoProviderRecord>> {
        let g = self.inner.read().await;
        let proto_clean = protocol.map(|p| p.trim().to_lowercase());
        let mut out: Vec<SsoProviderRecord> = g
            .sso_providers
            .values()
            .filter(|p| !active_only || p.is_active)
            .filter(|p| proto_clean.as_deref().is_none_or(|pr| p.protocol == pr))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    async fn find_sso_providers_by_domain(&self, domain: &str) -> Result<Vec<SsoProviderRecord>> {
        let clean = domain.trim().to_lowercase();
        let g = self.inner.read().await;
        let mut out: Vec<SsoProviderRecord> = g
            .sso_providers
            .values()
            .filter(|p| p.is_active && p.email_domains.iter().any(|d| d == &clean))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    async fn delete_sso_provider(&self, slug: &str) -> Result<bool> {
        let mut g = self.inner.write().await;
        Ok(g.sso_providers
            .remove(&slug.trim().to_lowercase())
            .is_some())
    }

    async fn create_webhook_endpoint(
        &self,
        record: WebhookEndpointRecord,
    ) -> Result<WebhookEndpointRecord> {
        let mut g = self.inner.write().await;
        g.webhook_endpoints.push(record.clone());
        Ok(record)
    }

    async fn list_active_webhook_endpoints(&self) -> Result<Vec<WebhookEndpointRecord>> {
        let g = self.inner.read().await;
        Ok(g.webhook_endpoints
            .iter()
            .filter(|e| e.is_active)
            .cloned()
            .collect())
    }

    async fn enqueue_webhook(
        &self,
        endpoint_id: Uuid,
        event_type: &str,
        payload: serde_json::Value,
    ) -> Result<WebhookOutboxRecord> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        let rec = WebhookOutboxRecord {
            id: Uuid::new_v4(),
            endpoint_id,
            event_type: event_type.to_string(),
            payload,
            attempts: 0,
            next_attempt_at: now,
            delivered_at: None,
            last_error: None,
            created_at: now,
        };
        g.webhook_outbox.push(rec.clone());
        Ok(rec)
    }

    async fn fetch_pending_webhooks(&self, limit: i64) -> Result<Vec<WebhookOutboxRecord>> {
        let g = self.inner.read().await;
        let now = Utc::now();
        Ok(g.webhook_outbox
            .iter()
            .filter(|o| o.delivered_at.is_none() && o.attempts < 5 && o.next_attempt_at <= now)
            .take(limit.max(1) as usize)
            .cloned()
            .collect())
    }

    async fn mark_webhook_delivered(&self, id: Uuid) -> Result<()> {
        let mut g = self.inner.write().await;
        if let Some(rec) = g.webhook_outbox.iter_mut().find(|o| o.id == id) {
            rec.delivered_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn mark_webhook_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_attempt_at: DateTime<Utc>,
        last_error: &str,
    ) -> Result<()> {
        let mut g = self.inner.write().await;
        if let Some(rec) = g.webhook_outbox.iter_mut().find(|o| o.id == id) {
            rec.attempts = attempts;
            rec.next_attempt_at = next_attempt_at;
            rec.last_error = Some(last_error.to_string());
        }
        Ok(())
    }
}
