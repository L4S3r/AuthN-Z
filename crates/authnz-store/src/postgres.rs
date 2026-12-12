use async_trait::async_trait;
use authnz_core::{device::verify_user_agent_binding, AuthNZError, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::models::{
    AuditLogRecord, AuditQuery, CreateUserInput, DbStats, NewAuditEvent, OtpVerifyOutcome,
    PasswordResetRecord, ServiceClientRecord, SigningKeyRecord, SsoProviderRecord,
    TrustedDeviceRecord, UpdateUserInput, UserIdentityRecord, UserRecord, VerificationTokenRecord,
    WebAuthnCredentialRecord, WebhookEndpointRecord, WebhookOutboxRecord, WorkspaceMemberRecord,
    WorkspaceRecord,
};
use crate::traits::IdentityStore;

#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self> {
        let normalized = normalize_pg_url(database_url);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(&normalized)
            .await
            .map_err(|e| AuthNZError::Crypto(format!("PostgreSQL connection failed: {e}")))?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn run_migrations(&self) -> Result<()> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| AuthNZError::Crypto(format!("Database migration failed: {e}")))
    }
}

pub fn normalize_pg_url(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("postgresql+asyncpg://") {
        format!("postgres://{rest}")
    } else if let Some(rest) = raw.strip_prefix("postgresql+psycopg2://") {
        format!("postgres://{rest}")
    } else {
        raw.to_string()
    }
}

fn map_sqlx_err(err: sqlx::Error) -> AuthNZError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some("23505") {
            return AuthNZError::Conflict(format!(
                "Unique constraint violation: {}",
                db_err.message()
            ));
        }
    }
    AuthNZError::Crypto(format!("Database error: {err}"))
}

fn row_to_user(row: &sqlx::postgres::PgRow) -> UserRecord {
    let roles_val: Value = row.get("roles");
    let roles: Vec<String> = roles_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    UserRecord {
        id: row.get("id"),
        username: row.get("username"),
        email: row.get("email"),
        hashed_password: row.get("hashed_password"),
        is_active: row.get("is_active"),
        email_verified_at: row.get("email_verified_at"),
        created_at: row.get("created_at"),
        roles,
        metadata: row.get("metadata"),
        tokens_valid_after: row.get("tokens_valid_after"),
        token_version: row.get("token_version"),
        mfa_last_totp_step: row.get("mfa_last_totp_step"),
    }
}

fn row_to_verification_token(row: &sqlx::postgres::PgRow) -> VerificationTokenRecord {
    VerificationTokenRecord {
        id: row.get("id"),
        user_id: row.get("user_id"),
        email: row.get("email"),
        purpose: row.get("purpose"),
        token_hash: row.get("token_hash"),
        attempts: row.get("attempts"),
        expires_at: row.get("expires_at"),
        used_at: row.get("used_at"),
        ip_address: row.get("ip_address"),
        created_at: row.get("created_at"),
    }
}

fn row_to_user_identity(row: &sqlx::postgres::PgRow) -> UserIdentityRecord {
    UserIdentityRecord {
        id: row.get("id"),
        user_id: row.get("user_id"),
        provider: row.get("provider"),
        provider_user_id: row.get("provider_user_id"),
        email: row.get("email"),
        profile: row.get("profile"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
    }
}

fn row_to_webauthn_credential(row: &sqlx::postgres::PgRow) -> WebAuthnCredentialRecord {
    let sc: i64 = row.get("sign_count");
    WebAuthnCredentialRecord {
        id: row.get("id"),
        user_id: row.get("user_id"),
        credential_id: row.get("credential_id"),
        public_key: row.get("public_key"),
        cose_alg: row.get("cose_alg"),
        aaguid: row.get("aaguid"),
        sign_count: u32::try_from(sc.max(0)).unwrap_or(u32::MAX),
        device_label: row.get("device_label"),
        transports: parse_string_vec(row.get("transports")),
        backup_eligible: row.get("backup_eligible"),
        backup_state: row.get("backup_state"),
        user_verified: row.get("user_verified"),
        attestation_format: row.get("attestation_format"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
    }
}

fn row_to_sso_provider(row: &sqlx::postgres::PgRow) -> SsoProviderRecord {
    SsoProviderRecord {
        id: row.get("id"),
        slug: row.get("slug"),
        display_name: row.get("display_name"),
        protocol: row.get("protocol"),
        workspace_id: row.get("workspace_id"),
        email_domains: parse_string_vec(row.get("email_domains")),
        is_active: row.get("is_active"),
        issuer_url: row.get("issuer_url"),
        client_id: row.get("client_id"),
        client_secret_encrypted: row.get("client_secret_encrypted"),
        scopes: parse_string_vec(row.get("scopes")),
        authorization_endpoint: row.get("authorization_endpoint"),
        token_endpoint: row.get("token_endpoint"),
        userinfo_endpoint: row.get("userinfo_endpoint"),
        jwks_uri: row.get("jwks_uri"),
        idp_entity_id: row.get("idp_entity_id"),
        idp_sso_url: row.get("idp_sso_url"),
        idp_certificate_pem: row.get("idp_certificate_pem"),
        sp_entity_id: row.get("sp_entity_id"),
        allow_idp_initiated: row.get("allow_idp_initiated"),
        attribute_mapping: row.get("attribute_mapping"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_workspace(row: &sqlx::postgres::PgRow) -> WorkspaceRecord {
    WorkspaceRecord {
        id: row.get("id"),
        name: row.get("name"),
        slug: row.get("slug"),
        description: row.get("description"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_member(row: &sqlx::postgres::PgRow) -> WorkspaceMemberRecord {
    WorkspaceMemberRecord {
        id: row.get("id"),
        workspace_id: row.get("workspace_id"),
        user_id: row.get("user_id"),
        email: row.get("email"),
        name: row.get("name"),
        role: row.get("role"),
        department: row.get("department"),
        status: row.get("status"),
        invited_by: row.get("invited_by"),
        invite_token: row.get("invite_token"),
        expires_at: row.get("expires_at"),
        invited_at: row.get("invited_at"),
    }
}

fn row_to_device(row: &sqlx::postgres::PgRow) -> TrustedDeviceRecord {
    TrustedDeviceRecord {
        id: row.get("id"),
        user_id: row.get("user_id"),
        token_hash: row.get("token_hash"),
        device_label: row.get("device_label"),
        user_agent: row.get("user_agent"),
        ip_address: row.get("ip_address"),
        created_at: row.get("created_at"),
        expires_at: row.get("expires_at"),
        last_used_at: row.get("last_used_at"),
    }
}

#[async_trait]
impl IdentityStore for PostgresStore {
    async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn stats(&self) -> Result<DbStats> {
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        let workspaces: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspaces")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        let workspace_members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspace_members")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        let trusted_devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM trusted_devices")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        let password_reset_tokens: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens")
                .fetch_one(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        let audit_logs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(DbStats {
            users,
            workspaces,
            workspace_members,
            trusted_devices,
            password_reset_tokens,
            audit_logs,
        })
    }

    async fn create_user(&self, input: CreateUserInput) -> Result<UserRecord> {
        let id = Uuid::new_v4();
        let clean_username = input.username.trim().to_string();
        let clean_email = input.email.trim().to_lowercase();
        let roles_json = Value::from(input.roles);

        // Explicit column list (D7): compatible with BYOU host columns that are nullable/defaulted.
        let row = sqlx::query(
            "INSERT INTO users (id, username, email, hashed_password, is_active, roles, metadata) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING id, username, email, hashed_password, is_active, email_verified_at, created_at, roles, metadata, tokens_valid_after, token_version, mfa_last_totp_step",
        )
        .bind(id)
        .bind(&clean_username)
        .bind(&clean_email)
        .bind(&input.hashed_password)
        .bind(input.is_active)
        .bind(&roles_json)
        .bind(&input.metadata)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(row_to_user(&row))
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>> {
        let row = sqlx::query(
            "SELECT id, username, email, hashed_password, is_active, email_verified_at, created_at, roles, metadata, tokens_valid_after, token_version, mfa_last_totp_step \
             FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_user))
    }

    async fn get_user_by_identifier(&self, identifier: &str) -> Result<Option<UserRecord>> {
        let clean = identifier.trim().to_lowercase();
        if clean.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, username, email, hashed_password, is_active, email_verified_at, created_at, roles, metadata, tokens_valid_after, token_version, mfa_last_totp_step \
             FROM users WHERE LOWER(username) = $1 OR LOWER(email) = $1 LIMIT 1",
        )
        .bind(&clean)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_user))
    }

    async fn update_user(&self, id: Uuid, updates: UpdateUserInput) -> Result<bool> {
        let Some(existing) = self.get_user_by_id(id).await? else {
            return Ok(false);
        };
        let username = updates.username.unwrap_or(existing.username);
        let email = updates
            .email
            .map(|e| e.trim().to_lowercase())
            .unwrap_or(existing.email);
        let hashed_password = updates.hashed_password.unwrap_or(existing.hashed_password);
        let is_active = updates.is_active.unwrap_or(existing.is_active);
        let roles = Value::from(updates.roles.unwrap_or(existing.roles));
        let metadata = updates.metadata.unwrap_or(existing.metadata);

        let res = sqlx::query(
            "UPDATE users SET username = $2, email = $3, hashed_password = $4, \
             is_active = $5, roles = $6, metadata = $7 WHERE id = $1",
        )
        .bind(id)
        .bind(&username)
        .bind(&email)
        .bind(&hashed_password)
        .bind(is_active)
        .bind(&roles)
        .bind(&metadata)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(res.rows_affected() > 0)
    }

    async fn delete_user(&self, id: Uuid) -> Result<bool> {
        let res = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_users(
        &self,
        is_active: Option<bool>,
        role: Option<&str>,
    ) -> Result<Vec<UserRecord>> {
        let rows = if let Some(active) = is_active {
            sqlx::query(
                "SELECT id, username, email, hashed_password, is_active, email_verified_at, created_at, roles, metadata, tokens_valid_after, token_version, mfa_last_totp_step \
                 FROM users WHERE is_active = $1 ORDER BY created_at ASC",
            )
            .bind(active)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT id, username, email, hashed_password, is_active, email_verified_at, created_at, roles, metadata, tokens_valid_after, token_version, mfa_last_totp_step \
                 FROM users ORDER BY created_at ASC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        };

        let mut users: Vec<UserRecord> = rows.iter().map(row_to_user).collect();
        if let Some(target_role) = role {
            let lower = target_role.trim().to_lowercase();
            users.retain(|u| u.roles.iter().any(|r| r.to_lowercase() == lower));
        }
        Ok(users)
    }

    async fn mark_user_email_verified(&self, user_id: Uuid) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE users SET email_verified_at = COALESCE(email_verified_at, NOW()) WHERE id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_user_tokens(&self, user_id: Uuid) -> Result<(DateTime<Utc>, i64)> {
        let row = sqlx::query(
            "UPDATE users \
             SET tokens_valid_after = NOW(), token_version = token_version + 1 \
             WHERE id = $1 \
             RETURNING tokens_valid_after, token_version",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if let Some(r) = row {
            Ok((r.get("tokens_valid_after"), r.get("token_version")))
        } else {
            Ok((Utc::now(), 1))
        }
    }

    async fn record_mfa_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE users SET mfa_last_totp_step = $2 \
             WHERE id = $1 AND (mfa_last_totp_step IS NULL OR mfa_last_totp_step < $2)",
        )
        .bind(user_id)
        .bind(step)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn reset_mfa_totp_step(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("UPDATE users SET mfa_last_totp_step = NULL WHERE id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn replace_mfa_backup_codes(&self, user_id: Uuid, code_hashes: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query("DELETE FROM user_mfa_backup_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        for h in code_hashes {
            sqlx::query(
                "INSERT INTO user_mfa_backup_codes (id, user_id, code_hash) VALUES ($1, $2, $3)",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(h)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let meta: Option<Value> =
            sqlx::query_scalar("SELECT metadata FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let Some(meta_val) = meta else {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(false);
        };
        let has_legacy = meta_val
            .as_object()
            .and_then(|m| m.get("backup_codes"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if !has_legacy {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(false);
        }
        let existing_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_mfa_backup_codes WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        if existing_count == 0 {
            for h in code_hashes {
                sqlx::query(
                    "INSERT INTO user_mfa_backup_codes (id, user_id, code_hash) VALUES ($1, $2, $3)",
                )
                .bind(Uuid::new_v4())
                .bind(user_id)
                .bind(h)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
            }
        }
        sqlx::query("UPDATE users SET metadata = metadata - 'backup_codes' WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(existing_count == 0)
    }

    async fn consume_mfa_backup_code(&self, user_id: Uuid, code_hash: &str) -> Result<bool> {
        let row = sqlx::query(
            "DELETE FROM user_mfa_backup_codes \
             WHERE id = ( \
                 SELECT id FROM user_mfa_backup_codes \
                 WHERE user_id = $1 AND code_hash = $2 \
                 LIMIT 1 \
             ) \
             RETURNING id",
        )
        .bind(user_id)
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.is_some())
    }

    async fn count_mfa_backup_codes(&self, user_id: Uuid) -> Result<usize> {
        let cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_mfa_backup_codes WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        Ok(cnt.max(0) as usize)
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
        let clean_email = email.trim().to_lowercase();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        sqlx::query(
            "UPDATE auth_verification_tokens SET used_at = NOW() \
             WHERE LOWER(email) = $1 AND purpose = $2 AND used_at IS NULL",
        )
        .bind(&clean_email)
        .bind(purpose)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO auth_verification_tokens \
               (id, user_id, email, purpose, token_hash, attempts, expires_at, used_at, ip_address, created_at) \
             VALUES ($1, $2, $3, $4, $5, 0, $6, NULL, $7, NOW()) \
             RETURNING id, user_id, email, purpose, token_hash, attempts, expires_at, used_at, ip_address, created_at",
        )
        .bind(id)
        .bind(user_id)
        .bind(&clean_email)
        .bind(purpose)
        .bind(token_hash)
        .bind(expires_at)
        .bind(ip_address)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(row_to_verification_token(&row))
    }

    async fn consume_verification_token(
        &self,
        purpose: &str,
        token_hash: &str,
    ) -> Result<Option<VerificationTokenRecord>> {
        let row = sqlx::query(
            "UPDATE auth_verification_tokens SET used_at = NOW() \
             WHERE purpose = $1 AND token_hash = $2 AND used_at IS NULL AND expires_at > NOW() \
             RETURNING id, user_id, email, purpose, token_hash, attempts, expires_at, used_at, ip_address, created_at",
        )
        .bind(purpose)
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_verification_token))
    }

    async fn verify_and_consume_email_otp(
        &self,
        email: &str,
        token_hash: &str,
        max_attempts: i32,
    ) -> Result<OtpVerifyOutcome> {
        let clean_email = email.trim().to_lowercase();
        let row = sqlx::query(
            "SELECT id, user_id, email, purpose, token_hash, attempts, expires_at, used_at, ip_address, created_at \
             FROM auth_verification_tokens \
             WHERE LOWER(email) = $1 AND purpose = 'email_otp' AND used_at IS NULL AND expires_at > NOW() AND attempts < $2 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&clean_email)
        .bind(max_attempts)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(r) = row else {
            return Ok(OtpVerifyOutcome::ExhaustedOrExpired);
        };
        let rec = row_to_verification_token(&r);
        let matched = bool::from(rec.token_hash.as_bytes().ct_eq(token_hash.as_bytes()));

        if matched {
            let consumed = sqlx::query(
                "UPDATE auth_verification_tokens SET used_at = NOW() \
                 WHERE id = $1 AND used_at IS NULL AND expires_at > NOW() \
                 RETURNING id, user_id, email, purpose, token_hash, attempts, expires_at, used_at, ip_address, created_at",
            )
            .bind(rec.id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            return Ok(match consumed {
                Some(c) => OtpVerifyOutcome::Verified(row_to_verification_token(&c)),
                None => OtpVerifyOutcome::ExhaustedOrExpired,
            });
        }

        let updated: Option<i32> = sqlx::query_scalar(
            "UPDATE auth_verification_tokens \
             SET attempts = attempts + 1, \
                 used_at = CASE WHEN attempts + 1 >= $2 THEN NOW() ELSE used_at END \
             WHERE id = $1 AND used_at IS NULL \
             RETURNING attempts",
        )
        .bind(rec.id)
        .bind(max_attempts)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let new_attempts = updated.unwrap_or(max_attempts);
        let remaining = (max_attempts - new_attempts).max(0);
        if remaining == 0 {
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
        let clean_provider = provider.trim().to_lowercase();
        let clean_email = email.map(|e| e.trim().to_lowercase());

        if let Some(existing) = self
            .get_user_identity_by_provider(&clean_provider, provider_user_id)
            .await?
        {
            if existing.user_id != user_id {
                return Err(AuthNZError::Conflict(
                    "This external identity is already linked to another account.".into(),
                ));
            }
            let row = sqlx::query(
                "UPDATE user_identities \
                 SET email = COALESCE($2, email), profile = $3, last_used_at = NOW() \
                 WHERE id = $1 \
                 RETURNING id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at",
            )
            .bind(existing.id)
            .bind(clean_email.as_deref())
            .bind(&profile)
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            return Ok(row_to_user_identity(&row));
        }

        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO user_identities \
               (id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW()) \
             RETURNING id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at",
        )
        .bind(id)
        .bind(user_id)
        .bind(&clean_provider)
        .bind(provider_user_id)
        .bind(clean_email.as_deref())
        .bind(&profile)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row_to_user_identity(&row))
    }

    async fn get_user_identity_by_provider(
        &self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<UserIdentityRecord>> {
        let clean_provider = provider.trim().to_lowercase();
        let row = sqlx::query(
            "SELECT id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at \
             FROM user_identities WHERE provider = $1 AND provider_user_id = $2",
        )
        .bind(&clean_provider)
        .bind(provider_user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_user_identity))
    }

    async fn list_user_identities(&self, user_id: Uuid) -> Result<Vec<UserIdentityRecord>> {
        let rows = sqlx::query(
            "SELECT id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at \
             FROM user_identities WHERE user_id = $1 ORDER BY created_at ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.iter().map(row_to_user_identity).collect())
    }

    async fn delete_user_identity(
        &self,
        user_id: Uuid,
        id_or_provider: &str,
    ) -> Result<Option<UserIdentityRecord>> {
        let trimmed = id_or_provider.trim();
        let row = if let Ok(target_id) = Uuid::parse_str(trimmed) {
            sqlx::query(
                "DELETE FROM user_identities WHERE user_id = $1 AND id = $2 \
                 RETURNING id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at",
            )
            .bind(user_id)
            .bind(target_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        } else {
            let clean_provider = trimmed.to_lowercase();
            sqlx::query(
                "DELETE FROM user_identities WHERE user_id = $1 AND LOWER(provider) = $2 \
                 RETURNING id, user_id, provider, provider_user_id, email, profile, created_at, last_used_at",
            )
            .bind(user_id)
            .bind(&clean_provider)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        };
        Ok(row.as_ref().map(row_to_user_identity))
    }

    async fn create_webauthn_credential(
        &self,
        record: WebAuthnCredentialRecord,
    ) -> Result<WebAuthnCredentialRecord> {
        let transports_json = Value::from(record.transports.clone());
        let row = sqlx::query(
            "INSERT INTO webauthn_credentials \
               (id, user_id, credential_id, public_key, cose_alg, aaguid, sign_count, device_label, \
                transports, backup_eligible, backup_state, user_verified, attestation_format, created_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             RETURNING id, user_id, credential_id, public_key, cose_alg, aaguid, sign_count, device_label, \
                       transports, backup_eligible, backup_state, user_verified, attestation_format, created_at, last_used_at",
        )
        .bind(record.id)
        .bind(record.user_id)
        .bind(&record.credential_id)
        .bind(&record.public_key)
        .bind(record.cose_alg)
        .bind(&record.aaguid)
        .bind(i64::from(record.sign_count))
        .bind(&record.device_label)
        .bind(&transports_json)
        .bind(record.backup_eligible)
        .bind(record.backup_state)
        .bind(record.user_verified)
        .bind(&record.attestation_format)
        .bind(record.created_at)
        .bind(record.last_used_at)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row_to_webauthn_credential(&row))
    }

    async fn get_webauthn_credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>> {
        let row = sqlx::query(
            "SELECT id, user_id, credential_id, public_key, cose_alg, aaguid, sign_count, device_label, \
                    transports, backup_eligible, backup_state, user_verified, attestation_format, created_at, last_used_at \
             FROM webauthn_credentials WHERE credential_id = $1",
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_webauthn_credential))
    }

    async fn list_webauthn_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<WebAuthnCredentialRecord>> {
        let rows = sqlx::query(
            "SELECT id, user_id, credential_id, public_key, cose_alg, aaguid, sign_count, device_label, \
                    transports, backup_eligible, backup_state, user_verified, attestation_format, created_at, last_used_at \
             FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.iter().map(row_to_webauthn_credential).collect())
    }

    async fn update_webauthn_credential_usage(
        &self,
        credential_id: &str,
        new_sign_count: u32,
        backup_state: bool,
        user_verified: bool,
    ) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE webauthn_credentials \
             SET sign_count = $2, backup_state = $3, user_verified = $4, last_used_at = NOW() \
             WHERE credential_id = $1",
        )
        .bind(credential_id)
        .bind(i64::from(new_sign_count))
        .bind(backup_state)
        .bind(user_verified)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn rename_webauthn_credential(
        &self,
        user_id: Uuid,
        credential_id: &str,
        device_label: &str,
    ) -> Result<Option<WebAuthnCredentialRecord>> {
        let row = sqlx::query(
            "UPDATE webauthn_credentials SET device_label = $3 \
             WHERE user_id = $1 AND credential_id = $2 \
             RETURNING id, user_id, credential_id, public_key, cose_alg, aaguid, sign_count, device_label, \
                       transports, backup_eligible, backup_state, user_verified, attestation_format, created_at, last_used_at",
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(device_label)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_webauthn_credential))
    }

    async fn delete_webauthn_credential(&self, user_id: Uuid, credential_id: &str) -> Result<bool> {
        let res = sqlx::query(
            "DELETE FROM webauthn_credentials WHERE user_id = $1 AND credential_id = $2",
        )
        .bind(user_id)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_password_reset_token(
        &self,
        user_id: Uuid,
        token_hash: &str,
        ip_address: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let now = Utc::now();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        sqlx::query(
            "UPDATE password_reset_tokens SET used_at = $2 WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at, used_at, ip_address) \
             VALUES ($1, $2, $3, $4, $5, NULL, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(token_hash)
        .bind(expires_at)
        .bind(now)
        .bind(ip_address.unwrap_or(""))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn verify_password_reset_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<PasswordResetRecord>> {
        let row = sqlx::query(
            "SELECT prt.id, prt.user_id, prt.expires_at, prt.created_at, prt.used_at, prt.ip_address, \
                    u.username, u.email, u.is_active \
             FROM password_reset_tokens prt \
             JOIN users u ON u.id = prt.user_id \
             WHERE prt.token_hash = $1 AND prt.used_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let is_active: bool = r.get("is_active");
        let expires_at: DateTime<Utc> = r.get("expires_at");
        if !is_active || Utc::now() > expires_at {
            return Ok(None);
        }

        Ok(Some(PasswordResetRecord {
            id: r.get("id"),
            user_id: r.get("user_id"),
            username: r.get("username"),
            email: r.get("email"),
            expires_at,
            created_at: r.get("created_at"),
            used_at: r.get("used_at"),
            ip_address: r.get("ip_address"),
        }))
    }

    async fn consume_password_reset_token(
        &self,
        token_hash: &str,
        new_hashed_password: &str,
    ) -> Result<Option<Uuid>> {
        let Some(rec) = self.verify_password_reset_token(token_hash).await? else {
            return Ok(None);
        };
        let now = Utc::now();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let res = sqlx::query(
            "UPDATE password_reset_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL",
        )
        .bind(rec.id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if res.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(None);
        }

        sqlx::query("UPDATE users SET hashed_password = $2 WHERE id = $1")
            .bind(rec.user_id)
            .bind(new_hashed_password)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(Some(rec.user_id))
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
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO trusted_devices (id, user_id, token_hash, device_label, user_agent, ip_address, created_at, expires_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             RETURNING id, user_id, token_hash, device_label, user_agent, ip_address, created_at, expires_at, last_used_at",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(token_hash)
        .bind(device_label)
        .bind(user_agent.unwrap_or(""))
        .bind(ip_address.unwrap_or(""))
        .bind(now)
        .bind(expires_at)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(row_to_device(&row))
    }

    async fn verify_trusted_device(
        &self,
        user_id: Uuid,
        token_hash: &str,
        user_agent: Option<&str>,
        ip_address: Option<&str>,
    ) -> Result<Option<TrustedDeviceRecord>> {
        let row = sqlx::query(
            "SELECT id, user_id, token_hash, device_label, user_agent, ip_address, created_at, expires_at, last_used_at \
             FROM trusted_devices WHERE user_id = $1 AND token_hash = $2 LIMIT 1",
        )
        .bind(user_id)
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let mut dev = row_to_device(&r);
        let now = Utc::now();
        if now > dev.expires_at {
            let _ = sqlx::query("DELETE FROM trusted_devices WHERE id = $1")
                .bind(dev.id)
                .execute(&self.pool)
                .await;
            return Ok(None);
        }

        if !verify_user_agent_binding(dev.user_agent.as_deref(), user_agent) {
            return Ok(None);
        }

        dev.last_used_at = now;
        if let Some(ip) = ip_address.filter(|s| !s.is_empty()) {
            dev.ip_address = Some(ip.to_string());
            let _ = sqlx::query(
                "UPDATE trusted_devices SET last_used_at = $2, ip_address = $3 WHERE id = $1",
            )
            .bind(dev.id)
            .bind(now)
            .bind(ip)
            .execute(&self.pool)
            .await;
        } else {
            let _ = sqlx::query("UPDATE trusted_devices SET last_used_at = $2 WHERE id = $1")
                .bind(dev.id)
                .bind(now)
                .execute(&self.pool)
                .await;
        }

        Ok(Some(dev))
    }

    async fn list_trusted_devices(&self, user_id: Uuid) -> Result<Vec<TrustedDeviceRecord>> {
        let now = Utc::now();
        let rows = sqlx::query(
            "SELECT id, user_id, token_hash, device_label, user_agent, ip_address, created_at, expires_at, last_used_at \
             FROM trusted_devices WHERE user_id = $1 AND expires_at >= $2 ORDER BY last_used_at DESC",
        )
        .bind(user_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.iter().map(row_to_device).collect())
    }

    async fn revoke_trusted_device(&self, user_id: Uuid, device_id: Uuid) -> Result<bool> {
        let res = sqlx::query("DELETE FROM trusted_devices WHERE id = $1 AND user_id = $2")
            .bind(device_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_trusted_devices(&self, user_id: Uuid) -> Result<u64> {
        let res = sqlx::query("DELETE FROM trusted_devices WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    async fn create_workspace(
        &self,
        name: &str,
        slug: &str,
        description: Option<&str>,
        created_by_user: &UserRecord,
    ) -> Result<WorkspaceRecord> {
        let ws_id = Uuid::new_v4();
        let now = Utc::now();
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let row = sqlx::query(
            "INSERT INTO workspaces (id, name, slug, description, created_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING id, name, slug, description, created_by, created_at, updated_at",
        )
        .bind(ws_id)
        .bind(name.trim())
        .bind(slug.trim().to_lowercase())
        .bind(description.unwrap_or(""))
        .bind(&created_by_user.email)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "INSERT INTO workspace_members (id, workspace_id, user_id, email, name, role, department, status, invited_by, invited_at) \
             VALUES ($1, $2, $3, $4, $5, 'admin', 'General', 'active', $6, $7)",
        )
        .bind(Uuid::new_v4())
        .bind(ws_id)
        .bind(created_by_user.id)
        .bind(created_by_user.email.to_lowercase())
        .bind(created_by_user.display_name())
        .bind(&created_by_user.username)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(row_to_workspace(&row))
    }

    async fn get_workspace(&self, id_or_slug: &str) -> Result<Option<WorkspaceRecord>> {
        let clean = id_or_slug.trim();
        let row = if let Ok(uid) = Uuid::parse_str(clean) {
            sqlx::query(
                "SELECT id, name, slug, description, created_by, created_at, updated_at \
                 FROM workspaces WHERE id = $1 LIMIT 1",
            )
            .bind(uid)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "SELECT id, name, slug, description, created_by, created_at, updated_at \
                 FROM workspaces WHERE LOWER(slug) = $1 LIMIT 1",
            )
            .bind(clean.to_lowercase())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        };
        Ok(row.as_ref().map(row_to_workspace))
    }

    async fn list_workspaces_for_user(
        &self,
        user_id: Uuid,
        email: &str,
        is_superadmin: bool,
    ) -> Result<Vec<(WorkspaceRecord, String)>> {
        if is_superadmin {
            let rows = sqlx::query(
                "SELECT id, name, slug, description, created_by, created_at, updated_at \
                 FROM workspaces ORDER BY created_at DESC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            return Ok(rows
                .iter()
                .map(|r| (row_to_workspace(r), "superadmin".to_string()))
                .collect());
        }

        let rows = sqlx::query(
            "SELECT w.id, w.name, w.slug, w.description, w.created_by, w.created_at, w.updated_at, wm.role AS member_role \
             FROM workspaces w \
             JOIN workspace_members wm ON wm.workspace_id = w.id \
             WHERE (wm.user_id = $1 OR LOWER(wm.email) = $2) AND wm.status = 'active' \
             ORDER BY w.created_at DESC",
        )
        .bind(user_id)
        .bind(email.trim().to_lowercase())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| (row_to_workspace(r), r.get::<String, _>("member_role")))
            .collect())
    }

    async fn update_workspace(
        &self,
        id: Uuid,
        name: Option<&str>,
        slug: Option<&str>,
        description: Option<&str>,
    ) -> Result<Option<WorkspaceRecord>> {
        let Some(existing) = self.get_workspace(&id.to_string()).await? else {
            return Ok(None);
        };
        let new_name = name.map(|s| s.trim().to_string()).unwrap_or(existing.name);
        let new_slug = slug
            .map(|s| s.trim().to_lowercase())
            .unwrap_or(existing.slug);
        let new_desc = description.map(String::from).or(existing.description);

        let row = sqlx::query(
            "UPDATE workspaces SET name = $2, slug = $3, description = $4, updated_at = NOW() \
             WHERE id = $1 RETURNING id, name, slug, description, created_by, created_at, updated_at",
        )
        .bind(id)
        .bind(&new_name)
        .bind(&new_slug)
        .bind(&new_desc)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(row.as_ref().map(row_to_workspace))
    }

    async fn delete_workspace(&self, id: Uuid) -> Result<bool> {
        let res = sqlx::query("DELETE FROM workspaces WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_workspace_members(
        &self,
        workspace_id: Uuid,
    ) -> Result<Vec<WorkspaceMemberRecord>> {
        let rows = sqlx::query(
            "SELECT id, workspace_id, user_id, email, name, role, department, status, invited_by, invite_token, expires_at, invited_at \
             FROM workspace_members WHERE workspace_id = $1 ORDER BY invited_at ASC",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.iter().map(row_to_member).collect())
    }

    async fn get_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id: Option<Uuid>,
        email: Option<&str>,
    ) -> Result<Option<WorkspaceMemberRecord>> {
        let clean_email = email.map(|e| e.trim().to_lowercase());
        let row = sqlx::query(
            "SELECT id, workspace_id, user_id, email, name, role, department, status, invited_by, invite_token, expires_at, invited_at \
             FROM workspace_members \
             WHERE workspace_id = $1 AND (($2::uuid IS NOT NULL AND user_id = $2) OR ($3::text IS NOT NULL AND LOWER(email) = $3)) \
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(user_id)
        .bind(clean_email)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_member))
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
        let clean_email = email.trim().to_lowercase();
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO workspace_members (id, workspace_id, email, name, role, department, status, invited_by, invite_token, expires_at, invited_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'invited', $7, $8, $9, $10) \
             ON CONFLICT (workspace_id, email) DO UPDATE SET \
               name = EXCLUDED.name, role = EXCLUDED.role, department = EXCLUDED.department, \
               status = 'invited', invited_by = EXCLUDED.invited_by, invite_token = EXCLUDED.invite_token, \
               expires_at = EXCLUDED.expires_at, invited_at = EXCLUDED.invited_at \
             RETURNING id, workspace_id, user_id, email, name, role, department, status, invited_by, invite_token, expires_at, invited_at",
        )
        .bind(Uuid::new_v4())
        .bind(workspace_id)
        .bind(&clean_email)
        .bind(name)
        .bind(role)
        .bind(department)
        .bind(invited_by)
        .bind(invite_token)
        .bind(expires_at)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row_to_member(&row))
    }

    async fn get_workspace_invite_by_token(
        &self,
        token: &str,
    ) -> Result<Option<(WorkspaceMemberRecord, WorkspaceRecord)>> {
        let row = sqlx::query(
            "SELECT wm.id, wm.workspace_id, wm.user_id, wm.email, wm.name, wm.role, wm.department, \
                    wm.status, wm.invited_by, wm.invite_token, wm.expires_at, wm.invited_at, \
                    w.name AS ws_name, w.slug AS ws_slug, w.description AS ws_desc, \
                    w.created_by AS ws_created_by, w.created_at AS ws_created_at, w.updated_at AS ws_updated_at \
             FROM workspace_members wm \
             JOIN workspaces w ON w.id = wm.workspace_id \
             WHERE wm.invite_token = $1 LIMIT 1",
        )
        .bind(token.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let member = row_to_member(&r);
        let ws = WorkspaceRecord {
            id: member.workspace_id,
            name: r.get("ws_name"),
            slug: r.get("ws_slug"),
            description: r.get("ws_desc"),
            created_by: r.get("ws_created_by"),
            created_at: r.get("ws_created_at"),
            updated_at: r.get("ws_updated_at"),
        };
        Ok(Some((member, ws)))
    }

    async fn accept_workspace_invite(&self, token: &str, user_id: Uuid) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE workspace_members SET status = 'active', user_id = $2, invite_token = NULL \
             WHERE invite_token = $1",
        )
        .bind(token.trim())
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn update_workspace_member_role(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
        role: &str,
    ) -> Result<bool> {
        let clean = user_id_or_email.trim();
        let res = if let Ok(uid) = Uuid::parse_str(clean) {
            sqlx::query(
                "UPDATE workspace_members SET role = $3 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(workspace_id)
            .bind(uid)
            .bind(role)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "UPDATE workspace_members SET role = $3 WHERE workspace_id = $1 AND LOWER(email) = $2",
            )
            .bind(workspace_id)
            .bind(clean.to_lowercase())
            .bind(role)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    async fn remove_workspace_member(
        &self,
        workspace_id: Uuid,
        user_id_or_email: &str,
    ) -> Result<bool> {
        let clean = user_id_or_email.trim();
        let res = if let Ok(uid) = Uuid::parse_str(clean) {
            sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
                .bind(workspace_id)
                .bind(uid)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "DELETE FROM workspace_members WHERE workspace_id = $1 AND LOWER(email) = $2",
            )
            .bind(workspace_id)
            .bind(clean.to_lowercase())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    async fn record_audit(&self, event: NewAuditEvent) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit_logs (id, workspace_id, event_type, severity, subject_id, action, resource, reason, ip_address, user_agent, metadata, timestamp) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(Uuid::new_v4())
        .bind(event.workspace_id)
        .bind(&event.event_type)
        .bind(&event.severity)
        .bind(&event.subject_id)
        .bind(&event.action)
        .bind(&event.resource)
        .bind(&event.reason)
        .bind(&event.ip_address)
        .bind(&event.user_agent)
        .bind(&event.metadata)
        .bind(Utc::now())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn query_audit(&self, query: AuditQuery) -> Result<Vec<AuditLogRecord>> {
        let limit = query.limit.clamp(1, 200);
        let offset = query.offset.max(0);
        let escaped_event = query.event_type.as_deref().map(|s| {
            let esc = s
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{esc}%")
        });

        let rows = sqlx::query(
            "SELECT id, workspace_id, event_type, severity, subject_id, action, resource, reason, ip_address, user_agent, metadata, timestamp \
             FROM audit_logs \
             WHERE ($1::uuid IS NULL OR workspace_id = $1 OR ($2::bool AND workspace_id IS NULL)) \
               AND ($3::text IS NULL OR event_type ILIKE $3 ESCAPE '\\') \
               AND ($4::text IS NULL OR UPPER(severity) = UPPER($4)) \
               AND ($5::text IS NULL OR subject_id = $5) \
             ORDER BY timestamp DESC \
             LIMIT $6 OFFSET $7",
        )
        .bind(query.workspace_id)
        .bind(query.include_global)
        .bind(escaped_event)
        .bind(query.severity)
        .bind(query.subject_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| AuditLogRecord {
                id: r.get("id"),
                workspace_id: r.get("workspace_id"),
                event_type: r.get("event_type"),
                severity: r.get("severity"),
                subject_id: r.get("subject_id"),
                action: r.get("action"),
                resource: r.get("resource"),
                reason: r.get("reason"),
                ip_address: r.get("ip_address"),
                user_agent: r.get("user_agent"),
                metadata: r.get("metadata"),
                timestamp: r.get("timestamp"),
            })
            .collect())
    }

    async fn purge_audit_logs(&self) -> Result<u64> {
        let res = sqlx::query("DELETE FROM audit_logs")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    async fn insert_signing_key(&self, record: SigningKeyRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO signing_keys (kid, algorithm, public_jwk, encrypted_private_key, is_active, created_at, retired_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (kid) DO UPDATE SET \
               public_jwk = EXCLUDED.public_jwk, encrypted_private_key = EXCLUDED.encrypted_private_key, \
               is_active = EXCLUDED.is_active, retired_at = EXCLUDED.retired_at",
        )
        .bind(&record.kid)
        .bind(&record.algorithm)
        .bind(&record.public_jwk)
        .bind(&record.encrypted_private_key)
        .bind(record.is_active)
        .bind(record.created_at)
        .bind(record.retired_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn list_signing_keys(&self) -> Result<Vec<SigningKeyRecord>> {
        let rows = sqlx::query(
            "SELECT kid, algorithm, public_jwk, encrypted_private_key, is_active, created_at, retired_at \
             FROM signing_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| SigningKeyRecord {
                kid: r.get("kid"),
                algorithm: r.get("algorithm"),
                public_jwk: r.get("public_jwk"),
                encrypted_private_key: r.get("encrypted_private_key"),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
                retired_at: r.get("retired_at"),
            })
            .collect())
    }

    async fn retire_other_signing_keys(&self, keep_kid: &str) -> Result<u64> {
        let res = sqlx::query(
            "UPDATE signing_keys SET is_active = FALSE, retired_at = NOW() \
             WHERE kid <> $1 AND is_active = TRUE",
        )
        .bind(keep_kid)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }

    async fn create_service_client(
        &self,
        record: ServiceClientRecord,
    ) -> Result<ServiceClientRecord> {
        let scopes_json =
            serde_json::to_value(&record.scopes).unwrap_or_else(|_| Value::Array(vec![]));
        let row = sqlx::query(
            "INSERT INTO service_clients (id, client_id, client_secret_hash, name, scopes, is_active, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING id, client_id, client_secret_hash, name, scopes, is_active, created_at",
        )
        .bind(record.id)
        .bind(&record.client_id)
        .bind(&record.client_secret_hash)
        .bind(&record.name)
        .bind(&scopes_json)
        .bind(record.is_active)
        .bind(record.created_at)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(ServiceClientRecord {
            id: row.get("id"),
            client_id: row.get("client_id"),
            client_secret_hash: row.get("client_secret_hash"),
            name: row.get("name"),
            scopes: parse_string_vec(row.get("scopes")),
            is_active: row.get("is_active"),
            created_at: row.get("created_at"),
        })
    }

    async fn get_service_client(&self, client_id: &str) -> Result<Option<ServiceClientRecord>> {
        let row = sqlx::query(
            "SELECT id, client_id, client_secret_hash, name, scopes, is_active, created_at \
             FROM service_clients WHERE client_id = $1 LIMIT 1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(row.map(|r| ServiceClientRecord {
            id: r.get("id"),
            client_id: r.get("client_id"),
            client_secret_hash: r.get("client_secret_hash"),
            name: r.get("name"),
            scopes: parse_string_vec(r.get("scopes")),
            is_active: r.get("is_active"),
            created_at: r.get("created_at"),
        }))
    }

    async fn list_service_clients(&self) -> Result<Vec<ServiceClientRecord>> {
        let rows = sqlx::query(
            "SELECT id, client_id, client_secret_hash, name, scopes, is_active, created_at \
             FROM service_clients ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| ServiceClientRecord {
                id: r.get("id"),
                client_id: r.get("client_id"),
                client_secret_hash: r.get("client_secret_hash"),
                name: r.get("name"),
                scopes: parse_string_vec(r.get("scopes")),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn delete_service_client(&self, client_id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM service_clients WHERE client_id = $1")
            .bind(client_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_sso_provider(&self, record: SsoProviderRecord) -> Result<SsoProviderRecord> {
        let clean_slug = record.slug.trim().to_lowercase();
        let clean_proto = record.protocol.trim().to_lowercase();
        let domains: Vec<String> = record
            .email_domains
            .into_iter()
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let domains_json = Value::from(domains);
        let scopes_json = Value::from(record.scopes);

        let row = sqlx::query(
            "INSERT INTO sso_providers \
               (id, slug, display_name, protocol, workspace_id, email_domains, is_active, \
                issuer_url, client_id, client_secret_encrypted, scopes, \
                authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, \
                idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, allow_idp_initiated, \
                attribute_mapping, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, NOW()) \
             ON CONFLICT (slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               protocol = EXCLUDED.protocol, \
               workspace_id = EXCLUDED.workspace_id, \
               email_domains = EXCLUDED.email_domains, \
               is_active = EXCLUDED.is_active, \
               issuer_url = EXCLUDED.issuer_url, \
               client_id = EXCLUDED.client_id, \
               client_secret_encrypted = COALESCE(EXCLUDED.client_secret_encrypted, sso_providers.client_secret_encrypted), \
               scopes = EXCLUDED.scopes, \
               authorization_endpoint = EXCLUDED.authorization_endpoint, \
               token_endpoint = EXCLUDED.token_endpoint, \
               userinfo_endpoint = EXCLUDED.userinfo_endpoint, \
               jwks_uri = EXCLUDED.jwks_uri, \
               idp_entity_id = EXCLUDED.idp_entity_id, \
               idp_sso_url = EXCLUDED.idp_sso_url, \
               idp_certificate_pem = COALESCE(EXCLUDED.idp_certificate_pem, sso_providers.idp_certificate_pem), \
               sp_entity_id = EXCLUDED.sp_entity_id, \
               allow_idp_initiated = EXCLUDED.allow_idp_initiated, \
               attribute_mapping = EXCLUDED.attribute_mapping, \
               updated_at = NOW() \
             RETURNING id, slug, display_name, protocol, workspace_id, email_domains, is_active, \
                       issuer_url, client_id, client_secret_encrypted, scopes, \
                       authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, \
                       idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, allow_idp_initiated, \
                       attribute_mapping, created_at, updated_at",
        )
        .bind(record.id)
        .bind(&clean_slug)
        .bind(&record.display_name)
        .bind(&clean_proto)
        .bind(record.workspace_id)
        .bind(&domains_json)
        .bind(record.is_active)
        .bind(&record.issuer_url)
        .bind(&record.client_id)
        .bind(&record.client_secret_encrypted)
        .bind(&scopes_json)
        .bind(&record.authorization_endpoint)
        .bind(&record.token_endpoint)
        .bind(&record.userinfo_endpoint)
        .bind(&record.jwks_uri)
        .bind(&record.idp_entity_id)
        .bind(&record.idp_sso_url)
        .bind(&record.idp_certificate_pem)
        .bind(&record.sp_entity_id)
        .bind(record.allow_idp_initiated)
        .bind(&record.attribute_mapping)
        .bind(record.created_at)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row_to_sso_provider(&row))
    }

    async fn get_sso_provider(&self, slug: &str) -> Result<Option<SsoProviderRecord>> {
        let clean = slug.trim().to_lowercase();
        let row = sqlx::query(
            "SELECT id, slug, display_name, protocol, workspace_id, email_domains, is_active, \
                    issuer_url, client_id, client_secret_encrypted, scopes, \
                    authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, \
                    idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, allow_idp_initiated, \
                    attribute_mapping, created_at, updated_at \
             FROM sso_providers WHERE slug = $1",
        )
        .bind(&clean)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(row.as_ref().map(row_to_sso_provider))
    }

    async fn list_sso_providers(
        &self,
        protocol: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<SsoProviderRecord>> {
        let rows = sqlx::query(
            "SELECT id, slug, display_name, protocol, workspace_id, email_domains, is_active, \
                    issuer_url, client_id, client_secret_encrypted, scopes, \
                    authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, \
                    idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, allow_idp_initiated, \
                    attribute_mapping, created_at, updated_at \
             FROM sso_providers ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let proto_clean = protocol.map(|p| p.trim().to_lowercase());
        Ok(rows
            .iter()
            .map(row_to_sso_provider)
            .filter(|p| !active_only || p.is_active)
            .filter(|p| proto_clean.as_deref().is_none_or(|pr| p.protocol == pr))
            .collect())
    }

    async fn find_sso_providers_by_domain(&self, domain: &str) -> Result<Vec<SsoProviderRecord>> {
        let clean = domain.trim().to_lowercase();
        let needle = Value::Array(vec![Value::String(clean)]);
        let rows = sqlx::query(
            "SELECT id, slug, display_name, protocol, workspace_id, email_domains, is_active, \
                    issuer_url, client_id, client_secret_encrypted, scopes, \
                    authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, \
                    idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, allow_idp_initiated, \
                    attribute_mapping, created_at, updated_at \
             FROM sso_providers WHERE is_active = TRUE AND email_domains @> $1 ORDER BY slug ASC",
        )
        .bind(&needle)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.iter().map(row_to_sso_provider).collect())
    }

    async fn delete_sso_provider(&self, slug: &str) -> Result<bool> {
        let clean = slug.trim().to_lowercase();
        let res = sqlx::query("DELETE FROM sso_providers WHERE slug = $1")
            .bind(&clean)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_webhook_endpoint(
        &self,
        record: WebhookEndpointRecord,
    ) -> Result<WebhookEndpointRecord> {
        let events_json =
            serde_json::to_value(&record.events).unwrap_or_else(|_| Value::Array(vec![]));
        let row = sqlx::query(
            "INSERT INTO webhook_endpoints (id, url, signing_secret, events, is_sync, timeout_ms, is_active, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             RETURNING id, url, signing_secret, events, is_sync, timeout_ms, is_active, created_at",
        )
        .bind(record.id)
        .bind(&record.url)
        .bind(&record.signing_secret)
        .bind(&events_json)
        .bind(record.is_sync)
        .bind(record.timeout_ms)
        .bind(record.is_active)
        .bind(record.created_at)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(WebhookEndpointRecord {
            id: row.get("id"),
            url: row.get("url"),
            signing_secret: row.get("signing_secret"),
            events: parse_string_vec(row.get("events")),
            is_sync: row.get("is_sync"),
            timeout_ms: row.get("timeout_ms"),
            is_active: row.get("is_active"),
            created_at: row.get("created_at"),
        })
    }

    async fn list_active_webhook_endpoints(&self) -> Result<Vec<WebhookEndpointRecord>> {
        let rows = sqlx::query(
            "SELECT id, url, signing_secret, events, is_sync, timeout_ms, is_active, created_at \
             FROM webhook_endpoints WHERE is_active = TRUE ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| WebhookEndpointRecord {
                id: r.get("id"),
                url: r.get("url"),
                signing_secret: r.get("signing_secret"),
                events: parse_string_vec(r.get("events")),
                is_sync: r.get("is_sync"),
                timeout_ms: r.get("timeout_ms"),
                is_active: r.get("is_active"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn enqueue_webhook(
        &self,
        endpoint_id: Uuid,
        event_type: &str,
        payload: Value,
    ) -> Result<WebhookOutboxRecord> {
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO webhook_outbox (id, endpoint_id, event_type, payload, attempts, next_attempt_at, created_at) \
             VALUES ($1, $2, $3, $4, 0, $5, $5) \
             RETURNING id, endpoint_id, event_type, payload, attempts, next_attempt_at, delivered_at, last_error, created_at",
        )
        .bind(Uuid::new_v4())
        .bind(endpoint_id)
        .bind(event_type)
        .bind(&payload)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(WebhookOutboxRecord {
            id: row.get("id"),
            endpoint_id: row.get("endpoint_id"),
            event_type: row.get("event_type"),
            payload: row.get("payload"),
            attempts: row.get("attempts"),
            next_attempt_at: row.get("next_attempt_at"),
            delivered_at: row.get("delivered_at"),
            last_error: row.get("last_error"),
            created_at: row.get("created_at"),
        })
    }

    async fn fetch_pending_webhooks(&self, limit: i64) -> Result<Vec<WebhookOutboxRecord>> {
        let rows = sqlx::query(
            "SELECT id, endpoint_id, event_type, payload, attempts, next_attempt_at, delivered_at, last_error, created_at \
             FROM webhook_outbox \
             WHERE delivered_at IS NULL AND attempts < 5 AND next_attempt_at <= NOW() \
             ORDER BY next_attempt_at ASC LIMIT $1",
        )
        .bind(limit.max(1))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(rows
            .iter()
            .map(|r| WebhookOutboxRecord {
                id: r.get("id"),
                endpoint_id: r.get("endpoint_id"),
                event_type: r.get("event_type"),
                payload: r.get("payload"),
                attempts: r.get("attempts"),
                next_attempt_at: r.get("next_attempt_at"),
                delivered_at: r.get("delivered_at"),
                last_error: r.get("last_error"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn mark_webhook_delivered(&self, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE webhook_outbox SET delivered_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn mark_webhook_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_attempt_at: DateTime<Utc>,
        last_error: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE webhook_outbox SET attempts = $2, next_attempt_at = $3, last_error = $4 WHERE id = $1",
        )
        .bind(id)
        .bind(attempts)
        .bind(next_attempt_at)
        .bind(last_error)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}

fn parse_string_vec(val: Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}
