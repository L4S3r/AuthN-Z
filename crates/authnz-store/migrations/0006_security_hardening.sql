-- Wave 2 Security Hardening:
-- 1. Per-user token revocation floor (`tokens_valid_after` + monotonic `token_version`)
--    for immediate invalidation across password reset, logout-all, role change, and deactivation.
-- 2. Strictly monotonic TOTP replay protection (`mfa_last_totp_step`).
-- 3. Atomic single-use MFA backup codes (`user_mfa_backup_codes`).

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS tokens_valid_after TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS mfa_last_totp_step BIGINT;

CREATE TABLE IF NOT EXISTS user_mfa_backup_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_mfa_backup_codes_user_id
    ON user_mfa_backup_codes (user_id);

CREATE INDEX IF NOT EXISTS idx_user_mfa_backup_codes_user_hash
    ON user_mfa_backup_codes (user_id, code_hash);
