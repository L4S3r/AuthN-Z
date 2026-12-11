-- Auth N&Z v2.1 Email Verification, Passwordless (Magic Link / Email OTP), and Account Linking
-- Strictly additive & v1-compatible: existing `users` rows default to `email_verified_at = NULL`.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS auth_verification_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NULL REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL,
    ip_address VARCHAR(100) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_auth_verification_tokens_purpose_hash
    ON auth_verification_tokens (purpose, token_hash);
CREATE INDEX IF NOT EXISTS ix_auth_verification_tokens_email_purpose
    ON auth_verification_tokens (email, purpose, created_at DESC);

CREATE TABLE IF NOT EXISTS user_identities (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(64) NOT NULL,
    provider_user_id VARCHAR(255) NOT NULL,
    email VARCHAR(255) NULL,
    profile JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_user_identities_provider_sub UNIQUE (provider, provider_user_id)
);
CREATE INDEX IF NOT EXISTS ix_user_identities_user_id
    ON user_identities (user_id);
