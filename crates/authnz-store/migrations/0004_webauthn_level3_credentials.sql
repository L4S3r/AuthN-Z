-- Auth N&Z v2.2 WebAuthn Level 3 Indexed Passkey Credentials (0004_webauthn_level3_credentials.sql)
-- Eliminates O(N) user-table scans on discoverable passkey login, enforces global credential uniqueness,
-- and tracks WebAuthn Level 3 metadata (COSE alg, backup eligibility/state, UV, attestation format).
-- Legacy `users.metadata.passkeys` entries are lazily backfilled on read/login with zero downtime.

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    cose_alg INTEGER NOT NULL DEFAULT -7,
    aaguid VARCHAR(36) NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    sign_count BIGINT NOT NULL DEFAULT 0,
    device_label VARCHAR(255) NOT NULL DEFAULT 'Biometric Passkey / Security Key',
    transports JSONB NOT NULL DEFAULT '[]'::jsonb,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    attestation_format VARCHAR(32) NOT NULL DEFAULT 'none',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_webauthn_credentials_user_id
    ON webauthn_credentials (user_id);
