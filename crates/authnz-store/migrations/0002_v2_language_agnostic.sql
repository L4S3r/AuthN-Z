-- Auth N&Z v2 Language-Agnostic Tables (0002_v2_language_agnostic.sql)
-- Additive tables supporting asymmetric JWKS key rotation, RFC 7662 service clients,
-- and Standard Webhooks lifecycle delivery with transactional outbox.

CREATE TABLE IF NOT EXISTS signing_keys (
    kid VARCHAR(128) PRIMARY KEY,
    algorithm VARCHAR(32) NOT NULL DEFAULT 'EdDSA',
    public_jwk JSONB NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS service_clients (
    id UUID PRIMARY KEY,
    client_id VARCHAR(128) NOT NULL UNIQUE,
    client_secret_hash TEXT NOT NULL,
    name VARCHAR(255) NOT NULL,
    scopes JSONB NOT NULL DEFAULT '["introspect","authz:check"]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id UUID PRIMARY KEY,
    url TEXT NOT NULL,
    signing_secret TEXT NOT NULL,
    events JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    is_sync BOOLEAN NOT NULL DEFAULT FALSE,
    timeout_ms INTEGER NOT NULL DEFAULT 3000,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webhook_outbox (
    id UUID PRIMARY KEY,
    endpoint_id UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
    event_type VARCHAR(128) NOT NULL,
    payload JSONB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ NULL,
    last_error TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_webhook_outbox_pending
    ON webhook_outbox (next_attempt_at)
    WHERE delivered_at IS NULL;
