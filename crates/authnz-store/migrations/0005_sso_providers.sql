-- Auth N&Z v2.3 Dynamic Generic OIDC & Enterprise SAML 2.0 SSO Providers (0005_sso_providers.sql)
-- Strictly additive migration supporting runtime OIDC & SAML IdP registration,
-- AES-256-GCM encrypted OIDC client secrets, workspace scoping, and email-domain Home Realm Discovery.

CREATE TABLE IF NOT EXISTS sso_providers (
    id UUID PRIMARY KEY,
    slug VARCHAR(64) NOT NULL UNIQUE,
    display_name VARCHAR(255) NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    workspace_id UUID NULL REFERENCES workspaces(id) ON DELETE SET NULL,
    email_domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    issuer_url TEXT NULL,
    client_id VARCHAR(255) NULL,
    client_secret_encrypted TEXT NULL,
    scopes JSONB NOT NULL DEFAULT '["openid","email","profile"]'::jsonb,
    authorization_endpoint TEXT NULL,
    token_endpoint TEXT NULL,
    userinfo_endpoint TEXT NULL,
    jwks_uri TEXT NULL,

    idp_entity_id TEXT NULL,
    idp_sso_url TEXT NULL,
    idp_certificate_pem TEXT NULL,
    sp_entity_id TEXT NULL,
    allow_idp_initiated BOOLEAN NOT NULL DEFAULT FALSE,

    attribute_mapping JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_sso_providers_protocol_active
    ON sso_providers (protocol, is_active);
CREATE INDEX IF NOT EXISTS ix_sso_providers_workspace_id
    ON sso_providers (workspace_id);
