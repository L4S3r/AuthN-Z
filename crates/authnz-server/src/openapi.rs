//! Live Compile-Time OpenAPI 3.1 Specification (`utoipa`)
//!
//! Serves an up-to-date OpenAPI 3.1 document at `GET /openapi.json` covering every
//! Auth N&Z v2.0 / v2.1 endpoint, schema, and security scheme (`BearerAuth`, `CookieAuth`,
//! `BasicAuth`), while keeping `GET /openapi.v1.json` available for legacy v1 tooling.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::openapi::path::{
    HttpMethod, OperationBuilder, ParameterBuilder, ParameterIn, PathItemBuilder,
};
use utoipa::openapi::request_body::RequestBodyBuilder;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{
    ContentBuilder, OpenApi as OpenApiSpec, Ref, RefOr, ResponseBuilder, Schema,
    SecurityRequirement, ServerBuilder,
};
use utoipa::{Modify, OpenApi, ToSchema};

// ── Reusable OpenAPI Schemas ───────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ValidationErrorItem {
    pub field: String,
    pub message: String,
    #[serde(rename = "type")]
    pub error_type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    #[schema(example = "https://errors.authnz.dev/unauthorized")]
    pub r#type: String,
    #[schema(example = "Unauthorized")]
    pub title: String,
    #[schema(example = 401)]
    pub status: u16,
    pub detail: String,
    pub code: Option<String>,
    pub error_code: Option<String>,
    pub errors: Option<Vec<ValidationErrorItem>>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RegisterBody {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginBody {
    pub identifier: String,
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RefreshBody {
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LogoutBody {
    pub session_id: Option<String>,
    pub logout_all_devices: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UserProfile {
    pub id: String,
    pub username: String,
    pub email: String,
    pub email_verified: bool,
    pub is_active: Option<bool>,
    pub roles: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuthSuccessResponse {
    #[schema(example = "SUCCESS")]
    pub status: String,
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub session_id: Option<String>,
    pub user: UserProfile,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MfaRequiredResponse {
    #[schema(example = "MFA_REQUIRED")]
    pub status: String,
    pub challenge_id: String,
    pub user_id: String,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EmailOnlyBody {
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TokenOnlyBody {
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MagicLinkRequestBody {
    pub email: String,
    #[schema(example = "both")]
    pub mode: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EmailOtpVerifyBody {
    pub email: String,
    #[schema(example = "482910")]
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MfaSetupResponse {
    pub status: String,
    pub secret: String,
    pub provisioning_uri: String,
    pub backup_codes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MfaCompleteBody {
    pub user_id: String,
    pub challenge_id: String,
    pub code: String,
    pub remember_device: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WebAuthnRenameBody {
    pub device_label: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SsoDiscoverBody {
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateSsoProviderBody {
    pub slug: String,
    pub display_name: String,
    #[schema(example = "oidc")]
    pub protocol: String,
    pub email_domains: Option<Vec<String>>,
    pub is_active: Option<bool>,
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_certificate_pem: Option<String>,
    pub sp_entity_id: Option<String>,
    pub allow_idp_initiated: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OAuthTokenBody {
    #[schema(example = "client_credentials")]
    pub grant_type: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub audience: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    #[schema(example = "Bearer")]
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IntrospectBody {
    pub token: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IntrospectResponse {
    pub active: bool,
    pub sub: Option<String>,
    pub jti: Option<String>,
    pub exp: Option<i64>,
    pub roles: Option<Vec<String>>,
    pub workspace_id: Option<String>,
    pub client_id: Option<String>,
    pub scope: Option<String>,
    pub token_use: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuthzCheckBody {
    pub subject: Option<Value>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub resource_attributes: Option<Value>,
    pub context: Option<Value>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuthzCheckResponse {
    pub allowed: bool,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PolicySimulateBody {
    pub subject_id: Option<String>,
    pub subject: Option<Value>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub resource_attributes: Option<Value>,
    pub context: Option<Value>,
    pub rego_override: Option<String>,
    pub rego_query: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateWorkspaceBody {
    pub name: String,
    pub slug: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SwitchWorkspaceBody {
    pub workspace_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AdminCreateUserBody {
    pub username: String,
    pub email: String,
    pub password: String,
    pub roles: Option<Vec<String>>,
    pub department: Option<String>,
    pub clearance: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AdminUpdateUserBody {
    pub is_active: Option<bool>,
    pub roles: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateServiceClientBody {
    pub name: String,
    pub client_id: Option<String>,
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateWebhookBody {
    pub url: String,
    pub signing_secret: Option<String>,
    pub events: Option<Vec<String>>,
    pub is_sync: Option<bool>,
    pub timeout_ms: Option<i32>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RotateKeyBody {
    pub kid: Option<String>,
}

// ── Security Schemes & Root OpenAPI Document ───────────────────────────────────

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut OpenApiSpec) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "BearerAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "EdDSA (Ed25519) or legacy HS256 JWT passed via `Authorization: Bearer <token>`.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "CookieAuth",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "access_token",
                "HttpOnly SameSite `access_token` cookie issued on sign-in.",
            ))),
        );
        components.add_security_scheme(
            "BasicAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Basic)
                    .description(Some(
                        "Service client HTTP Basic credentials (`client_id:client_secret`) for `/oauth/token` and `/oauth/introspect`.",
                    ))
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Auth N&Z — Language-Agnostic Rust IAM & Authorization API",
        description = "Production-grade Identity & Access Management gateway featuring EdDSA JWKS live rotation, Email Verification, Magic Link & Email OTP, TOTP MFA, WebAuthn Level 3 Passkeys, Dynamic Generic OIDC, Pure-Rust SAML 2.0 SP, OAuth 2.1 M2M Tokens, Multi-Tenant Workspaces, Embedded Rego (regorus), Reverse-Proxy Forward-Auth, and Standard Webhooks.",
        license(name = "MIT")
    ),
    modifiers(&SecurityAddon),
    components(schemas(
        ValidationErrorItem,
        ProblemDetails,
        RegisterBody,
        LoginBody,
        RefreshBody,
        LogoutBody,
        UserProfile,
        AuthSuccessResponse,
        MfaRequiredResponse,
        EmailOnlyBody,
        TokenOnlyBody,
        MagicLinkRequestBody,
        EmailOtpVerifyBody,
        MfaSetupResponse,
        MfaCompleteBody,
        WebAuthnRenameBody,
        SsoDiscoverBody,
        CreateSsoProviderBody,
        OAuthTokenBody,
        OAuthTokenResponse,
        IntrospectBody,
        IntrospectResponse,
        AuthzCheckBody,
        AuthzCheckResponse,
        PolicySimulateBody,
        CreateWorkspaceBody,
        SwitchWorkspaceBody,
        AdminCreateUserBody,
        AdminUpdateUserBody,
        CreateServiceClientBody,
        CreateWebhookBody,
        RotateKeyBody
    )),
    tags(
        (name = "Health & Observability", description = "Liveness, readiness, feature status, and Prometheus metrics."),
        (name = "Authentication", description = "Password registration, login, refresh rotation, logout, reset, and profile."),
        (name = "Email Verification & Passwordless", description = "Email verification, Magic Links, and 6-digit Email OTP."),
        (name = "MFA & Trusted Devices", description = "RFC 6238 TOTP MFA, backup codes, and User-Agent-bound trusted devices."),
        (name = "WebAuthn Level 3 Passkeys", description = "FIDO2 / Passkey registration, discoverable authentication, and credential management."),
        (name = "OAuth2, Dynamic OIDC & SAML 2.0 SSO", description = "Built-in social OAuth, runtime OIDC providers, pure-Rust SAML 2.0 SP, and Home Realm Discovery."),
        (name = "Account Linking", description = "Multi-provider connected identity management with last-method lockout guard."),
        (name = "Multi-Tenant Workspaces", description = "Workspace CRUD, role-scoped invitations, membership, and token context switching."),
        (name = "Interop, JWKS & OAuth 2.1 M2M", description = "OIDC Discovery, JWKS, OAuth 2.1 client_credentials M2M tokens, RFC 7662 introspection, forward-auth, and /authz/check."),
        (name = "Audit Logs", description = "Tamper-evident global and workspace-scoped security audit logs."),
        (name = "Policies & Embedded Rego", description = "Declarative JSON RBAC/ABAC, embedded regorus Rego v1 engine, hot-reload, and policy simulation."),
        (name = "Superadmin & Console", description = "User management, live JWKS rotation, dynamic SSO admin, service clients, webhooks, and Admin Console UI.")
    )
)]
pub struct AuthNzApiDoc;

#[derive(Clone, Copy)]
enum AuthKind {
    Public,
    User,
    ServiceClient,
}

fn schema_ref(name: &str) -> RefOr<Schema> {
    RefOr::Ref(Ref::from_schema_name(name))
}

#[allow(clippy::too_many_arguments)]
fn register_op(
    spec: &mut OpenApiSpec,
    path: &str,
    method: HttpMethod,
    tag: &str,
    summary: &str,
    auth: AuthKind,
    req_schema: Option<&str>,
    ok_status: &str,
    resp_schema: Option<&str>,
    path_params: &[&str],
) {
    let mut op = OperationBuilder::new()
        .tag(tag)
        .summary(Some(summary))
        .response(
            ok_status,
            ResponseBuilder::new()
                .description(summary)
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(resp_schema.map(schema_ref))
                        .build(),
                )
                .build(),
        )
        .response(
            "4XX",
            ResponseBuilder::new()
                .description("RFC 7807 Problem Details error response")
                .content(
                    "application/problem+json",
                    ContentBuilder::new()
                        .schema(Some(schema_ref("ProblemDetails")))
                        .build(),
                )
                .build(),
        );

    for p in path_params {
        op = op.parameter(
            ParameterBuilder::new()
                .name(*p)
                .parameter_in(ParameterIn::Path)
                .required(utoipa::openapi::Required::True)
                .build(),
        );
    }

    if let Some(req_name) = req_schema {
        op = op.request_body(Some(
            RequestBodyBuilder::new()
                .required(Some(utoipa::openapi::Required::True))
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(schema_ref(req_name)))
                        .build(),
                )
                .build(),
        ));
    }

    match auth {
        AuthKind::Public => {}
        AuthKind::User => {
            op = op
                .security(SecurityRequirement::new("BearerAuth", Vec::<String>::new()))
                .security(SecurityRequirement::new("CookieAuth", Vec::<String>::new()));
        }
        AuthKind::ServiceClient => {
            op = op.security(SecurityRequirement::new("BasicAuth", Vec::<String>::new()));
        }
    }

    let operation = op.build();
    if let Some(existing) = spec.paths.paths.get_mut(path) {
        match method {
            HttpMethod::Get => existing.get = Some(operation),
            HttpMethod::Post => existing.post = Some(operation),
            HttpMethod::Put => existing.put = Some(operation),
            HttpMethod::Delete => existing.delete = Some(operation),
            HttpMethod::Patch => existing.patch = Some(operation),
            _ => {}
        }
    } else {
        let item = PathItemBuilder::new().operation(method, operation).build();
        spec.paths.paths.insert(path.to_string(), item);
    }
}

/// Build the live OpenAPI 3.1 specification document for the running Auth N&Z instance.
pub fn build_openapi_spec(issuer_url: &str) -> OpenApiSpec {
    let mut spec = AuthNzApiDoc::openapi();
    spec.info.version = env!("CARGO_PKG_VERSION").to_string();
    spec.servers = Some(vec![ServerBuilder::new()
        .url(issuer_url.trim_end_matches('/'))
        .description(Some("Configured Auth N&Z Gateway instance"))
        .build()]);

    // 1. Health & Observability
    let t = "Health & Observability";
    register_op(
        &mut spec,
        "/",
        HttpMethod::Get,
        t,
        "Gateway root status",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/health",
        HttpMethod::Get,
        t,
        "Comprehensive health & active feature flags",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/health/live",
        HttpMethod::Get,
        t,
        "Kubernetes liveness probe",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/health/ready",
        HttpMethod::Get,
        t,
        "Database & Redis readiness probe",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/metrics",
        HttpMethod::Get,
        t,
        "Prometheus text exposition metrics",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );

    // 2. Authentication
    let t = "Authentication";
    register_op(
        &mut spec,
        "/auth/register",
        HttpMethod::Post,
        t,
        "Register a new user account",
        AuthKind::Public,
        Some("RegisterBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/login",
        HttpMethod::Post,
        t,
        "Authenticate with username/email and password",
        AuthKind::Public,
        Some("LoginBody"),
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/refresh",
        HttpMethod::Post,
        t,
        "Rotate refresh token & issue new access token",
        AuthKind::Public,
        Some("RefreshBody"),
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/logout",
        HttpMethod::Post,
        t,
        "Revoke current session or all devices",
        AuthKind::User,
        Some("LogoutBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/me",
        HttpMethod::Get,
        t,
        "Get authenticated user profile (supports ETag 304)",
        AuthKind::User,
        None,
        "200",
        Some("UserProfile"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/forgot-password",
        HttpMethod::Post,
        t,
        "Request a password reset email",
        AuthKind::Public,
        Some("EmailOnlyBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/verify-reset-token",
        HttpMethod::Get,
        t,
        "Validate a password reset token",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/reset-password",
        HttpMethod::Post,
        t,
        "Complete password reset and revoke active sessions",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );

    // 3. Email Verification & Passwordless
    let t = "Email Verification & Passwordless";
    register_op(
        &mut spec,
        "/auth/verify-email/request",
        HttpMethod::Post,
        t,
        "Resend email verification token",
        AuthKind::Public,
        Some("EmailOnlyBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/verify-email",
        HttpMethod::Post,
        t,
        "Verify email address using token",
        AuthKind::Public,
        Some("TokenOnlyBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/verify-email",
        HttpMethod::Get,
        t,
        "Verify email address via clickable link",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/magic-link/request",
        HttpMethod::Post,
        t,
        "Request passwordless Magic Link and/or 6-digit Email OTP",
        AuthKind::Public,
        Some("MagicLinkRequestBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/magic-link/verify",
        HttpMethod::Post,
        t,
        "Verify Magic Link token and sign in",
        AuthKind::Public,
        Some("TokenOnlyBody"),
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/magic-link/verify",
        HttpMethod::Get,
        t,
        "Verify Magic Link token via link query param",
        AuthKind::Public,
        None,
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/email-otp/verify",
        HttpMethod::Post,
        t,
        "Verify 6-digit Email OTP and sign in",
        AuthKind::Public,
        Some("EmailOtpVerifyBody"),
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );

    // 4. MFA & Trusted Devices
    let t = "MFA & Trusted Devices";
    register_op(
        &mut spec,
        "/auth/mfa/setup",
        HttpMethod::Post,
        t,
        "Generate TOTP secret & recovery backup codes",
        AuthKind::User,
        None,
        "200",
        Some("MfaSetupResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/mfa/verify-setup",
        HttpMethod::Post,
        t,
        "Verify TOTP code to activate MFA",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/mfa/disable",
        HttpMethod::Post,
        t,
        "Disable MFA and revoke trusted devices",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/mfa/complete",
        HttpMethod::Post,
        t,
        "Complete MFA login challenge (TOTP or backup code)",
        AuthKind::Public,
        Some("MfaCompleteBody"),
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/trusted-devices",
        HttpMethod::Get,
        t,
        "List trusted MFA bypass devices",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/trusted-devices",
        HttpMethod::Delete,
        t,
        "Revoke all trusted devices",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/trusted-devices/{device_id}",
        HttpMethod::Delete,
        t,
        "Revoke a specific trusted device",
        AuthKind::User,
        None,
        "200",
        None,
        &["device_id"],
    );

    // 5. WebAuthn Level 3 Passkeys
    let t = "WebAuthn Level 3 Passkeys";
    register_op(
        &mut spec,
        "/auth/webauthn/register/options",
        HttpMethod::Post,
        t,
        "Generate W3C WebAuthn registration options (ES256/EdDSA/RS256/ES384)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/register/verify",
        HttpMethod::Post,
        t,
        "Verify and store a Passkey credential (W3C nested or v1 flat JSON)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/authenticate/options",
        HttpMethod::Post,
        t,
        "Generate WebAuthn authentication options (supports discoverable login)",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/authenticate/verify",
        HttpMethod::Post,
        t,
        "Verify Passkey assertion and sign in",
        AuthKind::Public,
        None,
        "200",
        Some("AuthSuccessResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/credentials",
        HttpMethod::Get,
        t,
        "List registered Passkeys (supports ETag 304)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/credentials/{credential_id}",
        HttpMethod::Patch,
        t,
        "Rename a registered Passkey label",
        AuthKind::User,
        Some("WebAuthnRenameBody"),
        "200",
        None,
        &["credential_id"],
    );
    register_op(
        &mut spec,
        "/auth/webauthn/credentials/{credential_id}",
        HttpMethod::Delete,
        t,
        "Delete a registered Passkey (with last-method lockout guard)",
        AuthKind::User,
        None,
        "200",
        None,
        &["credential_id"],
    );

    // 6. OAuth2, Dynamic OIDC & SAML 2.0 SSO
    let t = "OAuth2, Dynamic OIDC & SAML 2.0 SSO";
    register_op(
        &mut spec,
        "/auth/oauth/providers",
        HttpMethod::Get,
        t,
        "List configured built-in & dynamic OIDC/SAML SSO providers",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/sso/discover",
        HttpMethod::Post,
        t,
        "Home Realm Discovery: match corporate email domain to SSO provider(s)",
        AuthKind::Public,
        Some("SsoDiscoverBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/oauth/{provider}/login",
        HttpMethod::Get,
        t,
        "Initiate OAuth2 / Dynamic OIDC PKCE login",
        AuthKind::Public,
        None,
        "200",
        None,
        &["provider"],
    );
    register_op(
        &mut spec,
        "/auth/oauth/{provider}/callback",
        HttpMethod::Get,
        t,
        "Handle OAuth2 / OIDC callback and redirect with cookies",
        AuthKind::Public,
        None,
        "302",
        None,
        &["provider"],
    );
    register_op(
        &mut spec,
        "/auth/oauth/{provider}/exchange",
        HttpMethod::Post,
        t,
        "Exchange OAuth2 / OIDC authorization code for Auth N&Z tokens",
        AuthKind::Public,
        None,
        "200",
        Some("AuthSuccessResponse"),
        &["provider"],
    );
    register_op(
        &mut spec,
        "/auth/saml/{slug}/metadata",
        HttpMethod::Get,
        t,
        "Serve SAML 2.0 Service Provider EntityDescriptor XML metadata",
        AuthKind::Public,
        None,
        "200",
        None,
        &["slug"],
    );
    register_op(
        &mut spec,
        "/auth/saml/{slug}/login",
        HttpMethod::Get,
        t,
        "Initiate SP-initiated SAML 2.0 HTTP-Redirect AuthnRequest",
        AuthKind::Public,
        None,
        "200",
        None,
        &["slug"],
    );
    register_op(
        &mut spec,
        "/auth/saml/{slug}/acs",
        HttpMethod::Post,
        t,
        "SAML 2.0 HTTP-POST Assertion Consumer Service (pure-Rust XML-DSig/XSW verified)",
        AuthKind::Public,
        None,
        "302",
        None,
        &["slug"],
    );

    // 7. Account Linking
    let t = "Account Linking";
    register_op(
        &mut spec,
        "/auth/identities",
        HttpMethod::Get,
        t,
        "List connected external identities and sign-in capabilities",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/identities/link/{provider}",
        HttpMethod::Post,
        t,
        "Start PKCE OAuth/OIDC account-linking flow",
        AuthKind::User,
        None,
        "200",
        None,
        &["provider"],
    );
    register_op(
        &mut spec,
        "/auth/identities/link/{provider}/exchange",
        HttpMethod::Post,
        t,
        "Complete OAuth/OIDC account linking via code exchange",
        AuthKind::User,
        None,
        "200",
        None,
        &["provider"],
    );
    register_op(
        &mut spec,
        "/auth/identities/{id_or_provider}",
        HttpMethod::Delete,
        t,
        "Unlink external identity (protected by last-method lockout guard)",
        AuthKind::User,
        None,
        "200",
        None,
        &["id_or_provider"],
    );

    // 8. Multi-Tenant Workspaces
    let t = "Multi-Tenant Workspaces";
    register_op(
        &mut spec,
        "/workspaces",
        HttpMethod::Get,
        t,
        "List user workspaces",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/workspaces",
        HttpMethod::Post,
        t,
        "Create a new multi-tenant workspace",
        AuthKind::User,
        Some("CreateWorkspaceBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}",
        HttpMethod::Get,
        t,
        "Get workspace details",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}",
        HttpMethod::Patch,
        t,
        "Update workspace details",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}",
        HttpMethod::Delete,
        t,
        "Delete a workspace",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}/members",
        HttpMethod::Get,
        t,
        "List workspace members",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}/invite",
        HttpMethod::Post,
        t,
        "Invite a member to a workspace",
        AuthKind::User,
        None,
        "201",
        None,
        &["workspace_id"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}/members/{member_ref}/role",
        HttpMethod::Patch,
        t,
        "Update workspace member role",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id", "member_ref"],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}/members/{member_ref}",
        HttpMethod::Delete,
        t,
        "Remove a workspace member",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id", "member_ref"],
    );
    register_op(
        &mut spec,
        "/workspaces/invite/verify",
        HttpMethod::Get,
        t,
        "Verify workspace invitation token",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/workspaces/invite/accept",
        HttpMethod::Post,
        t,
        "Accept workspace invitation",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/auth/workspaces/switch",
        HttpMethod::Post,
        t,
        "Switch active workspace context and mint scoped tokens",
        AuthKind::User,
        Some("SwitchWorkspaceBody"),
        "200",
        None,
        &[],
    );

    // 9. Interop, JWKS & OAuth 2.1 M2M
    let t = "Interop, JWKS & OAuth 2.1 M2M";
    register_op(
        &mut spec,
        "/.well-known/openid-configuration",
        HttpMethod::Get,
        t,
        "OIDC & OAuth 2.1 Discovery metadata",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/.well-known/jwks.json",
        HttpMethod::Get,
        t,
        "Public Ed25519/RSA JSON Web Key Set (JWKS)",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/oauth/token",
        HttpMethod::Post,
        t,
        "OAuth 2.1 client_credentials M2M token issuance",
        AuthKind::ServiceClient,
        Some("OAuthTokenBody"),
        "200",
        Some("OAuthTokenResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/oauth/introspect",
        HttpMethod::Post,
        t,
        "RFC 7662 real-time token & revocation introspection",
        AuthKind::ServiceClient,
        Some("IntrospectBody"),
        "200",
        Some("IntrospectResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/authz/forward",
        HttpMethod::Get,
        t,
        "Reverse-proxy Forward-Auth decision (Caddy, Nginx, Traefik, Envoy)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/authz/check",
        HttpMethod::Post,
        t,
        "Language-neutral RBAC/ABAC/Rego authorization decision",
        AuthKind::User,
        Some("AuthzCheckBody"),
        "200",
        Some("AuthzCheckResponse"),
        &[],
    );
    register_op(
        &mut spec,
        "/authz/check/batch",
        HttpMethod::Post,
        t,
        "Batch authorization decision check",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );

    // 10. Audit Logs
    let t = "Audit Logs";
    register_op(
        &mut spec,
        "/audit/logs",
        HttpMethod::Get,
        t,
        "Query global tamper-evident security audit logs",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/workspaces/{workspace_id}/audit-logs",
        HttpMethod::Get,
        t,
        "Query workspace-scoped security audit logs",
        AuthKind::User,
        None,
        "200",
        None,
        &["workspace_id"],
    );

    // 11. Policies & Embedded Rego
    let t = "Policies & Embedded Rego";
    register_op(
        &mut spec,
        "/admin/policies",
        HttpMethod::Get,
        t,
        "Inspect declarative JSON rules, embedded regorus Rego status, and OPA circuit breaker",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/policies/reload",
        HttpMethod::Post,
        t,
        "Hot-reload rules.json, authnz.rego, and routes.yaml and evict policy caches",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/policies/simulate",
        HttpMethod::Post,
        t,
        "Simulate policy decision (with optional superadmin ad-hoc Rego sandbox override)",
        AuthKind::User,
        Some("PolicySimulateBody"),
        "200",
        None,
        &[],
    );

    // 12. Superadmin & Console
    let t = "Superadmin & Console";
    register_op(
        &mut spec,
        "/admin/users",
        HttpMethod::Get,
        t,
        "List users with optional active/role filters (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/users",
        HttpMethod::Post,
        t,
        "Provision user with explicit roles/clearance/department (Superadmin)",
        AuthKind::User,
        Some("AdminCreateUserBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/users/{user_id}",
        HttpMethod::Patch,
        t,
        "Update user active flag or roles (Superadmin)",
        AuthKind::User,
        Some("AdminUpdateUserBody"),
        "200",
        None,
        &["user_id"],
    );
    register_op(
        &mut spec,
        "/admin/keys",
        HttpMethod::Get,
        t,
        "List active and grace-window Ed25519 signing keys (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/keys/rotate",
        HttpMethod::Post,
        t,
        "Zero-downtime live Ed25519 key rotation + Redis Pub/Sub cluster sync (Superadmin)",
        AuthKind::User,
        Some("RotateKeyBody"),
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/sso/providers",
        HttpMethod::Get,
        t,
        "List dynamic OIDC & SAML 2.0 SSO providers (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/sso/providers",
        HttpMethod::Post,
        t,
        "Create dynamic OIDC or SAML 2.0 SSO provider (Superadmin)",
        AuthKind::User,
        Some("CreateSsoProviderBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/sso/providers/{slug}",
        HttpMethod::Patch,
        t,
        "Update dynamic SSO provider domains, secrets, cert, or active flag (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &["slug"],
    );
    register_op(
        &mut spec,
        "/admin/sso/providers/{slug}",
        HttpMethod::Delete,
        t,
        "Delete dynamic SSO provider (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &["slug"],
    );
    register_op(
        &mut spec,
        "/admin/service-clients",
        HttpMethod::Get,
        t,
        "List OAuth 2.1 M2M / Introspection service clients (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/service-clients",
        HttpMethod::Post,
        t,
        "Provision a new service client (Superadmin)",
        AuthKind::User,
        Some("CreateServiceClientBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/service-clients/{client_id}",
        HttpMethod::Delete,
        t,
        "Revoke and delete a service client (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &["client_id"],
    );
    register_op(
        &mut spec,
        "/admin/webhooks",
        HttpMethod::Get,
        t,
        "List Standard Webhook endpoints (Superadmin)",
        AuthKind::User,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/webhooks",
        HttpMethod::Post,
        t,
        "Register a Standard Webhook endpoint (Superadmin)",
        AuthKind::User,
        Some("CreateWebhookBody"),
        "201",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/admin/ui",
        HttpMethod::Get,
        t,
        "Self-hosted zero-CDN Admin Console UI",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/openapi.json",
        HttpMethod::Get,
        t,
        "Live OpenAPI 3.1 JSON specification",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/openapi.v1.json",
        HttpMethod::Get,
        t,
        "Legacy frozen OpenAPI v1 compatibility snapshot",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );
    register_op(
        &mut spec,
        "/docs",
        HttpMethod::Get,
        t,
        "Interactive Swagger UI API documentation",
        AuthKind::Public,
        None,
        "200",
        None,
        &[],
    );

    spec
}
