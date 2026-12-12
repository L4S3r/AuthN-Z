export type AuthMode = "cookie" | "token";

export type AuthStatus =
  | "idle"
  | "loading"
  | "authenticated"
  | "mfa_required"
  | "unauthenticated";

export type AuthChangeEvent =
  | "INITIALIZED"
  | "SIGNED_IN"
  | "MFA_REQUIRED"
  | "TOKEN_REFRESHED"
  | "USER_UPDATED"
  | "WORKSPACE_SWITCHED"
  | "SIGNED_OUT"
  | "ERROR";

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  name?: string;
  email_verified?: boolean;
  email_verified_at?: string | null;
  avatar_url?: string | null;
  roles: string[];
  metadata?: Record<string, unknown>;
  created_at?: string;
}

export interface AuthSession {
  accessToken: string | null;
  refreshToken: string | null;
  sessionId: string | null;
  expiresAt: number | null;
}

export interface ActiveWorkspace {
  id: string;
  name: string;
  slug: string;
  role: string;
}

export interface MfaChallenge {
  userId: string;
  challengeId: string;
  message: string;
}

export interface AuthState {
  status: AuthStatus;
  initialized: boolean;
  user: AuthUser | null;
  session: AuthSession | null;
  activeWorkspace: ActiveWorkspace | null;
  mfaChallenge: MfaChallenge | null;
  error: import("./errors.ts").AuthNZApiError | null;
}

export interface RegisterInput {
  username: string;
  email: string;
  password: string;
}

export interface RegisterResponse {
  status: string;
  user_id?: string;
  user: AuthUser;
  email_verification_required?: boolean;
  message?: string;
}

export interface LoginInput {
  identifier: string;
  password: string;
}

export interface AuthSuccessResult {
  status: "SUCCESS";
  user: AuthUser;
  session: AuthSession;
  mfaSkipped?: boolean;
  trustedDevice?: TrustedDeviceRecord;
  raw: Record<string, unknown>;
}

export interface MfaRequiredResult {
  status: "MFA_REQUIRED";
  challengeId: string;
  userId: string;
  message: string;
  raw: Record<string, unknown>;
}

export type LoginResult = AuthSuccessResult | MfaRequiredResult;

export interface LogoutOptions {
  sessionId?: string;
  logoutAllDevices?: boolean;
}

export interface MfaSetupResponse {
  status: string;
  secret: string;
  provisioning_uri: string;
  backup_codes: string[];
  message?: string;
}

export interface MfaCompleteInput {
  code: string;
  userId?: string;
  challengeId?: string;
  rememberDevice?: boolean;
}

export interface TrustedDeviceRecord {
  id: string;
  device_label: string;
  ip_address?: string | null;
  user_agent?: string | null;
  created_at?: string;
  last_used_at?: string;
  expires_at?: string;
  is_current?: boolean;
}

export interface PasskeyRecord {
  id: string;
  credential_id: string;
  device_label: string;
  cose_alg?: number;
  aaguid?: string;
  sign_count?: number;
  transports?: string[];
  backup_eligible?: boolean;
  backup_state?: boolean;
  user_verified?: boolean;
  attestation_format?: string;
  created_at?: string;
  last_used_at?: string;
}

export interface WebAuthnRegisterOptionsPayload {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  timeout?: number;
  attestation?: AttestationConveyancePreference;
  pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
  excludeCredentials?: Array<{
    type: "public-key";
    id: string;
    transports?: AuthenticatorTransport[];
  }>;
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  publicKey?: Record<string, unknown>;
}

export interface WebAuthnAuthenticateOptionsPayload {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: Array<{
    type: "public-key";
    id: string;
    transports?: AuthenticatorTransport[];
  }>;
  userVerification?: UserVerificationRequirement;
  publicKey?: Record<string, unknown>;
}

export interface BrowserRegistrationCredentialJson {
  id: string;
  rawId: string;
  type: "public-key";
  device_label?: string;
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[];
  };
}

export interface BrowserAssertionCredentialJson {
  id: string;
  rawId: string;
  type: "public-key";
  identifier?: string;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null;
  };
}

export interface SsoProviderSummary {
  slug: string;
  display_name: string;
  protocol: "oidc" | "saml" | string;
  email_domains?: string[];
  login_path: string;
  login_url?: string;
}

export interface SsoDiscoverResponse {
  status: string;
  matched: boolean;
  domain: string;
  providers: SsoProviderSummary[];
}

export interface OAuthProvidersResponse {
  status: string;
  available_providers: string[];
  sso_providers?: SsoProviderSummary[];
}

export interface SsoLoginUrlResponse {
  status: string;
  provider: string;
  protocol?: string;
  authorization_url: string;
  state?: string;
  request_id?: string;
}

export interface UserIdentityRecord {
  id: string;
  provider: string;
  provider_user_id: string;
  email?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface IdentitiesResponse {
  status: string;
  user_id: string;
  email: string;
  email_verified: boolean;
  has_password: boolean;
  passkey_count: number;
  identities: UserIdentityRecord[];
}

export interface WorkspaceRecord {
  id: string;
  name: string;
  slug: string;
  description?: string | null;
  role?: string;
  owner_id?: string;
  created_at?: string;
}

export interface WorkspaceMemberRecord {
  id?: string;
  user_id: string;
  username?: string;
  email?: string;
  role: string;
  department?: string;
  joined_at?: string;
}

export interface WorkspaceSwitchResponse {
  status: string;
  message?: string;
  active_workspace: ActiveWorkspace;
  access_token?: string;
  refresh_token?: string;
  session_id?: string;
}

export interface TokenStorage {
  getItem(key: string): string | null | Promise<string | null>;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void | Promise<void>;
}

export interface AuthNZBrowserClientOptions {
  /** Base URL of the Auth N&Z server (e.g. `https://auth.example.com`). */
  baseUrl: string;
  /**
   * `"cookie"` (default, XSS-safe HttpOnly cookies with `credentials: "include"`),
   * or `"token"` (Authorization Bearer + pluggable `TokenStorage`).
   */
  authMode?: AuthMode;
  /** Custom `credentials` policy passed to `fetch` (defaults to `"include"` in cookie mode, `"same-origin"` in token mode). */
  credentials?: RequestCredentials;
  /** Custom token storage adapter (used in `"token"` mode; defaults to in-memory storage). */
  storage?: TokenStorage;
  /** Prefix for storage keys (defaults to `"authnz"`). */
  storageKeyPrefix?: string;
  /** Automatically schedule background refresh before access token expires (default `true`). */
  autoRefresh?: boolean;
  /** Seconds before access token `exp` to trigger background refresh (default `60`). */
  refreshSkewSeconds?: number;
  /** Sync auth state across tabs using BroadcastChannel (default `true`). */
  syncTabs?: boolean;
  /** Custom BroadcastChannel name (default `"authnz:session:<baseUrl>"`). */
  broadcastChannelName?: string;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof fetch;
  /** Optional custom `BroadcastChannel` constructor (primarily for testing). */
  broadcastChannelClass?: typeof BroadcastChannel;
  /** Optional custom WebAuthn credentials container (defaults to `globalThis.navigator?.credentials`). */
  credentialsContainer?: CredentialsContainer;
  /** Extra default headers included on every Auth N&Z API request. */
  defaultHeaders?: Record<string, string>;
  /**
   * Additional origins permitted to receive `Authorization`, `X-CSRF-Token`, `credentials`,
   * and 401 refresh retries via `client.fetch()`. Defaults to `[new URL(baseUrl).origin]` only.
   * Requests to any other origin are passed through untouched without attaching credentials.
   */
  allowedOrigins?: string[];
}
