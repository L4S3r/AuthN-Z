import { AuthNZApiError } from "./errors.ts";
import { getJwtExpiresAtMs } from "./jwt.ts";
import { memoryStorage } from "./storage.ts";
import type {
  ActiveWorkspace,
  AuthChangeEvent,
  AuthMode,
  AuthNZBrowserClientOptions,
  AuthSession,
  AuthState,
  AuthSuccessResult,
  AuthUser,
  BrowserAssertionCredentialJson,
  BrowserRegistrationCredentialJson,
  IdentitiesResponse,
  LoginInput,
  LoginResult,
  LogoutOptions,
  MfaChallenge,
  MfaCompleteInput,
  MfaSetupResponse,
  OAuthProvidersResponse,
  PasskeyRecord,
  RegisterInput,
  RegisterResponse,
  SsoDiscoverResponse,
  SsoLoginUrlResponse,
  SsoProviderSummary,
  TokenStorage,
  TrustedDeviceRecord,
  WebAuthnAuthenticateOptionsPayload,
  WebAuthnRegisterOptionsPayload,
  WorkspaceMemberRecord,
  WorkspaceRecord,
  WorkspaceSwitchResponse,
} from "./types.ts";
import {
  createPasskeyCredential,
  getPasskeyAssertion,
  isConditionalMediationAvailable,
  isWebAuthnSupported,
} from "./webauthn.ts";

type StateSubscriber = () => void;
type AuthEventListener = (event: AuthChangeEvent, state: AuthState) => void;

interface BroadcastMessage {
  senderId: string;
  type: "SIGNED_IN" | "TOKEN_REFRESHED" | "WORKSPACE_SWITCHED" | "USER_UPDATED" | "SIGNED_OUT";
  user?: AuthUser | null;
  session?: AuthSession | null;
  activeWorkspace?: ActiveWorkspace | null;
}

interface EtagCacheEntry {
  etag: string;
  data: unknown;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  auth?: boolean;
  retryOnUnauthorized?: boolean;
  useEtag?: boolean;
  force?: boolean;
  signal?: AbortSignal;
}

function randomId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `tab_${Math.random().toString(36).slice(2)}_${Date.now().toString(36)}`;
}

function normalizeUser(raw: Record<string, unknown>): AuthUser | null {
  const nested =
    raw.user && typeof raw.user === "object" && !Array.isArray(raw.user)
      ? (raw.user as Record<string, unknown>)
      : raw;
  const id =
    (typeof nested.id === "string" && nested.id) ||
    (typeof raw.user_id === "string" && raw.user_id) ||
    "";
  const email =
    (typeof nested.email === "string" && nested.email) ||
    (typeof raw.email === "string" && raw.email) ||
    "";
  const username =
    (typeof nested.username === "string" && nested.username) ||
    (typeof raw.username === "string" && raw.username) ||
    email;
  if (!id && !email) {
    return null;
  }
  const roles = Array.isArray(nested.roles)
    ? nested.roles.filter((r): r is string => typeof r === "string")
    : Array.isArray(raw.roles)
      ? raw.roles.filter((r): r is string => typeof r === "string")
      : [];

  return {
    id,
    username,
    email,
    name:
      typeof nested.name === "string"
        ? nested.name
        : typeof raw.name === "string"
          ? raw.name
          : undefined,
    email_verified:
      typeof nested.email_verified === "boolean"
        ? nested.email_verified
        : typeof raw.email_verified === "boolean"
          ? raw.email_verified
          : undefined,
    email_verified_at:
      typeof nested.email_verified_at === "string" || nested.email_verified_at === null
        ? (nested.email_verified_at as string | null)
        : undefined,
    avatar_url:
      typeof nested.avatar_url === "string" || nested.avatar_url === null
        ? (nested.avatar_url as string | null)
        : undefined,
    roles,
    metadata:
      nested.metadata && typeof nested.metadata === "object"
        ? (nested.metadata as Record<string, unknown>)
        : undefined,
    created_at: typeof nested.created_at === "string" ? nested.created_at : undefined,
  };
}

function extractSession(raw: Record<string, unknown>, prev: AuthSession | null): AuthSession {
  const accessToken =
    typeof raw.access_token === "string" && raw.access_token.length > 0
      ? raw.access_token
      : (prev?.accessToken ?? null);
  const refreshToken =
    typeof raw.refresh_token === "string" && raw.refresh_token.length > 0
      ? raw.refresh_token
      : (prev?.refreshToken ?? null);
  const sessionId =
    typeof raw.session_id === "string" && raw.session_id.length > 0
      ? raw.session_id
      : (prev?.sessionId ?? null);
  const expiresAt = getJwtExpiresAtMs(accessToken) ?? prev?.expiresAt ?? null;
  return {
    accessToken,
    refreshToken,
    sessionId,
    expiresAt,
  };
}

/**
 * Zero-dependency universal browser client for Auth N&Z.
 *
 * Features:
 * - Cookie-first (`credentials: "include"`) or pluggable `TokenStorage` Bearer mode
 * - Single-flight refresh mutex (+ optional Web Locks cross-tab serialization) preventing
 *   accidental refresh-token family theft cascade revocation on concurrent 401 retries
 * - Proactive `exp`-scheduled auto-refresh and `BroadcastChannel` cross-tab state sync
 * - Weak ETag (`If-None-Match` / `304`) conditional caching
 * - Full namespaces for Email Verification, Magic Link/OTP, TOTP MFA, Trusted Devices,
 *   WebAuthn Level 3 Passkeys, OAuth/OIDC/SAML SSO + Home Realm Discovery, Account Linking,
 *   and Multi-Tenant Workspaces.
 */
export class AuthNZBrowserClient {
  readonly baseUrl: string;
  readonly authMode: AuthMode;

  private readonly credentialsPolicy: RequestCredentials;
  private readonly storage: TokenStorage;
  private readonly accessKey: string;
  private readonly refreshKey: string;
  private readonly sessionKey: string;
  private readonly autoRefreshEnabled: boolean;
  private readonly refreshSkewMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly credentialsContainer?: CredentialsContainer;
  private readonly defaultHeaders: Record<string, string>;
  private readonly allowedOrigins: Set<string>;
  private readonly tabId: string;

  private state: AuthState = {
    status: "idle",
    initialized: false,
    user: null,
    session: null,
    activeWorkspace: null,
    mfaChallenge: null,
    error: null,
  };

  private readonly subscribers = new Set<StateSubscriber>();
  private readonly eventListeners = new Set<AuthEventListener>();
  private readonly etagCache = new Map<string, EtagCacheEntry>();

  private refreshInFlight: Promise<AuthSession | null> | null = null;
  private initializeInFlight: Promise<AuthState> | null = null;
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  private channel: BroadcastChannel | null = null;
  private visibilityListener: (() => void) | null = null;
  private destroyed = false;

  readonly emailVerification: {
    request: (email: string) => Promise<Record<string, unknown>>;
    verify: (token: string) => Promise<Record<string, unknown>>;
  };

  readonly passwordless: {
    requestMagicLink: (
      email: string,
      mode?: "both" | "link" | "otp",
    ) => Promise<Record<string, unknown>>;
    verifyMagicLink: (token: string) => Promise<LoginResult>;
    verifyEmailOtp: (email: string, code: string) => Promise<LoginResult>;
  };

  readonly mfa: {
    setup: () => Promise<MfaSetupResponse>;
    verifySetup: (code: string) => Promise<Record<string, unknown>>;
    disable: (input?: { password?: string; code?: string }) => Promise<Record<string, unknown>>;
    complete: (input: MfaCompleteInput) => Promise<AuthSuccessResult>;
  };

  readonly trustedDevices: {
    list: (opts?: { force?: boolean }) => Promise<{ devices: TrustedDeviceRecord[]; count: number }>;
    revoke: (deviceId: string) => Promise<Record<string, unknown>>;
    revokeAll: () => Promise<Record<string, unknown>>;
  };

  readonly passkeys: {
    isSupported: () => boolean;
    isConditionalMediationAvailable: () => Promise<boolean>;
    getRegisterOptions: () => Promise<WebAuthnRegisterOptionsPayload>;
    verifyRegistration: (
      payload: BrowserRegistrationCredentialJson | Record<string, unknown>,
    ) => Promise<Record<string, unknown>>;
    register: (opts?: {
      deviceLabel?: string;
      signal?: AbortSignal;
    }) => Promise<Record<string, unknown>>;
    getAuthenticateOptions: (identifier?: string) => Promise<WebAuthnAuthenticateOptionsPayload>;
    verifyAuthentication: (
      payload: BrowserAssertionCredentialJson | Record<string, unknown>,
    ) => Promise<AuthSuccessResult>;
    authenticate: (opts?: {
      identifier?: string;
      mediation?: CredentialMediationRequirement;
      signal?: AbortSignal;
    }) => Promise<AuthSuccessResult>;
    list: (opts?: { force?: boolean }) => Promise<{ credentials: PasskeyRecord[]; count: number }>;
    rename: (credentialId: string, deviceLabel: string) => Promise<Record<string, unknown>>;
    delete: (credentialId: string) => Promise<Record<string, unknown>>;
  };

  readonly sso: {
    listProviders: () => Promise<OAuthProvidersResponse>;
    discover: (email: string) => Promise<SsoDiscoverResponse>;
    getOAuthLoginUrl: (
      provider: string,
      opts?: { redirectUri?: string; targetAppUrl?: string },
    ) => Promise<SsoLoginUrlResponse>;
    exchangeOAuthCode: (
      provider: string,
      input: { code: string; codeVerifier?: string; redirectUri?: string },
    ) => Promise<AuthSuccessResult>;
    getSamlLoginUrl: (
      slug: string,
      opts?: { targetAppUrl?: string },
    ) => Promise<SsoLoginUrlResponse>;
    startLogin: (
      providerOrSummary: string | Pick<SsoProviderSummary, "slug" | "protocol">,
      opts?: { redirect?: boolean; redirectUri?: string; targetAppUrl?: string },
    ) => Promise<SsoLoginUrlResponse>;
  };

  readonly identities: {
    list: () => Promise<IdentitiesResponse>;
    startLink: (
      provider: string,
      opts?: { redirectUri?: string; targetAppUrl?: string },
    ) => Promise<SsoLoginUrlResponse>;
    exchangeLink: (
      provider: string,
      input: { code: string; codeVerifier?: string; redirectUri?: string },
    ) => Promise<Record<string, unknown>>;
    unlink: (idOrProvider: string) => Promise<Record<string, unknown>>;
  };

  readonly workspaces: {
    list: () => Promise<{ workspaces: WorkspaceRecord[]; count: number }>;
    create: (input: {
      name: string;
      slug?: string;
      description?: string;
    }) => Promise<Record<string, unknown>>;
    get: (workspaceId: string) => Promise<Record<string, unknown>>;
    update: (
      workspaceId: string,
      patch: { name?: string; slug?: string; description?: string },
    ) => Promise<Record<string, unknown>>;
    delete: (workspaceId: string) => Promise<Record<string, unknown>>;
    listMembers: (
      workspaceId: string,
    ) => Promise<{ members: WorkspaceMemberRecord[]; count: number }>;
    invite: (
      workspaceId: string,
      input: { email: string; name?: string; role?: string; department?: string },
    ) => Promise<Record<string, unknown>>;
    updateMemberRole: (
      workspaceId: string,
      memberRef: string,
      role: string,
    ) => Promise<Record<string, unknown>>;
    removeMember: (workspaceId: string, memberRef: string) => Promise<Record<string, unknown>>;
    verifyInvite: (token: string) => Promise<Record<string, unknown>>;
    acceptInvite: (input: {
      token: string;
      password: string;
      name?: string;
    }) => Promise<Record<string, unknown>>;
    switch: (workspaceId: string) => Promise<WorkspaceSwitchResponse>;
  };

  constructor(options: AuthNZBrowserClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.authMode = options.authMode ?? "cookie";
    this.credentialsPolicy =
      options.credentials ?? (this.authMode === "cookie" ? "include" : "same-origin");
    this.storage = options.storage ?? memoryStorage();
    const prefix = options.storageKeyPrefix ?? "authnz";
    this.accessKey = `${prefix}:access_token`;
    this.refreshKey = `${prefix}:refresh_token`;
    this.sessionKey = `${prefix}:session_id`;
    this.autoRefreshEnabled = options.autoRefresh ?? true;
    this.refreshSkewMs = Math.max(5, options.refreshSkewSeconds ?? 60) * 1000;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.credentialsContainer = options.credentialsContainer;
    this.defaultHeaders = { ...(options.defaultHeaders ?? {}) };
    this.allowedOrigins = new Set<string>();
    try {
      const baseOrigin = new URL(this.baseUrl).origin;
      if (baseOrigin && baseOrigin !== "null") {
        this.allowedOrigins.add(baseOrigin);
      }
    } catch {
      // ignore invalid baseUrl (handled at request time)
    }
    for (const rawOrigin of options.allowedOrigins ?? []) {
      try {
        const parsed = new URL(rawOrigin);
        if (parsed.origin && parsed.origin !== "null") {
          this.allowedOrigins.add(parsed.origin);
        }
      } catch {
        // ignore invalid origin entry
      }
    }
    this.tabId = randomId();

    const syncTabs = options.syncTabs ?? true;
    const BcCtor = options.broadcastChannelClass ?? globalThis.BroadcastChannel;
    if (syncTabs && typeof BcCtor === "function") {
      try {
        const chName = options.broadcastChannelName ?? `authnz:session:${this.baseUrl}`;
        this.channel = new BcCtor(chName);
        this.channel.onmessage = (ev: MessageEvent) => {
          this.handleBroadcastMessage(ev.data as BroadcastMessage);
        };
      } catch {
        this.channel = null;
      }
    }

    if (
      this.autoRefreshEnabled &&
      typeof globalThis.document !== "undefined" &&
      typeof globalThis.document.addEventListener === "function"
    ) {
      this.visibilityListener = () => {
        if (globalThis.document.visibilityState === "visible" && !this.destroyed) {
          this.checkAndRefreshIfExpiring();
        }
      };
      globalThis.document.addEventListener("visibilitychange", this.visibilityListener);
    }

    // Bind feature namespaces
    this.emailVerification = {
      request: (email) =>
        this.requestJson("/auth/verify-email/request", {
          method: "POST",
          body: { email },
          auth: false,
        }),
      verify: async (token) => {
        const res = await this.requestJson<Record<string, unknown>>("/auth/verify-email", {
          method: "POST",
          body: { token },
          auth: false,
        });
        this.etagCache.delete("/auth/me");
        return res;
      },
    };

    this.passwordless = {
      requestMagicLink: (email, mode = "both") =>
        this.requestJson("/auth/magic-link/request", {
          method: "POST",
          body: { email, mode },
          auth: false,
        }),
      verifyMagicLink: async (token) => {
        const raw = await this.requestJson<Record<string, unknown>>("/auth/magic-link/verify", {
          method: "POST",
          body: { token },
          auth: false,
        });
        return this.handleLoginOrMfaPayload(raw);
      },
      verifyEmailOtp: async (email, code) => {
        const raw = await this.requestJson<Record<string, unknown>>("/auth/email-otp/verify", {
          method: "POST",
          body: { email, code },
          auth: false,
        });
        return this.handleLoginOrMfaPayload(raw);
      },
    };

    this.mfa = {
      setup: () =>
        this.requestJson<MfaSetupResponse>("/auth/mfa/setup", {
          method: "POST",
        }),
      verifySetup: async (code) => {
        const res = await this.requestJson<Record<string, unknown>>("/auth/mfa/verify-setup", {
          method: "POST",
          body: { code },
        });
        this.etagCache.delete("/auth/me");
        return res;
      },
      disable: async (input) => {
        const res = await this.requestJson<Record<string, unknown>>("/auth/mfa/disable", {
          method: "POST",
          body: input ? { password: input.password, code: input.code } : undefined,
        });
        this.etagCache.delete("/auth/me");
        this.etagCache.delete("/auth/trusted-devices");
        return res;
      },
      complete: async (input) => {
        const userId = input.userId ?? this.state.mfaChallenge?.userId;
        const challengeId = input.challengeId ?? this.state.mfaChallenge?.challengeId;
        if (!userId || !challengeId) {
          throw new AuthNZApiError({
            status: 400,
            code: "MISSING_MFA_CHALLENGE",
            detail: "userId and challengeId are required to complete MFA.",
          });
        }
        const raw = await this.requestJson<Record<string, unknown>>("/auth/mfa/complete", {
          method: "POST",
          body: {
            user_id: userId,
            challenge_id: challengeId,
            code: input.code,
            remember_device: Boolean(input.rememberDevice),
          },
          auth: false,
        });
        return this.commitAuthenticatedPayload(raw);
      },
    };

    this.trustedDevices = {
      list: async (opts) => {
        const res = await this.requestJson<{ devices?: TrustedDeviceRecord[]; count?: number }>(
          "/auth/trusted-devices",
          {
            method: "GET",
            useEtag: true,
            force: opts?.force,
          },
        );
        const devices = Array.isArray(res.devices) ? res.devices : [];
        return { devices, count: typeof res.count === "number" ? res.count : devices.length };
      },
      revoke: async (deviceId) => {
        const res = await this.requestJson<Record<string, unknown>>(
          `/auth/trusted-devices/${encodeURIComponent(deviceId)}`,
          { method: "DELETE" },
        );
        this.etagCache.delete("/auth/trusted-devices");
        return res;
      },
      revokeAll: async () => {
        const res = await this.requestJson<Record<string, unknown>>("/auth/trusted-devices", {
          method: "DELETE",
        });
        this.etagCache.delete("/auth/trusted-devices");
        return res;
      },
    };

    this.passkeys = {
      isSupported: () => isWebAuthnSupported(),
      isConditionalMediationAvailable: () => isConditionalMediationAvailable(),
      getRegisterOptions: async () => {
        const res = await this.requestJson<{ options: WebAuthnRegisterOptionsPayload }>(
          "/auth/webauthn/register/options",
          { method: "POST" },
        );
        return res.options;
      },
      verifyRegistration: async (payload) => {
        const res = await this.requestJson<Record<string, unknown>>(
          "/auth/webauthn/register/verify",
          {
            method: "POST",
            body: payload,
          },
        );
        this.etagCache.delete("/auth/webauthn/credentials");
        return res;
      },
      register: async (opts) => {
        const serverOpts = await this.passkeys.getRegisterOptions();
        const credentialJson = await createPasskeyCredential(serverOpts, {
          deviceLabel: opts?.deviceLabel,
          signal: opts?.signal,
          credentialsContainer: this.credentialsContainer,
        });
        return this.passkeys.verifyRegistration(credentialJson);
      },
      getAuthenticateOptions: async (identifier) => {
        const res = await this.requestJson<{ options: WebAuthnAuthenticateOptionsPayload }>(
          "/auth/webauthn/authenticate/options",
          {
            method: "POST",
            body: identifier ? { identifier } : {},
            auth: false,
          },
        );
        return res.options;
      },
      verifyAuthentication: async (payload) => {
        const raw = await this.requestJson<Record<string, unknown>>(
          "/auth/webauthn/authenticate/verify",
          {
            method: "POST",
            body: payload,
            auth: false,
          },
        );
        return this.commitAuthenticatedPayload(raw);
      },
      authenticate: async (opts) => {
        const serverOpts = await this.passkeys.getAuthenticateOptions(opts?.identifier);
        const assertionJson = await getPasskeyAssertion(serverOpts, {
          identifier: opts?.identifier,
          mediation: opts?.mediation,
          signal: opts?.signal,
          credentialsContainer: this.credentialsContainer,
        });
        return this.passkeys.verifyAuthentication(assertionJson);
      },
      list: async (opts) => {
        const res = await this.requestJson<{ credentials?: PasskeyRecord[]; count?: number }>(
          "/auth/webauthn/credentials",
          {
            method: "GET",
            useEtag: true,
            force: opts?.force,
          },
        );
        const credentials = Array.isArray(res.credentials) ? res.credentials : [];
        return {
          credentials,
          count: typeof res.count === "number" ? res.count : credentials.length,
        };
      },
      rename: async (credentialId, deviceLabel) => {
        const res = await this.requestJson<Record<string, unknown>>(
          `/auth/webauthn/credentials/${encodeURIComponent(credentialId)}`,
          {
            method: "PATCH",
            body: { device_label: deviceLabel },
          },
        );
        this.etagCache.delete("/auth/webauthn/credentials");
        return res;
      },
      delete: async (credentialId) => {
        const res = await this.requestJson<Record<string, unknown>>(
          `/auth/webauthn/credentials/${encodeURIComponent(credentialId)}`,
          { method: "DELETE" },
        );
        this.etagCache.delete("/auth/webauthn/credentials");
        return res;
      },
    };

    this.sso = {
      listProviders: () =>
        this.requestJson<OAuthProvidersResponse>("/auth/oauth/providers", {
          method: "GET",
          auth: false,
        }),
      discover: (email) =>
        this.requestJson<SsoDiscoverResponse>("/auth/sso/discover", {
          method: "POST",
          body: { email },
          auth: false,
        }),
      getOAuthLoginUrl: (provider, opts) => {
        const params = new URLSearchParams();
        if (opts?.redirectUri) params.set("redirect_uri", opts.redirectUri);
        if (opts?.targetAppUrl) params.set("target_app_url", opts.targetAppUrl);
        const qs = params.toString();
        return this.requestJson<SsoLoginUrlResponse>(
          `/auth/oauth/${encodeURIComponent(provider)}/login${qs ? `?${qs}` : ""}`,
          { method: "GET", auth: false },
        );
      },
      exchangeOAuthCode: async (provider, input) => {
        const raw = await this.requestJson<Record<string, unknown>>(
          `/auth/oauth/${encodeURIComponent(provider)}/exchange`,
          {
            method: "POST",
            body: {
              code: input.code,
              ...(input.codeVerifier ? { code_verifier: input.codeVerifier } : {}),
              ...(input.redirectUri ? { redirect_uri: input.redirectUri } : {}),
            },
            auth: false,
          },
        );
        return this.commitAuthenticatedPayload(raw);
      },
      getSamlLoginUrl: (slug, opts) => {
        const params = new URLSearchParams();
        if (opts?.targetAppUrl) params.set("target_app_url", opts.targetAppUrl);
        const qs = params.toString();
        return this.requestJson<SsoLoginUrlResponse>(
          `/auth/saml/${encodeURIComponent(slug)}/login${qs ? `?${qs}` : ""}`,
          { method: "GET", auth: false },
        );
      },
      startLogin: async (providerOrSummary, opts) => {
        const isSaml =
          typeof providerOrSummary !== "string" && providerOrSummary.protocol === "saml";
        const slug =
          typeof providerOrSummary === "string" ? providerOrSummary : providerOrSummary.slug;
        const result = isSaml
          ? await this.sso.getSamlLoginUrl(slug, { targetAppUrl: opts?.targetAppUrl })
          : await this.sso.getOAuthLoginUrl(slug, {
              redirectUri: opts?.redirectUri,
              targetAppUrl: opts?.targetAppUrl,
            });
        if (opts?.redirect && typeof globalThis.window?.location?.assign === "function") {
          globalThis.window.location.assign(result.authorization_url);
        }
        return result;
      },
    };

    this.identities = {
      list: () =>
        this.requestJson<IdentitiesResponse>("/auth/identities", {
          method: "GET",
        }),
      startLink: (provider, opts) =>
        this.requestJson<SsoLoginUrlResponse>(
          `/auth/identities/link/${encodeURIComponent(provider)}`,
          {
            method: "POST",
            body: {
              ...(opts?.redirectUri ? { redirect_uri: opts.redirectUri } : {}),
              ...(opts?.targetAppUrl ? { target_app_url: opts.targetAppUrl } : {}),
            },
          },
        ),
      exchangeLink: (provider, input) =>
        this.requestJson<Record<string, unknown>>(
          `/auth/identities/link/${encodeURIComponent(provider)}/exchange`,
          {
            method: "POST",
            body: {
              code: input.code,
              ...(input.codeVerifier ? { code_verifier: input.codeVerifier } : {}),
              ...(input.redirectUri ? { redirect_uri: input.redirectUri } : {}),
            },
          },
        ),
      unlink: (idOrProvider) =>
        this.requestJson<Record<string, unknown>>(
          `/auth/identities/${encodeURIComponent(idOrProvider)}`,
          { method: "DELETE" },
        ),
    };

    this.workspaces = {
      list: async () => {
        const res = await this.requestJson<{ workspaces?: WorkspaceRecord[]; count?: number }>(
          "/workspaces",
          { method: "GET" },
        );
        const workspaces = Array.isArray(res.workspaces) ? res.workspaces : [];
        return {
          workspaces,
          count: typeof res.count === "number" ? res.count : workspaces.length,
        };
      },
      create: (input) =>
        this.requestJson<Record<string, unknown>>("/workspaces", {
          method: "POST",
          body: input,
        }),
      get: (workspaceId) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}`,
          { method: "GET" },
        ),
      update: (workspaceId, patch) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}`,
          { method: "PATCH", body: patch },
        ),
      delete: (workspaceId) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}`,
          { method: "DELETE" },
        ),
      listMembers: async (workspaceId) => {
        const res = await this.requestJson<{ members?: WorkspaceMemberRecord[]; count?: number }>(
          `/workspaces/${encodeURIComponent(workspaceId)}/members`,
          { method: "GET" },
        );
        const members = Array.isArray(res.members) ? res.members : [];
        return { members, count: typeof res.count === "number" ? res.count : members.length };
      },
      invite: (workspaceId, input) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}/invite`,
          { method: "POST", body: input },
        ),
      updateMemberRole: (workspaceId, memberRef, role) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(memberRef)}/role`,
          { method: "PATCH", body: { role } },
        ),
      removeMember: (workspaceId, memberRef) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(memberRef)}`,
          { method: "DELETE" },
        ),
      verifyInvite: (token) =>
        this.requestJson<Record<string, unknown>>(
          `/workspaces/invite/verify?token=${encodeURIComponent(token)}`,
          { method: "GET", auth: false },
        ),
      acceptInvite: (input) =>
        this.requestJson<Record<string, unknown>>("/workspaces/invite/accept", {
          method: "POST",
          body: input,
          auth: false,
        }),
      switch: async (workspaceId) => {
        const res = await this.requestJson<WorkspaceSwitchResponse>("/auth/workspaces/switch", {
          method: "POST",
          body: { workspace_id: workspaceId },
        });
        const nextSession = extractSession(
          res as unknown as Record<string, unknown>,
          this.state.session,
        );
        await this.persistSession(nextSession);
        this.etagCache.delete("/auth/me");
        this.setState(
          {
            ...this.state,
            status: "authenticated",
            initialized: true,
            session: nextSession,
            activeWorkspace: res.active_workspace ?? null,
            error: null,
          },
          "WORKSPACE_SWITCHED",
        );
        this.scheduleAutoRefresh();
        this.broadcast({
          senderId: this.tabId,
          type: "WORKSPACE_SWITCHED",
          user: this.state.user,
          session: this.authMode === "token" ? nextSession : { ...nextSession, refreshToken: null },
          activeWorkspace: res.active_workspace ?? null,
        });
        return res;
      },
    };
  }

  /** Return the current immutable `AuthState` snapshot (compatible with React `useSyncExternalStore`). */
  getState = (): AuthState => {
    return this.state;
  };

  /** Subscribe to any state change. Returns an unsubscribe callback. */
  subscribe = (listener: StateSubscriber): (() => void) => {
    this.subscribers.add(listener);
    return () => {
      this.subscribers.delete(listener);
    };
  };

  /** Subscribe to typed auth lifecycle events (`SIGNED_IN`, `TOKEN_REFRESHED`, `SIGNED_OUT`, etc.). */
  onAuthStateChange = (listener: AuthEventListener): (() => void) => {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  };

  /** Return the current in-memory/stored access token if available. */
  getAccessToken(): string | null {
    return this.state.session?.accessToken ?? null;
  }

  /**
   * Hydrate the client from persisted tokens (in `"token"` mode) or HttpOnly cookies
   * (in `"cookie"` mode) by calling `GET /auth/me`, automatically attempting one silent
   * refresh if the initial access token is missing or expired.
   */
  async initialize(): Promise<AuthState> {
    if (this.initializeInFlight) {
      return this.initializeInFlight;
    }

    const run = async (): Promise<AuthState> => {
      if (this.state.status === "idle") {
        this.setState({ ...this.state, status: "loading", error: null }, null);
      }

      await this.hydrateStoredSession();

      try {
        const user = await this.getMe({ force: true });
        this.setState(
          {
            ...this.state,
            status: "authenticated",
            initialized: true,
            user,
            mfaChallenge: null,
            error: null,
          },
          "INITIALIZED",
        );
        this.scheduleAutoRefresh();
      } catch (err) {
        if (err instanceof AuthNZApiError && err.status === 401) {
          this.clearRefreshTimer();
          await this.clearPersistedSession();
          this.setState(
            {
              status: "unauthenticated",
              initialized: true,
              user: null,
              session: null,
              activeWorkspace: null,
              mfaChallenge: null,
              error: null,
            },
            "INITIALIZED",
          );
        } else {
          const apiErr =
            err instanceof AuthNZApiError
              ? err
              : new AuthNZApiError({
                  status: 0,
                  code: "NETWORK_ERROR",
                  detail: err instanceof Error ? err.message : "Failed to initialize session.",
                });
          this.setState(
            {
              ...this.state,
              status: this.state.user ? "authenticated" : "unauthenticated",
              initialized: true,
              error: apiErr,
            },
            "ERROR",
          );
        }
      }

      return this.state;
    };

    this.initializeInFlight = run().finally(() => {
      this.initializeInFlight = null;
    });
    return this.initializeInFlight;
  }

  /** Register a new user account via `POST /auth/register`. */
  async register(input: RegisterInput): Promise<RegisterResponse> {
    return this.requestJson<RegisterResponse>("/auth/register", {
      method: "POST",
      body: input,
      auth: false,
    });
  }

  /**
   * Sign in via password (`POST /auth/login`).
   * Automatically handles both immediate sessions (`status === "SUCCESS"`) and
   * TOTP MFA challenges (`status === "MFA_REQUIRED"`).
   */
  async login(input: LoginInput): Promise<LoginResult> {
    const raw = await this.requestJson<Record<string, unknown>>("/auth/login", {
      method: "POST",
      body: input,
      auth: false,
    });
    return this.handleLoginOrMfaPayload(raw);
  }

  /**
   * Fetch the authenticated user's profile (`GET /auth/me`) with automatic weak ETag (`304`) caching.
   */
  async getMe(opts?: { force?: boolean }): Promise<AuthUser> {
    const raw = await this.requestJson<Record<string, unknown>>("/auth/me", {
      method: "GET",
      useEtag: true,
      force: opts?.force,
    });
    const user = normalizeUser(raw);
    if (!user) {
      throw new AuthNZApiError({
        status: 500,
        code: "INVALID_PROFILE_RESPONSE",
        detail: "Server returned an invalid /auth/me payload.",
      });
    }
    this.setState(
      {
        ...this.state,
        status: "authenticated",
        initialized: true,
        user,
        error: null,
      },
      "USER_UPDATED",
    );
    return user;
  }

  /**
   * Refresh the active session (`POST /auth/refresh`).
   *
   * Strictly deduplicated through a single-flight mutex (and browser Web Locks when available)
   * so concurrent callers never double-spend a rotated refresh token and trigger family revocation.
   */
  async refresh(): Promise<AuthSession | null> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const executeRefresh = async (): Promise<AuthSession | null> => {
      const startedAccessToken = this.state.session?.accessToken ?? null;
      const runInner = async (): Promise<AuthSession | null> => {
        // If a peer tab already refreshed our session while we waited on the Web Lock, reuse it.
        if (
          this.state.session?.accessToken &&
          this.state.session.accessToken !== startedAccessToken
        ) {
          return this.state.session;
        }

        const storedRefresh =
          this.state.session?.refreshToken ??
          (this.authMode === "token" ? await this.storage.getItem(this.refreshKey) : null);

        if (this.authMode === "token" && !storedRefresh) {
          await this.handleSessionRevoked();
          return null;
        }

        const headers = new Headers(this.defaultHeaders);
        headers.set("Accept", "application/json");
        headers.set("Content-Type", "application/json");
        if (!headers.has("x-csrf-token")) {
          const csrf = this.readBrowserCookie("csrf_token");
          if (csrf) {
            headers.set("X-CSRF-Token", csrf);
          }
        }

        const body =
          this.authMode === "token" && storedRefresh
            ? JSON.stringify({ refresh_token: storedRefresh })
            : JSON.stringify({});

        const resp = await this.fetchImpl(`${this.baseUrl}/auth/refresh`, {
          method: "POST",
          headers,
          credentials: this.credentialsPolicy,
          body,
        });

        if (!resp.ok) {
          if (resp.status === 401 || resp.status === 403) {
            await this.handleSessionRevoked();
            return null;
          }
          throw await AuthNZApiError.fromResponse(resp);
        }

        const raw = (await resp.json()) as Record<string, unknown>;
        const nextSession = extractSession(raw, this.state.session);
        await this.persistSession(nextSession);

        const nextUser = normalizeUser(raw) ?? this.state.user;
        this.setState(
          {
            ...this.state,
            status: nextUser || nextSession.accessToken ? "authenticated" : this.state.status,
            initialized: true,
            user: nextUser,
            session: nextSession,
            error: null,
          },
          "TOKEN_REFRESHED",
        );
        this.scheduleAutoRefresh();
        this.broadcast({
          senderId: this.tabId,
          type: "TOKEN_REFRESHED",
          user: nextUser,
          session: this.authMode === "token" ? nextSession : { ...nextSession, refreshToken: null },
          activeWorkspace: this.state.activeWorkspace,
        });
        return nextSession;
      };

      const locks = (
        globalThis.navigator as unknown as {
          locks?: {
            request: <T>(name: string, cb: () => Promise<T>) => Promise<T>;
          };
        }
      )?.locks;

      if (locks && typeof locks.request === "function") {
        return locks.request(`authnz:refresh:${this.baseUrl}`, runInner);
      }
      return runInner();
    };

    this.refreshInFlight = executeRefresh().finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  /** Sign out the current session (or all devices) and notify peer browser tabs. */
  async logout(opts?: LogoutOptions): Promise<void> {
    this.clearRefreshTimer();
    try {
      await this.requestJson("/auth/logout", {
        method: "POST",
        body: {
          session_id: opts?.sessionId ?? this.state.session?.sessionId ?? undefined,
          logout_all_devices: Boolean(opts?.logoutAllDevices),
        },
        retryOnUnauthorized: false,
      });
    } catch {
      // Clear local session state even if server token was already expired/revoked.
    }

    await this.clearPersistedSession();
    this.etagCache.clear();
    this.setState(
      {
        status: "unauthenticated",
        initialized: true,
        user: null,
        session: null,
        activeWorkspace: null,
        mfaChallenge: null,
        error: null,
      },
      "SIGNED_OUT",
    );
    this.broadcast({
      senderId: this.tabId,
      type: "SIGNED_OUT",
    });
  }

  /** Initiate a password reset email (`POST /auth/forgot-password`). */
  async forgotPassword(email: string): Promise<Record<string, unknown>> {
    return this.requestJson("/auth/forgot-password", {
      method: "POST",
      body: { email },
      auth: false,
    });
  }

  /** Verify a password reset token before showing the new-password form (`GET /auth/verify-reset-token`). */
  async verifyResetToken(token: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/auth/verify-reset-token?token=${encodeURIComponent(token)}`, {
      method: "GET",
      auth: false,
    });
  }

  /** Complete a password reset (`POST /auth/reset-password`). */
  async resetPassword(input: {
    token: string;
    newPassword: string;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/auth/reset-password", {
      method: "POST",
      body: {
        token: input.token,
        new_password: input.newPassword,
      },
      auth: false,
    });
  }

  /**
   * Authenticated `fetch` wrapper for calling your own resource APIs or Auth N&Z endpoints.
   * Attaches `Authorization: Bearer <accessToken>`, `X-CSRF-Token`, and configured `credentials`,
   * and retries once on `401` after deduplicated single-flight token refresh **only** when the
   * target URL's origin is in `allowedOrigins` (defaults to `baseUrl`'s origin). Requests to
   * third-party origins are passed straight through untouched to prevent credential leakage.
   */
  async fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    const isRelativePath =
      typeof input === "string" && input.startsWith("/") && !input.startsWith("//");
    const url = isRelativePath ? `${this.baseUrl}${input}` : input;

    if (!this.isOriginAllowed(url)) {
      return this.fetchImpl(input, init);
    }

    const buildInit = (accessToken: string | null): RequestInit => {
      const headers = new Headers(this.defaultHeaders);
      if (init?.headers) {
        new Headers(init.headers).forEach((value, key) => {
          headers.set(key, value);
        });
      }
      if (accessToken && !headers.has("authorization")) {
        headers.set("Authorization", `Bearer ${accessToken}`);
      }
      const method = (init?.method ?? "GET").toUpperCase();
      if (
        (method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE") &&
        !headers.has("x-csrf-token")
      ) {
        const csrf = this.readBrowserCookie("csrf_token");
        if (csrf) {
          headers.set("X-CSRF-Token", csrf);
        }
      }
      return {
        ...init,
        headers,
        credentials: init?.credentials ?? this.credentialsPolicy,
      };
    };

    const firstResp = await this.fetchImpl(url, buildInit(this.state.session?.accessToken ?? null));
    if (firstResp.status !== 401) {
      return firstResp;
    }

    const refreshed = await this.refresh();
    if (!refreshed) {
      return firstResp;
    }

    return this.fetchImpl(url, buildInit(refreshed.accessToken));
  }

  /** Clean up timers, BroadcastChannel, and DOM listeners. */
  destroy(): void {
    this.destroyed = true;
    this.clearRefreshTimer();
    if (this.channel) {
      try {
        this.channel.close();
      } catch {
        // ignore
      }
      this.channel = null;
    }
    if (
      this.visibilityListener &&
      typeof globalThis.document !== "undefined" &&
      typeof globalThis.document.removeEventListener === "function"
    ) {
      globalThis.document.removeEventListener("visibilitychange", this.visibilityListener);
      this.visibilityListener = null;
    }
    this.subscribers.clear();
    this.eventListeners.clear();
  }

  // ── Internal helpers ────────────────────────────────────────────────────────

  private isOriginAllowed(target: string | URL | Request): boolean {
    const raw =
      typeof target === "string" ? target : target instanceof URL ? target.toString() : target.url;
    try {
      const parsed = new URL(raw, this.baseUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return false;
      }
      return this.allowedOrigins.has(parsed.origin);
    } catch {
      return false;
    }
  }

  private readBrowserCookie(name: string): string | null {
    if (typeof globalThis.document === "undefined" || typeof globalThis.document.cookie !== "string") {
      return null;
    }
    for (const pair of globalThis.document.cookie.split(";")) {
      const idx = pair.indexOf("=");
      if (idx > 0 && pair.slice(0, idx).trim() === name) {
        const val = pair.slice(idx + 1).trim();
        if (val) {
          try {
            return decodeURIComponent(val);
          } catch {
            return val;
          }
        }
      }
    }
    return null;
  }

  private async requestJson<T = Record<string, unknown>>(
    path: string,
    opts: RequestOptions = {},
  ): Promise<T> {
    const method = opts.method ?? "GET";
    const useAuth = opts.auth ?? true;
    const retryOn401 = opts.retryOnUnauthorized ?? useAuth;
    const useEtag = Boolean(opts.useEtag && method === "GET");

    const doAttempt = async (accessToken: string | null): Promise<Response> => {
      const headers = new Headers(this.defaultHeaders);
      headers.set("Accept", "application/json");
      if (opts.headers) {
        for (const [k, v] of Object.entries(opts.headers)) {
          headers.set(k, v);
        }
      }
      if (useAuth && accessToken && !headers.has("authorization")) {
        headers.set("Authorization", `Bearer ${accessToken}`);
      }
      const upperMethod = method.toUpperCase();
      if (
        (upperMethod === "POST" ||
          upperMethod === "PUT" ||
          upperMethod === "PATCH" ||
          upperMethod === "DELETE") &&
        !headers.has("x-csrf-token")
      ) {
        const csrf = this.readBrowserCookie("csrf_token");
        if (csrf) {
          headers.set("X-CSRF-Token", csrf);
        }
      }
      if (useEtag && !opts.force) {
        const cached = this.etagCache.get(path);
        if (cached?.etag) {
          headers.set("If-None-Match", cached.etag);
        }
      }

      let body: BodyInit | undefined;
      if (opts.body !== undefined) {
        headers.set("Content-Type", "application/json");
        body = JSON.stringify(opts.body);
      }

      return this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body,
        credentials: this.credentialsPolicy,
        signal: opts.signal,
      });
    };

    let resp = await doAttempt(this.state.session?.accessToken ?? null);

    if (resp.status === 401 && retryOn401) {
      const refreshed = await this.refresh();
      if (refreshed) {
        resp = await doAttempt(refreshed.accessToken);
      }
    }

    if (resp.status === 304 && useEtag) {
      const cached = this.etagCache.get(path);
      if (cached) {
        return cached.data as T;
      }
    }

    if (!resp.ok) {
      const apiError = await AuthNZApiError.fromResponse(resp);
      this.setState({ ...this.state, error: apiError }, "ERROR");
      throw apiError;
    }

    const text = await resp.text();
    const data = (text.trim() ? JSON.parse(text) : {}) as T;

    if (useEtag) {
      const etag = resp.headers.get("etag");
      if (etag) {
        this.etagCache.set(path, { etag, data });
      }
    }

    return data;
  }

  private async handleLoginOrMfaPayload(raw: Record<string, unknown>): Promise<LoginResult> {
    if (raw.status === "MFA_REQUIRED") {
      const challenge: MfaChallenge = {
        userId: String(raw.user_id ?? ""),
        challengeId: String(raw.challenge_id ?? ""),
        message: String(raw.message ?? "Two-factor authentication code required."),
      };
      this.setState(
        {
          ...this.state,
          status: "mfa_required",
          initialized: true,
          mfaChallenge: challenge,
          error: null,
        },
        "MFA_REQUIRED",
      );
      return {
        status: "MFA_REQUIRED",
        challengeId: challenge.challengeId,
        userId: challenge.userId,
        message: challenge.message,
        raw,
      };
    }

    return this.commitAuthenticatedPayload(raw);
  }

  private async commitAuthenticatedPayload(
    raw: Record<string, unknown>,
  ): Promise<AuthSuccessResult> {
    const session = extractSession(raw, null);
    await this.persistSession(session);
    this.etagCache.clear();

    const user = normalizeUser(raw);
    const resolvedUser = user ?? (await this.getMe({ force: true }));

    this.setState(
      {
        status: "authenticated",
        initialized: true,
        user: resolvedUser,
        session,
        activeWorkspace: this.state.activeWorkspace,
        mfaChallenge: null,
        error: null,
      },
      "SIGNED_IN",
    );
    this.scheduleAutoRefresh();
    this.broadcast({
      senderId: this.tabId,
      type: "SIGNED_IN",
      user: resolvedUser,
      session: this.authMode === "token" ? session : { ...session, refreshToken: null },
      activeWorkspace: this.state.activeWorkspace,
    });

    return {
      status: "SUCCESS",
      user: resolvedUser,
      session,
      mfaSkipped: Boolean(raw.mfa_skipped),
      trustedDevice: raw.trusted_device as TrustedDeviceRecord | undefined,
      raw,
    };
  }

  private async hydrateStoredSession(): Promise<void> {
    if (this.authMode !== "token") {
      return;
    }
    const [accessToken, refreshToken, sessionId] = await Promise.all([
      this.storage.getItem(this.accessKey),
      this.storage.getItem(this.refreshKey),
      this.storage.getItem(this.sessionKey),
    ]);
    if (accessToken || refreshToken) {
      this.state = {
        ...this.state,
        session: {
          accessToken,
          refreshToken,
          sessionId,
          expiresAt: getJwtExpiresAtMs(accessToken),
        },
      };
    }
  }

  private async persistSession(session: AuthSession): Promise<void> {
    if (this.authMode !== "token") {
      return;
    }
    const ops: Array<void | Promise<void>> = [];
    if (session.accessToken) {
      ops.push(this.storage.setItem(this.accessKey, session.accessToken));
    }
    if (session.refreshToken) {
      ops.push(this.storage.setItem(this.refreshKey, session.refreshToken));
    }
    if (session.sessionId) {
      ops.push(this.storage.setItem(this.sessionKey, session.sessionId));
    }
    await Promise.all(ops);
  }

  private async clearPersistedSession(): Promise<void> {
    if (this.authMode !== "token") {
      return;
    }
    await Promise.all([
      this.storage.removeItem(this.accessKey),
      this.storage.removeItem(this.refreshKey),
      this.storage.removeItem(this.sessionKey),
    ]);
  }

  private async handleSessionRevoked(): Promise<void> {
    this.clearRefreshTimer();
    await this.clearPersistedSession();
    this.etagCache.clear();
    const wasAuthenticated = this.state.status === "authenticated" || this.state.user !== null;
    this.setState(
      {
        status: "unauthenticated",
        initialized: true,
        user: null,
        session: null,
        activeWorkspace: null,
        mfaChallenge: null,
        error: null,
      },
      wasAuthenticated ? "SIGNED_OUT" : null,
    );
    if (wasAuthenticated) {
      this.broadcast({
        senderId: this.tabId,
        type: "SIGNED_OUT",
      });
    }
  }

  private scheduleAutoRefresh(): void {
    this.clearRefreshTimer();
    if (!this.autoRefreshEnabled || this.destroyed) {
      return;
    }
    const expMs = this.state.session?.expiresAt;
    if (!expMs) {
      return;
    }
    const delayMs = Math.max(1_000, expMs - Date.now() - this.refreshSkewMs);
    this.refreshTimer = setTimeout(() => {
      this.refreshTimer = null;
      if (!this.destroyed && this.state.status === "authenticated") {
        void this.refresh().catch(() => {
          // Errors are emitted through state/event listeners.
        });
      }
    }, delayMs);
  }

  private checkAndRefreshIfExpiring(): void {
    const expMs = this.state.session?.expiresAt;
    if (!expMs || this.state.status !== "authenticated") {
      return;
    }
    if (expMs - Date.now() <= this.refreshSkewMs) {
      void this.refresh().catch(() => {
        // ignore background visibility refresh failure
      });
    }
  }

  private clearRefreshTimer(): void {
    if (this.refreshTimer !== null) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  private broadcast(message: BroadcastMessage): void {
    if (!this.channel || this.destroyed) {
      return;
    }
    try {
      this.channel.postMessage(message);
    } catch {
      // ignore closed/unsupported channel errors
    }
  }

  private handleBroadcastMessage(msg: BroadcastMessage): void {
    if (!msg || typeof msg !== "object" || msg.senderId === this.tabId || this.destroyed) {
      return;
    }

    if (msg.type === "SIGNED_OUT") {
      this.clearRefreshTimer();
      this.etagCache.clear();
      this.setState(
        {
          status: "unauthenticated",
          initialized: true,
          user: null,
          session: null,
          activeWorkspace: null,
          mfaChallenge: null,
          error: null,
        },
        "SIGNED_OUT",
      );
      return;
    }

    const nextSession = msg.session ?? this.state.session;
    const nextUser = msg.user !== undefined ? msg.user : this.state.user;
    const nextWorkspace =
      msg.activeWorkspace !== undefined ? msg.activeWorkspace : this.state.activeWorkspace;

    this.etagCache.clear();
    this.setState(
      {
        status: nextUser || nextSession?.accessToken ? "authenticated" : this.state.status,
        initialized: true,
        user: nextUser,
        session: nextSession,
        activeWorkspace: nextWorkspace,
        mfaChallenge: null,
        error: null,
      },
      msg.type,
    );
    this.scheduleAutoRefresh();
  }

  private setState(next: AuthState, event: AuthChangeEvent | null): void {
    this.state = next;
    for (const sub of this.subscribers) {
      try {
        sub();
      } catch {
        // isolate subscriber errors
      }
    }
    if (event) {
      for (const listener of this.eventListeners) {
        try {
          listener(event, next);
        } catch {
          // isolate listener errors
        }
      }
    }
  }
}

/** Factory helper for creating a configured `AuthNZBrowserClient`. */
export function createAuthNZClient(options: AuthNZBrowserClientOptions): AuthNZBrowserClient {
  return new AuthNZBrowserClient(options);
}
