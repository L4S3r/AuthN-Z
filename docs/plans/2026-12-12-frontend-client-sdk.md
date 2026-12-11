# Plan: Frontend Browser / React / Vue Client SDK (`@l4s3r/authnz-client`)

- **Date:** 2026-12-12
- **Status:** Complete
- **Scope:** Add a zero-dependency, browser-first universal TypeScript client SDK (`sdks/client`, npm package `@l4s3r/authnz-client`) with framework-agnostic reactive state, single-flight auto-refresh with cross-tab synchronization, WebAuthn Level 3 Passkeys, Passwordless Magic Link / Email OTP, Email Verification, TOTP MFA & Trusted Devices, Account Linking, Enterprise OIDC/SAML Home Realm Discovery, Multi-Tenant Workspace switching, and first-class React 18/19 and Vue 3 bindings.

## 1. Rationale & Architecture

Auth N&Z currently provides 8 **server-side** SDKs and native bindings (including [`sdks/typescript`](../../sdks/typescript) for Node.js/Express/Fastify JWKS verification, introspection, and webhook verification), but frontend applications (React, Next.js, Vue, Nuxt, SvelteKit, Vanilla SPA, Capacitor) must hand-wire:
- Session hydration, proactive token refresh, and **concurrency-safe refresh deduplication** (critical because Auth N&Z enforces refresh-token rotation with family-wide theft cascade — two concurrent `401` retries calling `/auth/refresh` with the same token would revoke the entire family).
- Browser WebAuthn Level 3 `ArrayBuffer` ↔ base64url conversion for `navigator.credentials.create()` / `.get()` including discoverable (usernameless) passkeys and conditional mediation autofill.
- Passwordless Magic Link / 6-digit OTP flows that preserve MFA challenges (`MFA_REQUIRED`).
- Email-domain Enterprise SSO Home Realm Discovery (`POST /auth/sso/discover`) and unified OIDC/SAML redirect initiation.
- Multi-tenant workspace switching (`POST /auth/workspaces/switch`) with live token/session updates across browser tabs.

### Why a Separate Package (`sdks/client` / `@l4s3r/authnz-client`) Instead of Merging into `sdks/typescript`?
- **Clean security & bundle boundary:** [`sdks/typescript`](../../sdks/typescript) (`@l4s3r/authnz-sdk`) uses Node.js built-ins (`node:crypto`, `Buffer`) and accepts server secrets (`clientSecret`, webhook signing secrets). A dedicated `@l4s3r/authnz-client` package has **zero Node.js imports** and **zero runtime dependencies** — strictly Web Platform APIs (`fetch`, `AbortController`, `BroadcastChannel`, `navigator.credentials`, `navigator.locks`, `atob`/`btoa`).
- **Optional framework peers:** `react` (`>=18.0.0`) and `vue` (`>=3.3.0`) are optional `peerDependencies` via clean subpath exports so vanilla JS/Svelte/Solid apps never pull React or Vue, and React apps never pull Vue.

## 2. Package Layout & Subpath Exports

New package directory: `sdks/client/`

```text
sdks/client/
├── package.json                       # @l4s3r/authnz-client (zero deps, optional peerDeps react/vue)
├── tsconfig.json                      # Strict ES2022 NodeNext TypeScript config
├── README.md                          # Quickstart for Vanilla TS, React 18/19, Vue 3, Passkeys, SSO
├── src/
│   ├── index.ts                       # Core exports (`createAuthNZClient`, `AuthNZBrowserClient`, types, errors, storage)
│   ├── types.ts                       # Exact TypeScript models mirroring Auth N&Z JSON & RFC 7807 contracts
│   ├── errors.ts                      # `AuthNZApiError` (RFC 7807 + error_code + Retry-After + validation errors)
│   ├── storage.ts                     # `TokenStorage` interface + `memoryStorage`, `localStorageAdapter`, `sessionStorageAdapter`
│   ├── jwt.ts                         # Lightweight client-side JWT payload/exp decoder (for proactive refresh scheduling only)
│   ├── webauthn.ts                    # Pure browser WebAuthn L3 helpers (base64url <-> ArrayBuffer, create/get, conditional UI)
│   ├── client.ts                      # `AuthNZBrowserClient`: single-flight refresh mutex, BroadcastChannel sync, ETag cache, namespaces
│   ├── frameworks/
│   │   ├── react-bindings.ts          # Testable React 18/19 hook/provider factory (`useSyncExternalStore`, SSR-safe)
│   │   └── vue-bindings.ts            # Testable Vue 3 plugin & Composition API factory (`shallowRef`, `computed`, `onScopeDispose`)
│   ├── react.ts                       # Subpath `@l4s3r/authnz-client/react` (`AuthNZProvider`, `useAuth`, `useUser`, `useSession`, `usePasskeys`, `useWorkspaces`)
│   └── vue.ts                         # Subpath `@l4s3r/authnz-client/vue` (`createAuthNZPlugin`, `provideAuthNZ`, `useAuth`, `useUser`, `useSession`)
└── test/
    ├── client.unit.test.ts            # Unit tests: refresh mutex (theft-cascade prevention), BroadcastChannel sync, WebAuthn L3 encoding, RFC 7807 errors, React & Vue bindings
    └── client.live.test.ts            # Live E2E tests against running Rust `authnz` server (register, login, auto-refresh `client.fetch`, MFA, Magic Link/OTP, Passkey options, SSO discover, workspaces, logout)
```

### Package `exports` Map
- `"."` → `./src/index.ts`
- `"./webauthn"` → `./src/webauthn.ts`
- `"./react"` → `./src/react.ts`
- `"./vue"` → `./src/vue.ts`

## 3. Core Client Design (`AuthNZBrowserClient`)

### Session Modes & Token Security
- **`authMode: "cookie"` (default, recommended for browsers):**
  - Sends `credentials: "include"` so HttpOnly `access_token`, `refresh_token`, and `trusted_device` cookies are managed exclusively by the browser (immune to XSS token theft).
  - Keeps returned `accessToken` in memory (never written to `localStorage`) so `client.fetch()` can also call cross-origin resource servers via `Authorization: Bearer <token>`.
- **`authMode: "token"` (cross-origin SPAs, mobile/Capacitor, Node/SSR scripts):**
  - Persists access/refresh tokens via pluggable `TokenStorage` (defaults to `memoryStorage()`, with opt-in `localStorageAdapter()` / `sessionStorageAdapter()`).
  - Attaches `Authorization: Bearer <accessToken>` on authenticated endpoints and sends `{ refresh_token }` in the JSON body on `POST /auth/refresh`.

### Single-Flight Refresh Mutex, Auto-Refresh & Cross-Tab Sync
- **Single-Flight Deduplication:** All calls to `refresh()` — whether triggered manually, by the proactive expiry timer, or by 10 parallel `client.fetch()` requests receiving `401` — share one in-flight `Promise<AuthSession | null>`. When `navigator.locks` is available in browsers, refresh coordinates across browser tabs under a lock scoped to `baseUrl` so two tabs never race and trigger refresh-token family theft revocation.
- **Proactive Refresh Timer:** Inspects `exp` in the access JWT payload and schedules a silent `refresh()` at `exp - refreshSkewSeconds` (default `60s`, configurable or disableable via `autoRefresh: false`). Automatically re-checks expiry when a tab returns to foreground (`visibilitychange`).
- **Cross-Tab Synchronization (`BroadcastChannel`):** Broadcasts `{ type: "SIGNED_IN" | "TOKEN_REFRESHED" | "WORKSPACE_SWITCHED" | "SIGNED_OUT" | "USER_UPDATED" }` across tabs sharing the same origin/channel name so logging out or switching workspaces in one tab updates every open tab immediately.
- **Weak ETag Conditional Caching:** Caches weak `ETag` + last JSON response for `GET /auth/me`, `GET /auth/webauthn/credentials`, and `GET /auth/trusted-devices`, sending `If-None-Match` and seamlessly returning the cached payload on `304 Not Modified`.

### Reactive State Snapshot (`AuthState`)
Immutable snapshots compatible with React `useSyncExternalStore`, Vue `shallowRef`, Svelte stores, and vanilla listeners:

```ts
export interface AuthState {
  status: "idle" | "loading" | "authenticated" | "mfa_required" | "unauthenticated";
  initialized: boolean;
  user: AuthUser | null;
  session: AuthSession | null;
  activeWorkspace: ActiveWorkspace | null;
  mfaChallenge: MfaChallenge | null;
  error: AuthNZApiError | null;
}
```

### Complete Namespaced API Surface
1. **Core Auth & Authenticated Fetch:**
   - `initialize()`, `register()`, `login()`, `refresh()`, `logout()`, `getMe({ force? })`, `forgotPassword()`, `verifyResetToken()`, `resetPassword()`
   - `fetch(input, init)` — attaches auth credentials, retries once after single-flight `refresh()` on `401`
   - `getState()`, `subscribe(listener)`, `onAuthStateChange(listener)`, `destroy()`
2. **`client.emailVerification`:**
   - `request(email)` → `POST /auth/verify-email/request`
   - `verify(token)` → `POST /auth/verify-email`
3. **`client.passwordless`:**
   - `requestMagicLink(email, mode?)` → `POST /auth/magic-link/request`
   - `verifyMagicLink(token)` → `POST /auth/magic-link/verify` (updates session or `mfaChallenge`)
   - `verifyEmailOtp(email, code)` → `POST /auth/email-otp/verify` (updates session or `mfaChallenge`)
4. **`client.mfa` & `client.trustedDevices`:**
   - `mfa.setup()` → `POST /auth/mfa/setup`
   - `mfa.verifySetup(code)` → `POST /auth/mfa/verify-setup`
   - `mfa.disable(code)` → `POST /auth/mfa/disable`
   - `mfa.complete({ code, rememberDevice?, userId?, challengeId? })` → `POST /auth/mfa/complete` (automatically reuses active `state.mfaChallenge` if `userId`/`challengeId` are omitted)
   - `trustedDevices.list()`, `trustedDevices.revoke(deviceId)`, `trustedDevices.revokeAll()`
5. **`client.passkeys` (WebAuthn Level 3):**
   - `isSupported()`, `isConditionalMediationAvailable()`
   - `register({ deviceLabel?, abortSignal? })` — end-to-end options fetch → `navigator.credentials.create` → W3C nested JSON verification (`POST /auth/webauthn/register/verify`)
   - `authenticate({ identifier?, mediation?, abortSignal? })` — end-to-end options fetch → `navigator.credentials.get` (supports discoverable usernameless login and `mediation: "conditional"` autofill) → `POST /auth/webauthn/authenticate/verify` → updates session
   - Low-level `getRegisterOptions()`, `verifyRegistration()`, `getAuthenticateOptions()`, `verifyAuthentication()`
   - `list()`, `rename(credentialId, deviceLabel)`, `delete(credentialId)`
6. **`client.sso` (Social OAuth, Dynamic OIDC & Enterprise SAML 2.0):**
   - `listProviders()` → `GET /auth/oauth/providers`
   - `discover(email)` → `POST /auth/sso/discover` (Home Realm Discovery)
   - `getOAuthLoginUrl(provider, { redirectUri?, targetAppUrl? })` → `GET /auth/oauth/{provider}/login`
   - `exchangeOAuthCode(provider, { code, codeVerifier?, redirectUri? })` → `POST /auth/oauth/{provider}/exchange`
   - `getSamlLoginUrl(slug, { targetAppUrl? })` → `GET /auth/saml/{slug}/login`
   - `startLogin(providerOrDiscovered, { redirect?, redirectUri?, targetAppUrl? })` — unified helper for OIDC or SAML that returns the IdP URL and optionally redirects `window.location`
7. **`client.identities` (Account Linking):**
   - `list()` → `GET /auth/identities`
   - `startLink(provider, { redirectUri?, targetAppUrl? })` → `POST /auth/identities/link/{provider}`
   - `exchangeLink(provider, { code, codeVerifier?, redirectUri? })` → `POST /auth/identities/link/{provider}/exchange`
   - `unlink(idOrProvider)` → `DELETE /auth/identities/{id_or_provider}`
8. **`client.workspaces` (Multi-Tenancy):**
   - `list()`, `create()`, `get()`, `update()`, `delete()`
   - `listMembers()`, `invite()`, `updateMemberRole()`, `removeMember()`
   - `verifyInvite(token)`, `acceptInvite(payload)`
   - `switch(workspaceId)` → `POST /auth/workspaces/switch` (updates tokens, `activeWorkspace`, broadcasts cross-tab event)

## 4. Framework Bindings

### React 18/19 (`@l4s3r/authnz-client/react`)
- `AuthNZProvider({ client, autoInitialize = true, children })`: Provides client via Context and runs `client.initialize()` on mount.
- `useAuth()`: Subscribes via `useSyncExternalStore(client.subscribe, client.getState, getServerSnapshot)` (SSR-safe, concurrent-rendering safe) and returns `{ ...state, isAuthenticated, isLoading, client, login, register, logout, refresh, completeMfa, ... }`.
- Focused convenience hooks: `useAuthNZClient()`, `useUser()`, `useSession()`, `useWorkspaces()`, `usePasskeys()`.

### Vue 3 (`@l4s3r/authnz-client/vue`)
- `createAuthNZPlugin(client, { autoInitialize = true })`: Vue `app.use(...)` plugin registering `AUTHNZ_INJECTION_KEY`.
- `provideAuthNZ(client, { autoInitialize = true })`: Component-scoped Composition API setup.
- `useAuth()`: Uses `shallowRef` subscribed to `client.subscribe()` with automatic `onScopeDispose` cleanup, exposing reactive `state`, `user`, `session`, `activeWorkspace`, `mfaChallenge`, `error`, `status`, `isAuthenticated`, `isLoading`, plus `client` and action methods.

## 5. CI, Release Automation & Documentation Updates

- **CI ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)):**
  - Run `node --test sdks/client/test/client.unit.test.ts sdks/client/test/client.live.test.ts` inside the `Live Rust Server (Postgres 16 + Redis 7) + Contract Suite + Polyglot SDKs` job (alongside `sdks/typescript/test/sdk.test.ts`) using Node 22's built-in TypeScript stripping — **zero `npm install` overhead**.
- **Release Please ([`release-please-config.json`](../../release-please-config.json)):**
  - Add `sdks/client/package.json` (`$.version`) to `extra-files` so automated releases bump `@l4s3r/authnz-client` in lockstep with the workspace.
- **Docs synchronization:**
  - [`sdks/client/README.md`](../../sdks/client/README.md) (new — full browser, React, Vue, Passkey, and SSO guide)
  - [`README.md`](../../README.md) (add `@l4s3r/authnz-client` to architecture map and intro)
  - [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md) (add Frontend Browser / React / Vue integration section)
  - [`.agents/skills/auth-nz/SKILL.md`](../../.agents/skills/auth-nz/SKILL.md) (keep repository skill reference current)

## 6. Test Coverage & Verification Plan

1. **Unit Tests (`sdks/client/test/client.unit.test.ts` — mocked `fetch`, `BroadcastChannel`, `navigator.credentials`, React/Vue shims):**
   - Concurrent `401` single-flight refresh mutex: fire 5 parallel `client.fetch()` calls when access token expires → assert `POST /auth/refresh` is called **exactly once** and all 5 requests retry and succeed without triggering token-family revocation.
   - Proactive refresh timer + `destroy()` cleanup (no dangling timers).
   - Cross-tab `BroadcastChannel` sync: sign-out / refresh / workspace switch in client A updates client B state.
   - ETag `304 Not Modified` caching on `/auth/me`.
   - RFC 7807 `AuthNZApiError` parsing (`EMAIL_NOT_VERIFIED`, `ACCOUNT_LOCKED`, `RATE_LIMIT_EXCEEDED` + `Retry-After`, validation `errors`).
   - WebAuthn Level 3 helper round-trip: `PublicKeyCredentialCreationOptions` & `PublicKeyCredentialRequestOptions` base64url → `Uint8Array` decoding, and browser `PublicKeyCredential` → Auth N&Z W3C nested JSON serialization (registration + assertion + conditional mediation).
   - React bindings (`AuthNZProvider`, `useAuth`, `useUser`, `useSession`, SSR snapshot, unsubscribe on unmount) via `createReactAuthBindings`.
   - Vue 3 bindings (`createAuthNZPlugin`, `provideAuthNZ`, `useAuth`, reactive `computed` updates, `onScopeDispose` cleanup) via `createVueAuthBindings`.
2. **Live Integration Tests (`sdks/client/test/client.live.test.ts` against real Rust `authnz` server):**
   - Register → login → `getMe()` (including second call hitting `304 Not Modified` ETag fast-path) → `client.fetch()` auto-refresh after forced expiry → `mfa.setup()` / TOTP enrollment / `MFA_REQUIRED` login → `mfa.complete()` → `identities.list()` → `passkeys.getAuthenticateOptions()` → `sso.listProviders()` & `sso.discover()` → `workspaces.create()` & `workspaces.switch()` → `logout()`.
3. **Full Workspace & CI Gate:**
   - Run `node --test sdks/client/test/*.test.ts` locally (unit + live against local `authnz --memory-store`).
   - Verify existing `sdks/typescript` and Rust suites stay green.
   - Push and verify 100% green GitHub Actions CI + Release Please.

## 7. Tradeoffs & Non-Goals

- **No pre-built UI components (login forms/modals) in this package:** `@l4s3r/authnz-client` is intentionally headless so teams using Tailwind, shadcn/ui, MUI, Chakra, or Vuetify get clean hooks/methods without CSS collisions. (Item 6 covers the standalone Admin UI.)
- **Zero bundler lock-in / native TS compatibility:** Writing erasable TypeScript with explicit `.ts` imports (matching [`sdks/typescript`](../../sdks/typescript)) allows Node 22+/Deno/Bun/Vite/esbuild/Next.js to consume or test directly with zero runtime dependencies; we also include a clean `tsconfig.json` and `build` script (`tsc`) for npm publication if desired.
- **No `localStorage` default for tokens:** Defaulting to `authMode: "cookie"` aligns with Auth N&Z's HttpOnly cookie design and prevents accidental XSS refresh-token exposure; apps needing token storage opt in explicitly via `authMode: "token"` + `storage: localStorageAdapter()`.
