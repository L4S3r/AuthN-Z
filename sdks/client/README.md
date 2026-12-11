# `@l4s3r/authnz-client` — Browser, React 18/19 & Vue 3 Client SDK

Zero-dependency, browser-first TypeScript SDK for **Auth N&Z** using standard Web Platform APIs (`fetch`, `BroadcastChannel`, `navigator.credentials`, `navigator.locks`).

## Highlights

- **XSS-Safe by Default (`authMode: "cookie"`):** Uses `credentials: "include"` for HttpOnly `access_token`, `refresh_token`, and `trusted_device` cookies (opt-in `authMode: "token"` with pluggable `TokenStorage` for cross-origin SPAs or mobile/Capacitor).
- **Single-Flight Refresh Mutex:** Concurrent `401` responses across `client.fetch()` calls (and across browser tabs via Web Locks) share one `/auth/refresh` request so rotated refresh tokens are never double-spent.
- **Proactive Auto-Refresh & Cross-Tab Sync:** Schedules background refresh before JWT `exp`, re-checks on tab visibility resume, and syncs login/refresh/workspace-switch/logout events across tabs via `BroadcastChannel`.
- **Weak ETag `304` Fast-Path & Typed RFC 7807 Errors:** Automatic `If-None-Match` caching on `/auth/me`, `/auth/webauthn/credentials`, and `/auth/trusted-devices`, plus `AuthNZApiError` helpers (`isEmailUnverified`, `isAccountLocked`, `isRateLimited`, `retryAfterSeconds`, `validationErrors`).
- **Complete Auth N&Z Surface:** Password auth, Email Verification, Passwordless Magic Link & 6-Digit Email OTP, TOTP MFA & Trusted Devices, 1-call WebAuthn Level 3 Passkeys (including discoverable login & conditional autofill), OAuth2 / Dynamic OIDC / Enterprise SAML 2.0 + Home Realm Discovery, Account Linking, and Multi-Tenant Workspaces.
- **Optional Framework Bindings:** `@l4s3r/authnz-client/react` (React 18/19, SSR-safe `useSyncExternalStore`) and `@l4s3r/authnz-client/vue` (Vue 3 plugin + Composition API).

---

## Quickstart (Vanilla TypeScript / Any Framework)

```ts
import { createAuthNZClient } from "@l4s3r/authnz-client";

export const auth = createAuthNZClient({
  baseUrl: "https://auth.example.com",
  // Default: "cookie" (HttpOnly cookies + credentials: "include").
  // Use "token" with localStorageAdapter()/memoryStorage() for cross-origin bearer flows.
  authMode: "cookie",
});

// Hydrate session on startup
await auth.initialize();

// Password login with built-in MFA handling
const result = await auth.login({ identifier: "alice@example.com", password: "SecretPassword!2026" });
if (result.status === "MFA_REQUIRED") {
  await auth.mfa.complete({ code: "123456", rememberDevice: true });
}

// Authenticated fetch with automatic single-flight 401 refresh + retry
const resp = await auth.fetch("https://api.example.com/v1/projects");
```

### WebAuthn Level 3 Passkeys (1-Call Registration & Autofill Login)

```ts
// Register a synced or hardware passkey for the logged-in user
await auth.passkeys.register({ deviceLabel: "MacBook Pro Touch ID" });

// Discoverable (usernameless) passkey login, or Conditional UI autofill
if (await auth.passkeys.isConditionalMediationAvailable()) {
  await auth.passkeys.authenticate({ mediation: "conditional" });
}
```

### Enterprise SSO Home Realm Discovery (OIDC & SAML 2.0)

```ts
const discovery = await auth.sso.discover("ceo@acme.example");
if (discovery.matched && discovery.providers.length > 0) {
  // Automatically routes to /auth/oauth/{slug}/login or /auth/saml/{slug}/login
  await auth.sso.startLogin(discovery.providers[0], { redirect: true });
}
```

### Passwordless Magic Link & 6-Digit Email OTP

```ts
await auth.passwordless.requestMagicLink("alice@example.com", "both");
const loginRes = await auth.passwordless.verifyEmailOtp("alice@example.com", "482910");
```

---

## React 18 / 19 (`@l4s3r/authnz-client/react`)

```tsx
import { createAuthNZClient } from "@l4s3r/authnz-client";
import { AuthNZProvider, useAuth } from "@l4s3r/authnz-client/react";

const authClient = createAuthNZClient({ baseUrl: "https://auth.example.com" });

export function App() {
  return (
    <AuthNZProvider client={authClient}>
      <Dashboard />
    </AuthNZProvider>
  );
}

function Dashboard() {
  const { user, isAuthenticated, isLoading, login, logout, passkeys, workspaces } = useAuth();
  if (isLoading) return <p>Loading session...</p>;
  if (!isAuthenticated) {
    return <button onClick={() => passkeys.authenticate()}>Sign in with Passkey</button>;
  }
  return (
    <div>
      <p>Signed in as {user?.email}</p>
      <button onClick={() => logout()}>Sign out</button>
    </div>
  );
}
```

---

## Vue 3 (`@l4s3r/authnz-client/vue`)

```ts
// main.ts
import { createApp } from "vue";
import { createAuthNZClient } from "@l4s3r/authnz-client";
import { createAuthNZPlugin } from "@l4s3r/authnz-client/vue";
import App from "./App.vue";

const authClient = createAuthNZClient({ baseUrl: "https://auth.example.com" });
createApp(App).use(createAuthNZPlugin(authClient)).mount("#app");
```

```vue
<script setup lang="ts">
import { useAuth } from "@l4s3r/authnz-client/vue";

const { user, isAuthenticated, isLoading, logout, passkeys } = useAuth();
</script>
```

---

## Running Tests

```bash
# Zero-dependency unit tests (Node 22+)
node --test sdks/client/test/client.unit.test.ts

# Live E2E test suite against a running Auth N&Z Rust server
AUTHNZ_BASE_URL=http://127.0.0.1:8000 node --test sdks/client/test/client.live.test.ts
```

For full multi-language server integration recipes, see [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md).
