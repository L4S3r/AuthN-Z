import assert from "node:assert/strict";
import test from "node:test";
import {
  AuthNZApiError,
  base64UrlToUint8Array,
  bufferToBase64Url,
  createAuthNZClient,
  decodeJwtPayload,
  memoryStorage,
} from "../src/index.ts";
import {
  createReactAuthBindings,
  SSR_INITIAL_AUTH_STATE,
  type ReactContextLike,
  type ReactRuntimeLike,
} from "../src/frameworks/react-bindings.ts";
import {
  createVueAuthBindings,
  type VueAppLike,
  type VueRuntimeLike,
} from "../src/frameworks/vue-bindings.ts";

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = bufferToBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "EdDSA", typ: "JWT" })));
  const body = bufferToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${header}.${body}.fakesig`;
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

class MockBroadcastChannel {
  static channels = new Map<string, Set<MockBroadcastChannel>>();
  readonly name: string;
  onmessage: ((ev: MessageEvent) => void) | null = null;

  constructor(name: string) {
    this.name = name;
    let group = MockBroadcastChannel.channels.get(name);
    if (!group) {
      group = new Set();
      MockBroadcastChannel.channels.set(name, group);
    }
    group.add(this);
  }

  postMessage(data: unknown): void {
    const group = MockBroadcastChannel.channels.get(this.name);
    if (!group) return;
    for (const peer of group) {
      if (peer !== this && peer.onmessage) {
        peer.onmessage({ data } as MessageEvent);
      }
    }
  }

  close(): void {
    MockBroadcastChannel.channels.get(this.name)?.delete(this);
  }
}

test("Single-flight refresh mutex prevents duplicate /auth/refresh under concurrent 401s", async () => {
  const expiredAt = makeFakeJwt({ sub: "u-1", exp: Math.floor(Date.now() / 1000) - 30 });
  const freshAt = makeFakeJwt({ sub: "u-1", exp: Math.floor(Date.now() / 1000) + 900 });
  let refreshCalls = 0;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers);

    if (url.endsWith("/auth/login")) {
      return jsonResponse({
        status: "SUCCESS",
        user_id: "u-1",
        username: "alice",
        email: "alice@example.com",
        access_token: expiredAt,
        refresh_token: "rt_initial",
        session_id: "sess_1",
        user: { id: "u-1", username: "alice", email: "alice@example.com", roles: ["viewer"] },
      });
    }

    if (url.endsWith("/auth/refresh")) {
      refreshCalls += 1;
      // Simulate network latency so all 5 concurrent callers collide on the mutex.
      await new Promise((r) => setTimeout(r, 25));
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { refresh_token?: string };
      assert.equal(parsed.refresh_token, "rt_initial");
      return jsonResponse({
        status: "SUCCESS",
        access_token: freshAt,
        refresh_token: "rt_rotated_2",
        session_id: "sess_1",
      });
    }

    if (url.includes("/api/protected/")) {
      const auth = headers.get("authorization");
      if (auth === `Bearer ${freshAt}`) {
        return jsonResponse({ ok: true, url });
      }
      return jsonResponse({ status: 401, detail: "Token expired" }, 401);
    }

    return jsonResponse({ detail: "Not found" }, 404);
  };

  const client = createAuthNZClient({
    baseUrl: "https://auth.example.test",
    allowedOrigins: ["https://api.example.test"],
    authMode: "token",
    storage: memoryStorage(),
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
  });

  await client.login({ identifier: "alice@example.com", password: "pw" });

  // Fire 5 parallel authenticated requests while the access token is expired
  const responses = await Promise.all([
    client.fetch("https://api.example.test/api/protected/1"),
    client.fetch("https://api.example.test/api/protected/2"),
    client.fetch("https://api.example.test/api/protected/3"),
    client.fetch("https://api.example.test/api/protected/4"),
    client.fetch("https://api.example.test/api/protected/5"),
  ]);

  assert.equal(refreshCalls, 1, "POST /auth/refresh must be called exactly once");
  for (const r of responses) {
    assert.equal(r.status, 200);
  }
  assert.equal(client.getAccessToken(), freshAt);
  assert.equal(decodeJwtPayload(freshAt)?.sub, "u-1");
  client.destroy();
});

test("Cross-tab BroadcastChannel syncs login, workspace switch, and logout across tabs", async () => {
  MockBroadcastChannel.channels.clear();
  const validAt = makeFakeJwt({ sub: "u-tab", exp: Math.floor(Date.now() / 1000) + 1800 });
  const wsAt = makeFakeJwt({
    sub: "u-tab",
    workspace_id: "ws-42",
    exp: Math.floor(Date.now() / 1000) + 1800,
  });

  const mockFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith("/auth/login")) {
      return jsonResponse({
        status: "SUCCESS",
        user_id: "u-tab",
        username: "bob",
        email: "bob@example.com",
        access_token: validAt,
        refresh_token: "rt_tab_1",
        session_id: "sess_tab",
        user: { id: "u-tab", username: "bob", email: "bob@example.com", roles: ["editor"] },
      });
    }
    if (url.endsWith("/auth/workspaces/switch")) {
      return jsonResponse({
        status: "SUCCESS",
        active_workspace: { id: "ws-42", name: "Acme", slug: "acme", role: "admin" },
        access_token: wsAt,
        refresh_token: "rt_tab_2",
      });
    }
    if (url.endsWith("/auth/logout")) {
      return jsonResponse({ status: "SUCCESS" });
    }
    return jsonResponse({}, 404);
  };

  const tabA = createAuthNZClient({
    baseUrl: "https://auth.sync.test",
    authMode: "token",
    autoRefresh: false,
    broadcastChannelClass: MockBroadcastChannel as unknown as typeof BroadcastChannel,
    fetch: mockFetch,
  });
  const tabB = createAuthNZClient({
    baseUrl: "https://auth.sync.test",
    authMode: "token",
    autoRefresh: false,
    broadcastChannelClass: MockBroadcastChannel as unknown as typeof BroadcastChannel,
    fetch: mockFetch,
  });

  const tabBEvents: string[] = [];
  tabB.onAuthStateChange((ev) => tabBEvents.push(ev));

  await tabA.login({ identifier: "bob@example.com", password: "pw" });
  assert.equal(tabB.getState().status, "authenticated");
  assert.equal(tabB.getState().user?.email, "bob@example.com");

  await tabA.workspaces.switch("ws-42");
  assert.equal(tabB.getState().activeWorkspace?.slug, "acme");
  assert.equal(tabB.getAccessToken(), wsAt);

  await tabA.logout();
  assert.equal(tabB.getState().status, "unauthenticated");
  assert.equal(tabB.getState().user, null);
  assert.deepEqual(tabBEvents, ["SIGNED_IN", "WORKSPACE_SWITCHED", "SIGNED_OUT"]);

  tabA.destroy();
  tabB.destroy();
});

test("Weak ETag 304 caching on /auth/me and RFC 7807 AuthNZApiError helpers", async () => {
  let meCalls = 0;
  let lastIfNoneMatch: string | null = null;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers);

    if (url.endsWith("/auth/me")) {
      meCalls += 1;
      lastIfNoneMatch = headers.get("if-none-match");
      if (lastIfNoneMatch === 'W/"etag-v1"') {
        return new Response(null, { status: 304, headers: { ETag: 'W/"etag-v1"' } });
      }
      return jsonResponse(
        {
          status: "SUCCESS",
          user: { id: "u-etag", username: "etaguser", email: "etag@example.com", roles: ["viewer"] },
        },
        200,
        { ETag: 'W/"etag-v1"' },
      );
    }

    if (url.endsWith("/auth/login")) {
      return jsonResponse(
        {
          type: "https://authnz.dev/errors/email-not-verified",
          title: "Email Verification Required",
          status: 403,
          detail: "Please verify your email address before signing in.",
          error_code: "EMAIL_NOT_VERIFIED",
        },
        403,
      );
    }

    if (url.endsWith("/auth/register")) {
      return jsonResponse(
        {
          title: "Validation Failed",
          status: 422,
          detail: "One or more fields are invalid.",
          error_code: "VALIDATION_ERROR",
          errors: [{ field: "body -> password", message: "Too short" }],
        },
        422,
      );
    }

    if (url.endsWith("/auth/forgot-password")) {
      return jsonResponse(
        {
          title: "Too Many Requests",
          status: 429,
          detail: "Rate limit exceeded.",
          error_code: "RATE_LIMIT_EXCEEDED",
        },
        429,
        { "Retry-After": "45" },
      );
    }

    return jsonResponse({}, 404);
  };

  const client = createAuthNZClient({
    baseUrl: "https://auth.etag.test",
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
  });

  const u1 = await client.getMe();
  assert.equal(u1.email, "etag@example.com");
  assert.equal(lastIfNoneMatch, null);

  const u2 = await client.getMe();
  assert.equal(u2.email, "etag@example.com");
  assert.equal(lastIfNoneMatch, 'W/"etag-v1"');
  assert.equal(meCalls, 2);

  // Forced bypass skips If-None-Match
  await client.getMe({ force: true });
  assert.equal(lastIfNoneMatch, null);

  await assert.rejects(
    () => client.login({ identifier: "unverified@example.com", password: "pw" }),
    (err: unknown) => {
      assert.ok(err instanceof AuthNZApiError);
      assert.equal(err.status, 403);
      assert.equal(err.isEmailUnverified, true);
      return true;
    },
  );

  await assert.rejects(
    () => client.register({ username: "x", email: "x@y.z", password: "123" }),
    (err: unknown) => {
      assert.ok(err instanceof AuthNZApiError);
      assert.equal(err.isValidationError, true);
      assert.equal(err.validationErrors.length, 1);
      return true;
    },
  );

  await assert.rejects(
    () => client.forgotPassword("spam@example.com"),
    (err: unknown) => {
      assert.ok(err instanceof AuthNZApiError);
      assert.equal(err.isRateLimited, true);
      assert.equal(err.retryAfterSeconds, 45);
      return true;
    },
  );

  client.destroy();
});

test("WebAuthn Level 3 passkeys register/authenticate serialize W3C JSON and conditional mediation", async () => {
  const challengeBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const challengeB64 = bufferToBase64Url(challengeBytes);
  assert.deepEqual(base64UrlToUint8Array(challengeB64), challengeBytes);

  let capturedRegisterVerifyBody: Record<string, unknown> | null = null;
  let capturedAuthVerifyBody: Record<string, unknown> | null = null;
  let capturedMediation: unknown = null;

  const mockCredsContainer = {
    async create(opts: CredentialCreationOptions) {
      assert.ok(opts.publicKey?.challenge instanceof ArrayBuffer);
      assert.ok(opts.publicKey?.user.id instanceof ArrayBuffer);
      return {
        id: "cred_b64_id",
        rawId: new Uint8Array([10, 20, 30]).buffer,
        type: "public-key",
        response: {
          clientDataJSON: new TextEncoder().encode('{"type":"webauthn.create"}').buffer,
          attestationObject: new Uint8Array([0xa1, 0x01, 0x02]).buffer,
          getTransports: () => ["internal", "hybrid"],
        },
      } as unknown as PublicKeyCredential;
    },
    async get(opts: CredentialRequestOptions) {
      capturedMediation = opts.mediation;
      assert.ok(opts.publicKey?.challenge instanceof ArrayBuffer);
      return {
        id: "cred_b64_id",
        rawId: new Uint8Array([10, 20, 30]).buffer,
        type: "public-key",
        response: {
          clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
          authenticatorData: new Uint8Array([0xaa, 0xbb]).buffer,
          signature: new Uint8Array([0x11, 0x22, 0x33]).buffer,
          userHandle: new TextEncoder().encode("u-passkey").buffer,
        },
      } as unknown as PublicKeyCredential;
    },
  } as unknown as CredentialsContainer;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith("/auth/webauthn/register/options")) {
      return jsonResponse({
        status: "SUCCESS",
        options: {
          rp: { id: "localhost", name: "Auth N&Z" },
          user: {
            id: bufferToBase64Url(new TextEncoder().encode("u-passkey")),
            name: "passkey@example.com",
            displayName: "Passkey User",
          },
          challenge: challengeB64,
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
            { type: "public-key", alg: -257 },
          ],
          excludeCredentials: [],
        },
      });
    }
    if (url.endsWith("/auth/webauthn/register/verify")) {
      capturedRegisterVerifyBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return jsonResponse({ status: "SUCCESS", credential_id: "cred_b64_id" });
    }
    if (url.endsWith("/auth/webauthn/authenticate/options")) {
      return jsonResponse({
        status: "SUCCESS",
        options: {
          challenge: challengeB64,
          rpId: "localhost",
          allowCredentials: [],
          userVerification: "preferred",
        },
      });
    }
    if (url.endsWith("/auth/webauthn/authenticate/verify")) {
      capturedAuthVerifyBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return jsonResponse({
        status: "SUCCESS",
        user_id: "u-passkey",
        access_token: makeFakeJwt({ sub: "u-passkey", exp: Math.floor(Date.now() / 1000) + 600 }),
        refresh_token: "rt_pk",
        user: {
          id: "u-passkey",
          username: "pkuser",
          email: "passkey@example.com",
          roles: ["viewer"],
        },
      });
    }
    return jsonResponse({}, 404);
  };

  const client = createAuthNZClient({
    baseUrl: "https://auth.webauthn.test",
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
    credentialsContainer: mockCredsContainer,
  });

  await client.passkeys.register({ deviceLabel: "MacBook Touch ID" });
  assert.ok(capturedRegisterVerifyBody);
  assert.equal(capturedRegisterVerifyBody["device_label"], "MacBook Touch ID");
  assert.equal(capturedRegisterVerifyBody["id"], "cred_b64_id");
  assert.deepEqual(
    (capturedRegisterVerifyBody["response"] as Record<string, unknown>)["transports"],
    ["internal", "hybrid"],
  );

  const authRes = await client.passkeys.authenticate({ mediation: "conditional" });
  assert.equal(capturedMediation, "conditional");
  assert.equal(authRes.status, "SUCCESS");
  assert.equal(authRes.user.email, "passkey@example.com");
  assert.ok(capturedAuthVerifyBody);
  assert.equal(
    typeof (capturedAuthVerifyBody["response"] as Record<string, unknown>)["signature"],
    "string",
  );
  assert.equal(client.getState().status, "authenticated");
  client.destroy();
});

test("Passwordless OTP with MFA_REQUIRED + mfa.complete() and unified SSO startLogin()", async () => {
  const seenUrls: string[] = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    seenUrls.push(url);

    if (url.endsWith("/auth/email-otp/verify")) {
      return jsonResponse({
        status: "MFA_REQUIRED",
        user_id: "u-mfa",
        challenge_id: "ch-99",
        message: "Two-factor code required.",
      });
    }
    if (url.endsWith("/auth/mfa/complete")) {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      assert.equal(body.user_id, "u-mfa");
      assert.equal(body.challenge_id, "ch-99");
      assert.equal(body.code, "654321");
      return jsonResponse({
        status: "SUCCESS",
        user_id: "u-mfa",
        access_token: makeFakeJwt({ sub: "u-mfa", exp: Math.floor(Date.now() / 1000) + 600 }),
        refresh_token: "rt_mfa",
        user: { id: "u-mfa", username: "mfauser", email: "mfa@example.com", roles: ["viewer"] },
      });
    }
    if (url.includes("/auth/saml/okta-corp/login")) {
      return jsonResponse({
        status: "SUCCESS",
        provider: "okta-corp",
        protocol: "saml",
        authorization_url: "https://okta.example.com/sso?SAMLRequest=abc",
      });
    }
    if (url.includes("/auth/oauth/keycloak/login")) {
      return jsonResponse({
        status: "SUCCESS",
        provider: "keycloak",
        protocol: "oidc",
        authorization_url: "https://keycloak.example.com/auth?state=xyz",
      });
    }
    return jsonResponse({}, 404);
  };

  const client = createAuthNZClient({
    baseUrl: "https://auth.sso.test",
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
  });

  const step1 = await client.passwordless.verifyEmailOtp("mfa@example.com", "112233");
  assert.equal(step1.status, "MFA_REQUIRED");
  assert.equal(client.getState().status, "mfa_required");
  assert.equal(client.getState().mfaChallenge?.challengeId, "ch-99");

  // userId and challengeId are inferred automatically from active mfaChallenge
  const step2 = await client.mfa.complete({ code: "654321", rememberDevice: true });
  assert.equal(step2.status, "SUCCESS");
  assert.equal(client.getState().status, "authenticated");
  assert.equal(client.getState().mfaChallenge, null);

  const samlRes = await client.sso.startLogin({ slug: "okta-corp", protocol: "saml" });
  assert.ok(samlRes.authorization_url.includes("SAMLRequest="));

  const oidcRes = await client.sso.startLogin({ slug: "keycloak", protocol: "oidc" });
  assert.ok(oidcRes.authorization_url.includes("keycloak.example.com"));
  assert.ok(seenUrls.some((u) => u.includes("/auth/saml/okta-corp/login")));
  assert.ok(seenUrls.some((u) => u.includes("/auth/oauth/keycloak/login")));
  client.destroy();
});

test("React 18/19 bindings (AuthNZProvider, useAuth, SSR snapshot) and Vue 3 bindings", async () => {
  const validAt = makeFakeJwt({ sub: "u-fw", exp: Math.floor(Date.now() / 1000) + 1200 });
  const mockFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith("/auth/me")) {
      return jsonResponse({
        status: "SUCCESS",
        user: { id: "u-fw", username: "fwuser", email: "fw@example.com", roles: ["admin"] },
      });
    }
    if (url.endsWith("/auth/login")) {
      return jsonResponse({
        status: "SUCCESS",
        user_id: "u-fw",
        access_token: validAt,
        refresh_token: "rt_fw",
        user: { id: "u-fw", username: "fwuser", email: "fw@example.com", roles: ["admin"] },
      });
    }
    if (url.endsWith("/auth/logout")) {
      return jsonResponse({ status: "SUCCESS" });
    }
    return jsonResponse({}, 404);
  };

  // --- 1. React bindings test via minimal mock React runtime ---
  let providedValue: unknown = null;
  let capturedServerSnapshot: unknown = null;
  let reactUnsubscribe: (() => void) | null = null;
  let reactRerenderCount = 0;

  const mockReact: ReactRuntimeLike = {
    createContext<T>(defaultValue: T): ReactContextLike<T> {
      providedValue = defaultValue;
      return { Provider: "Provider" };
    },
    createElement(_type, props, children) {
      if (props && "value" in props) {
        providedValue = props.value;
      }
      return { props, children };
    },
    useContext<T>(): T {
      return providedValue as T;
    },
    useEffect(effect) {
      effect();
    },
    useMemo(factory) {
      return factory();
    },
    useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot) {
      capturedServerSnapshot = getServerSnapshot?.();
      reactUnsubscribe = subscribe(() => {
        reactRerenderCount += 1;
      });
      return getSnapshot();
    },
  };

  const reactApi = createReactAuthBindings(mockReact);
  assert.throws(() => reactApi.useAuthNZClient(), /AuthNZProvider/);

  const reactClient = createAuthNZClient({
    baseUrl: "https://auth.react.test",
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
  });

  reactApi.AuthNZProvider({ client: reactClient, autoInitialize: false, children: null });
  const authBefore = reactApi.useAuth();
  assert.equal(authBefore.isAuthenticated, false);
  assert.strictEqual(capturedServerSnapshot, SSR_INITIAL_AUTH_STATE);

  await authBefore.login({ identifier: "fw@example.com", password: "pw" });
  assert.ok(reactRerenderCount >= 1);
  const userAfter = reactApi.useUser();
  assert.equal(userAfter.isAuthenticated, true);
  assert.equal(userAfter.user?.email, "fw@example.com");
  reactUnsubscribe?.();
  reactClient.destroy();

  // --- 2. Vue 3 bindings test via minimal mock Vue runtime ---
  const providedMap = new Map<symbol | string, unknown>();
  const scopeDisposers: Array<() => void> = [];

  const mockVue: VueRuntimeLike = {
    shallowRef<T>(value: T) {
      return { value };
    },
    computed<T>(getter: () => T) {
      return {
        get value() {
          return getter();
        },
      };
    },
    provide(key, value) {
      providedMap.set(key, value);
    },
    inject<T>(key: symbol | string, defaultValue?: T): T {
      return (providedMap.has(key) ? providedMap.get(key) : defaultValue) as T;
    },
    getCurrentScope() {
      return {};
    },
    onScopeDispose(fn) {
      scopeDisposers.push(fn);
    },
  };

  const vueApi = createVueAuthBindings(mockVue);
  const vueClient = createAuthNZClient({
    baseUrl: "https://auth.vue.test",
    autoRefresh: false,
    syncTabs: false,
    fetch: mockFetch,
  });

  const plugin = vueApi.createAuthNZPlugin(vueClient, { autoInitialize: false });
  const fakeApp: VueAppLike = {
    provide(key, val) {
      providedMap.set(key, val);
    },
  };
  plugin.install(fakeApp);

  const vueAuth = vueApi.useAuth();
  assert.equal(vueAuth.isAuthenticated.value, false);
  await vueAuth.login({ identifier: "fw@example.com", password: "pw" });
  assert.equal(vueAuth.isAuthenticated.value, true);
  assert.equal(vueAuth.user.value?.email, "fw@example.com");

  await vueAuth.logout();
  assert.equal(vueAuth.isAuthenticated.value, false);
  assert.equal(scopeDisposers.length, 1);
  for (const d of scopeDisposers) d();
  vueClient.destroy();
});

test("Cookie mode propagates X-CSRF-Token from document.cookie on mutating requests and refresh", async () => {
  const prevDoc = (globalThis as unknown as { document?: unknown }).document;
  (globalThis as unknown as { document?: { cookie: string } }).document = {
    cookie: "theme=dark; csrf_token=csrf_tok_wave3_abc123; other=1",
  };

  try {
    const captured: Array<{ method: string; url: string; csrf: string | null }> = [];
    const freshAt = makeFakeJwt({ sub: "u-csrf", exp: Math.floor(Date.now() / 1000) + 900 });

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      captured.push({ method, url, csrf: headers.get("x-csrf-token") });

      if (url.endsWith("/auth/me")) {
        return jsonResponse({
          status: "SUCCESS",
          user: { id: "u-csrf", username: "cuser", email: "c@example.com", roles: ["viewer"] },
        });
      }
      if (url.endsWith("/workspaces")) {
        return jsonResponse({ status: "SUCCESS", workspace: { id: "ws-1", name: "Demo" } }, 201);
      }
      if (url.endsWith("/auth/refresh")) {
        return jsonResponse({ status: "SUCCESS", access_token: freshAt });
      }
      return jsonResponse({ ok: true });
    };

    const client = createAuthNZClient({
      baseUrl: "https://auth.csrf.test",
      authMode: "cookie",
      autoRefresh: false,
      syncTabs: false,
      fetch: mockFetch,
    });

    await client.getMe();
    await client.workspaces.create({ name: "Demo" });
    await client.refresh();
    await client.fetch("https://auth.csrf.test/custom-action", { method: "DELETE" });

    assert.equal(captured[0]?.method, "GET");
    assert.equal(captured[0]?.csrf, null);
    assert.equal(captured[1]?.method, "POST");
    assert.equal(captured[1]?.csrf, "csrf_tok_wave3_abc123");
    assert.equal(captured[2]?.url.endsWith("/auth/refresh"), true);
    assert.equal(captured[2]?.csrf, "csrf_tok_wave3_abc123");
    assert.equal(captured[3]?.method, "DELETE");
    assert.equal(captured[3]?.csrf, "csrf_tok_wave3_abc123");
    client.destroy();
  } finally {
    if (prevDoc === undefined) {
      delete (globalThis as unknown as { document?: unknown }).document;
    } else {
      (globalThis as unknown as { document?: unknown }).document = prevDoc;
    }
  }
});

test("client.fetch() never leaks Bearer, CSRF, credentials, or triggers refresh for untrusted origins", async () => {
  const prevDoc = (globalThis as unknown as { document?: unknown }).document;
  (globalThis as unknown as { document?: { cookie: string } }).document = {
    cookie: "csrf_token=secret_csrf_value",
  };

  try {
    const validAt = makeFakeJwt({ sub: "u-origin", exp: Math.floor(Date.now() / 1000) + 900 });
    let refreshCalls = 0;
    const seen: Array<{ url: string; auth: string | null; csrf: string | null; creds?: RequestCredentials }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      seen.push({
        url,
        auth: headers.get("authorization"),
        csrf: headers.get("x-csrf-token"),
        creds: init?.credentials,
      });

      if (url.endsWith("/auth/login")) {
        return jsonResponse({
          status: "SUCCESS",
          user_id: "u-origin",
          access_token: validAt,
          refresh_token: "rt_origin",
          user: { id: "u-origin", username: "orig", email: "orig@example.com", roles: ["viewer"] },
        });
      }
      if (url.endsWith("/auth/refresh")) {
        refreshCalls += 1;
        return jsonResponse({ status: "SUCCESS", access_token: validAt });
      }
      if (url.startsWith("https://evil.thirdparty.test/")) {
        return jsonResponse({ detail: "unauthorized" }, 401);
      }
      return jsonResponse({ ok: true });
    };

    const client = createAuthNZClient({
      baseUrl: "https://auth.origin.test",
      allowedOrigins: ["https://api.origin.test"],
      authMode: "token",
      credentials: "include",
      autoRefresh: false,
      syncTabs: false,
      fetch: mockFetch,
    });

    await client.login({ identifier: "orig@example.com", password: "pw" });

    // Allowed secondary origin receives Authorization, CSRF (on POST), and credentials
    await client.fetch("https://api.origin.test/v1/items", { method: "POST" });
    // Third-party absolute URL & protocol-relative URL must NOT receive any credentials or trigger refresh on 401
    const evilResp = await client.fetch("https://evil.thirdparty.test/steal", { method: "POST" });
    assert.equal(evilResp.status, 401);
    await client.fetch("//evil.thirdparty.test/proto-rel", { method: "POST" });

    assert.equal(refreshCalls, 0, "401 from untrusted origin must never trigger token refresh");
    const apiCall = seen.find((s) => s.url === "https://api.origin.test/v1/items");
    assert.equal(apiCall?.auth, `Bearer ${validAt}`);
    assert.equal(apiCall?.csrf, "secret_csrf_value");
    assert.equal(apiCall?.creds, "include");

    const evilCall = seen.find((s) => s.url === "https://evil.thirdparty.test/steal");
    assert.equal(evilCall?.auth, null);
    assert.equal(evilCall?.csrf, null);
    assert.equal(evilCall?.creds, undefined);

    const protoRelCall = seen.find((s) => s.url === "//evil.thirdparty.test/proto-rel");
    assert.equal(protoRelCall?.auth, null);
    assert.equal(protoRelCall?.csrf, null);
    assert.equal(protoRelCall?.creds, undefined);

    client.destroy();
  } finally {
    if (prevDoc === undefined) {
      delete (globalThis as unknown as { document?: unknown }).document;
    } else {
      (globalThis as unknown as { document?: unknown }).document = prevDoc;
    }
  }
});
