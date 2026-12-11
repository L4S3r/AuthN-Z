import type { AuthNZBrowserClient } from "../client.ts";
import type { AuthState } from "../types.ts";

export interface VueRefLike<T> {
  value: T;
}

export interface VueComputedLike<T> {
  readonly value: T;
}

export interface VueAppLike {
  provide(key: symbol | string, value: unknown): unknown;
}

export interface VueRuntimeLike {
  shallowRef<T>(value: T): VueRefLike<T>;
  computed<T>(getter: () => T): VueComputedLike<T>;
  provide(key: symbol | string, value: unknown): void;
  inject<T>(key: symbol | string, defaultValue?: T): T;
  onScopeDispose?(fn: () => void): void;
  getCurrentScope?(): unknown;
}

export interface VueAuthPluginOptions {
  /** Automatically run `client.initialize()` when installed (default `true`). */
  autoInitialize?: boolean;
}

export const AUTHNZ_INJECTION_KEY: unique symbol = Symbol("authnz:client");

/**
 * Create Vue 3 Plugin & Composition API composables wired to any Vue 3 runtime.
 * `@l4s3r/authnz-client/vue` exports the pre-wired bindings for the installed `vue` package.
 */
export function createVueAuthBindings(vue: VueRuntimeLike) {
  function createAuthNZPlugin(
    client: AuthNZBrowserClient,
    options?: VueAuthPluginOptions,
  ): { install(app: VueAppLike): void } {
    const autoInit = options?.autoInitialize ?? true;
    return {
      install(app: VueAppLike): void {
        app.provide(AUTHNZ_INJECTION_KEY, client);
        if (autoInit) {
          void client.initialize();
        }
      },
    };
  }

  function provideAuthNZ(
    client: AuthNZBrowserClient,
    options?: VueAuthPluginOptions,
  ): AuthNZBrowserClient {
    vue.provide(AUTHNZ_INJECTION_KEY, client);
    if (options?.autoInitialize ?? true) {
      void client.initialize();
    }
    return client;
  }

  function useAuthNZClient(overrideClient?: AuthNZBrowserClient): AuthNZBrowserClient {
    const injected = overrideClient ?? vue.inject<AuthNZBrowserClient | undefined>(AUTHNZ_INJECTION_KEY, undefined);
    if (!injected) {
      throw new Error(
        "useAuthNZClient() requires app.use(createAuthNZPlugin(client)), provideAuthNZ(client), or an explicit client argument.",
      );
    }
    return injected;
  }

  function useAuth(overrideClient?: AuthNZBrowserClient) {
    const client = useAuthNZClient(overrideClient);
    const state = vue.shallowRef<AuthState>(client.getState());
    const unsubscribe = client.subscribe(() => {
      state.value = client.getState();
    });

    if (typeof vue.onScopeDispose === "function") {
      if (typeof vue.getCurrentScope !== "function" || vue.getCurrentScope()) {
        vue.onScopeDispose(unsubscribe);
      }
    }

    const status = vue.computed(() => state.value.status);
    const initialized = vue.computed(() => state.value.initialized);
    const user = vue.computed(() => state.value.user);
    const session = vue.computed(() => state.value.session);
    const activeWorkspace = vue.computed(() => state.value.activeWorkspace);
    const mfaChallenge = vue.computed(() => state.value.mfaChallenge);
    const error = vue.computed(() => state.value.error);
    const isAuthenticated = vue.computed(
      () => state.value.status === "authenticated" && state.value.user !== null,
    );
    const isLoading = vue.computed(
      () =>
        state.value.status === "loading" ||
        (!state.value.initialized && state.value.status === "idle"),
    );

    return {
      state,
      status,
      initialized,
      user,
      session,
      activeWorkspace,
      mfaChallenge,
      error,
      isAuthenticated,
      isLoading,
      client,
      dispose: unsubscribe,
      initialize: client.initialize.bind(client),
      register: client.register.bind(client),
      login: client.login.bind(client),
      logout: client.logout.bind(client),
      refresh: client.refresh.bind(client),
      getMe: client.getMe.bind(client),
      forgotPassword: client.forgotPassword.bind(client),
      verifyResetToken: client.verifyResetToken.bind(client),
      resetPassword: client.resetPassword.bind(client),
      fetch: client.fetch.bind(client),
      emailVerification: client.emailVerification,
      passwordless: client.passwordless,
      mfa: client.mfa,
      trustedDevices: client.trustedDevices,
      passkeys: client.passkeys,
      sso: client.sso,
      identities: client.identities,
      workspaces: client.workspaces,
    };
  }

  function useUser(overrideClient?: AuthNZBrowserClient) {
    const auth = useAuth(overrideClient);
    return {
      user: auth.user,
      isAuthenticated: auth.isAuthenticated,
      isLoading: auth.isLoading,
      refreshUser: auth.getMe,
      dispose: auth.dispose,
    };
  }

  function useSession(overrideClient?: AuthNZBrowserClient) {
    const auth = useAuth(overrideClient);
    return {
      session: auth.session,
      status: auth.status,
      isAuthenticated: auth.isAuthenticated,
      isLoading: auth.isLoading,
      refresh: auth.refresh,
      logout: auth.logout,
      fetch: auth.fetch,
      dispose: auth.dispose,
    };
  }

  return {
    AUTHNZ_INJECTION_KEY,
    createAuthNZPlugin,
    provideAuthNZ,
    useAuthNZClient,
    useAuth,
    useUser,
    useSession,
  };
}
