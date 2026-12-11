import type { AuthNZBrowserClient } from "../client.ts";
import type { AuthState } from "../types.ts";

export interface ReactContextLike<T> {
  Provider: unknown;
}

export interface ReactRuntimeLike {
  createContext<T>(defaultValue: T): ReactContextLike<T>;
  createElement(type: unknown, props: Record<string, unknown> | null, ...children: unknown[]): unknown;
  useContext<T>(context: ReactContextLike<T>): T;
  useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void;
  useMemo<T>(factory: () => T, deps: readonly unknown[]): T;
  useSyncExternalStore<T>(
    subscribe: (onStoreChange: () => void) => () => void,
    getSnapshot: () => T,
    getServerSnapshot?: () => T,
  ): T;
}

export interface AuthNZProviderProps {
  client: AuthNZBrowserClient;
  /** Automatically run `client.initialize()` on mount (default `true`). */
  autoInitialize?: boolean;
  children?: unknown;
}

export interface UseAuthResult extends AuthState {
  isAuthenticated: boolean;
  isLoading: boolean;
  client: AuthNZBrowserClient;
  initialize: AuthNZBrowserClient["initialize"];
  register: AuthNZBrowserClient["register"];
  login: AuthNZBrowserClient["login"];
  logout: AuthNZBrowserClient["logout"];
  refresh: AuthNZBrowserClient["refresh"];
  getMe: AuthNZBrowserClient["getMe"];
  forgotPassword: AuthNZBrowserClient["forgotPassword"];
  verifyResetToken: AuthNZBrowserClient["verifyResetToken"];
  resetPassword: AuthNZBrowserClient["resetPassword"];
  fetch: AuthNZBrowserClient["fetch"];
  emailVerification: AuthNZBrowserClient["emailVerification"];
  passwordless: AuthNZBrowserClient["passwordless"];
  mfa: AuthNZBrowserClient["mfa"];
  trustedDevices: AuthNZBrowserClient["trustedDevices"];
  passkeys: AuthNZBrowserClient["passkeys"];
  sso: AuthNZBrowserClient["sso"];
  identities: AuthNZBrowserClient["identities"];
  workspaces: AuthNZBrowserClient["workspaces"];
}

/** Stable immutable snapshot returned during React SSR hydration. */
export const SSR_INITIAL_AUTH_STATE: AuthState = Object.freeze({
  status: "idle",
  initialized: false,
  user: null,
  session: null,
  activeWorkspace: null,
  mfaChallenge: null,
  error: null,
});

function getServerSnapshot(): AuthState {
  return SSR_INITIAL_AUTH_STATE;
}

/**
 * Create React 18/19 Context Provider & Hooks wired to any React runtime.
 * `@l4s3r/authnz-client/react` exports the pre-wired bindings for the installed `react` package.
 */
export function createReactAuthBindings(react: ReactRuntimeLike) {
  const AuthNZContext = react.createContext<AuthNZBrowserClient | null>(null);

  function AuthNZProvider(props: AuthNZProviderProps): unknown {
    const autoInit = props.autoInitialize ?? true;
    react.useEffect(() => {
      if (autoInit) {
        void props.client.initialize();
      }
    }, [props.client, autoInit]);

    return react.createElement(AuthNZContext.Provider, { value: props.client }, props.children);
  }

  function useAuthNZClient(overrideClient?: AuthNZBrowserClient): AuthNZBrowserClient {
    const ctxClient = react.useContext(AuthNZContext);
    const client = overrideClient ?? ctxClient;
    if (!client) {
      throw new Error(
        "useAuthNZClient() must be called inside <AuthNZProvider client={...}> or passed a client explicitly.",
      );
    }
    return client;
  }

  function useAuth(overrideClient?: AuthNZBrowserClient): UseAuthResult {
    const client = useAuthNZClient(overrideClient);
    const snapshot = react.useSyncExternalStore(
      client.subscribe,
      client.getState,
      getServerSnapshot,
    );

    const actions = react.useMemo(
      () => ({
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
      }),
      [client],
    );

    return {
      ...snapshot,
      isAuthenticated: snapshot.status === "authenticated" && snapshot.user !== null,
      isLoading: snapshot.status === "loading" || (!snapshot.initialized && snapshot.status === "idle"),
      client,
      ...actions,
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
    };
  }

  function useWorkspaces(overrideClient?: AuthNZBrowserClient) {
    const auth = useAuth(overrideClient);
    return {
      activeWorkspace: auth.activeWorkspace,
      ...auth.workspaces,
    };
  }

  function usePasskeys(overrideClient?: AuthNZBrowserClient) {
    const auth = useAuth(overrideClient);
    return auth.passkeys;
  }

  return {
    AuthNZContext,
    AuthNZProvider,
    useAuthNZClient,
    useAuth,
    useUser,
    useSession,
    useWorkspaces,
    usePasskeys,
  };
}
