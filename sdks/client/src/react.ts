import * as React from "react";
import {
  createReactAuthBindings,
  SSR_INITIAL_AUTH_STATE,
  type AuthNZProviderProps,
  type ReactRuntimeLike,
  type UseAuthResult,
} from "./frameworks/react-bindings.ts";

const bindings = createReactAuthBindings(React as unknown as ReactRuntimeLike);

export const AuthNZContext = bindings.AuthNZContext;
export const AuthNZProvider = bindings.AuthNZProvider;
export const useAuthNZClient = bindings.useAuthNZClient;
export const useAuth = bindings.useAuth;
export const useUser = bindings.useUser;
export const useSession = bindings.useSession;
export const useWorkspaces = bindings.useWorkspaces;
export const usePasskeys = bindings.usePasskeys;

export {
  createReactAuthBindings,
  SSR_INITIAL_AUTH_STATE,
  type AuthNZProviderProps,
  type UseAuthResult,
};
