import * as Vue from "vue";
import {
  AUTHNZ_INJECTION_KEY,
  createVueAuthBindings,
  type VueAuthPluginOptions,
  type VueRuntimeLike,
} from "./frameworks/vue-bindings.ts";

const bindings = createVueAuthBindings(Vue as unknown as VueRuntimeLike);

export const createAuthNZPlugin = bindings.createAuthNZPlugin;
export const provideAuthNZ = bindings.provideAuthNZ;
export const useAuthNZClient = bindings.useAuthNZClient;
export const useAuth = bindings.useAuth;
export const useUser = bindings.useUser;
export const useSession = bindings.useSession;

export { AUTHNZ_INJECTION_KEY, createVueAuthBindings, type VueAuthPluginOptions };
