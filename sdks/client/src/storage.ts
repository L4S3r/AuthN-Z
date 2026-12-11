import type { TokenStorage } from "./types.ts";

/**
 * In-memory `TokenStorage` implementation. Safe for SSR and XSS-sensitive browser apps.
 */
export function memoryStorage(): TokenStorage {
  const store = new Map<string, string>();
  return {
    getItem(key: string): string | null {
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      store.set(key, value);
    },
    removeItem(key: string): void {
      store.delete(key);
    },
  };
}

/**
 * Opt-in browser `localStorage` adapter (falls back safely to in-memory storage during SSR).
 */
export function localStorageAdapter(): TokenStorage {
  const fallback = memoryStorage();
  return {
    getItem(key: string): string | null {
      try {
        if (typeof globalThis.localStorage !== "undefined") {
          return globalThis.localStorage.getItem(key);
        }
      } catch {
        // Storage blocked (e.g. private browsing / iframe restrictions)
      }
      return fallback.getItem(key) as string | null;
    },
    setItem(key: string, value: string): void {
      try {
        if (typeof globalThis.localStorage !== "undefined") {
          globalThis.localStorage.setItem(key, value);
          return;
        }
      } catch {
        // Fallback to memory
      }
      fallback.setItem(key, value);
    },
    removeItem(key: string): void {
      try {
        if (typeof globalThis.localStorage !== "undefined") {
          globalThis.localStorage.removeItem(key);
          return;
        }
      } catch {
        // Fallback to memory
      }
      fallback.removeItem(key);
    },
  };
}

/**
 * Opt-in browser `sessionStorage` adapter (falls back safely to in-memory storage during SSR).
 */
export function sessionStorageAdapter(): TokenStorage {
  const fallback = memoryStorage();
  return {
    getItem(key: string): string | null {
      try {
        if (typeof globalThis.sessionStorage !== "undefined") {
          return globalThis.sessionStorage.getItem(key);
        }
      } catch {
        // Storage blocked
      }
      return fallback.getItem(key) as string | null;
    },
    setItem(key: string, value: string): void {
      try {
        if (typeof globalThis.sessionStorage !== "undefined") {
          globalThis.sessionStorage.setItem(key, value);
          return;
        }
      } catch {
        // Fallback to memory
      }
      fallback.setItem(key, value);
    },
    removeItem(key: string): void {
      try {
        if (typeof globalThis.sessionStorage !== "undefined") {
          globalThis.sessionStorage.removeItem(key);
          return;
        }
      } catch {
        // Fallback to memory
      }
      fallback.removeItem(key);
    },
  };
}
