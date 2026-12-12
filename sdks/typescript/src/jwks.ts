import { createPublicKey, verify, type JsonWebKey, type KeyObject } from "node:crypto";

export interface AuthNZClaims {
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  type: "access" | "refresh";
  iss?: string;
  aud?: string | string[];
  family_id?: string;
  roles?: string[];
  workspace_id?: string;
  workspace_role?: string;
  [key: string]: unknown;
}

export interface JWKSVerifierOptions {
  cacheTtlSeconds?: number;
  /** Minimum interval between forced JWKS refreshes on unknown `kid` (default `30` seconds). */
  minRefreshIntervalSeconds?: number;
  /** Expected `iss` claim (trailing slash normalized). */
  issuer?: string;
  /** Expected `aud` claim (matched against string or array `aud`). */
  audience?: string;
  /** Allow plain `http://` for non-loopback hosts (default `false`; loopback is always allowed). */
  allowInsecureHttp?: boolean;
  /** Custom `fetch` implementation (primarily for testing). */
  fetch?: typeof fetch;
}

interface JwksDocument {
  keys: Array<JsonWebKey & { kid: string; alg?: string; crv?: string }>;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const MAX_NEGATIVE_CACHE_ENTRIES = 1000;

export function validateBaseUrl(baseUrl: string, allowInsecureHttp = false): string {
  const cleaned = baseUrl.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`Invalid Auth N&Z base URL '${baseUrl}'.`);
  }
  if (parsed.protocol === "https:") {
    return cleaned;
  }
  if (parsed.protocol === "http:") {
    const host = parsed.hostname.toLowerCase();
    if (allowInsecureHttp || LOOPBACK_HOSTS.has(host)) {
      return cleaned;
    }
    throw new Error(
      `Insecure HTTP base URL '${baseUrl}' is rejected for non-loopback hosts. Use https:// or pass allowInsecureHttp: true explicitly.`,
    );
  }
  throw new Error(`Unsupported base URL protocol '${parsed.protocol}' (expected https:).`);
}

/**
 * Stateless EdDSA (Ed25519) JWT verifier backed by Auth N&Z `/.well-known/jwks.json`.
 * Zero external runtime dependencies — uses Node.js built-in Web Crypto / `node:crypto`.
 *
 * Includes single-flight JWKS refresh coalescing, unknown-`kid` cooldown + negative caching,
 * `OKP`/`Ed25519` key filtering, HTTPS enforcement, and optional `iss`/`aud` pinning.
 */
export class JWKSVerifier {
  private readonly jwksUrl: string;
  private readonly cacheTtlMs: number;
  private readonly minRefreshIntervalMs: number;
  private readonly expectedIssuer?: string;
  private readonly expectedAudience?: string;
  private readonly fetchImpl: typeof fetch;
  private cachedKeys = new Map<string, KeyObject>();
  private cacheExpiresAt = 0;
  private lastRefreshAt = 0;
  private refreshInFlight: Promise<void> | null = null;
  private unknownKids = new Map<string, number>();

  constructor(baseUrl: string, cacheTtlSecondsOrOptions: number | JWKSVerifierOptions = 300) {
    const opts: JWKSVerifierOptions =
      typeof cacheTtlSecondsOrOptions === "number"
        ? { cacheTtlSeconds: cacheTtlSecondsOrOptions }
        : cacheTtlSecondsOrOptions;
    const validatedBase = validateBaseUrl(baseUrl, Boolean(opts.allowInsecureHttp));
    this.jwksUrl = `${validatedBase}/.well-known/jwks.json`;
    this.cacheTtlMs = (opts.cacheTtlSeconds ?? 300) * 1000;
    this.minRefreshIntervalMs = Math.max(0, opts.minRefreshIntervalSeconds ?? 30) * 1000;
    this.expectedIssuer = opts.issuer?.trim().replace(/\/+$/, "") || undefined;
    this.expectedAudience = opts.audience?.trim() || undefined;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private async refreshKeysSingleFlight(): Promise<void> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }
    this.refreshInFlight = (async () => {
      const resp = await this.fetchImpl(this.jwksUrl, {
        headers: { Accept: "application/json" },
        redirect: "error",
      });
      if (!resp.ok) {
        throw new Error(`Failed to fetch JWKS (${resp.status}) from ${this.jwksUrl}`);
      }
      const doc = (await resp.json()) as JwksDocument;
      const next = new Map<string, KeyObject>();
      for (const jwk of doc.keys ?? []) {
        if (
          jwk.kid &&
          jwk.kty === "OKP" &&
          jwk.crv === "Ed25519" &&
          (!jwk.alg || jwk.alg === "EdDSA")
        ) {
          next.set(jwk.kid, createPublicKey({ key: jwk, format: "jwk" }));
        }
      }
      const now = Date.now();
      this.cachedKeys = next;
      this.lastRefreshAt = now;
      this.cacheExpiresAt = now + this.cacheTtlMs;
      this.unknownKids.clear();
    })().finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private recordUnknownKid(kid: string, now: number): void {
    if (this.unknownKids.size >= MAX_NEGATIVE_CACHE_ENTRIES) {
      for (const [k, exp] of this.unknownKids) {
        if (exp <= now) {
          this.unknownKids.delete(k);
        }
      }
      if (this.unknownKids.size >= MAX_NEGATIVE_CACHE_ENTRIES) {
        this.unknownKids.clear();
      }
    }
    this.unknownKids.set(kid, now + Math.max(1000, this.minRefreshIntervalMs));
  }

  private async resolveKey(kid?: string): Promise<KeyObject> {
    const now = Date.now();
    const expired = this.lastRefreshAt === 0 || now >= this.cacheExpiresAt;

    if (expired) {
      await this.refreshKeysSingleFlight();
    } else if (kid && !this.cachedKeys.has(kid)) {
      const negExp = this.unknownKids.get(kid);
      if (negExp !== undefined && now < negExp) {
        throw new Error(`Unknown signing key kid='${kid}' in JWKS.`);
      }
      if (now - this.lastRefreshAt >= this.minRefreshIntervalMs) {
        await this.refreshKeysSingleFlight();
      }
    }

    if (kid) {
      const key = this.cachedKeys.get(kid);
      if (!key) {
        this.recordUnknownKid(kid, Date.now());
        throw new Error(`Unknown signing key kid='${kid}' in JWKS.`);
      }
      return key;
    }
    const first = this.cachedKeys.values().next().value;
    if (!first) throw new Error("JWKS contains no public signing keys.");
    return first;
  }

  async verifyAccessToken(token: string): Promise<AuthNZClaims> {
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new Error("Malformed JWT format.");
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== "EdDSA") {
      throw new Error(`Unsupported JWT algorithm '${header.alg ?? "none"}' (expected EdDSA).`);
    }

    const key = await this.resolveKey(header.kid);
    const ok = verify(
      null,
      Buffer.from(`${headerB64}.${payloadB64}`),
      key,
      Buffer.from(sigB64, "base64url"),
    );
    if (!ok) {
      throw new Error("Invalid JWT signature.");
    }

    const claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as AuthNZClaims;
    const now = Math.floor(Date.now() / 1000);
    if (typeof claims.sub !== "string" || !claims.sub) {
      throw new Error("JWT missing required 'sub' claim.");
    }
    if (typeof claims.jti !== "string" || !claims.jti) {
      throw new Error("JWT missing required 'jti' claim.");
    }
    if (typeof claims.iat !== "number") {
      throw new Error("JWT missing required 'iat' claim.");
    }
    if (typeof claims.exp !== "number" || now >= claims.exp) {
      throw new Error("Token expired.");
    }
    if (claims.type !== "access") {
      throw new Error(`Invalid token type '${claims.type}' (expected 'access').`);
    }
    if (this.expectedIssuer) {
      const actualIss = typeof claims.iss === "string" ? claims.iss.trim().replace(/\/+$/, "") : "";
      if (actualIss !== this.expectedIssuer) {
        throw new Error(`JWT issuer mismatch: expected '${this.expectedIssuer}', got '${actualIss}'.`);
      }
    }
    if (this.expectedAudience) {
      const audOk =
        typeof claims.aud === "string"
          ? claims.aud === this.expectedAudience
          : Array.isArray(claims.aud) && claims.aud.includes(this.expectedAudience);
      if (!audOk) {
        throw new Error(`JWT audience mismatch: expected '${this.expectedAudience}'.`);
      }
    }
    return claims;
  }
}
