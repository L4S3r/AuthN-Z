import { createPublicKey, verify, type JsonWebKey, type KeyObject } from "node:crypto";

export interface AuthNZClaims {
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  type: "access" | "refresh";
  family_id?: string;
  roles?: string[];
  workspace_id?: string;
  [key: string]: unknown;
}

interface JwksDocument {
  keys: Array<JsonWebKey & { kid: string; alg?: string }>;
}

/**
 * Stateless EdDSA (Ed25519) JWT verifier backed by Auth N&Z `/.well-known/jwks.json`.
 * Zero external runtime dependencies — uses Node.js built-in Web Crypto / `node:crypto`.
 */
export class JWKSVerifier {
  private readonly jwksUrl: string;
  private readonly cacheTtlMs: number;
  private cachedKeys = new Map<string, KeyObject>();
  private cacheExpiresAt = 0;

  constructor(baseUrl: string, cacheTtlSeconds = 300) {
    this.jwksUrl = `${baseUrl.replace(/\/+$/, "")}/.well-known/jwks.json`;
    this.cacheTtlMs = cacheTtlSeconds * 1000;
  }

  private async refreshKeys(): Promise<void> {
    const resp = await fetch(this.jwksUrl, { headers: { Accept: "application/json" } });
    if (!resp.ok) {
      throw new Error(`Failed to fetch JWKS (${resp.status}) from ${this.jwksUrl}`);
    }
    const doc = (await resp.json()) as JwksDocument;
    const next = new Map<string, KeyObject>();
    for (const jwk of doc.keys ?? []) {
      if (jwk.kid) {
        next.set(jwk.kid, createPublicKey({ key: jwk, format: "jwk" }));
      }
    }
    this.cachedKeys = next;
    this.cacheExpiresAt = Date.now() + this.cacheTtlMs;
  }

  private async resolveKey(kid?: string): Promise<KeyObject> {
    if (Date.now() >= this.cacheExpiresAt || (kid && !this.cachedKeys.has(kid))) {
      await this.refreshKeys();
    }
    if (kid) {
      const key = this.cachedKeys.get(kid);
      if (!key) throw new Error(`Unknown signing key kid='${kid}' in JWKS.`);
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
    if (typeof claims.exp !== "number" || now >= claims.exp) {
      throw new Error("Token expired.");
    }
    if (claims.type !== "access") {
      throw new Error(`Invalid token type '${claims.type}' (expected 'access').`);
    }
    return claims;
  }
}
