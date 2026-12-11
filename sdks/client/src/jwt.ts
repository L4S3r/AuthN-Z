import { base64UrlToUint8Array } from "./webauthn.ts";

export interface DecodedJwtPayload {
  sub?: string;
  exp?: number;
  iat?: number;
  jti?: string;
  roles?: string[];
  workspace_id?: string;
  workspace_role?: string;
  [key: string]: unknown;
}

/**
 * Decode a JWT payload without cryptographic verification.
 * Used client-side strictly for scheduling proactive token refreshes and inspecting non-sensitive claims.
 * Resource servers MUST verify tokens cryptographically via JWKS or `/oauth/introspect`.
 */
export function decodeJwtPayload(token: string): DecodedJwtPayload | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[1]) {
      return null;
    }
    const bytes = base64UrlToUint8Array(parts[1]);
    const text = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(text) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as DecodedJwtPayload;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Extract the JWT expiration timestamp in Unix milliseconds (`exp * 1000`), or `null` if unavailable.
 */
export function getJwtExpiresAtMs(token: string | null | undefined): number | null {
  if (!token) {
    return null;
  }
  const payload = decodeJwtPayload(token);
  if (!payload || typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return null;
  }
  return payload.exp * 1000;
}
