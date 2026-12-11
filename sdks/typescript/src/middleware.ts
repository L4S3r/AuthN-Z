import type { AuthNZClient } from "./client.ts";
import type { AuthNZClaims, JWKSVerifier } from "./jwks.ts";

export interface GuardOptions {
  verifier: JWKSVerifier;
  /** Optional service client to also enforce real-time revocation via RFC 7662 introspection. */
  client?: AuthNZClient;
  requiredRole?: string;
}

const ROLE_LEVELS: Record<string, number> = {
  superadmin: 5,
  admin: 4,
  developer: 3,
  editor: 2,
  viewer: 1,
};

export function extractBearerOrCookie(headers: Record<string, string | string[] | undefined>): string | null {
  const rawAuth = headers["authorization"] ?? headers["Authorization"];
  const auth = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
  if (auth && /^bearer\s+/i.test(auth)) {
    return auth.replace(/^bearer\s+/i, "").trim() || null;
  }
  const rawCookie = headers["cookie"] ?? headers["Cookie"];
  const cookie = Array.isArray(rawCookie) ? rawCookie[0] : rawCookie;
  if (cookie) {
    for (const pair of cookie.split(";")) {
      const idx = pair.indexOf("=");
      if (idx > 0 && pair.slice(0, idx).trim() === "access_token") {
        return pair.slice(idx + 1).trim() || null;
      }
    }
  }
  return null;
}

function hasRole(roles: string[] | undefined, required: string): boolean {
  const reqLevel = ROLE_LEVELS[required.toLowerCase()] ?? 0;
  return (roles ?? []).some((r) => (ROLE_LEVELS[r.toLowerCase()] ?? 0) >= reqLevel);
}

/** Verify an incoming HTTP request (works for Express, Fastify, Node http, and Next.js Web Request). */
export async function authenticateHeaders(
  headers: Record<string, string | string[] | undefined>,
  options: GuardOptions,
): Promise<AuthNZClaims> {
  const token = extractBearerOrCookie(headers);
  if (!token) {
    throw Object.assign(new Error("Missing access token."), { status: 401, code: "UNAUTHORIZED" });
  }
  const claims = await options.verifier.verifyAccessToken(token).catch((err: unknown) => {
    throw Object.assign(
      new Error(err instanceof Error ? err.message : "Invalid token."),
      { status: 401, code: "INVALID_TOKEN" },
    );
  });

  if (options.client) {
    const introspected = await options.client.introspect(token);
    if (!introspected.active) {
      throw Object.assign(new Error("Token has been revoked."), { status: 401, code: "TOKEN_REVOKED" });
    }
  }

  if (options.requiredRole && !hasRole(claims.roles, options.requiredRole)) {
    throw Object.assign(
      new Error(`Missing required role '${options.requiredRole}'.`),
      { status: 403, code: "FORBIDDEN" },
    );
  }
  return claims;
}

/** Express / Connect compatible middleware attaching `req.authnz` claims. */
export function expressRequireAuth(options: GuardOptions) {
  return async (
    req: { headers: Record<string, string | string[] | undefined>; authnz?: AuthNZClaims },
    res: { status: (code: number) => { json: (body: unknown) => void } },
    next: (err?: unknown) => void,
  ): Promise<void> => {
    try {
      req.authnz = await authenticateHeaders(req.headers, options);
      next();
    } catch (err: unknown) {
      const e = err as { status?: number; code?: string; message?: string };
      const status = e.status ?? 401;
      res.status(status).json({
        type: `https://errors.authnz.dev/${(e.code ?? "unauthorized").toLowerCase().replace(/_/g, "-")}`,
        title: status === 403 ? "Forbidden" : "Unauthorized",
        status,
        detail: e.message ?? "Authentication required.",
        code: e.code ?? "UNAUTHORIZED",
      });
    }
  };
}

/** Fastify `preHandler` hook attaching `request.authnz` claims. */
export function fastifyRequireAuth(options: GuardOptions) {
  return async (
    request: { headers: Record<string, string | string[] | undefined>; authnz?: AuthNZClaims },
    reply: { code: (status: number) => { send: (body: unknown) => unknown } },
  ): Promise<unknown> => {
    try {
      request.authnz = await authenticateHeaders(request.headers, options);
      return;
    } catch (err: unknown) {
      const e = err as { status?: number; code?: string; message?: string };
      const status = e.status ?? 401;
      return reply.code(status).send({
        type: `https://errors.authnz.dev/${(e.code ?? "unauthorized").toLowerCase().replace(/_/g, "-")}`,
        title: status === 403 ? "Forbidden" : "Unauthorized",
        status,
        detail: e.message ?? "Authentication required.",
        code: e.code ?? "UNAUTHORIZED",
      });
    }
  };
}
