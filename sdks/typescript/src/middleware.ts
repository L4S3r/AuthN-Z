import type { AuthNZClient } from "./client.ts";
import type { AuthNZClaims, JWKSVerifier } from "./jwks.ts";

export interface GuardOptions {
  verifier: JWKSVerifier;
  /** Optional service client to also enforce real-time revocation via RFC 7662 introspection. */
  client?: AuthNZClient;
  /**
   * Explicitly enforce RFC 7662 introspection on every request (requires `client`).
   * Stateless JWKS verification alone cannot see logout, password reset, or role changes until `exp`.
   */
  introspect?: boolean;
  /** Minimum required global role (`superadmin | admin | developer | editor | viewer`). */
  requiredRole?: string;
  /** Minimum required workspace role (`admin | editor | viewer`) checked against `workspace_role` + `workspace_id`. */
  requiredWorkspaceRole?: string;
  /** Target workspace ID (static string or request extractor) required when `requiredWorkspaceRole` is set. */
  workspaceId?: string | ((headers: Record<string, string | string[] | undefined>) => string | undefined);
}

const ROLE_LEVELS: Record<string, number> = {
  superadmin: 5,
  admin: 4,
  developer: 3,
  editor: 2,
  viewer: 1,
};

const WORKSPACE_ROLE_LEVELS: Record<string, number> = {
  admin: 3,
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

/** Fail-closed global role check: unknown required or caller roles always return `false`. */
export function hasRole(roles: string[] | undefined, required: string): boolean {
  const reqLevel = ROLE_LEVELS[required.trim().toLowerCase()];
  if (reqLevel === undefined) {
    return false;
  }
  return (roles ?? []).some((r) => {
    const level = ROLE_LEVELS[r.trim().toLowerCase()];
    return level !== undefined && level >= reqLevel;
  });
}

/** Fail-closed workspace role check against `workspace_id` and `workspace_role` claims. */
export function hasWorkspaceRole(
  claims: Pick<AuthNZClaims, "roles" | "workspace_id" | "workspace_role">,
  workspaceId: string,
  required: string,
): boolean {
  const reqLevel = WORKSPACE_ROLE_LEVELS[required.trim().toLowerCase()];
  if (reqLevel === undefined || !workspaceId.trim()) {
    return false;
  }
  if (hasRole(claims.roles, "superadmin")) {
    return true;
  }
  if (claims.workspace_id !== workspaceId) {
    return false;
  }
  const wsRole = claims.workspace_role?.trim().toLowerCase();
  if (!wsRole) {
    return false;
  }
  const curLevel = WORKSPACE_ROLE_LEVELS[wsRole];
  return curLevel !== undefined && curLevel >= reqLevel;
}

function validateGuardOptions(options: GuardOptions): void {
  if (options.introspect && !options.client) {
    throw new Error("GuardOptions.introspect=true requires a configured AuthNZClient.");
  }
  if (options.requiredRole !== undefined) {
    const norm = options.requiredRole.trim().toLowerCase();
    if (ROLE_LEVELS[norm] === undefined) {
      throw new Error(
        `Unknown requiredRole '${options.requiredRole}'. Expected one of: ${Object.keys(ROLE_LEVELS).join(", ")}.`,
      );
    }
  }
  if (options.requiredWorkspaceRole !== undefined) {
    const norm = options.requiredWorkspaceRole.trim().toLowerCase();
    if (WORKSPACE_ROLE_LEVELS[norm] === undefined) {
      throw new Error(
        `Unknown requiredWorkspaceRole '${options.requiredWorkspaceRole}'. Expected one of: ${Object.keys(WORKSPACE_ROLE_LEVELS).join(", ")}.`,
      );
    }
  }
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

  if (options.introspect && !options.client) {
    throw Object.assign(new Error("Introspection enabled without AuthNZClient."), {
      status: 500,
      code: "MISCONFIGURED_AUTH",
    });
  }
  if (options.client && options.introspect !== false) {
    const introspected = await options.client.introspect(token);
    if (!introspected.active) {
      throw Object.assign(new Error("Token has been revoked."), { status: 401, code: "TOKEN_REVOKED" });
    }
  }

  if (options.requiredRole !== undefined && !hasRole(claims.roles, options.requiredRole)) {
    throw Object.assign(
      new Error(`Missing required role '${options.requiredRole}'.`),
      { status: 403, code: "FORBIDDEN" },
    );
  }
  if (options.requiredWorkspaceRole !== undefined) {
    const targetWs =
      typeof options.workspaceId === "function" ? options.workspaceId(headers) : options.workspaceId;
    if (!targetWs || !hasWorkspaceRole(claims, targetWs, options.requiredWorkspaceRole)) {
      throw Object.assign(
        new Error(`Missing required workspace role '${options.requiredWorkspaceRole}'.`),
        { status: 403, code: "FORBIDDEN" },
      );
    }
  }
  return claims;
}

/** Express / Connect compatible middleware attaching `req.authnz` claims. */
export function expressRequireAuth(options: GuardOptions) {
  validateGuardOptions(options);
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
  validateGuardOptions(options);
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
