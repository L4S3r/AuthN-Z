import { validateBaseUrl } from "./jwks.ts";

export interface IntrospectResult {
  active: boolean;
  sub?: string;
  jti?: string;
  iat?: number;
  exp?: number;
  iss?: string;
  aud?: string | string[];
  token_type?: string;
  family_id?: string | null;
  roles?: string[];
  workspace_id?: string | null;
  workspace_role?: string | null;
}

export interface AuthzCheckInput {
  subject?: Record<string, unknown>;
  action: string;
  resource_type: string;
  resource_id?: string;
  resource_attributes?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

export interface AuthNZClientOptions {
  baseUrl: string;
  clientId?: string;
  clientSecret?: string;
  /** Allow plain `http://` for non-loopback hosts (default `false`; loopback is always allowed). */
  allowInsecureHttp?: boolean;
}

/** Zero-dependency async HTTP client for the Auth N&Z standalone service. */
export class AuthNZClient {
  readonly baseUrl: string;
  private readonly clientId?: string;
  private readonly clientSecret?: string;

  constructor(options: AuthNZClientOptions) {
    this.baseUrl = validateBaseUrl(options.baseUrl, Boolean(options.allowInsecureHttp));
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
  }

  async introspect(token: string): Promise<IntrospectResult> {
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    if (this.clientId && this.clientSecret) {
      const basic = Buffer.from(`${this.clientId}:${this.clientSecret}`).toString("base64");
      headers["Authorization"] = `Basic ${basic}`;
    }
    const body = new URLSearchParams({ token });
    const resp = await fetch(`${this.baseUrl}/oauth/introspect`, {
      method: "POST",
      headers,
      body,
    });
    if (!resp.ok) {
      throw new Error(`Introspection failed with HTTP ${resp.status}`);
    }
    return (await resp.json()) as IntrospectResult;
  }

  async checkPermission(accessToken: string, input: AuthzCheckInput): Promise<boolean> {
    const resp = await fetch(`${this.baseUrl}/authz/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify(input),
    });
    if (!resp.ok) {
      throw new Error(`Authz check failed with HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as { allowed: boolean };
    return Boolean(data.allowed);
  }

  async checkBatch(
    accessToken: string,
    checks: AuthzCheckInput[],
  ): Promise<Array<{ action: string; resource_type: string; resource_id: string; allowed: boolean }>> {
    const resp = await fetch(`${this.baseUrl}/authz/check/batch`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({ checks }),
    });
    if (!resp.ok) {
      throw new Error(`Batch authz check failed with HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as {
      results: Array<{ action: string; resource_type: string; resource_id: string; allowed: boolean }>;
    };
    return data.results;
  }
}
