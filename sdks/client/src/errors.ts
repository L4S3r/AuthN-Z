export interface ValidationErrorDetail {
  field: string;
  message: string;
  type?: string;
}

export interface Rfc7807Problem {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  instance?: string;
  error_code?: string;
  error?: string;
  error_description?: string;
  errors?: ValidationErrorDetail[];
  [key: string]: unknown;
}

/**
 * Typed error representing an Auth N&Z RFC 7807 / OAuth 2.1 HTTP error response.
 */
export class AuthNZApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly type: string;
  readonly retryAfterSeconds: number | null;
  readonly validationErrors: ValidationErrorDetail[];
  readonly body: Rfc7807Problem | null;

  constructor(params: {
    status: number;
    code?: string;
    title?: string;
    detail?: string;
    type?: string;
    retryAfterSeconds?: number | null;
    validationErrors?: ValidationErrorDetail[];
    body?: Rfc7807Problem | null;
  }) {
    const detail = params.detail || params.title || `Auth N&Z request failed with HTTP ${params.status}`;
    super(detail);
    this.name = "AuthNZApiError";
    this.status = params.status;
    this.code = params.code || `HTTP_${params.status}`;
    this.title = params.title || "Request Error";
    this.detail = detail;
    this.type = params.type || "about:blank";
    this.retryAfterSeconds = params.retryAfterSeconds ?? null;
    this.validationErrors = params.validationErrors ?? [];
    this.body = params.body ?? null;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isEmailUnverified(): boolean {
    return this.code === "EMAIL_NOT_VERIFIED";
  }

  get isAccountLocked(): boolean {
    return this.status === 423 || this.code === "ACCOUNT_LOCKED";
  }

  get isRateLimited(): boolean {
    return this.status === 429 || this.code === "RATE_LIMIT_EXCEEDED";
  }

  get isValidationError(): boolean {
    return this.status === 422 || this.validationErrors.length > 0;
  }

  static async fromResponse(response: Response): Promise<AuthNZApiError> {
    const retryHeader = response.headers.get("retry-after");
    const parsedRetry = retryHeader ? Number.parseInt(retryHeader, 10) : Number.NaN;
    const retryAfterSeconds = Number.isFinite(parsedRetry) && parsedRetry >= 0 ? parsedRetry : null;

    let body: Rfc7807Problem | null = null;
    try {
      const text = await response.text();
      if (text.trim()) {
        const parsed = JSON.parse(text) as unknown;
        if (parsed && typeof parsed === "object") {
          body = parsed as Rfc7807Problem;
        }
      }
    } catch {
      body = null;
    }

    const code =
      (typeof body?.error_code === "string" && body.error_code) ||
      (typeof body?.error === "string" && body.error) ||
      `HTTP_${response.status}`;
    const title =
      (typeof body?.title === "string" && body.title) || response.statusText || "Request Error";
    const detail =
      (typeof body?.detail === "string" && body.detail) ||
      (typeof body?.error_description === "string" && body.error_description) ||
      (typeof body?.message === "string" && body.message) ||
      title;
    const type = typeof body?.type === "string" ? body.type : "about:blank";
    const validationErrors = Array.isArray(body?.errors) ? body.errors : [];

    return new AuthNZApiError({
      status: response.status,
      code,
      title,
      detail,
      type,
      retryAfterSeconds,
      validationErrors,
      body,
    });
  }
}
