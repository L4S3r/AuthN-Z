use authnz_core::{AuthNZError, ProblemDetails};
use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

#[derive(Debug)]
struct ApiErrorInner {
    status: StatusCode,
    problem: ProblemDetails,
    headers: Vec<(header::HeaderName, HeaderValue)>,
}

/// HTTP API error converting cleanly into RFC 7807 Problem Details JSON responses.
/// Boxed internally so `Result<T, ApiError>` keeps a minimal stack footprint.
#[derive(Debug)]
pub struct ApiError(Box<ApiErrorInner>);

impl ApiError {
    fn new(
        status: StatusCode,
        problem: ProblemDetails,
        headers: Vec<(header::HeaderName, HeaderValue)>,
    ) -> Self {
        Self(Box::new(ApiErrorInner {
            status,
            problem,
            headers,
        }))
    }

    pub fn from_core(err: AuthNZError) -> Self {
        let status =
            StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let problem = err.to_problem_details();
        let mut headers = Vec::new();

        match &err {
            AuthNZError::InvalidCredentials(_) => {
                headers.push((header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer")));
            }
            AuthNZError::TokenRevoked(_) => {
                headers.push((
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(
                        "Bearer error=\"invalid_token\", error_description=\"Token revoked\"",
                    ),
                ));
            }
            AuthNZError::TokenExpired(_) => {
                headers.push((
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(
                        "Bearer error=\"invalid_token\", error_description=\"Token expired\"",
                    ),
                ));
            }
            AuthNZError::InvalidToken(_) => {
                headers.push((
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer error=\"invalid_token\""),
                ));
            }
            AuthNZError::AccountLocked {
                retry_after_seconds,
                ..
            }
            | AuthNZError::RateLimitExceeded {
                retry_after_seconds,
            } => {
                if let Ok(val) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
                    headers.push((header::RETRY_AFTER, val));
                }
            }
            _ => {}
        }

        Self::new(status, problem, headers)
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ProblemDetails::new(401, "UNAUTHORIZED", "Unauthorized", detail),
            vec![(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        )
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ProblemDetails::new(403, "FORBIDDEN", "Forbidden", detail),
            Vec::new(),
        )
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            ProblemDetails::new(404, "NOT_FOUND", "Not Found", detail),
            Vec::new(),
        )
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            ProblemDetails::new(400, "BAD_REQUEST", "Bad Request", detail),
            Vec::new(),
        )
    }

    pub fn validation(errors: Vec<Value>) -> Self {
        let problem = ProblemDetails::new(
            422,
            "VALIDATION_ERROR",
            "Validation Error",
            "The request body or parameters failed validation schema checks.",
        )
        .with_extra("errors", Value::Array(errors));
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, problem, Vec::new())
    }

    pub fn service_unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemDetails::new(503, "SERVICE_UNAVAILABLE", "Service Unavailable", detail),
            Vec::new(),
        )
    }

    pub fn gone(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::GONE,
            ProblemDetails::new(410, "GONE", "Gone", detail),
            Vec::new(),
        )
    }

    pub fn custom(
        status: StatusCode,
        code: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::new(
            status,
            ProblemDetails::new(status.as_u16(), code, title, detail),
            Vec::new(),
        )
    }
}

impl From<AuthNZError> for ApiError {
    fn from(value: AuthNZError) -> Self {
        Self::from_core(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let inner = *self.0;
        let mut resp = (inner.status, Json(inner.problem)).into_response();
        for (name, val) in inner.headers {
            resp.headers_mut().insert(name, val);
        }
        resp
    }
}

/// Custom Axum JSON extractor returning RFC 7807 `422 VALIDATION_ERROR` on schema/parse mismatch.
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let msg = match &rejection {
                    JsonRejection::JsonDataError(e) => e.body_text(),
                    JsonRejection::JsonSyntaxError(e) => e.body_text(),
                    JsonRejection::MissingJsonContentType(e) => e.body_text(),
                    JsonRejection::BytesRejection(e) => e.body_text(),
                    _ => rejection.body_text(),
                };
                Err(ApiError::validation(vec![json!({
                    "field": "body",
                    "message": msg,
                    "type": "json_invalid",
                })]))
            }
        }
    }
}
