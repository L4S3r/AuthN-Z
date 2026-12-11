"""
Auth N&Z v2.0 RFC 7807 Problem Details Exceptions & FastAPI Handlers (auth_nz/exceptions.py)
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class AuthNZException(Exception):
    """Base exception for all Auth N&Z domain errors with RFC 7807 metadata."""

    def __init__(
        self,
        detail: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        code: str = "BAD_REQUEST",
        title: Optional[str] = None,
        type_uri: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        extra: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.code = code
        self.title = title or code.replace("_", " ").title()
        self.type_uri = type_uri or f"https://errors.authnz.dev/{code.lower().replace('_', '-')}"
        self.headers = headers or {}
        self.extra = extra or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "type": self.type_uri,
            "title": self.title,
            "status": self.status_code,
            "detail": self.detail,
            "code": self.code,
        }
        if self.extra:
            payload.update(self.extra)
        return payload


class InvalidCredentialsException(AuthNZException):
    def __init__(self, detail: str = "Invalid identifier or password.", headers: Optional[Dict[str, str]] = None):
        super().__init__(
            detail=detail,
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            title="Invalid Credentials",
            headers=headers or {"WWW-Authenticate": "Bearer"},
        )


class AccountLockedException(AuthNZException):
    def __init__(self, retry_after_seconds: int = 900, detail: Optional[str] = None):
        msg = detail or f"Account is temporarily locked. Try again in {retry_after_seconds // 60} minutes."
        super().__init__(
            detail=msg,
            status_code=status.HTTP_423_LOCKED,
            code="ACCOUNT_LOCKED",
            title="Account Locked",
            headers={"Retry-After": str(retry_after_seconds)},
            extra={"retry_after_seconds": retry_after_seconds},
        )


class TokenRevokedException(AuthNZException):
    def __init__(self, detail: str = "Token has been revoked."):
        super().__init__(
            detail=detail,
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="TOKEN_REVOKED",
            title="Token Revoked",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token revoked"'},
        )


class TokenExpiredException(AuthNZException):
    def __init__(self, detail: str = "Token has expired."):
        super().__init__(
            detail=detail,
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="TOKEN_EXPIRED",
            title="Token Expired",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token expired"'},
        )


class InvalidTokenException(AuthNZException):
    def __init__(self, detail: str = "Invalid authentication token."):
        super().__init__(
            detail=detail,
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            title="Invalid Token",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )


class PermissionDeniedException(AuthNZException):
    def __init__(
        self,
        detail: str = "You do not have permission to perform this action.",
        required_permission: Optional[str] = None,
        required_role: Optional[str] = None,
    ):
        extra: Dict[str, Any] = {}
        if required_permission:
            extra["required_permission"] = required_permission
        if required_role:
            extra["required_role"] = required_role
        super().__init__(
            detail=detail,
            status_code=status.HTTP_403_FORBIDDEN,
            code="PERMISSION_DENIED",
            title="Permission Denied",
            extra=extra,
        )


class ResourceNotFoundException(AuthNZException):
    def __init__(self, resource_name: str = "Resource", identifier: Optional[str] = None):
        detail = f"{resource_name} not found" if not identifier else f"{resource_name} '{identifier}' not found."
        super().__init__(
            detail=detail,
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            title=f"{resource_name} Not Found",
        )


class ConflictException(AuthNZException):
    def __init__(self, detail: str = "Resource conflict detected.", code: str = "CONFLICT"):
        super().__init__(
            detail=detail,
            status_code=status.HTTP_409_CONFLICT,
            code=code,
            title="Resource Conflict",
        )


class RateLimitExceededException(AuthNZException):
    def __init__(self, retry_after_seconds: int = 60, detail: Optional[str] = None):
        msg = detail or f"Rate limit exceeded. Please try again in {retry_after_seconds} seconds."
        super().__init__(
            detail=msg,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="RATE_LIMIT_EXCEEDED",
            title="Rate Limit Exceeded",
            headers={"Retry-After": str(retry_after_seconds)},
            extra={"retry_after_seconds": retry_after_seconds},
        )


def register_exception_handlers(app: FastAPI) -> None:
    """Register uniform RFC 7807 Problem Details exception handlers on a FastAPI instance."""

    @app.exception_handler(AuthNZException)
    async def authnz_exception_handler(request: Request, exc: AuthNZException) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict(), headers=exc.headers)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        detail_msg = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        code_map = {
            401: "UNAUTHORIZED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            409: "CONFLICT",
            422: "UNPROCESSABLE_ENTITY",
            429: "RATE_LIMIT_EXCEEDED",
        }
        code = code_map.get(exc.status_code, "HTTP_ERROR")
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "type": f"https://errors.authnz.dev/{code.lower().replace('_', '-')}",
                "title": code.replace("_", " ").title(),
                "status": exc.status_code,
                "detail": detail_msg,
                "code": code,
            },
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {
                "field": " -> ".join(str(loc) for loc in err.get("loc", [])),
                "message": err.get("msg", "Validation error"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "type": "https://errors.authnz.dev/validation-error",
                "title": "Validation Error",
                "status": status.HTTP_422_UNPROCESSABLE_ENTITY,
                "detail": "The request body or parameters failed validation schema checks.",
                "code": "VALIDATION_ERROR",
                "errors": errors,
            },
        )
