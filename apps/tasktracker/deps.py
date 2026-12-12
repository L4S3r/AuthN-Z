"""
TaskTracker Self-Contained Dependencies & Auth N&Z v2.1 Integration (apps/tasktracker/deps.py)
----------------------------------------------------------------------------------------------
Decouples TaskTracker completely from the legacy Python IAM core:
- Authenticates incoming requests via `auth_nz.JWKSVerifier` + `auth_nz.AuthNZClient`
- Manages TaskTracker's own SQLAlchemy async session factory, outbound email rate limiter,
  workspace assignee membership validation, and TLS-verified SMTP mailer
"""

from __future__ import annotations

from collections import deque
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid, parseaddr
import logging
import os
import re
import smtplib
import ssl
import time
from typing import Any, Deque, Dict, Iterable, List, Optional, Pattern
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from auth_nz import AuthNZClient, JWKSVerifier, has_role as sdk_has_role, require_auth

logger = logging.getLogger("tasktracker.deps")

ROLE_LEVELS = {
    "superadmin": 5,
    "admin": 4,
    "developer": 3,
    "editor": 2,
    "viewer": 1,
}

WORKSPACE_ROLE_LEVELS = {
    "admin": 3,
    "editor": 2,
    "viewer": 1,
}

_DEV_DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
]


def canonical_origin(raw_url: str) -> Optional[str]:
    """Return canonical `scheme://host[:port]` for `http`/`https` URLs, or `None` if invalid."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


class TaskTrackerSettings:
    def __init__(self) -> None:
        self.ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
        self.AUTHNZ_BASE_URL = os.getenv("AUTHNZ_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
        self.AUTHNZ_ISSUER = (os.getenv("AUTHNZ_ISSUER_URL") or "").strip() or None
        self.AUTHNZ_AUDIENCE = (os.getenv("AUTHNZ_TOKEN_AUDIENCE") or "").strip() or None
        self.AUTHNZ_ALLOW_INSECURE_HTTP = os.getenv("AUTHNZ_ALLOW_INSECURE_HTTP", "").lower() in (
            "1",
            "true",
            "yes",
        )
        self.FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:3000").rstrip("/")

        env_db_url = os.getenv("TASKTRACKER_DATABASE_URL") or os.getenv("DATABASE_URL")
        self.DATABASE_URL_CONFIGURED = bool(env_db_url and env_db_url.strip())
        self.DATABASE_URL = (
            env_db_url.strip()
            if self.DATABASE_URL_CONFIGURED
            else "postgresql+asyncpg://authnz_app:password123@127.0.0.1:5432/authnz"
        )

        self.REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")
        self.REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
        self.REDIS_DB = int(os.getenv("REDIS_DB", "0"))
        self.REDIS_PASSWORD = os.getenv("REDIS_PASSWORD") or None

        self.SMTP_HOST = os.getenv("SMTP_HOST") or None
        self.SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
        self.SMTP_USER = os.getenv("SMTP_USER") or None
        self.SMTP_PASSWORD = os.getenv("SMTP_PASSWORD") or None
        self.SMTP_FROM = os.getenv("SMTP_FROM", "TaskTracker <no-reply@example.com>")
        self.EMAIL_RATE_LIMIT_PER_MIN = max(1, int(os.getenv("TASKTRACKER_EMAIL_RATE_LIMIT_PER_MIN", "20")))

        raw_cors = os.getenv("CORS_ALLOWED_ORIGINS")
        if raw_cors is not None:
            self.CORS_ALLOWED_ORIGINS = [
                orig
                for part in raw_cors.split(",")
                if (orig := canonical_origin(part)) is not None
            ]
        elif self.is_production:
            fe_origin = canonical_origin(self.FRONTEND_URL)
            self.CORS_ALLOWED_ORIGINS = [fe_origin] if fe_origin else []
        else:
            dev_origins = list(_DEV_DEFAULT_CORS_ORIGINS)
            fe_origin = canonical_origin(self.FRONTEND_URL)
            if fe_origin and fe_origin not in dev_origins:
                dev_origins.append(fe_origin)
            self.CORS_ALLOWED_ORIGINS = dev_origins

        raw_regex = (os.getenv("CORS_ORIGIN_REGEX") or "").strip()
        self.CORS_ORIGIN_REGEX: Optional[str] = raw_regex or None
        self._compiled_cors_regex: Optional[Pattern[str]] = None
        if self.CORS_ORIGIN_REGEX:
            self._compiled_cors_regex = re.compile(self.CORS_ORIGIN_REGEX)

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

    @property
    def docs_enabled(self) -> bool:
        return not self.is_production

    def is_origin_allowed(self, origin: Optional[str]) -> bool:
        norm = canonical_origin(origin or "")
        if norm is None:
            return False
        if norm in self.CORS_ALLOWED_ORIGINS:
            return True
        if self._compiled_cors_regex is not None and self._compiled_cors_regex.fullmatch(norm):
            return True
        return False

    def validate_security(self) -> None:
        """Fail fast on insecure production configurations (unset database DSN or invalid CORS regex)."""
        if self.CORS_ORIGIN_REGEX:
            try:
                self._compiled_cors_regex = re.compile(self.CORS_ORIGIN_REGEX)
            except re.error as exc:
                raise RuntimeError(f"Invalid CORS_ORIGIN_REGEX: {exc}") from exc
        if self.is_production and not self.DATABASE_URL_CONFIGURED:
            raise RuntimeError(
                "TASKTRACKER_DATABASE_URL (or DATABASE_URL) must be explicitly configured when ENVIRONMENT=production."
            )

    def get_redis_url(self) -> str:
        auth = f":{self.REDIS_PASSWORD}@" if self.REDIS_PASSWORD else ""
        return f"redis://{auth}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"


settings = TaskTrackerSettings()
jwks_verifier = JWKSVerifier(
    settings.AUTHNZ_BASE_URL,
    issuer=settings.AUTHNZ_ISSUER,
    audience=settings.AUTHNZ_AUDIENCE,
    allow_insecure_http=settings.AUTHNZ_ALLOW_INSECURE_HTTP,
)
authnz_client = AuthNZClient(
    settings.AUTHNZ_BASE_URL,
    allow_insecure_http=settings.AUTHNZ_ALLOW_INSECURE_HTTP,
)


class OutboundEmailRateLimiter:
    """Bounded per-user sliding-window rate limiter to prevent TaskTracker email relay abuse."""

    def __init__(self, max_per_window: int = 20, window_seconds: float = 60.0, max_buckets: int = 10_000) -> None:
        self.max_per_window = max(1, max_per_window)
        self.window_seconds = max(1.0, window_seconds)
        self.max_buckets = max(16, max_buckets)
        self._buckets: Dict[str, Deque[float]] = {}

    def check_and_consume(self, user_id: str, count: int = 1, now: Optional[float] = None) -> bool:
        if count <= 0:
            return True
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds

        if len(self._buckets) >= self.max_buckets and user_id not in self._buckets:
            stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
            for k in stale:
                self._buckets.pop(k, None)
            if len(self._buckets) >= self.max_buckets:
                for k in list(self._buckets.keys())[: max(1, self.max_buckets // 10)]:
                    self._buckets.pop(k, None)

        dq = self._buckets.setdefault(user_id, deque())
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) + count > self.max_per_window:
            return False
        for _ in range(count):
            dq.append(ts)
        return True

    def reset(self) -> None:
        self._buckets.clear()


outbound_email_limiter = OutboundEmailRateLimiter(
    max_per_window=settings.EMAIL_RATE_LIMIT_PER_MIN,
    window_seconds=60.0,
)

_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_engine(db_url: Optional[str] = None) -> AsyncEngine:
    global _engine
    if db_url:
        return create_async_engine(db_url, pool_pre_ping=True)
    settings.validate_security()
    if _engine is None:
        _engine = create_async_engine(settings.DATABASE_URL, pool_pre_ping=True)
    return _engine


def get_session_factory(db_url: Optional[str] = None) -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if db_url:
        return async_sessionmaker(get_engine(db_url), expire_on_commit=False)
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _session_factory


def has_role(roles: List[str], required_role: str) -> bool:
    """Fail-closed global role check delegated to auth_nz SDK."""
    return sdk_has_role(roles, required_role)


def has_workspace_role_level(member_role: Optional[str], required_role: str) -> bool:
    """Fail-closed workspace role hierarchy check (`admin > editor > viewer`)."""
    req_level = WORKSPACE_ROLE_LEVELS.get((required_role or "").strip().lower())
    if req_level is None or not member_role:
        return False
    cur_level = WORKSPACE_ROLE_LEVELS.get(str(member_role).strip().lower())
    return cur_level is not None and cur_level >= req_level


async def require_workspace_member(
    current_user: Dict[str, Any],
    workspace_id: Optional[str],
    min_role: str = "viewer",
) -> str:
    """Verify active workspace membership and minimum workspace role via Auth N&Z."""
    ws_str = str(workspace_id or "").strip()
    if not ws_str:
        raise HTTPException(status_code=400, detail="workspace_id is required.")
    req_role = (min_role or "").strip().lower()
    if req_role not in WORKSPACE_ROLE_LEVELS:
        raise HTTPException(status_code=403, detail="Access denied: invalid required workspace role.")

    if has_role(current_user.get("roles") or [], "superadmin"):
        return "superadmin"

    token = current_user.get("access_token", "")
    workspaces = await authnz_client.list_workspaces(token)
    matched = next((w for w in workspaces if str(w.get("id")) == ws_str), None)
    if matched is None:
        raise HTTPException(
            status_code=403,
            detail="Access denied: You are not an active member of this workspace.",
        )
    status_val = str(matched.get("member_status", "active")).strip().lower()
    if status_val != "active":
        raise HTTPException(
            status_code=403,
            detail="Access denied: Workspace membership is not active.",
        )

    member_role = str(matched.get("member_role") or matched.get("role") or "").strip().lower()
    if not has_workspace_role_level(member_role, req_role):
        raise HTTPException(
            status_code=403,
            detail=f"Access denied: Workspace '{req_role}' role required.",
        )
    return member_role


async def validate_workspace_assignee_emails(
    current_user: Dict[str, Any],
    workspace_id: str,
    emails: Iterable[str],
) -> List[str]:
    """Ensure every assignee email belongs to an active member of `workspace_id` before task creation or mail dispatch."""
    requested: List[str] = []
    seen: set[str] = set()
    for raw in emails:
        clean = (parseaddr(str(raw))[1] or str(raw)).strip().lower()
        if clean and clean not in seen:
            seen.add(clean)
            requested.append(clean)
    if not requested:
        return []

    token = current_user.get("access_token", "")
    try:
        members = await authnz_client.list_workspace_members(token, str(workspace_id))
    except Exception as exc:
        logger.warning("Failed to fetch workspace members for assignee validation: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Unable to verify workspace members for task assignees.",
        ) from exc

    active_member_emails = {
        str(m.get("email") or "").strip().lower()
        for m in members
        if m.get("email") and str(m.get("status", "active")).strip().lower() == "active"
    }
    unauthorized = [addr for addr in requested if addr not in active_member_emails]
    if unauthorized:
        raise HTTPException(
            status_code=400,
            detail="All task assignees must be active members of the target workspace.",
        )
    return requested


async def resolve_actor_label(current_user: Dict[str, Any]) -> str:
    """Resolve a human-readable actor label (`email` or `username`) cleanly when JWT omits `email`."""
    direct = (current_user.get("email") or "").strip()
    if direct:
        return direct
    claims = current_user.get("claims") or {}
    for key in ("email", "username", "name"):
        val = str(claims.get(key) or "").strip()
        if val:
            return val
    token = current_user.get("access_token") or ""
    if token:
        try:
            me = await authnz_client.get_me(token)
            user_obj = me.get("user") if isinstance(me.get("user"), dict) else me
            if isinstance(user_obj, dict):
                for key in ("email", "username", "name"):
                    val = str(user_obj.get(key) or "").strip()
                    if val:
                        return val
        except Exception:
            pass
    uid = str(current_user.get("user_id") or "").strip()
    return f"User {uid[:8]}" if uid else "Workspace Member"


_auth_dep = require_auth(jwks_verifier)


async def get_current_user(
    request: Request,
    claims: Dict[str, Any] = Depends(_auth_dep),
) -> Dict[str, Any]:
    return {
        "user_id": claims["sub"],
        "roles": list(claims.get("roles") or []),
        "workspace_id": claims.get("workspace_id"),
        "workspace_role": claims.get("workspace_role"),
        "email": claims.get("email"),
        "access_token": getattr(request.state, "authnz_token", ""),
        "claims": claims,
    }


class TaskTrackerMailer:
    """Self-contained TLS-verified SMTP dispatcher with console logging fallback."""

    def __init__(self) -> None:
        self.frontend_url = settings.FRONTEND_URL

    def dispatch_mime_email(
        self,
        recipient_email: str,
        subject: str,
        text_content: str,
        html_content: str,
    ) -> Dict[str, Any]:
        clean_recipient = parseaddr(recipient_email)[1] or recipient_email.strip()
        if settings.SMTP_HOST and settings.SMTP_USER and settings.SMTP_PASSWORD:
            try:
                _, envelope_from = parseaddr(settings.SMTP_FROM)
                envelope_from = envelope_from or settings.SMTP_FROM
                domain = envelope_from.split("@")[-1] if "@" in envelope_from else "example.com"

                msg = MIMEMultipart("alternative")
                msg["Subject"] = subject
                msg["From"] = settings.SMTP_FROM
                msg["To"] = clean_recipient
                msg["Date"] = formatdate(localtime=True)
                msg["Message-ID"] = make_msgid(domain=domain)
                msg.attach(MIMEText(text_content, "plain", "utf-8"))
                msg.attach(MIMEText(html_content, "html", "utf-8"))

                tls_ctx = ssl.create_default_context()
                if settings.SMTP_PORT == 465:
                    server = smtplib.SMTP_SSL(
                        settings.SMTP_HOST,
                        settings.SMTP_PORT,
                        timeout=12.0,
                        context=tls_ctx,
                    )
                else:
                    server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=12.0)
                    server.starttls(context=tls_ctx)
                try:
                    server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
                    server.sendmail(envelope_from, [clean_recipient], msg.as_string())
                finally:
                    server.quit()
                return {"sent": True, "recipient": clean_recipient}
            except Exception as exc:
                logger.warning("TaskTracker SMTP delivery failed: %s", exc)
                return {"sent": False, "recipient": clean_recipient, "error": "SMTP_DELIVERY_FAILED"}

        logger.info("TaskTracker email fallback TO=%s SUBJECT=%s", clean_recipient, subject)
        return {"sent": False, "recipient": clean_recipient, "fallback": True}


email_svc = TaskTrackerMailer()
