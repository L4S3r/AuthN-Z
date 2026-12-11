"""
TaskTracker Self-Contained Dependencies & Auth N&Z v2.0 Integration (apps/tasktracker/deps.py)
----------------------------------------------------------------------------------------------
Decouples TaskTracker completely from the legacy Python IAM core:
- Authenticates incoming requests via `auth_nz.JWKSVerifier` + `auth_nz.AuthNZClient`
- Manages TaskTracker's own SQLAlchemy async session factory & SMTP mailer
"""

from __future__ import annotations

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid, parseaddr
import logging
import os
import smtplib
from typing import Any, Dict, List, Optional

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from auth_nz import AuthNZClient, JWKSVerifier, require_auth

logger = logging.getLogger("tasktracker.deps")

ROLE_LEVELS = {
    "superadmin": 5,
    "admin": 4,
    "developer": 3,
    "editor": 2,
    "viewer": 1,
}


class TaskTrackerSettings:
    def __init__(self) -> None:
        self.ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
        self.AUTHNZ_BASE_URL = os.getenv("AUTHNZ_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
        self.FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:3000").rstrip("/")
        self.DATABASE_URL = os.getenv(
            "TASKTRACKER_DATABASE_URL",
            os.getenv("DATABASE_URL", "postgresql+asyncpg://authnz_app:password123@127.0.0.1:5432/authnz"),
        )
        self.REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")
        self.REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
        self.REDIS_DB = int(os.getenv("REDIS_DB", "0"))
        self.REDIS_PASSWORD = os.getenv("REDIS_PASSWORD") or None
        self.SMTP_HOST = os.getenv("SMTP_HOST") or None
        self.SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
        self.SMTP_USER = os.getenv("SMTP_USER") or None
        self.SMTP_PASSWORD = os.getenv("SMTP_PASSWORD") or None
        self.SMTP_FROM = os.getenv("SMTP_FROM", "TaskTracker <no-reply@l4s3r.site>")
        self.CORS_ALLOWED_ORIGINS = [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
            "https://tasks.l4s3r.site",
            "https://l4s3r.site",
        ]

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

    @property
    def docs_enabled(self) -> bool:
        return not self.is_production

    def get_redis_url(self) -> str:
        auth = f":{self.REDIS_PASSWORD}@" if self.REDIS_PASSWORD else ""
        return f"redis://{auth}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"


settings = TaskTrackerSettings()
jwks_verifier = JWKSVerifier(settings.AUTHNZ_BASE_URL)
authnz_client = AuthNZClient(settings.AUTHNZ_BASE_URL)

_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_engine(db_url: Optional[str] = None) -> AsyncEngine:
    global _engine
    if db_url:
        return create_async_engine(db_url, pool_pre_ping=True)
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
    req_level = ROLE_LEVELS.get(required_role.lower(), 0)
    return any(ROLE_LEVELS.get(str(r).lower(), 0) >= req_level for r in roles)


_auth_dep = require_auth(jwks_verifier)


async def get_current_user(
    request: Request,
    claims: Dict[str, Any] = Depends(_auth_dep),
) -> Dict[str, Any]:
    return {
        "user_id": claims["sub"],
        "roles": list(claims.get("roles") or []),
        "workspace_id": claims.get("workspace_id"),
        "email": claims.get("email"),
        "access_token": getattr(request.state, "authnz_token", ""),
        "claims": claims,
    }


class TaskTrackerMailer:
    """Self-contained SMTP dispatcher with console logging fallback."""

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
                domain = envelope_from.split("@")[-1] if "@" in envelope_from else "l4s3r.site"

                msg = MIMEMultipart("alternative")
                msg["Subject"] = subject
                msg["From"] = settings.SMTP_FROM
                msg["To"] = clean_recipient
                msg["Date"] = formatdate(localtime=True)
                msg["Message-ID"] = make_msgid(domain=domain)
                msg.attach(MIMEText(text_content, "plain", "utf-8"))
                msg.attach(MIMEText(html_content, "html", "utf-8"))

                if settings.SMTP_PORT == 465:
                    server = smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, timeout=12.0)
                else:
                    server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=12.0)
                    server.starttls()
                try:
                    server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
                    server.sendmail(envelope_from, [clean_recipient], msg.as_string())
                finally:
                    server.quit()
                return {"sent": True, "recipient": clean_recipient}
            except Exception as exc:
                logger.warning("TaskTracker SMTP delivery failed: %s", exc)
                return {"sent": False, "recipient": clean_recipient, "error": str(exc)}

        logger.info("TaskTracker email fallback TO=%s SUBJECT=%s", clean_recipient, subject)
        return {"sent": False, "recipient": clean_recipient, "fallback": True}


email_svc = TaskTrackerMailer()
