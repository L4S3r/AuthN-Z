"""
Auth N&Z v2.0 SQLAlchemy Linked-Identity Models (auth_nz/models.py)
-------------------------------------------------------------------
Provides `Base` and `AuthNZUserMixin` for Python hosts that share PostgreSQL
with the Rust Auth N&Z service and add nullable/defaulted columns to `users` (D7).
The Rust engine never issues `SELECT *` and only inserts its own columns.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List
import uuid

from sqlalchemy import Boolean, DateTime, String, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base declarative registry for SQLAlchemy 2.0 host models."""


class AuthNZUserMixin:
    """
    SQLAlchemy 2.0 Mixin matching the Rust `users` table schema.
    Host apps may inherit this mixin and append nullable or defaulted columns.
    """

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    username: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
        index=True,
    )
    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
        index=True,
    )
    hashed_password: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    roles: Mapped[List[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[\"viewer\"]'::jsonb"),
    )
    metadata_: Mapped[Dict[str, Any]] = mapped_column(
        "metadata",
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )


__all__ = ["Base", "AuthNZUserMixin"]
