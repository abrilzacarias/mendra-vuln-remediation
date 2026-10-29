from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Column, DateTime, ForeignKey, String, Table
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import String as SAString, TypeDecorator

from app.models.base import Base, TimestampMixin, new_uuid


class EncryptedString(TypeDecorator):
    """SQLAlchemy column type that transparently encrypts on write and
    decrypts on read via app/core/crypto.py (Fernet). RF-SEC-01.

    Legacy / fallback: rows written before this fix are plaintext. `looks_
    encrypted` discriminates — on read we only decrypt if the value looks
    like a Fernet token, else we return it as-is (the migration backfills
    those in-place). On write we always encrypt."""

    impl = SAString
    cache_ok = True

    def process_bind_param(self, value, dialect):  # noqa: ARG002
        if value is None:
            return None
        from app.core.crypto import encrypt, looks_encrypted
        # Idempotent: if we're ever asked to re-encrypt an already-encrypted
        # value (e.g. the ORM reads a row and writes it back unchanged), do
        # not double-wrap.
        if looks_encrypted(value):
            return value
        return encrypt(value)

    def process_result_value(self, value, dialect):  # noqa: ARG002
        if value is None:
            return None
        from app.core.crypto import InvalidToken, decrypt, looks_encrypted
        if not looks_encrypted(value):
            return value  # legacy plaintext row — backfill migration will fix
        try:
            return decrypt(value)
        except InvalidToken:
            # Wrong key or tampered row. Returning the ciphertext would be
            # worse than raising — the caller gets `looks encrypted but we
            # can't read it`, which it should surface as "re-authenticate".
            raise

if TYPE_CHECKING:
    from app.models.repository import Repository


# Many-to-many: a User can connect many Repositories, and the same Repository
# can be shared across users on the same self-hosted Mendra instance.
user_repositories = Table(
    "user_repositories",
    Base.metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("repository_id", ForeignKey("repositories.id", ondelete="CASCADE"), primary_key=True),
    Column("added_at", DateTime(timezone=True), default=datetime.utcnow, nullable=False),
)


class User(Base, TimestampMixin):
    """GitLab-authenticated dashboard user.

    We store the user's GitLab access token so Mendra can list their accessible
    repositories and register webhooks on their behalf. The token is per-user,
    not shared; self-hosted deployments trust the DB.
    """

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    gitlab_user_id: Mapped[int] = mapped_column(unique=True, nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # RF-SEC-01: encrypted at rest via Fernet. Python-side access is
    # transparent (reads return plaintext; writes encrypt before INSERT).
    # The column is widened to 1024 to fit the Fernet envelope (~1.4x base64).
    gitlab_access_token: Mapped[str] = mapped_column(EncryptedString(1024), nullable=False)
    # GitLab OAuth access tokens live 2 h; the refresh token renews them so
    # actions taken on the reviewer's behalf (merge, mark ready) keep working.
    gitlab_refresh_token: Mapped[str | None] = mapped_column(EncryptedString(1024), nullable=True)
    gitlab_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    repositories: Mapped[list[Repository]] = relationship(
        secondary=user_repositories, back_populates="users"
    )
