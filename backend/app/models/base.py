import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import String as SAString, TypeDecorator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class EncryptedString(TypeDecorator):
    """SQLAlchemy column type that transparently encrypts on write and
    decrypts on read via app/core/crypto.py (Fernet). RF-SEC-01."""

    impl = SAString
    cache_ok = True

    def process_bind_param(self, value, dialect):  # noqa: ARG002
        if value is None:
            return None
        from app.core.crypto import encrypt, looks_encrypted
        if looks_encrypted(value):
            return value
        return encrypt(value)

    def process_result_value(self, value, dialect):  # noqa: ARG002
        if value is None:
            return None
        from app.core.crypto import InvalidToken, decrypt, looks_encrypted
        if not looks_encrypted(value):
            return value
        try:
            return decrypt(value)
        except InvalidToken:
            raise
