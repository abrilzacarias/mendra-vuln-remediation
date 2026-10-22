from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Column, DateTime, ForeignKey, String, Table
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, new_uuid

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
    gitlab_access_token: Mapped[str] = mapped_column(String(500), nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    repositories: Mapped[list[Repository]] = relationship(
        secondary=user_repositories, back_populates="users"
    )
