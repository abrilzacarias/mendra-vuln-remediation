"""user_refresh_token

Revision ID: 7c1d2e3f4a5b
Revises: 5e2b7c9d1a40
Create Date: 2026-10-29 17:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '7c1d2e3f4a5b'
down_revision: Union[str, None] = '5e2b7c9d1a40'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Nullable: users who logged in before this get a refresh token on their
    # next login; until then their access token simply expires as before.
    op.add_column('users', sa.Column('gitlab_refresh_token', sa.String(1024), nullable=True))
    op.add_column('users', sa.Column('gitlab_token_expires_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'gitlab_token_expires_at')
    op.drop_column('users', 'gitlab_refresh_token')
