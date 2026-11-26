"""email_password_auth

Local email/password accounts alongside GitLab OAuth: make the GitLab identity
columns nullable (an email account exists before GitLab is linked) and add the
email login key + password hash.

Revision ID: b1a2c3d4e5f6
Revises: f7a2c9d1e3b5
Create Date: 2026-11-25 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b1a2c3d4e5f6'
down_revision: Union[str, None] = 'f7a2c9d1e3b5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column('users', 'gitlab_user_id', existing_type=sa.Integer(), nullable=True)
    op.alter_column('users', 'gitlab_access_token', existing_type=sa.String(1024), nullable=True)
    op.add_column('users', sa.Column('email_normalized', sa.String(255), nullable=True))
    op.add_column('users', sa.Column('password_hash', sa.String(255), nullable=True))
    op.create_index(op.f('ix_users_email_normalized'), 'users', ['email_normalized'], unique=True)


def downgrade() -> None:
    op.drop_index(op.f('ix_users_email_normalized'), table_name='users')
    op.drop_column('users', 'password_hash')
    op.drop_column('users', 'email_normalized')
    # These reverse ALTERs assume no email-only rows exist (they would have NULL
    # here); the forward migration is the supported direction.
    op.alter_column('users', 'gitlab_access_token', existing_type=sa.String(1024), nullable=False)
    op.alter_column('users', 'gitlab_user_id', existing_type=sa.Integer(), nullable=False)
