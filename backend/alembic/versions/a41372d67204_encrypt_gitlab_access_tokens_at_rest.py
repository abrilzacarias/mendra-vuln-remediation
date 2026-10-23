"""encrypt gitlab access tokens at rest

RF-SEC-01: migrate `users.gitlab_access_token` from VARCHAR(500) plaintext
to VARCHAR(1024) Fernet ciphertext. Encrypts existing plaintext rows
in-place using the deployment's TOKEN_ENCRYPTION_KEY (fallback: derivation
from `secret_key` for dev).

Revision ID: a41372d67204
Revises: a35341417641
Create Date: 2026-10-23 18:37:58.547369

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = 'a41372d67204'
down_revision: Union[str, None] = 'a35341417641'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Widen the column first (Fernet ciphertext is ~1.4x base64 of the input).
    op.alter_column(
        'users', 'gitlab_access_token',
        existing_type=sa.VARCHAR(length=500),
        type_=sa.VARCHAR(length=1024),
        existing_nullable=False,
    )

    # Encrypt existing plaintext rows in-place. The EncryptedString decorator
    # on the model would do this on write, but a bulk UPDATE goes direct to
    # the DB — do it manually. `looks_encrypted` skips rows already migrated.
    from app.core.crypto import encrypt, looks_encrypted

    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, gitlab_access_token FROM users WHERE gitlab_access_token IS NOT NULL")
    ).fetchall()
    for row in rows:
        user_id, token = row
        if looks_encrypted(token):
            continue
        bind.execute(
            sa.text("UPDATE users SET gitlab_access_token = :tok WHERE id = :uid"),
            {"tok": encrypt(token), "uid": user_id},
        )


def downgrade() -> None:
    # Decrypt existing rows back to plaintext so downgrade is lossless.
    from app.core.crypto import decrypt, looks_encrypted

    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, gitlab_access_token FROM users WHERE gitlab_access_token IS NOT NULL")
    ).fetchall()
    for row in rows:
        user_id, token = row
        if not looks_encrypted(token):
            continue
        bind.execute(
            sa.text("UPDATE users SET gitlab_access_token = :tok WHERE id = :uid"),
            {"tok": decrypt(token), "uid": user_id},
        )

    op.alter_column(
        'users', 'gitlab_access_token',
        existing_type=sa.VARCHAR(length=1024),
        type_=sa.VARCHAR(length=500),
        existing_nullable=False,
    )
