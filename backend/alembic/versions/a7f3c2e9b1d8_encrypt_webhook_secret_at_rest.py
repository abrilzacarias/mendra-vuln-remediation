"""encrypt webhook_secret at rest

RF-SEC-01: migrate `repositories.webhook_secret` from VARCHAR(255) plaintext
to VARCHAR(1024) Fernet ciphertext. Encrypts existing plaintext rows in-place
using the deployment's TOKEN_ENCRYPTION_KEY (fallback: derivation from
`secret_key` for dev). Follows the same pattern as a41372d67204.

Revision ID: a7f3c2e9b1d8
Revises: 7c1d2e3f4a5b
Create Date: 2026-11-25 00:00:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = 'a7f3c2e9b1d8'
down_revision: Union[str, None] = '7c1d2e3f4a5b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        'repositories', 'webhook_secret',
        existing_type=sa.VARCHAR(length=255),
        type_=sa.VARCHAR(length=1024),
        existing_nullable=True,
    )

    from app.core.crypto import encrypt, looks_encrypted

    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, webhook_secret FROM repositories WHERE webhook_secret IS NOT NULL")
    ).fetchall()
    for row in rows:
        repo_id, secret = row
        if looks_encrypted(secret):
            continue
        bind.execute(
            sa.text("UPDATE repositories SET webhook_secret = :sec WHERE id = :rid"),
            {"sec": encrypt(secret), "rid": repo_id},
        )


def downgrade() -> None:
    from app.core.crypto import decrypt, looks_encrypted

    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, webhook_secret FROM repositories WHERE webhook_secret IS NOT NULL")
    ).fetchall()
    for row in rows:
        repo_id, secret = row
        if not looks_encrypted(secret):
            continue
        bind.execute(
            sa.text("UPDATE repositories SET webhook_secret = :sec WHERE id = :rid"),
            {"sec": decrypt(secret), "rid": repo_id},
        )

    op.alter_column(
        'repositories', 'webhook_secret',
        existing_type=sa.VARCHAR(length=1024),
        type_=sa.VARCHAR(length=255),
        existing_nullable=True,
    )
