"""patch_mr_draft

Revision ID: 5e2b7c9d1a40
Revises: c0db289d1c96
Create Date: 2026-10-29 16:10:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '5e2b7c9d1a40'
down_revision: Union[str, None] = 'c0db289d1c96'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # No backfill: no publish_draft decision had been recorded when this landed.
    op.add_column('patches', sa.Column('mr_draft', sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column('patches', 'mr_draft')
