"""scan_runs_target_branch

Revision ID: c2d3e4f5a6b7
Revises: b1a2c3d4e5f6, a7f3c2e9b1d8
Create Date: 2026-11-30 18:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c2d3e4f5a6b7'
down_revision: Union[str, None] = ('b1a2c3d4e5f6', 'a7f3c2e9b1d8')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('scan_runs', sa.Column('target_branch', sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column('scan_runs', 'target_branch')
