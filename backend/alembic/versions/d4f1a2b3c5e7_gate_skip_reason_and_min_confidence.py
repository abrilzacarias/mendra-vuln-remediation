"""RF-GATE-01: finding skip reason + per-repo engine-confidence floor

Revision ID: d4f1a2b3c5e7
Revises: 8b3f1c2d4e6a
Create Date: 2026-11-17 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd4f1a2b3c5e7'
down_revision: Union[str, None] = '8b3f1c2d4e6a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('configurations', sa.Column(
        'min_engine_confidence', sa.String(length=10),
        server_default='MEDIUM', nullable=False))
    op.add_column('findings', sa.Column(
        'remediation_skip_reason', sa.String(length=40), nullable=True))


def downgrade() -> None:
    op.drop_column('findings', 'remediation_skip_reason')
    op.drop_column('configurations', 'min_engine_confidence')
