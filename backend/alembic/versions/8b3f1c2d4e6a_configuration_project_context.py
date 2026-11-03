"""configuration project_context and project_context_budget

Revision ID: 8b3f1c2d4e6a
Revises: 7c1d2e3f4a5b
Create Date: 2026-10-30 15:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '8b3f1c2d4e6a'
down_revision: Union[str, None] = '7c1d2e3f4a5b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('configurations', sa.Column(
        'project_context', sa.Boolean(), server_default=sa.false(), nullable=False))
    op.add_column('configurations', sa.Column(
        'project_context_budget', sa.Integer(), server_default='1024', nullable=False))


def downgrade() -> None:
    op.drop_column('configurations', 'project_context_budget')
    op.drop_column('configurations', 'project_context')
