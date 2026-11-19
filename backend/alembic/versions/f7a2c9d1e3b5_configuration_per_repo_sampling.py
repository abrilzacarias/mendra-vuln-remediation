"""Per-repo LLM sampling overrides (temperature / top_p)

Revision ID: f7a2c9d1e3b5
Revises: d4f1a2b3c5e7
Create Date: 2026-11-19 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'f7a2c9d1e3b5'
down_revision: Union[str, None] = 'd4f1a2b3c5e7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Nullable: NULL means "use the deployment default" (settings.llm_*), so
    # existing repos keep the reproducible eval-v1 sampling until a value is set.
    op.add_column('configurations', sa.Column('llm_temperature', sa.Float(), nullable=True))
    op.add_column('configurations', sa.Column('llm_top_p', sa.Float(), nullable=True))


def downgrade() -> None:
    op.drop_column('configurations', 'llm_top_p')
    op.drop_column('configurations', 'llm_temperature')
