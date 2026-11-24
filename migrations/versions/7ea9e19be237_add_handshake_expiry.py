"""add handshake expiry

Revision ID: 7ea9e19be237
Revises: df94c280cc82
Create Date: 2026-11-24 22:11:10.234723

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '7ea9e19be237'
down_revision = 'df94c280cc82'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "handshakes",
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute(
        "UPDATE handshakes SET expires_at = created_at + interval '10 minutes'"
    )
    op.alter_column("handshakes", "expires_at", nullable=False)


def downgrade():
    op.drop_column("handshakes", "expires_at")
