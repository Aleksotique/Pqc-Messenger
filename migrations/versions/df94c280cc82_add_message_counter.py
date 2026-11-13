"""add message counter

Revision ID: (laisse celle générée)
Revises: e8655301eb28
"""
from alembic import op
import sqlalchemy as sa

revision = "df94c280cc82"
down_revision = "e8655301eb28"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "messages",
        sa.Column("counter", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_unique_constraint(
        "uq_messages_handshake_sender_counter",
        "messages",
        ["handshake_id", "sender_id", "counter"],
    )


def downgrade():
    op.drop_constraint(
        "uq_messages_handshake_sender_counter", "messages", type_="unique"
    )
    op.drop_column("messages", "counter")