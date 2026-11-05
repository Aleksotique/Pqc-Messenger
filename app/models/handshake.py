from datetime import datetime, timezone

from app import db


class Handshake(db.Model):
    __tablename__ = "handshakes"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    initiator_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    recipient_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    prekey_id = db.Column(
        db.Integer,
        db.ForeignKey("prekeys.id"),
        nullable=False
    )

    ephemeral_public_key = db.Column(
        db.Text,
        nullable=False
    )

    prekey_ciphertext = db.Column(
        db.Text,
        nullable=False
    )

    ephemeral_ciphertext = db.Column(
        db.Text,
        nullable=True
    )

    status = db.Column(
        db.String(20),
        nullable=False,
        default="pending"
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    def __repr__(self):
        return f"<Handshake {self.id} status={self.status}>"