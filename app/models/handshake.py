from datetime import datetime, timedelta, timezone

from app import db

HANDSHAKE_TTL = timedelta(minutes=10)


def _default_expiry():
    return datetime.now(timezone.utc) + HANDSHAKE_TTL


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

    signature = db.Column(
        db.Text,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    expires_at = db.Column(
        db.DateTime(timezone=True),
        default=_default_expiry,
        nullable=False
    )

    def __repr__(self):
        return f"<Handshake {self.id} status={self.status}>"
