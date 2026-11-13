from datetime import datetime, timezone

from app import db


class Message(db.Model):
    __tablename__ = "messages"

    __table_args__ = (
        db.UniqueConstraint(
            "handshake_id",
            "sender_id",
            "counter",
            name="uq_messages_handshake_sender_counter",
        ),
    )

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    sender_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    recipient_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    handshake_id = db.Column(
        db.Integer,
        db.ForeignKey("handshakes.id"),
        nullable=True
    )

    ciphertext = db.Column(
        db.Text,
        nullable=False
    )

    counter = db.Column(
        db.Integer,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    def __repr__(self):
        return f"<Message {self.id}>"