import base64

from flask_restful import Resource, reqparse
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy.exc import IntegrityError

from app import db
from app.models.message import Message
from app.models.handshake import Handshake


class MessageListResource(Resource):

    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("recipient_id", required=True, type=int)
        parser.add_argument("handshake_id", required=True, type=int)
        parser.add_argument("ciphertext", required=True, type=str)
        parser.add_argument("counter", required=True, type=int)

        data = parser.parse_args()

        sender_id = int(get_jwt_identity())
        recipient_id = data["recipient_id"]
        handshake_id = data["handshake_id"]
        ciphertext = data["ciphertext"]
        counter = data["counter"]

        if counter < 0:
            return {
                "message": "Compteur invalide"
            }, 400

        # Vérification Base64 du ciphertext
        try:
            decoded_ciphertext = base64.b64decode(
                ciphertext,
                validate=True
            )
        except Exception:
            return {
                "message": "Ciphertext Base64 invalide"
            }, 400

        if not decoded_ciphertext:
            return {
                "message": "Ciphertext vide"
            }, 400

        # Vérification du handshake
        handshake = Handshake.query.filter_by(
            id=handshake_id
        ).first()

        if not handshake:
            return {
                "message": "Handshake introuvable"
            }, 404

        # Seuls les deux participants du handshake peuvent écrire
        if sender_id not in (handshake.initiator_id, handshake.recipient_id):
            return {
                "message": "L'utilisateur ne participe pas à ce handshake"
            }, 403

        # Le destinataire doit être l'autre participant
        expected_recipient_id = (
            handshake.recipient_id
            if sender_id == handshake.initiator_id
            else handshake.initiator_id
        )

        if recipient_id != expected_recipient_id:
            return {
                "message": "Destinataire incompatible avec le handshake"
            }, 400

        # Le handshake doit être terminé
        if handshake.status != "responded":
            return {
                "message": "Handshake non terminé"
            }, 409

        message = Message(
            sender_id=sender_id,
            recipient_id=recipient_id,
            handshake_id=handshake_id,
            ciphertext=ciphertext,
            counter=counter,
        )

        try:
            db.session.add(message)
            db.session.commit()
        except IntegrityError:
            # Contrainte uq_messages_handshake_sender_counter :
            # ce compteur a déjà été enregistré pour ce handshake.
            db.session.rollback()
            return {
                "message": "Compteur déjà utilisé pour ce handshake"
            }, 409
        except Exception:
            db.session.rollback()
            raise

        return {
            "message": "Message chiffré enregistré",
            "id": message.id,
            "handshake_id": message.handshake_id,
            "counter": message.counter,
        }, 201

    @jwt_required()
    def get(self):
        user_id = int(get_jwt_identity())

        messages = Message.query.filter(
            (Message.sender_id == user_id) |
            (Message.recipient_id == user_id)
        ).order_by(
            Message.created_at.asc()
        ).all()

        return {
            "messages": [
                {
                    "id": message.id,
                    "sender_id": message.sender_id,
                    "recipient_id": message.recipient_id,
                    "handshake_id": message.handshake_id,
                    "ciphertext": message.ciphertext,
                    "counter": message.counter,
                    "created_at": message.created_at.isoformat(),
                }
                for message in messages
            ]
        }, 200