import base64
from datetime import datetime, timezone

from flask import current_app
from flask_restful import Resource, reqparse
from flask_jwt_extended import jwt_required, get_jwt_identity

from app import db, limiter
from app.models.handshake import Handshake, HANDSHAKE_TTL
from app.models.prekey import PreKey
from app.models.user import User
from app.services.pqc_service import (
    MLKEM_CIPHERTEXT_SIZE,
    MLKEM_PUBLIC_KEY_SIZE,
    ML_DSA_SIGNATURE_SIZE,
    InvalidSignature,
    handshake_signature_message,
    verify,
)

def _now():
    return datetime.now(timezone.utc)


class HandshakeListResource(Resource):

    # Limite par utilisateur (clé JWT) sur la création uniquement
    decorators = [
        limiter.limit(
            lambda: current_app.config["HANDSHAKE_RATE_LIMIT"],
            methods=["POST"],
        )
    ]

    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("recipient_id", required=True, type=int)
        parser.add_argument("prekey_id", required=True, type=int)
        parser.add_argument("ephemeral_public_key", required=True, type=str)
        parser.add_argument("prekey_ciphertext", required=True, type=str)
        parser.add_argument("signature", required=True, type=str)

        data = parser.parse_args()

        initiator_id = int(get_jwt_identity())

        if initiator_id == data["recipient_id"]:
            return {
                "message": "Impossible de créer un handshake vers soi-même"
            }, 400

        # ---------------------------------------------------------
        # Validation cryptographique des données reçues
        # ---------------------------------------------------------

        try:
            ephemeral_public_key = base64.b64decode(
                data["ephemeral_public_key"],
                validate=True
            )

            prekey_ciphertext = base64.b64decode(
                data["prekey_ciphertext"],
                validate=True
            )

            signature = base64.b64decode(
                data["signature"],
                validate=True
            )

        except Exception:
            return {
                "message": "Données cryptographiques Base64 invalides"
            }, 400

        if len(ephemeral_public_key) != MLKEM_PUBLIC_KEY_SIZE:
            return {
                "message": "Clé publique éphémère ML-KEM-768 invalide"
            }, 400

        if len(prekey_ciphertext) != MLKEM_CIPHERTEXT_SIZE:
            return {
                "message": "PreKey ciphertext ML-KEM-768 invalide"
            }, 400

        if len(signature) != ML_DSA_SIGNATURE_SIZE:
            return {
                "message": "Signature ML-DSA-65 invalide"
            }, 400

        initiator = db.session.get(User, initiator_id)

        if not initiator or not initiator.identity_public_key:
            return {
                "message": "Publiez votre clé d'identité avant d'initier un handshake"
            }, 409

        try:
            message = handshake_signature_message(
                initiator_id,
                data["recipient_id"],
                data["prekey_id"],
                ephemeral_public_key,
                prekey_ciphertext,
            )
        except ValueError:
            return {
                "message": "Handshake invalide"
            }, 400

        try:
            verify(
                base64.b64decode(initiator.identity_public_key),
                message,
                signature,
            )
        except InvalidSignature:
            return {
                "message": "Signature du handshake invalide"
            }, 400

        # ---------------------------------------------------------
        # Réservation atomique de la PreKey
        # ---------------------------------------------------------

        try:
            prekey = (
                PreKey.query
                .filter_by(
                    id=data["prekey_id"],
                    user_id=data["recipient_id"],
                    used=False
                )
                .with_for_update()
                .first()
            )

            if not prekey:
                db.session.rollback()
                return {
                    "message": "PreKey introuvable ou déjà utilisée"
                }, 404

            # Vérifie si cette PreKey est déjà engagée
            # dans un handshake encore en attente.
            existing_handshake = (
                Handshake.query
                .filter_by(
                    prekey_id=prekey.id,
                    status="pending"
                )
                .first()
            )

            if existing_handshake:
                if existing_handshake.expires_at > _now():
                    db.session.rollback()
                    return {
                        "message": "Cette PreKey est déjà réservée par un handshake en attente"
                    }, 409

                # Réservation expirée : la PreKey est de nouveau disponible
                existing_handshake.status = "expired"

            # -----------------------------------------------------
            # Création du handshake
            # -----------------------------------------------------

            handshake = Handshake(
                initiator_id=initiator_id,
                recipient_id=data["recipient_id"],
                prekey_id=prekey.id,
                ephemeral_public_key=base64.b64encode(ephemeral_public_key).decode("ascii"),
                prekey_ciphertext=base64.b64encode(prekey_ciphertext).decode("ascii"),
                signature=base64.b64encode(signature).decode("ascii"),
                ephemeral_ciphertext=None,
                status="pending",
                expires_at=_now() + HANDSHAKE_TTL,
            )

            db.session.add(handshake)
            db.session.commit()

        except Exception:
            db.session.rollback()
            raise

        return {
            "message": "Handshake créé",
            "id": handshake.id,
            "status": handshake.status,
            "expires_at": handshake.expires_at.isoformat(),
        }, 201

    @jwt_required()
    def get(self):
        """
        Bob récupère les handshakes en attente (non expirés).
        """
        user_id = int(get_jwt_identity())

        handshakes = Handshake.query.filter(
            Handshake.recipient_id == user_id,
            Handshake.status == "pending",
            Handshake.expires_at > _now(),
        ).order_by(
            Handshake.created_at.asc()
        ).all()

        return {
            "handshakes": [
                {
                    "id": handshake.id,
                    "initiator_id": handshake.initiator_id,
                    "recipient_id": handshake.recipient_id,
                    "prekey_id": handshake.prekey_id,
                    "ephemeral_public_key": handshake.ephemeral_public_key,
                    "prekey_ciphertext": handshake.prekey_ciphertext,
                    "signature": handshake.signature,
                    "ephemeral_ciphertext": handshake.ephemeral_ciphertext,
                    "status": handshake.status,
                    "created_at": handshake.created_at.isoformat(),
                    "expires_at": handshake.expires_at.isoformat(),
                }
                for handshake in handshakes
            ]
        }, 200


class HandshakeResponseResource(Resource):

    @jwt_required()
    def post(self, handshake_id):
        """
        Bob répond au handshake.

        Bob calcule LOCALLEMENT :

            S1 = Decaps(Bob_PreKey_Private, prekey_ciphertext)
            S2 = Encaps(ephemeral_public_key)

        Le serveur reçoit uniquement :

            ephemeral_ciphertext

        Le serveur ne voit jamais :
            - Bob_PreKey_Private
            - S1
            - S2
        """

        recipient_id = int(get_jwt_identity())

        parser = reqparse.RequestParser()
        parser.add_argument(
            "ephemeral_ciphertext",
            required=True,
            type=str
        )

        data = parser.parse_args()

        # ---------------------------------------------------------
        # Récupération initiale du handshake
        # ---------------------------------------------------------

        handshake = Handshake.query.filter_by(
            id=handshake_id,
            recipient_id=recipient_id,
            status="pending",
        ).first()

        if not handshake:
            return {
                "message": "Handshake introuvable ou déjà traité"
            }, 404

        if handshake.expires_at <= _now():
            handshake.status = "expired"
            db.session.commit()
            return {
                "message": "Handshake expiré"
            }, 410

        # ---------------------------------------------------------
        # Validation Base64
        # ---------------------------------------------------------

        try:
            ephemeral_ciphertext = base64.b64decode(
                data["ephemeral_ciphertext"],
                validate=True
            )

        except Exception:
            return {
                "message": "Ephemeral ciphertext Base64 invalide"
            }, 400

        # ---------------------------------------------------------
        # Validation ML-KEM-768
        # ---------------------------------------------------------

        if len(ephemeral_ciphertext) != MLKEM_CIPHERTEXT_SIZE:
            return {
                "message": "Ephemeral ciphertext ML-KEM-768 invalide"
            }, 400

        # ---------------------------------------------------------
        # Transaction atomique
        # ---------------------------------------------------------

        try:
            # Verrouille la PreKey jusqu'au COMMIT/ROLLBACK.
            prekey = (
                PreKey.query
                .filter_by(
                    id=handshake.prekey_id,
                    user_id=recipient_id,
                    used=False,
                )
                .with_for_update()
                .first()
            )

            if not prekey:
                db.session.rollback()
                return {
                    "message": "PreKey introuvable ou déjà utilisée"
                }, 404

            # Relecture du handshake dans la même transaction.
            #
            # Cela évite de travailler sur un objet devenu obsolète
            # pendant qu'une autre requête modifiait le handshake.
            handshake = (
                Handshake.query
                .filter_by(
                    id=handshake_id,
                    recipient_id=recipient_id,
                    status="pending",
                )
                .with_for_update()
                .first()
            )

            if not handshake:
                db.session.rollback()
                return {
                    "message": "Handshake introuvable ou déjà traité"
                }, 404

            # -----------------------------------------------------
            # Enregistrement de la réponse
            # -----------------------------------------------------

            handshake.ephemeral_ciphertext = data["ephemeral_ciphertext"]
            handshake.status = "responded"

            # La PreKey devient définitivement consommée.
            prekey.used = True
            prekey.used_at = _now()

            db.session.commit()

        except Exception:
            db.session.rollback()
            raise

        return {
            "message": "Handshake accepté",
            "handshake_id": handshake.id,
            "status": handshake.status,
        }, 200


class HandshakeResource(Resource):

    @jwt_required()
    def get(self, handshake_id):
        """
        Permet à Alice de récupérer la réponse de Bob.
        """

        user_id = int(get_jwt_identity())

        handshake = Handshake.query.filter(
            Handshake.id == handshake_id,
            (
                (Handshake.initiator_id == user_id)
                | (Handshake.recipient_id == user_id)
            )
        ).first()

        if not handshake:
            return {
                "message": "Handshake introuvable"
            }, 404

        status = handshake.status
        if status == "pending" and handshake.expires_at <= _now():
            status = "expired"

        return {
            "id": handshake.id,
            "initiator_id": handshake.initiator_id,
            "recipient_id": handshake.recipient_id,
            "prekey_id": handshake.prekey_id,
            "ephemeral_public_key": handshake.ephemeral_public_key,
            "prekey_ciphertext": handshake.prekey_ciphertext,
            "signature": handshake.signature,
            "ephemeral_ciphertext": handshake.ephemeral_ciphertext,
            "status": status,
            "created_at": handshake.created_at.isoformat(),
            "expires_at": handshake.expires_at.isoformat(),
        }, 200
