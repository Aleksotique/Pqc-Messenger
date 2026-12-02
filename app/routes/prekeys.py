import base64

from flask_restful import Resource, reqparse
from flask_jwt_extended import jwt_required, get_jwt_identity

from app import db
from app.models.prekey import PreKey
from app.models.user import User
from app.services.pqc_service import (
    MLKEM_PUBLIC_KEY_SIZE,
    ML_DSA_SIGNATURE_SIZE,
    InvalidSignature,
    prekey_signature_message,
    verify,
)


class PreKeyListResource(Resource):

    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("public_key", required=True, type=str)
        parser.add_argument("signature", required=True, type=str)
        data = parser.parse_args()

        user_id = int(get_jwt_identity())

        # 1. Format -> 400
        try:
            public_key = base64.b64decode(data["public_key"], validate=True)
            signature = base64.b64decode(data["signature"], validate=True)
        except Exception:
            return {"message": "Clé publique ou signature Base64 invalide"}, 400

        if len(public_key) != MLKEM_PUBLIC_KEY_SIZE:
            return {"message": "Clé publique ML-KEM-768 invalide"}, 400

        if len(signature) != ML_DSA_SIGNATURE_SIZE:
            return {"message": "Signature ML-DSA-65 invalide"}, 400

        # 2. L'identité doit être publiée avant toute PreKey -> 409
        user = db.session.get(User, user_id)

        if not user or not user.identity_public_key:
            return {
                "message": "Publiez votre clé d'identité avant vos PreKeys"
            }, 409

        # 3. La signature doit être valide -> 400
        try:
            verify(
                base64.b64decode(user.identity_public_key),
                prekey_signature_message(user_id, public_key),
                signature,
            )
        except InvalidSignature:
            return {"message": "Signature de PreKey invalide"}, 400

        # 4. Enregistrement (formes base64 canoniques)
        prekey = PreKey(
            user_id=user_id,
            public_key=base64.b64encode(public_key).decode("ascii"),
            signature=base64.b64encode(signature).decode("ascii"),
            used=False,
        )

        db.session.add(prekey)
        db.session.commit()

        return {"message": "PreKey publique enregistrée", "id": prekey.id}, 201

    @jwt_required()
    def get(self):
        prekey = PreKey.query.filter_by(
            used=False
        ).first()

        if not prekey:
            return {
                "message": "Aucune PreKey disponible"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key,
            "signature": prekey.signature
        }, 200

class UserPreKeyResource(Resource):

    @jwt_required()
    def get(self, user_id):
        prekey = PreKey.query.filter_by(
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "Aucune PreKey disponible pour cet utilisateur"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key,
            "signature": prekey.signature
        }, 200

class SpecificPreKeyResource(Resource):
    @jwt_required()
    def get(self, user_id, prekey_id):
        prekey = PreKey.query.filter_by(
            id=prekey_id,
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "PreKey introuvable ou déjà utilisée"
            }, 404

        return {
            "id": prekey.id,
            "user_id": prekey.user_id,
            "public_key": prekey.public_key,
            "signature": prekey.signature
        }, 200

from datetime import datetime, timezone

class ConsumePreKeyResource(Resource):
    @jwt_required()
    def post(self, prekey_id):
        user_id = int(get_jwt_identity())

        prekey = PreKey.query.filter_by(
            id=prekey_id,
            user_id=user_id,
            used=False
        ).first()

        if not prekey:
            return {
                "message": "PreKey introuvable ou déjà utilisée"
            }, 404

        prekey.used = True
        prekey.used_at = datetime.now(timezone.utc)

        db.session.commit()

        return {
            "message": "PreKey consommée",
            "id": prekey.id
        }, 200
